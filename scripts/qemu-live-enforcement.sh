#!/usr/bin/env bash
# Boot a disposable x86-64 guest from the host's kernel and run live_enforcement.
# BUSYBOX can point to the static BusyBox executable used as the guest shell.
# KERNEL_IMAGE can select a different image of the running kernel. Set
# QEMU_ACCEL=tcg to use software emulation instead of KVM. QEMU_MEMORY defaults
# to 4096 MiB.
set -euo pipefail
export LC_ALL=C

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd -- "$repo"

if [[ $(uname -m) != x86_64 ]]; then
  printf 'This harness requires an x86-64 Linux host.\n' >&2
  exit 1
fi

kernel=${KERNEL_IMAGE:-/run/current-system/kernel}
if [[ ! -r $kernel && -z ${KERNEL_IMAGE:-} ]]; then
  kernel=/boot/vmlinuz-$(uname -r)
fi

if [[ ! -r $kernel ]]; then
  printf 'Cannot read %s. Set KERNEL_IMAGE to a readable image matching uname -r.\n' "$kernel" >&2
  exit 1
fi

busybox=${BUSYBOX:-$(type -P busybox || true)}
if [[ ! -x $busybox ]]; then
  printf 'Install static BusyBox or set BUSYBOX to its executable path.\n' >&2
  exit 1
fi

busybox_headers=$(readelf -lW -- "$busybox")
if grep -q '^[[:space:]]*INTERP[[:space:]]' <<<"$busybox_headers"; then
  printf 'The guest needs a statically linked BusyBox with the sh applet.\n' >&2
  exit 1
fi

"$busybox" sh -c ':'

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
guest=$work/root
mkdir -p "$guest"/{bin,dev,mnt,modules,proc,run,sys} "$guest$repo/dotwall"

cargo xtask build-ebpf
cargo test -p dotwall --test enforcement --no-run --message-format=json >"$work/build.jsonl"

probe=$(jq -er 'select(.reason == "compiler-artifact" and .target.name == "enforcement"
    and .executable != null) | .executable' "$work/build.jsonl")
daemon=$(jq -er 'select(.reason == "compiler-artifact" and .target.name == "dotwall"
    and .executable != null) | .executable' "$work/build.jsonl")

copy_binary() {
  local source=$1 destination=$2 headers interpreter libraries library
  install -Dm0755 -- "$source" "$guest$destination"
  headers=$(readelf -lW -- "$source")
  interpreter=$(sed -n 's/.*Requesting program interpreter: \(.*\)\]/\1/p' <<<"$headers")
  if [[ -z $interpreter ]]; then
    return
  fi

  # The guest won't inherit the host shell's library overrides.
  libraries=$(env -u LD_LIBRARY_PATH -u LD_PRELOAD -u LD_AUDIT ldd "$source")
  if grep -q '=> not found' <<<"$libraries"; then
    printf '%s has unresolved shared libraries:\n%s\n' "$source" "$libraries" >&2
    return 1
  fi

  # Preserve absolute paths: ELF interpreters and Nix store library paths
  # must still resolve in the guest.
  while IFS= read -r library; do
    if [[ ! -f $guest$library ]]; then
      install -Dm0755 -- "$library" "$guest$library"
    fi
  done < <(
    printf '%s\n' "$interpreter"
    awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' <<<"$libraries"
  )
}

install -Dm0755 -- "$busybox" "$guest/bin/sh"
for tool in mount insmod cat btrfs; do
  copy_binary "$(type -P "$tool")" "/bin/$tool"
done

# Cargo embeds the daemon path and manifest directory in the test binary.
copy_binary "$daemon" "$daemon"
copy_binary "$probe" /bin/enforcement
install -Dm0644 target/ebpf/dotwall-ebpf.bpf.o "$guest$repo/target/ebpf/dotwall-ebpf.bpf.o"

# A minimal guest has no systemd for the host's poweroff program to contact.
cc -x c - -o "$work/poweroff" <<'EOF'
#include <sys/reboot.h>
#include <unistd.h>

int main(void) {
    sync();
    return reboot(RB_POWER_OFF);
}
EOF
copy_binary "$work/poweroff" /bin/poweroff

truncate -s 256M "$guest/btrfs.img"
mkfs.btrfs -q "$guest/btrfs.img"

: >"$guest/modules/load-order"
for module in btrfs loop; do
  dependencies=$(modprobe --show-depends --ignore-install "$module")
  while read -r action path _; do
    [[ $action == insmod ]] || continue
    name=$(basename -- "${path%.xz}")
    name=${name%.zst}
    name=${name%.gz}
    destination=$guest/modules/$name
    [[ ! -f $destination ]] || continue
    case $path in
    *.xz) xz -dc -- "$path" >"$destination" ;;
    *.zst) zstd -dc -- "$path" >"$destination" ;;
    *.gz) gzip -dc -- "$path" >"$destination" ;;
    *) cp -- "$path" "$destination" ;;
    esac
    printf '%s\n' "$name" >>"$guest/modules/load-order"
  done <<<"$dependencies"
done

cat >"$guest/init" <<'EOF'
#!/bin/sh
set -eu
export PATH=/bin
trap /bin/poweroff EXIT

mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t securityfs securityfs /sys/kernel/security
mount -t tracefs tracefs /sys/kernel/tracing
mount -t tmpfs -o mode=0755 tmpfs /run

lsm=$(cat /sys/kernel/security/lsm)
printf 'Active LSMs: %s\n' "$lsm"
case ",$lsm," in
    *,bpf,*) ;;
    *) printf 'BPF LSM is unavailable in the guest kernel.\n' >&2; exit 1 ;;
esac

printf '\nTesting live enforcement on tmpfs\n'
tmpfs=0
/bin/enforcement --ignored --exact live_enforcement --nocapture || tmpfs=$?

while IFS= read -r module; do
    insmod "/modules/$module"
done < /modules/load-order
mount -t btrfs -o loop /btrfs.img /mnt
btrfs subvolume create /mnt/test

printf '\nTesting live enforcement on Btrfs\n'
btrfs=0
DOTWALL_TEST_ROOT=/mnt/test /bin/enforcement --ignored --exact live_enforcement --nocapture || btrfs=$?

printf '\nDOTWALL_QEMU_RESULT tmpfs=%s btrfs=%s\n' "$tmpfs" "$btrfs"
EOF

chmod 0755 "$guest/init"

(cd -- "$guest" && find . -print0 | cpio -o --null -H newc --owner=0:0 --quiet | gzip -1) >"$work/initrd.gz"

accel=(-accel tcg -cpu max)
if [[ ${QEMU_ACCEL:-} != tcg && -r /dev/kvm && -w /dev/kvm ]]; then
  accel=(-accel kvm -cpu host)
fi

timeout 240 qemu-system-x86_64 "${accel[@]}" -m "${QEMU_MEMORY:-4096}" -smp 2 \
  -nodefaults -nic none -nographic -serial stdio -monitor none -no-reboot \
  -kernel "$kernel" -initrd "$work/initrd.gz" \
  -append 'console=ttyS0 rdinit=/init panic=2 lsm=landlock,yama,bpf loglevel=4' \
  2>&1 | tee "$work/qemu.log"

# QEMU can exit successfully even when a test or guest setup failed.
if ! grep -Eq '^DOTWALL_QEMU_RESULT tmpfs=0 btrfs=0[[:space:]]*$' "$work/qemu.log"; then
  printf 'QEMU live enforcement did not pass both tests.\n' >&2
  exit 1
fi
