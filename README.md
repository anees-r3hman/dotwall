# dotwall

dotwall is a Linux credential-protection daemon built on eBPF LSM hooks. It
prevents untrusted programs — including downloaded binaries, build scripts, and
malicious dependencies — from reading SSH/GPG keys and cloud credentials, or
from modifying user configuration files.

Instead of relying on file permissions or a mandatory access-control framework,
dotwall registers trusted executables by inode and UID and enforces a
trust-based policy at the kernel level. Protected paths are resolved into
inode-anchored VFS prefix rules, so new files, hardlinks, inherited file
descriptors, `mmap`, and rename/link operations are covered without changing the
files' Unix permissions.

The repository contains:

| Component | Purpose |
|-----------|---------|
| `dotwall` | Userspace daemon and policy engine |
| `dotwall-ctl` | Control client for registrations, status, reloads, and audit events |
| `dotwall-ebpf` | eBPF programs attached to Linux LSM hooks |
| `dotwall-common` | Shared types and constants for userspace and eBPF |

dotwall is licensed under the [MIT License](LICENSE).

## Requirements

- Linux 6.16 or newer.
- A kernel with:
  - `CONFIG_BPF_LSM=y`,
  - `CONFIG_DEBUG_INFO_BTF=y`,
  - tracefs available under `/sys/kernel/tracing`.
- `bpf` present in the active LSM list. Check with:

  ```sh
  cat /sys/kernel/security/lsm
  ```

  The output must include `bpf`. If it does not, add it to the kernel `lsm=`
  parameter without removing the existing LSMs, then reboot. On NixOS this can
  be done with:

  ```nix
  security.lsm = lib.mkAfter [ "bpf" ];
  ```

- Root privileges to run the daemon and to register or remove policy entries.
- For modular Btrfs, enable `CONFIG_DEBUG_INFO_BTF_MODULES` and load the Btrfs
  module before starting dotwall so its subvolume metadata is available.
- For building from source: Rust nightly with the `rust-src` component,
  `bpf-linker`, Clang/libclang, and libbpf headers. The Nix flake supplies all of
  these automatically.

dotwall supplements, but does not replace, mandatory access control or a
sandbox.

## Installation

### Nix flake

The recommended installation is through the flake. It builds the daemon, the
control client, and the matching eBPF object with a pinned nightly toolchain and
locked dependencies:

```sh
nix build .#dotwall
./result/bin/dotwall --help
./result/bin/dotwall-ctl --help
```

The package output contains:

- `bin/dotwall` and `bin/dotwall-ctl`
- `lib/dotwall/dotwall-ebpf.bpf.o`
- `share/dotwall/config.example.yaml`
- `lib/systemd/system/dotwall.service`
- `share/licenses/dotwall/LICENSE`

The packaged daemon defaults to the installed eBPF object, so it does not need
an explicit `--ebpf` argument. Building does not install configuration, start the
daemon, or modify the running kernel.

### NixOS module

Add the repository as a flake input:

```nix
{
  inputs.dotwall.url = "git+https://gitlab.com/rehman.anees/dotwall";
}
```

Import the module and enable the service:

```nix
{
  imports = [ inputs.dotwall.nixosModules.default ];

  # Use a kernel with BPF LSM and BTF support.
  boot.kernelPackages = pkgs.linuxPackages_latest;
  services.dotwall.enable = true;
}
```

The module checks the kernel version and LSM configuration, installs both
commands, seeds a root-owned configuration under `/var/lib/dotwall/config`,
creates private state and log directories, and configures logrotate.

### Debian and Ubuntu packages

`make deb` builds a binary package for the host architecture from the current
checkout. Install `dpkg-dev` and `binutils` along with the build prerequisites
listed above. Build with the native toolchain on the Debian or Ubuntu release
where the package will run:

```sh
make deb
```

Install the exact `.deb` printed by the build, for example:

```sh
sudo apt install ./target/debian/dotwall_0.1.0-1_amd64.deb
```

The package installs the same files as `make install` (both commands, the eBPF
object under `/usr/lib/dotwall`, the systemd unit, logrotate configuration, and
an initial `/etc/dotwall/config`), plus the example configuration under
`/usr/share/dotwall`. The first install leaves the service disabled. Review
`/etc/dotwall/config` and check the kernel requirements, then run
`sudo systemctl enable --now dotwall`. The configuration is installed as a
Debian conffile, so local edits and registrations are preserved on upgrade. An
upgrade restarts a running service when allowed by the local service policy.

To package an existing release build without rebuilding it, run
`packaging/debian/build.sh --no-build`. To install a new build over an existing
installation without changing the Cargo version, assign a higher package
revision, for example `make deb DEB_VERSION=0.1.0-2`.

### Manual build and install

Install the build prerequisites listed above, then:

```sh
make build
sudo make install
sudo systemctl daemon-reload
sudo systemctl enable --now dotwall
```

`make install` installs the binaries, eBPF object, systemd unit, logrotate
configuration, and an initial `/etc/dotwall/config` if one does not already
exist. Edit `/etc/dotwall/config` before starting the service. The configuration
and its parent directories must be root-owned and must not be writable by group
or other users.

To run directly from a checkout without installing:

```sh
make build
sudo install -d -m 0755 /etc/dotwall
sudo install -d -m 0700 /var/log/dotwall
sudo install -m 0600 config.example.yaml /etc/dotwall/config
sudo ./target/release/dotwall \
  --config /etc/dotwall/config \
  --ebpf target/ebpf/dotwall-ebpf.bpf.o
```

## CLI usage

### `dotwall` — daemon

```text
Usage: dotwall [OPTIONS]

Options:
      --ebpf <EBPF>      Path to eBPF object file
      --config <CONFIG>  YAML configuration file [default: /etc/dotwall/config]
      --socket <SOCKET>  Override the configured control socket
      --check            Validate configuration and resolve protected inodes
                         without loading BPF
  -h, --help             Print help
  -V, --version          Print version
```

Start the daemon as root:

```sh
sudo dotwall --config /etc/dotwall/config
```

From a source checkout, point it at the freshly built object:

```sh
sudo dotwall \
  --config /etc/dotwall/config \
  --ebpf target/ebpf/dotwall-ebpf.bpf.o
```

Use `--check` to validate the configuration without loading BPF:

```sh
dotwall --config /etc/dotwall/config --check
```

`--socket` overrides `daemon.socket_path` from the YAML file. The daemon must
run as root; privilege dropping is not supported.

### `dotwall-ctl` — control client

```text
Usage: dotwall-ctl [OPTIONS] <COMMAND>

Commands:
  register    Register a binary or script (requires root)
  unregister  Unregister a binary or script (requires root)
  list        List registrations
  query       Query a process's tracked identity and registered ancestors
  reload      Reload configuration (requires root)
  log         View recent audit events
```

Global options:

| Option | Description |
|--------|-------------|
| `--socket <PATH>` | Daemon control socket. Default: `/run/dotwall.sock` |
| `--json` | Print the response as JSON |
| `--timeout <SECONDS>` | Connection/request timeout. Default: `30` |

#### Register a trusted executable

```sh
sudo dotwall-ctl register \
  --path /usr/bin/git \
  --uid 1000 \
  --access read
```

- `--access` accepts `read`, `config`, or `both`.
- `--type` accepts `binary` or `script`. It is inferred from the file header
  when omitted. Scripts registered through YAML must specify `type: script`.
- `--hash sha256:HEX` verifies the file at registration/reload and at exec. IMA
  must provide SHA256; hashed execution fails closed if it does not.
- Register narrowly trusted executables, not general-purpose interpreters.

On NixOS, register the stable system profile path, for example
`/run/current-system/sw/bin/git`. Dotwall saves that path and trusts the inode
it resolves to when the policy is loaded. After a system upgrade, run
`sudo systemctl reload dotwall` to verify and trust the new target. A pinned
`--hash` must still match. For registrations saved by older versions, replace
the literal `/nix/store/...` path in the active YAML configuration with the
system profile path, then reload (or start the service if it is stopped).

Register the same executable for another UID:

```sh
sudo dotwall-ctl register --path /usr/bin/git --uid 1001 --access config
```

Register a script directly (the script must be executable via its shebang):

```sh
sudo dotwall-ctl register \
  --path /home/alice/bin/deploy.py \
  --uid 1000 \
  --access both \
  --type script
```

#### Inspect and manage registrations

```sh
dotwall-ctl list
dotwall-ctl query --pid 1234
sudo dotwall-ctl unregister --path /usr/bin/git --uid 1001
sudo dotwall-ctl unregister --path /usr/bin/git
```

`list`, `query`, and `log` show only the caller's own UID and processes for
non-root users. `unregister` without `--uid` removes every UID registered for
the saved path, even if it no longer resolves.

#### Reload policy

```sh
sudo dotwall-ctl reload
```

Reload validates the entire policy before applying it. Registration changes are
persisted atomically. Some daemon settings, such as socket path, audit log
destination, and rescan interval, require a restart instead of a reload.

#### View audit events

```sh
dotwall-ctl log --last 20
dotwall-ctl log --path /home/alice/.ssh/id_ed25519
dotwall-ctl log --follow
dotwall-ctl log --follow --notify
```

`--path` filters on the protected target. `--follow` continuously fetches new
events; `--notify` requires `--follow` and uses `notify-send` in the client's
desktop session. Notifications do not grant access.

## Configuration

The installed example is [config.example.yaml](config.example.yaml). A minimal
configuration looks like:

```yaml
daemon:
  socket_path: /run/dotwall.sock
  audit_log: /var/log/dotwall/events.jsonl

credential_paths:
  - /home/*/.ssh
  - /home/*/.gnupg
  - /home/*/.aws

config_paths: []

interpreters:
  - /bin/bash
  - /bin/sh

default_policy:
  read_credential: deny
  write_credential: deny
  write_config: deny

registrations: []
```

Important configuration rules:

- `daemon.user` must be `root`.
- `daemon.socket_path` and `daemon.audit_log` must be absolute paths.
- Protected path patterns must be absolute filesystem globs.
- Fields omitted from the YAML fall back to built-in defaults: the narrow
  `credential_paths` list above, empty `config_paths`, and deny-by-default
  policy. `config_paths` is empty by default on purpose: broad roots such
  as `/home/*/.config` or `/home/*/.local` routinely exceed the
  65,536-inode alias table (preventing startup) and deny legitimate
  writes. Opt in to specific application config directories instead,
  keeping total protected inodes well below the limit.
- The configuration must be a mutable, root-owned regular file with mode `0600`
  (or at least not writable by group/other users). Its parent directories and
  resolved ancestors must be root-owned and not writable by other users.
- On NixOS, use `services.dotwall.initialConfig` instead of editing a
  store-backed file directly.

Changing `registrations` through `dotwall-ctl` rewrites the YAML file. Pending
manual edits are not overwritten; reload them before making CLI changes.

## Development

```sh
nix develop               # shell with nightly Rust, clang/libclang, bpf-linker, libbpf
cargo fmt --all -- --check
nix fmt -- --check .
nix flake check           # package build and NixOS module test
nix build .#dotwall
nix run .#dotwall -- --help
```

The dev shell sets `LIBCLANG_PATH`, `CLANG`, and `LIBBPF_INCLUDE`, so the eBPF
build (`cargo xtask build-ebpf`, also run by `make build`) works without a system
libclang installation. It does not replace `rustup`: the xtask still invokes
`rustup run nightly`, so a rustup-managed nightly toolchain must be installed.

## Testing

Run `make test` for the unit, CLI, socket, and policy tests and Clippy. These
checks do not require root or load eBPF programs.

### Live enforcement in QEMU

On an x86-64 Linux host,
[`scripts/qemu-live-enforcement.sh`](scripts/qemu-live-enforcement.sh) boots a
disposable guest from the host kernel and tests both tmpfs and Btrfs.
It needs the development toolchain, QEMU, `jq`, `btrfs-progs`, `cpio`, `kmod`,
`util-linux`, binutils, and a statically linked BusyBox with `sh`. Set `BUSYBOX`
to the executable path if it is not on `PATH`. The script uses
`/run/current-system/kernel` or the matching `/boot/vmlinuz-*` by default; set
`KERNEL_IMAGE` to override the image path. Set `QEMU_MEMORY` to override the
default 4 GiB of guest RAM.

Use a disposable Linux guest. This example boots an existing guest disk image
with a temporary overlay:

```sh
qemu-system-x86_64 -enable-kvm -cpu host -m 4096 -smp 4 \
  -drive file=dotwall-test.qcow2,format=qcow2,if=virtio -snapshot
```

The guest needs Linux 6.16 or newer, kernel BTF at `/sys/kernel/btf/vmlinux`,
and `bpf` in the active LSM list. If `bpf` is missing, append it to the guest's
existing `lsm=` boot parameter and reboot. Check the LSM list and mount tracefs
inside the guest:

```sh
cat /sys/kernel/security/lsm
sudo mountpoint -q /sys/kernel/tracing ||
  sudo mount -t tracefs tracefs /sys/kernel/tracing
```

Copy the checkout you want to test into the guest and build it there. From the
checkout, with the development toolchain and `jq` available, build as your
normal user and run the test binary as root:

```bash
set -o pipefail
cargo xtask build-ebpf
probe=$(cargo test -p dotwall --test enforcement --no-run --message-format=json |
  jq -er 'select(.reason == "compiler-artifact" and .target.name == "enforcement"
    and .executable != null) | .executable')
sudo "$probe" --ignored --exact live_enforcement --nocapture
```

The test starts its own daemon with a temporary configuration under `/run`
and checks access as UID `65534` using dummy credentials and config files.

#### Repeat on a Btrfs subvolume

Install `btrfs-progs` in the guest. If Btrfs is a module, load it with
`sudo modprobe btrfs` and check that `/sys/kernel/btf/btrfs` exists before
running the test. Create a scratch filesystem and set `DOTWALL_TEST_ROOT` to a
directory on its subvolume:

```bash
image=$(mktemp /var/tmp/dotwall-btrfs.XXXXXX)
mount_dir=$(sudo mktemp -d /mnt/dotwall-btrfs.XXXXXX)
sudo chmod 0755 "$mount_dir"
truncate -s 256M "$image"
mkfs.btrfs -f "$image"
sudo mount -t btrfs -o loop "$image" "$mount_dir"
sudo btrfs subvolume create "$mount_dir/test"

sudo env DOTWALL_TEST_ROOT="$mount_dir/test" \
  "$probe" --ignored --exact live_enforcement --nocapture
```

Both runs should report `1 passed; 0 failed`. After the Btrfs run, clean up the
scratch filesystem:

```sh
sudo umount "$mount_dir" && sudo rmdir "$mount_dir" && rm -- "$image"
```

## Documentation

- [config.example.yaml](config.example.yaml) — full example configuration
- [LICENSE](LICENSE) — MIT license
