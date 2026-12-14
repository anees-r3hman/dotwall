#!/usr/bin/env bash
# Build a Debian binary package from a release build of this checkout.
set -euo pipefail
export LC_ALL=C

readonly package=dotwall
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
root_dir="$(cd -- "$script_dir/../.." && pwd)"
readonly script_dir root_dir
readonly output_dir="$root_dir/target/debian"

build=1
for arg in "$@"; do
    case "$arg" in
        --no-build)
            build=0
            ;;
        -h|--help)
            cat <<EOF
Usage: $0 [--no-build]

Build target/debian/${package}_<version>_<arch>.deb from this checkout.

  --no-build   Package existing target/release and target/ebpf artifacts
               instead of running \`make build\`.

Environment:
  DEB_VERSION  Override the package version (default: Cargo version + -1).
  DEB_ARCH     Require this Debian architecture (must match the build system).
EOF
            exit 0
            ;;
        *)
            echo "error: unknown argument: $arg" >&2
            exit 2
            ;;
    esac
done

for tool in dpkg dpkg-deb dpkg-shlibdeps readelf; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: $tool is required (install dpkg, dpkg-dev, and binutils)" >&2
        exit 1
    fi
done

cd "$root_dir"

arch="$(dpkg --print-architecture)"
if [[ "${DEB_ARCH:-$arch}" != "$arch" ]]; then
    echo "error: DEB_ARCH=$DEB_ARCH does not match the build system ($arch)" >&2
    exit 1
fi

elf_abi() {
    readelf -h -l -W -- "$1" |
        sed -n -E -e 's/^ *(Class|Data|Machine): +/\1: /p' \
            -e 's/.*\[Requesting program interpreter: (.*)\]$/Interpreter: \1/p'
}

# Use the distribution's native dpkg as the reference for its ELF ABI and loader.
if ! native_abi="$(elf_abi /usr/bin/dpkg)" || [[ "$native_abi" != *$'\nInterpreter: /lib'* ]]; then
    echo 'error: use a native Debian or Ubuntu build environment' >&2
    exit 1
fi

version="$(sed -n 's/^version = "\([^"]*\)"$/\1/p' dotwall/Cargo.toml | head -n 1)"
if [[ -z "$version" ]]; then
    echo "error: cannot read the dotwall version from dotwall/Cargo.toml" >&2
    exit 1
fi
deb_version="${DEB_VERSION:-$version-1}"
dpkg --validate-version "$deb_version"

install -d -m 0755 "$output_dir"
work_dir="$(mktemp -d "$output_dir/.build.XXXXXXXX")"
trap 'rm -rf -- "$work_dir"' EXIT
stage_dir="$work_dir/$package"
install -d -m 0755 "$stage_dir"

# Keep the shared Cargo artifacts stable while copying them. Each invocation
# can assemble and publish its private package independently after this step.
(
    if ((build)); then
        flock --exclusive 9
        make build
    else
        flock --shared 9
    fi

    for artifact in target/release/dotwall target/release/dotwall-ctl target/ebpf/dotwall-ebpf.bpf.o; do
        if [[ ! -f "$artifact" ]]; then
            echo "error: missing $artifact; run without --no-build" >&2
            exit 1
        fi
    done

    make install DESTDIR="$stage_dir" PREFIX=/usr
) 9>"$output_dir/.artifacts.lock"

for binary in "$package" "$package-ctl"; do
    if ! abi="$(elf_abi "$stage_dir/usr/bin/$binary")" || [[ "$abi" != "$native_abi" ]]; then
        echo "error: target/release/$binary does not match the native $arch ELF ABI and loader; rebuild with the system toolchain" >&2
        exit 1
    fi
done

# dpkg-shlibdeps uses debian/control and identifies the package root by DEBIAN/.
install -d -m 0755 "$stage_dir/DEBIAN"
install -d "$work_dir/debian"
printf 'Source: %s\n\nPackage: %s\nArchitecture: %s\n' "$package" "$package" "$arch" \
    >"$work_dir/debian/control"
shlibdeps="$(
    cd "$work_dir"
    dpkg-shlibdeps -O -e"$stage_dir/usr/bin/dotwall" -e"$stage_dir/usr/bin/dotwall-ctl"
)"
if [[ "$shlibdeps" != shlibs:Depends=?* ]]; then
    echo 'error: dpkg-shlibdeps did not report runtime library dependencies' >&2
    exit 1
fi
depends="${shlibdeps#shlibs:Depends=}"

install -Dm644 config.example.yaml \
    "$stage_dir/usr/share/dotwall/config.example.yaml"

doc_dir="$stage_dir/usr/share/doc/$package"
install -d -m 0755 "$doc_dir"
install -m 0644 README.md "$doc_dir/README.md"
install -m 0644 "$script_dir/copyright" "$doc_dir/copyright"
sed -e "s|@VERSION@|$deb_version|g" \
    -e "s|@DATE@|$(date -R)|g" \
    "$script_dir/changelog.in" |
    gzip -9n >"$doc_dir/changelog.Debian.gz"
chmod 0644 "$doc_dir/changelog.Debian.gz"

installed_size="$(du -sk --exclude=DEBIAN "$stage_dir" | cut -f1)"

sed -e "s|@VERSION@|$deb_version|g" \
    -e "s|@ARCH@|$arch|g" \
    -e "s|@INSTALLED_SIZE@|$installed_size|g" \
    -e "s/@SHLIB_DEPENDS@/$depends/g" \
    "$script_dir/control.in" >"$stage_dir/DEBIAN/control"
chmod 0644 "$stage_dir/DEBIAN/control"

# Preserve administrator edits and dotwall-ctl registrations across upgrades.
printf '%s\n' /etc/dotwall/config /etc/logrotate.d/dotwall \
    >"$stage_dir/DEBIAN/conffiles"
chmod 0644 "$stage_dir/DEBIAN/conffiles"

for maintainer_script in postinst prerm postrm; do
    install -m 0755 "$script_dir/$maintainer_script" \
        "$stage_dir/DEBIAN/$maintainer_script"
done

(
    cd "$stage_dir"
    find . -path ./DEBIAN -prune -o -type f -printf '%P\0' |
        sort -z |
        xargs -0 -r md5sum
) >"$stage_dir/DEBIAN/md5sums"
chmod 0644 "$stage_dir/DEBIAN/md5sums"

deb_file="$output_dir/${package}_${deb_version//:/%3a}_${arch}.deb"
dpkg-deb --build --root-owner-group "$stage_dir" "$work_dir/dotwall.deb" >/dev/null
mv -fT -- "$work_dir/dotwall.deb" "$deb_file"

echo "created ${deb_file#"$root_dir/"}"
