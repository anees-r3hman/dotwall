PREFIX ?= /usr
DESTDIR ?=

.PHONY: build test install deb
build:
	cargo xtask build-ebpf
	cargo build -p dotwall --release

test:
	cargo test -p dotwall -p dotwall-common
	cargo clippy -p dotwall -p dotwall-common --all-targets -- -D warnings

install:
	install -d -m 0755 "$(DESTDIR)$(PREFIX)/bin" "$(DESTDIR)$(PREFIX)/lib/dotwall" "$(DESTDIR)$(PREFIX)/lib/systemd/system" "$(DESTDIR)/etc/dotwall" "$(DESTDIR)/etc/logrotate.d"
	install -d -m 0700 "$(DESTDIR)/var/log/dotwall"
	install -m 0755 target/release/dotwall target/release/dotwall-ctl "$(DESTDIR)$(PREFIX)/bin/"
	install -m 0644 target/ebpf/dotwall-ebpf.bpf.o "$(DESTDIR)$(PREFIX)/lib/dotwall/"
	sed 's|/usr/|$(PREFIX)/|g' packaging/dotwall.service > "$(DESTDIR)$(PREFIX)/lib/systemd/system/dotwall.service"
	chmod 0644 "$(DESTDIR)$(PREFIX)/lib/systemd/system/dotwall.service"
	install -m 0644 packaging/dotwall.logrotate "$(DESTDIR)/etc/logrotate.d/dotwall"
	if [ ! -e "$(DESTDIR)/etc/dotwall/config" ]; then install -m 0600 config.example.yaml "$(DESTDIR)/etc/dotwall/config"; fi

deb:
	packaging/debian/build.sh
