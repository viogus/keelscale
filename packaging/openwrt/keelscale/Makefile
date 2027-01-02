include $(TOPDIR)/rules.mk

PKG_NAME:=keelscale
PKG_VERSION:=0.9.15
PKG_RELEASE:=1
PKG_LICENSE:=BSD-3-Clause
PKG_LICENSE_FILES:=LICENSE NOTICE

PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

define Package/keelscale
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Keelscale pure-Rust Tailscale-compatible daemon and CLI
  DEPENDS:=@(aarch64||x86_64||arm||riscv64||i386||i686) +kmod-tun +firewall4
endef

define Package/keelscale/description
  Keelscale provides a lightweight, statically linked pure-Rust Tailscale/Headscale
  daemon (keelscaled) and CLI (keel) with Linux recvmmsg/sendmmsg batching, ring-aead,
  sticky multi-homed PKTINFO source preservation, dual-stack subnet routing
  (--snat-subnet-routes=false), end-to-end Exit Node routing (table 5280 + IPv6
  fail-closed blackhole), MagicDNS + TUN peerAPI DoH, and coexistence/rollback scripts
  alongside official Go tailscaled.
endef

define Package/keelscale/conffiles
/etc/keelscale/
endef

KEELSCALE_RUST_TARGET_aarch64:=aarch64-unknown-linux-musl
KEELSCALE_RUST_TARGET_x86_64:=x86_64-unknown-linux-musl
KEELSCALE_RUST_TARGET_arm:=armv7-unknown-linux-musleabihf
KEELSCALE_RUST_TARGET_riscv64:=riscv64gc-unknown-linux-musl
KEELSCALE_RUST_TARGET_i386:=i686-unknown-linux-musl
KEELSCALE_RUST_TARGET_i686:=i686-unknown-linux-musl
KEELSCALE_RUST_TARGET:=$(or $(KEELSCALE_RUST_TARGET_$(ARCH)),aarch64-unknown-linux-musl)

# Set KEELSCALE_REPO_DIR when building from a local checkout outside TOPDIR,
# or pass KEELSCALE_PREBUILT_BIN=/abs/path/to/keelscaled to package a verified static binary.
KEELSCALE_REPO_DIR?=$(CURDIR)/../../..

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
ifneq ($(strip $(KEELSCALE_PREBUILT_BIN)),)
	$(INSTALL_BIN) "$(KEELSCALE_PREBUILT_BIN)" $(PKG_BUILD_DIR)/keelscaled
else
	(cd "$(KEELSCALE_REPO_DIR)" && cargo build --release --locked --target "$(KEELSCALE_RUST_TARGET)" -p keelscale --bin keelscaled --features portmapper)
	$(INSTALL_BIN) "$(KEELSCALE_REPO_DIR)/target/$(KEELSCALE_RUST_TARGET)/release/keelscaled" $(PKG_BUILD_DIR)/keelscaled
endif
endef

define Package/keelscale/install
	$(INSTALL_DIR) $(1)/usr/local/bin $(1)/usr/bin $(1)/usr/local/sbin $(1)/etc/init.d $(1)/etc/keelscale $(1)/etc/uci-defaults $(1)/lib/upgrade/keep.d $(1)/usr/share/licenses/keelscale
	chmod 0700 $(1)/etc/keelscale
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/keelscaled $(1)/usr/local/bin/keelscaled
	$(LN) keelscaled $(1)/usr/local/bin/keel
	$(LN) ../local/bin/keelscaled $(1)/usr/bin/keel
	$(INSTALL_BIN) "$(KEELSCALE_REPO_DIR)/scripts/init/keelscaled.procd" $(1)/etc/init.d/keelscaled
	$(INSTALL_BIN) "$(KEELSCALE_REPO_DIR)/scripts/keelscale-switch.sh" $(1)/usr/local/sbin/keelscale-switch.sh
	$(INSTALL_BIN) ./files/99-keelscale.uci-defaults $(1)/etc/uci-defaults/99-keelscale
	$(INSTALL_DATA) "$(KEELSCALE_REPO_DIR)/LICENSE" $(1)/usr/share/licenses/keelscale/LICENSE
	$(INSTALL_DATA) "$(KEELSCALE_REPO_DIR)/NOTICE" $(1)/usr/share/licenses/keelscale/NOTICE
	printf '/etc/keelscale/\n' > $(1)/lib/upgrade/keep.d/keelscale
	chmod 0644 $(1)/lib/upgrade/keep.d/keelscale
endef

define Package/keelscale/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT:-}" ] && exit 0
for _d in /etc/keelscale /var/run/keelscale; do
  [ -L "$$_d" ] && exit 1
  mkdir -p -m 0700 "$$_d" || exit 1
  [ -d "$$_d" ] && [ ! -L "$$_d" ] && chmod 0700 "$$_d" || exit 1
done
for _p in $$(pidof tailscaled 2>/dev/null || true); do
  if [ ! -r "/proc/$$_p/status" ]; then
    [ -d "/proc/$$_p" ] && exit 0
    continue
  fi
  if ! _uid=$$(awk '/^Uid:/{print $$2; exit}' "/proc/$$_p/status" 2>/dev/null); then
    [ -d "/proc/$$_p" ] && exit 0
    continue
  fi
  [ "$$_uid" = "0" ] && exit 0
done
if [ -f /etc/keelscale/state.json ] || [ ! -f /etc/tailscale/tailscaled.state ]; then
  if [ -x /etc/init.d/tailscale ]; then
    /etc/init.d/tailscale disable 2>/dev/null || true
  fi
  if [ -x /etc/init.d/keelscaled ]; then
    /etc/init.d/keelscaled enable 2>/dev/null || true
    if [ ! -L /var/run/keelscale-deploy ] && [ ! -e /var/run/keelscale-deploy/no-restart ]; then
      if /etc/init.d/keelscaled running 2>/dev/null; then
        /etc/init.d/keelscaled restart 2>/dev/null || true
      elif [ "$${PKG_UPGRADE:-0}" != "1" ]; then
        /etc/init.d/keelscaled start 2>/dev/null || true
      fi
    fi
  fi
fi
exit 0
endef

define Package/keelscale/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT:-}" ] && exit 0
[ "$${1:-}" = "upgrade" ] && exit 0
if [ -x /etc/init.d/keelscaled ]; then
  /etc/init.d/keelscaled stop 2>/dev/null || true
  /etc/init.d/keelscaled disable 2>/dev/null || true
fi
_i=0
while [ "$$_i" -lt 15 ]; do
  _ka=0
  for _p in $$(pidof keelscaled 2>/dev/null || true); do
    if [ ! -r "/proc/$$_p/status" ]; then
      [ -d "/proc/$$_p" ] && _ka=1
      [ "$$_ka" = "1" ] || continue
      break
    fi
    if ! _uid=$$(awk '/^Uid:/{print $$2; exit}' "/proc/$$_p/status" 2>/dev/null); then
      [ -d "/proc/$$_p" ] && _ka=1
      [ "$$_ka" = "1" ] || continue
      break
    fi
    [ "$$_uid" = "0" ] && { _ka=1; break; }
  done
  [ "$$_ka" = "1" ] || break
  sleep 1
  _i=$$((_i + 1))
done
if [ "$$_ka" = "1" ]; then
  echo 'keelscaled still running after stop timeout; sending SIGKILL' >&2
  for _p in $$(pidof keelscaled 2>/dev/null || true); do
    kill -9 "$$_p" 2>/dev/null || true
  done
  sleep 1
  _ka=0
  for _p in $$(pidof keelscaled 2>/dev/null || true); do
    if [ ! -r "/proc/$$_p/status" ]; then
      [ -d "/proc/$$_p" ] && _ka=1
      [ "$$_ka" = "1" ] || continue
      break
    fi
    if ! _uid=$$(awk '/^Uid:/{print $$2; exit}' "/proc/$$_p/status" 2>/dev/null); then
      [ -d "/proc/$$_p" ] && _ka=1
      [ "$$_ka" = "1" ] || continue
      break
    fi
    [ "$$_uid" = "0" ] && { _ka=1; break; }
  done
fi
if [ "$$_ka" = "1" ]; then
  echo 'keelscaled unkillable; aborting uninstall (kill-switch protects binary and network)' >&2
  exit 1
fi
_ts=0
for _p in $$(pidof tailscaled 2>/dev/null || true); do
  if [ ! -r "/proc/$$_p/status" ]; then
    [ -d "/proc/$$_p" ] && _ts=1
    [ "$$_ts" = "1" ] || continue
    break
  fi
  if ! _uid=$$(awk '/^Uid:/{print $$2; exit}' "/proc/$$_p/status" 2>/dev/null); then
    [ -d "/proc/$$_p" ] && _ts=1
    [ "$$_ts" = "1" ] || continue
    break
  fi
  [ "$$_uid" = "0" ] && { _ts=1; break; }
done
if [ "$$_ka" = "0" ] && [ -x /usr/local/bin/keelscaled ] && [ "$$_ts" = "0" ] && { [ -e /etc/keelscale/state.json ] || [ ! -f /etc/tailscale/tailscaled.state ]; }; then
  if ! /usr/local/bin/keelscaled cleanup-net --force --socket /var/run/keelscale/keelscaled.sock --tun tailscale0 --state-dir /etc/keelscale 2>/dev/null; then
    echo 'keelscaled cleanup-net failed; aborting uninstall to avoid leaving kill-switch rules' >&2
    exit 1
  fi
fi
exit 0
endef

$(eval $(call BuildPackage,keelscale))
