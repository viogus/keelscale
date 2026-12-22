#!/bin/sh
# Remote pre-onboard backup helper for binary/init/switch installs.
# Called as: sh -eu -s -- <init_kind> <init_dst>
set -eu

init_kind=${1:?missing init kind}
init_dst=${2:?missing init destination}
case "$init_kind" in
  systemd|freebsd-rc|openrc) ;;
  *) echo "invalid init kind: $init_kind" >&2; exit 1 ;;
esac
case "$init_dst" in
  /*) ;;
  *) echo "invalid init destination: $init_dst" >&2; exit 1 ;;
esac

BK=/var/run/keelscale-onboard.backup
RB=/var/run/keelscale-onboard.rollback
if [ -e "$BK" ] || [ -L "$BK" ]; then
  echo "stale onboard backup exists" >&2
  exit 1
fi
if [ -e "$RB" ] || [ -L "$RB" ]; then
  echo "stale onboard rollback marker exists" >&2
  exit 1
fi

umask 077
mkdir -m 0700 "$BK"

if [ -f /usr/local/bin/keelscaled ] && [ ! -L /usr/local/bin/keelscaled ]; then
  cp -fp /usr/local/bin/keelscaled "$BK/keelscaled"
else
  : > "$BK/keelscaled.absent"
fi
if [ -f "$init_dst" ] && [ ! -L "$init_dst" ]; then
  cp -fp "$init_dst" "$BK/init"
else
  : > "$BK/init.absent"
fi
if [ -f /usr/local/sbin/keelscale-switch.sh ] && [ ! -L /usr/local/sbin/keelscale-switch.sh ]; then
  cp -fp /usr/local/sbin/keelscale-switch.sh "$BK/switch"
else
  : > "$BK/switch.absent"
fi
if [ "$init_kind" = "freebsd-rc" ]; then
  if [ -f /usr/local/etc/rc.syshook.d/start/90-keelscale ] && [ ! -L /usr/local/etc/rc.syshook.d/start/90-keelscale ]; then
    cp -fp /usr/local/etc/rc.syshook.d/start/90-keelscale "$BK/syshook"
  else
    : > "$BK/syshook.absent"
  fi
fi

OLD_KEEL_ENABLED=0
OLD_KEEL_RUNNING=0
for _kl in /etc/rc.d/S*keelscaled /etc/runlevels/*/keelscaled; do
  if [ -e "$_kl" ]; then OLD_KEEL_ENABLED=1; fi
done
if [ -x /etc/init.d/keelscaled ] && /etc/init.d/keelscaled running 2>/dev/null; then
  OLD_KEEL_RUNNING=1
fi
if command -v pgrep >/dev/null 2>&1 && pgrep -u 0 -x keelscaled >/dev/null 2>&1; then
  OLD_KEEL_RUNNING=1
fi
if command -v systemctl >/dev/null 2>&1; then
  if systemctl is-enabled --quiet keelscaled.service 2>/dev/null; then OLD_KEEL_ENABLED=1; fi
  if systemctl is-active --quiet keelscaled.service 2>/dev/null; then OLD_KEEL_RUNNING=1; fi
fi
if command -v sysrc >/dev/null 2>&1; then
  if [ -f /conf/config.xml ] && [ -f /usr/local/etc/rc.conf.d/keelscaled ] && [ ! -L /usr/local/etc/rc.conf.d/keelscaled ]; then
    if [ "$(sysrc -n -f /usr/local/etc/rc.conf.d/keelscaled keelscaled_enable 2>/dev/null || true)" = "YES" ]; then
      OLD_KEEL_ENABLED=1
    fi
  elif [ "$(sysrc -n keelscaled_enable 2>/dev/null || true)" = "YES" ]; then
    OLD_KEEL_ENABLED=1
  fi
fi
printf '%s\n' "$OLD_KEEL_ENABLED" > "$BK/svc.enabled"
printf '%s\n' "$OLD_KEEL_RUNNING" > "$BK/svc.running"

TMP_RB=$(mktemp /var/run/.keelscale-onboard-rb.XXXXXX)
printf 'BRANCH=bin\nINIT_KIND=%s\nTS_WAS_RUNNING=0\nTS_WAS_ENABLED=0\nTS_SVC=\nTS_EN_SVC=\n' "$init_kind" > "$TMP_RB"
chmod 0600 "$TMP_RB"
mv -f "$TMP_RB" "$RB"
