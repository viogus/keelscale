#!/bin/sh
# Offline POSIX regression suite for OpenWrt multi-core PPPoE WAN RPS steering in
# `scripts/init/keelscaled.procd`.
set -eu

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
PROCD_SCRIPT="$REPO_ROOT/scripts/init/keelscaled.procd"

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning "$0" || exit 1
fi

TMP_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/keel-openwrt-rps-test.XXXXXX")
cleanup() {
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT INT TERM

fail() {
  echo "[test-openwrt-wan-rps] FAIL: $*" >&2
  exit 1
}

# Extract functions from `scripts/init/keelscaled.procd` (stripping the `/etc/rc.common` shebang).
HARNESS="$TMP_ROOT/procd_funcs.sh"
sed '1d' "$PROCD_SCRIPT" > "$HARNESS"
# shellcheck disable=SC1090
. "$HARNESS"

command -v keelscaled_align_openwrt_wan_rps >/dev/null 2>&1 \
  || fail "keelscaled_align_openwrt_wan_rps function missing from scripts/init/keelscaled.procd"

mk_mock_sysfs() {
  _case_dir="$1"
  _online="$2"
  rm -rf "$_case_dir"
  mkdir -p "$_case_dir/cpu" "$_case_dir/net"
  printf '%s\n' "$_online" > "$_case_dir/cpu/online"
}

add_netdev() {
  _case_dir="$1"
  _ifname="$2"
  _flags="$3"
  _rps0="$4"
  _extra_rx1="${5:-0}"
  mkdir -p "$_case_dir/net/$_ifname/queues/rx-0"
  printf '%s\n' "$_flags" > "$_case_dir/net/$_ifname/flags"
  printf '%s\n' "$_rps0" > "$_case_dir/net/$_ifname/queues/rx-0/rps_cpus"
  if [ "$_extra_rx1" = "1" ]; then
    mkdir -p "$_case_dir/net/$_ifname/queues/rx-1"
    printf '0\n' > "$_case_dir/net/$_ifname/queues/rx-1/rps_cpus"
  fi
}

# Case 1: 4-core OpenWrt ("0-3") with default (unset) KEEL_OPENWRT_WAN_RPS, active eth0 with non-zero rps_cpus="f", active pppoe-wan with rps_cpus="0" -> "f"
C1="$TMP_ROOT/c1"
mk_mock_sysfs "$C1" "0-3"
add_netdev "$C1" "eth0" "0x1003" "f" 0
add_netdev "$C1" "pppoe-wan" "0x10d1" "0" 0
(unset KEEL_OPENWRT_WAN_RPS; keelscaled_align_openwrt_wan_rps "$C1/net" "$C1/cpu/online")
[ "$(tr -d '\n' < "$C1/net/pppoe-wan/queues/rx-0/rps_cpus")" = "f" ] \
  || fail "Case 1 expected pppoe-wan rps_cpus='f', got '$(cat "$C1/net/pppoe-wan/queues/rx-0/rps_cpus")'"

# Case 2: 2-core OpenWrt ("0-1"), active eth0 with hardware multi-queue rx-1 (rps_cpus="0"), active pppoe-wan -> "3"
C2="$TMP_ROOT/c2"
mk_mock_sysfs "$C2" "0-1"
add_netdev "$C2" "eth0" "0x1003" "0" 1
add_netdev "$C2" "pppoe-wan" "0x10d1" "00" 0
(KEEL_OPENWRT_WAN_RPS=1 keelscaled_align_openwrt_wan_rps "$C2/net" "$C2/cpu/online")
[ "$(tr -d '\n' < "$C2/net/pppoe-wan/queues/rx-0/rps_cpus")" = "3" ] \
  || fail "Case 2 expected pppoe-wan rps_cpus='3', got '$(cat "$C2/net/pppoe-wan/queues/rx-0/rps_cpus")'"

# Case 3: >32-core ("0-63") -> comma-grouped 32-bit hex words "ffffffff,ffffffff"
C3="$TMP_ROOT/c3"
mk_mock_sysfs "$C3" "0-63"
add_netdev "$C3" "eth0" "0x1003" "ffffffff,ffffffff" 1
add_netdev "$C3" "pppoe-wan6" "0x10d1" "00000000,00000000" 0
(KEEL_OPENWRT_WAN_RPS=1 keelscaled_align_openwrt_wan_rps "$C3/net" "$C3/cpu/online")
[ "$(tr -d '\n' < "$C3/net/pppoe-wan6/queues/rx-0/rps_cpus")" = "ffffffff,ffffffff" ] \
  || fail "Case 3 expected 'ffffffff,ffffffff', got '$(cat "$C3/net/pppoe-wan6/queues/rx-0/rps_cpus")'"

# Case 4: Single-core ("0") -> untouched "0"
C4="$TMP_ROOT/c4"
mk_mock_sysfs "$C4" "0"
add_netdev "$C4" "eth0" "0x1003" "1" 1
add_netdev "$C4" "pppoe-wan" "0x10d1" "0" 0
(KEEL_OPENWRT_WAN_RPS=1 keelscaled_align_openwrt_wan_rps "$C4/net" "$C4/cpu/online")
[ "$(tr -d '\n' < "$C4/net/pppoe-wan/queues/rx-0/rps_cpus")" = "0" ] \
  || fail "Case 4 single-core must stay '0'"

# Case 5: Opt-out KEEL_OPENWRT_WAN_RPS=0 -> untouched "0"
C5="$TMP_ROOT/c5"
mk_mock_sysfs "$C5" "0-3"
add_netdev "$C5" "eth0" "0x1003" "f" 0
add_netdev "$C5" "pppoe-wan" "0x10d1" "0" 0
(KEEL_OPENWRT_WAN_RPS=0 keelscaled_align_openwrt_wan_rps "$C5/net" "$C5/cpu/online")
[ "$(tr -d '\n' < "$C5/net/pppoe-wan/queues/rx-0/rps_cpus")" = "0" ] \
  || fail "Case 5 KEEL_OPENWRT_WAN_RPS=0 must stay '0'"

# Case 6: Non-zero operator override ("6") -> preserved untouched
C6="$TMP_ROOT/c6"
mk_mock_sysfs "$C6" "0-3"
add_netdev "$C6" "eth0" "0x1003" "f" 0
add_netdev "$C6" "pppoe-wan" "0x10d1" "6" 0
(unset KEEL_OPENWRT_WAN_RPS; keelscaled_align_openwrt_wan_rps "$C6/net" "$C6/cpu/online")
[ "$(tr -d '\n' < "$C6/net/pppoe-wan/queues/rx-0/rps_cpus")" = "6" ] \
  || fail "Case 6 operator override '6' must be preserved"

# Case 7: Underlying physical NIC has single queue AND rps_cpus == 0 -> untouched "0"
C7="$TMP_ROOT/c7"
mk_mock_sysfs "$C7" "0-3"
add_netdev "$C7" "eth0" "0x1003" "0" 0
add_netdev "$C7" "pppoe-wan" "0x10d1" "0" 0
(unset KEEL_OPENWRT_WAN_RPS; keelscaled_align_openwrt_wan_rps "$C7/net" "$C7/cpu/online")
[ "$(tr -d '\n' < "$C7/net/pppoe-wan/queues/rx-0/rps_cpus")" = "0" ] \
  || fail "Case 7 without physical multi-queue/RPS NIC must stay '0'"

# Case 8: Symlinked rps_cpus file -> refused untouched
C8="$TMP_ROOT/c8"
mk_mock_sysfs "$C8" "0-3"
add_netdev "$C8" "eth0" "0x1003" "f" 0
mkdir -p "$C8/net/pppoe-wan/queues/rx-0"
printf '0x10d1\n' > "$C8/net/pppoe-wan/flags"
printf '0\n' > "$C8/victim"
ln -s "$C8/victim" "$C8/net/pppoe-wan/queues/rx-0/rps_cpus"
(unset KEEL_OPENWRT_WAN_RPS; keelscaled_align_openwrt_wan_rps "$C8/net" "$C8/cpu/online")
[ "$(tr -d '\n' < "$C8/victim")" = "0" ] \
  || fail "Case 8 symlinked rps_cpus victim must not be modified"

# Case 9: Escaped /sys/class/net/pppoe-evil symlink pointing outside net_root + `dir=1/online` awk stdin check -> refused untouched
C9="$TMP_ROOT/c9"
mk_mock_sysfs "$C9" "0-3"
mkdir -p "$C9/awk_eq=1" "$C9/outside_pppoe/queues/rx-0"
printf '0-3\n' > "$C9/awk_eq=1/online"
add_netdev "$C9" "eth0" "0x1003" "f" 0
printf '0x10d1\n' > "$C9/outside_pppoe/flags"
printf '0\n' > "$C9/outside_pppoe/queues/rx-0/rps_cpus"
ln -s "$C9/outside_pppoe" "$C9/net/pppoe-evil"
(cd "$C9" && unset KEEL_OPENWRT_WAN_RPS && keelscaled_align_openwrt_wan_rps "$C9/net" "awk_eq=1/online")
[ "$(tr -d '\n' < "$C9/outside_pppoe/queues/rx-0/rps_cpus")" = "0" ] \
  || fail "Case 9 escaped pppoe-evil symlink outside net_root must not be modified"

# Case 10: DHCP WAN (no pppoe-* devices) + down pppoe-wan (IFF_UP bit clear: 0x1090) + 4096-CPU range ("0,4095") + procd reload trigger
C10="$TMP_ROOT/c10"
mk_mock_sysfs "$C10" "0-3"
add_netdev "$C10" "eth0" "0x1003" "f" 0
(unset KEEL_OPENWRT_WAN_RPS; keelscaled_align_openwrt_wan_rps "$C10/net" "$C10/cpu/online")
add_netdev "$C10" "pppoe-wan" "0x1090" "0" 0
(unset KEEL_OPENWRT_WAN_RPS; keelscaled_align_openwrt_wan_rps "$C10/net" "$C10/cpu/online")
[ "$(tr -d '\n' < "$C10/net/pppoe-wan/queues/rx-0/rps_cpus")" = "0" ] \
  || fail "Case 10 down pppoe-wan (0x1090) must stay '0'"
printf '0,4095\n' > "$C10/cpu/online4096"
MASK_4096=$(keelscaled_compute_online_cpumask "$C10/cpu/online4096")
case "$MASK_4096" in
  80000000,*00000001) ;;
  *) fail "Case 10 expected 4096-CPU mask 80000000,...,00000001, got '$MASK_4096'" ;;
esac
TRIGGER_CAPTURED=""
procd_add_raw_trigger() {
  TRIGGER_CAPTURED="$1|$2|$3|$4"
}
service_triggers
[ "$TRIGGER_CAPTURED" = "interface.*.up|2000|/etc/init.d/keelscaled|reload" ] \
  || fail "Case 10 expected interface.*.up reload trigger, got '$TRIGGER_CAPTURED'"

echo "[test-openwrt-wan-rps] PASS (10/10)"
