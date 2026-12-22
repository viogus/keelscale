#!/bin/sh
# Build OpenWrt 25.12+ (.apk v2, compatible with apk-tools 3.x) and OpenWrt 24.10 (.ipk, opkg)
# packages from a prebuilt static musl `keelscaled` binary using Python 3 stdlib (zero SDK needed).
#
# Usage:
#   scripts/package-openwrt.sh --bin <keelscaled> --arch <openwrt_arch> --version <semver> \
#                              [--release <n>] --out-dir <dir>
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)

BIN=""
ARCH=""
VERSION=""
RELEASE="1"
OUT_DIR=""

usage() {
  echo "Usage: $0 --bin <keelscaled> --arch <openwrt_arch> --version <semver> [--release <n>] --out-dir <dir>" >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --bin)     [ "$#" -ge 2 ] || usage; BIN="$2"; shift 2 ;;
    --arch)    [ "$#" -ge 2 ] || usage; ARCH="$2"; shift 2 ;;
    --version) [ "$#" -ge 2 ] || usage; VERSION="$2"; shift 2 ;;
    --release) [ "$#" -ge 2 ] || usage; RELEASE="$2"; shift 2 ;;
    --out-dir) [ "$#" -ge 2 ] || usage; OUT_DIR="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done

[ -n "$BIN" ] && [ -n "$ARCH" ] && [ -n "$VERSION" ] && [ -n "$OUT_DIR" ] || usage
[ -f "$BIN" ] || { echo "Binary not found: $BIN" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required to build OpenWrt packages" >&2; exit 1; }
VERSION="${VERSION#v}"

mkdir -p "$OUT_DIR"

python3 - "$REPO_ROOT" "$BIN" "$ARCH" "$VERSION" "$RELEASE" "$OUT_DIR" <<'PY'
import gzip
import hashlib
import io
import os
import re
import struct
import sys
import tarfile
import zlib

repo_root, bin_path, arch, version, release, out_dir = sys.argv[1:7]

MAX_BIN_BYTES = 26_214_400

def fail(msg: str) -> None:
    raise SystemExit(f"package-openwrt error: {msg}")

if not re.fullmatch(r"[A-Za-z0-9_+-]+", arch):
    fail(f"invalid --arch '{arch}'")
if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*(?:_[a-z]+[0-9]*)?", version):
    fail(f"invalid --version '{version}'")
if not re.fullmatch(r"[0-9]+", release):
    fail(f"invalid --release '{release}'")

def read_bytes(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()

def expected_elf_spec(expected_arch: str) -> tuple[int, int]:
    if expected_arch.startswith("aarch64"):
        return (2, 183)  # ELF64, EM_AARCH64
    if expected_arch == "x86_64":
        return (2, 62)   # ELF64, EM_X86_64
    if expected_arch.startswith("riscv64"):
        return (2, 243)  # ELF64, EM_RISCV
    if expected_arch.startswith("loongarch64"):
        return (2, 258)  # ELF64, EM_LOONGARCH
    if expected_arch.startswith("arm"):
        return (1, 40)   # ELF32, EM_ARM
    if expected_arch.startswith(("i386", "i686")):
        return (1, 3)    # ELF32, EM_386
    fail(
        f"unsupported OpenWrt arch '{expected_arch}' "
        "(expected aarch64*, x86_64, riscv64*, loongarch64*, arm*, or i386*/i686*)"
    )

def validate_elf_binary(buf: bytes, expected_arch: str) -> None:
    if not (0 < len(buf) <= MAX_BIN_BYTES):
        fail(f"binary size {len(buf)} out of range (1..={MAX_BIN_BYTES})")
    want_class, want_machine = expected_elf_spec(expected_arch)
    min_hdr = 64 if want_class == 2 else 52
    if len(buf) < min_hdr or buf[:4] != b"\x7fELF" or buf[5] != 1:
        fail("binary is not a valid little-endian ELF executable")
    if buf[4] != want_class:
        bits = 64 if want_class == 2 else 32
        fail(f"binary ELF class {buf[4]} does not match expected {bits}-bit arch '{expected_arch}'")
    e_machine = struct.unpack_from("<H", buf, 18)[0]
    if e_machine != want_machine:
        fail(f"ELF e_machine {e_machine} does not match arch '{expected_arch}' (expected {want_machine})")
    if want_class == 2:
        e_phoff = struct.unpack_from("<Q", buf, 32)[0]
        e_phentsize = struct.unpack_from("<H", buf, 54)[0]
        e_phnum = struct.unpack_from("<H", buf, 56)[0]
    else:
        e_phoff = struct.unpack_from("<I", buf, 28)[0]
        e_phentsize = struct.unpack_from("<H", buf, 42)[0]
        e_phnum = struct.unpack_from("<H", buf, 44)[0]
    if e_phentsize < 4 or e_phoff + e_phentsize * e_phnum > len(buf):
        fail("ELF program header table is truncated")
    for idx in range(e_phnum):
        p_type = struct.unpack_from("<I", buf, e_phoff + idx * e_phentsize)[0]
        if p_type == 3:  # PT_INTERP
            fail("binary is dynamically linked (PT_INTERP present); expected static musl binary")

keelscaled_bin = read_bytes(bin_path)
validate_elf_binary(keelscaled_bin, arch)

init_procd = read_bytes(os.path.join(repo_root, "scripts", "init", "keelscaled.procd"))
switch_sh = read_bytes(os.path.join(repo_root, "scripts", "keelscale-switch.sh"))
uci_defaults = read_bytes(
    os.path.join(repo_root, "packaging", "openwrt", "keelscale", "files", "99-keelscale.uci-defaults")
)
license_txt = read_bytes(os.path.join(repo_root, "LICENSE"))
notice_txt = read_bytes(os.path.join(repo_root, "NOTICE"))
keep_d = b"/etc/keelscale/\n"

# Explicit parent-before-child directory list required by apk-tools 3.x.
DIRS = [
    ("etc", 0o755),
    ("etc/init.d", 0o755),
    ("etc/keelscale", 0o700),
    ("etc/uci-defaults", 0o755),
    ("lib", 0o755),
    ("lib/upgrade", 0o755),
    ("lib/upgrade/keep.d", 0o755),
    ("usr", 0o755),
    ("usr/bin", 0o755),
    ("usr/local", 0o755),
    ("usr/local/bin", 0o755),
    ("usr/local/sbin", 0o755),
    ("usr/share", 0o755),
    ("usr/share/licenses", 0o755),
    ("usr/share/licenses/keelscale", 0o755),
]

FILES = [
    ("etc/init.d/keelscaled", init_procd, 0o755),
    ("etc/uci-defaults/99-keelscale", uci_defaults, 0o755),
    ("lib/upgrade/keep.d/keelscale", keep_d, 0o644),
    ("usr/local/bin/keelscaled", keelscaled_bin, 0o755),
    ("usr/local/sbin/keelscale-switch.sh", switch_sh, 0o755),
    ("usr/share/licenses/keelscale/LICENSE", license_txt, 0o644),
    ("usr/share/licenses/keelscale/NOTICE", notice_txt, 0o644),
]

SYMLINKS = [
    ("usr/local/bin/keel", "keelscaled"),
    ("usr/bin/keel", "../local/bin/keelscaled"),
]

installed_size = sum(len(content) for _, content, _ in FILES)

def make_tarinfo(name: str, mode: int, size: int = 0, typ=tarfile.REGTYPE, linkname: str = "") -> tarfile.TarInfo:
    ti = tarfile.TarInfo(name)
    ti.type = typ
    ti.mode = mode
    ti.size = size
    ti.uid = 0
    ti.gid = 0
    ti.uname = ""
    ti.gname = ""
    ti.mtime = 0
    if linkname:
        ti.linkname = linkname
    return ti

def build_data_tar(with_apk_pax: bool) -> bytes:
    fmt = tarfile.PAX_FORMAT if with_apk_pax else tarfile.USTAR_FORMAT
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt) as tf:
        for d, mode in DIRS:
            tf.addfile(make_tarinfo(d, mode, typ=tarfile.DIRTYPE))
        for name, content, mode in FILES:
            ti = make_tarinfo(name, mode, size=len(content), typ=tarfile.REGTYPE)
            if with_apk_pax:
                ti.pax_headers = {
                    "APK-TOOLS.checksum.SHA1": hashlib.sha1(content).hexdigest(),
                }
            tf.addfile(ti, io.BytesIO(content))
        for name, target in SYMLINKS:
            ti = make_tarinfo(name, 0o777, size=0, typ=tarfile.SYMTYPE, linkname=target)
            if with_apk_pax:
                ti.pax_headers = {
                    "APK-TOOLS.checksum.SHA1": hashlib.sha1(target.encode("utf-8")).hexdigest(),
                }
            tf.addfile(ti)
    return buf.getvalue()

# ---------------------------------------------------------------------------
# 1) OpenWrt 25.12+ APK v2 package (native apk-tools 3.x support)
#    Format: gzip(control.tar without trailing zero EOF blocks) + gzip(data.tar with PAX SHA1)
# ---------------------------------------------------------------------------
apk_data_gz = gzip.compress(build_data_tar(with_apk_pax=True), compresslevel=9, mtime=0)
apk_data_hash = hashlib.sha256(apk_data_gz).hexdigest()

pkginfo = (
    f"pkgname = keelscale\n"
    f"pkgver = {version}-r{release}\n"
    f"pkgdesc = Keelscale pure-Rust Tailscale-compatible daemon and CLI\n"
    f"url = https://github.com/viogus/keelscale\n"
    f"size = {installed_size}\n"
    f"arch = {arch}\n"
    f"origin = keelscale\n"
    f"license = BSD-3-Clause\n"
    f"depend = kmod-tun\n"
    f"depend = firewall4\n"
    f"datahash = {apk_data_hash}\n"
).encode("utf-8")

# Lifecycle hooks:
# - Never run during ImageBuilder / offline rootfs installs (IPKG_INSTROOT non-empty).
# - Never touch services while Go tailscaled is actively running (protects both fresh
#   routers awaiting `keelscale-switch.sh to-keel` and routers rolled back via `rollback`).
# - When Go tailscaled is not running, only disable/enable if Keelscale state already exists
#   or no Go tailscaled state exists on disk.
# - Respect `/var/run/keelscale-deploy/no-restart` (non-symlink dir) so deployment automation
#   controls restart and health-gated rollback cleanly.
apk_post_install = (
    "#!/bin/sh\n"
    "[ -n \"${IPKG_INSTROOT:-}\" ] && exit 0\n"
    "for _d in /etc/keelscale /var/run/keelscale; do\n"
    "  [ -L \"$_d\" ] && exit 1\n"
    "  mkdir -p -m 0700 \"$_d\" || exit 1\n"
    "  [ -d \"$_d\" ] && [ ! -L \"$_d\" ] && chmod 0700 \"$_d\" || exit 1\n"
    "done\n"
    "for _p in $(pidof tailscaled 2>/dev/null || true); do\n"
    "  if [ ! -r \"/proc/$_p/status\" ]; then\n"
    "    [ -d \"/proc/$_p\" ] && exit 0\n"
    "    continue\n"
    "  fi\n"
    "  if ! _uid=$(awk '/^Uid:/{print $2; exit}' \"/proc/$_p/status\" 2>/dev/null); then\n"
    "    [ -d \"/proc/$_p\" ] && exit 0\n"
    "    continue\n"
    "  fi\n"
    "  [ \"$_uid\" = \"0\" ] && exit 0\n"
    "done\n"
    "if [ -f /etc/keelscale/state.json ] || [ ! -f /etc/tailscale/tailscaled.state ]; then\n"
    "  if [ -x /etc/init.d/tailscale ]; then\n"
    "    /etc/init.d/tailscale disable 2>/dev/null || true\n"
    "  fi\n"
    "  if [ -x /etc/init.d/keelscaled ]; then\n"
    "    /etc/init.d/keelscaled enable 2>/dev/null || true\n"
    "    if [ ! -L /var/run/keelscale-deploy ] && [ ! -e /var/run/keelscale-deploy/no-restart ]; then\n"
    "      if /etc/init.d/keelscaled running 2>/dev/null; then\n"
    "        /etc/init.d/keelscaled restart 2>/dev/null || true\n"
    "      else\n"
    "        /etc/init.d/keelscaled start 2>/dev/null || true\n"
    "      fi\n"
    "    fi\n"
    "  fi\n"
    "fi\n"
    "exit 0\n"
).encode("utf-8")

apk_post_upgrade = (
    "#!/bin/sh\n"
    "[ -n \"${IPKG_INSTROOT:-}\" ] && exit 0\n"
    "for _d in /etc/keelscale /var/run/keelscale; do\n"
    "  [ -L \"$_d\" ] && exit 1\n"
    "  mkdir -p -m 0700 \"$_d\" || exit 1\n"
    "  [ -d \"$_d\" ] && [ ! -L \"$_d\" ] && chmod 0700 \"$_d\" || exit 1\n"
    "done\n"
    "for _p in $(pidof tailscaled 2>/dev/null || true); do\n"
    "  if [ ! -r \"/proc/$_p/status\" ]; then\n"
    "    [ -d \"/proc/$_p\" ] && exit 0\n"
    "    continue\n"
    "  fi\n"
    "  if ! _uid=$(awk '/^Uid:/{print $2; exit}' \"/proc/$_p/status\" 2>/dev/null); then\n"
    "    [ -d \"/proc/$_p\" ] && exit 0\n"
    "    continue\n"
    "  fi\n"
    "  [ \"$_uid\" = \"0\" ] && exit 0\n"
    "done\n"
    "if [ -f /etc/keelscale/state.json ] || [ ! -f /etc/tailscale/tailscaled.state ]; then\n"
    "  if [ -x /etc/init.d/tailscale ]; then\n"
    "    /etc/init.d/tailscale disable 2>/dev/null || true\n"
    "  fi\n"
    "  if [ -x /etc/init.d/keelscaled ]; then\n"
    "    /etc/init.d/keelscaled enable 2>/dev/null || true\n"
    "    if [ ! -L /var/run/keelscale-deploy ] && [ ! -e /var/run/keelscale-deploy/no-restart ] && /etc/init.d/keelscaled running 2>/dev/null; then\n"
    "      /etc/init.d/keelscaled restart 2>/dev/null || true\n"
    "    fi\n"
    "  fi\n"
    "fi\n"
    "exit 0\n"
).encode("utf-8")

apk_pre_deinstall = (
    "#!/bin/sh\n"
    "[ -n \"${IPKG_INSTROOT:-}\" ] && exit 0\n"
    "if [ -x /etc/init.d/keelscaled ]; then\n"
    "  /etc/init.d/keelscaled stop 2>/dev/null || true\n"
    "  /etc/init.d/keelscaled disable 2>/dev/null || true\n"
    "fi\n"
    "_i=0\n"
    "while [ \"$_i\" -lt 15 ]; do\n"
    "  _ka=0\n"
    "  for _p in $(pidof keelscaled 2>/dev/null || true); do\n"
    "    if [ ! -r \"/proc/$_p/status\" ]; then\n"
    "      [ -d \"/proc/$_p\" ] && _ka=1\n"
    "      [ \"$_ka\" = \"1\" ] || continue\n"
    "      break\n"
    "    fi\n"
    "    if ! _uid=$(awk '/^Uid:/{print $2; exit}' \"/proc/$_p/status\" 2>/dev/null); then\n"
    "      [ -d \"/proc/$_p\" ] && _ka=1\n"
    "      [ \"$_ka\" = \"1\" ] || continue\n"
    "      break\n"
    "    fi\n"
    "    [ \"$_uid\" = \"0\" ] && { _ka=1; break; }\n"
    "  done\n"
    "  [ \"$_ka\" = \"1\" ] || break\n"
    "  sleep 1\n"
    "  _i=$((_i + 1))\n"
    "done\n"
    "if [ \"$_ka\" = \"1\" ]; then\n"
    "  echo 'keelscaled still running after stop timeout; sending SIGKILL' >&2\n"
    "  for _p in $(pidof keelscaled 2>/dev/null || true); do\n"
    "    kill -9 \"$_p\" 2>/dev/null || true\n"
    "  done\n"
    "  sleep 1\n"
    "  _ka=0\n"
    "  for _p in $(pidof keelscaled 2>/dev/null || true); do\n"
    "    if [ ! -r \"/proc/$_p/status\" ]; then\n"
    "      [ -d \"/proc/$_p\" ] && _ka=1\n"
    "      [ \"$_ka\" = \"1\" ] || continue\n"
    "      break\n"
    "    fi\n"
    "    if ! _uid=$(awk '/^Uid:/{print $2; exit}' \"/proc/$_p/status\" 2>/dev/null); then\n"
    "      [ -d \"/proc/$_p\" ] && _ka=1\n"
    "      [ \"$_ka\" = \"1\" ] || continue\n"
    "      break\n"
    "    fi\n"
    "    [ \"$_uid\" = \"0\" ] && { _ka=1; break; }\n"
    "  done\n"
    "fi\n"
    "if [ \"$_ka\" = \"1\" ]; then\n"
    "  echo 'keelscaled unkillable; aborting uninstall (kill-switch protects binary and network)' >&2\n"
    "  exit 1\n"
    "fi\n"
    "_ts=0\n"
    "for _p in $(pidof tailscaled 2>/dev/null || true); do\n"
    "  if [ ! -r \"/proc/$_p/status\" ]; then\n"
    "    [ -d \"/proc/$_p\" ] && _ts=1\n"
    "    [ \"$_ts\" = \"1\" ] || continue\n"
    "    break\n"
    "  fi\n"
    "  if ! _uid=$(awk '/^Uid:/{print $2; exit}' \"/proc/$_p/status\" 2>/dev/null); then\n"
    "    [ -d \"/proc/$_p\" ] && _ts=1\n"
    "    [ \"$_ts\" = \"1\" ] || continue\n"
    "    break\n"
    "  fi\n"
    "  [ \"$_uid\" = \"0\" ] && { _ts=1; break; }\n"
    "done\n"
    "if [ \"$_ka\" = \"0\" ] && [ -x /usr/local/bin/keelscaled ] && [ \"$_ts\" = \"0\" ] && { [ -e /etc/keelscale/state.json ] || [ ! -f /etc/tailscale/tailscaled.state ]; }; then\n"
    "  if ! /usr/local/bin/keelscaled cleanup-net --force --socket /var/run/keelscale/keelscaled.sock --tun tailscale0 --state-dir /etc/keelscale 2>/dev/null; then\n"
    "    echo 'keelscaled cleanup-net failed; aborting uninstall to avoid leaving kill-switch rules' >&2\n"
    "    exit 1\n"
    "  fi\n"
    "fi\n"
    "exit 0\n"
).encode("utf-8")

# opkg invokes `./prerm upgrade <new-ver>` during package upgrades; never stop/disable mid-upgrade.
ipk_prerm = (
    "#!/bin/sh\n"
    "[ -n \"${IPKG_INSTROOT:-}\" ] && exit 0\n"
    "[ \"${1:-}\" = \"upgrade\" ] && exit 0\n"
    "if [ -x /etc/init.d/keelscaled ]; then\n"
    "  /etc/init.d/keelscaled stop 2>/dev/null || true\n"
    "  /etc/init.d/keelscaled disable 2>/dev/null || true\n"
    "fi\n"
    "_i=0\n"
    "while [ \"$_i\" -lt 15 ]; do\n"
    "  _ka=0\n"
    "  for _p in $(pidof keelscaled 2>/dev/null || true); do\n"
    "    if [ ! -r \"/proc/$_p/status\" ]; then\n"
    "      [ -d \"/proc/$_p\" ] && _ka=1\n"
    "      [ \"$_ka\" = \"1\" ] || continue\n"
    "      break\n"
    "    fi\n"
    "    if ! _uid=$(awk '/^Uid:/{print $2; exit}' \"/proc/$_p/status\" 2>/dev/null); then\n"
    "      [ -d \"/proc/$_p\" ] && _ka=1\n"
    "      [ \"$_ka\" = \"1\" ] || continue\n"
    "      break\n"
    "    fi\n"
    "    [ \"$_uid\" = \"0\" ] && { _ka=1; break; }\n"
    "  done\n"
    "  [ \"$_ka\" = \"1\" ] || break\n"
    "  sleep 1\n"
    "  _i=$((_i + 1))\n"
    "done\n"
    "if [ \"$_ka\" = \"1\" ]; then\n"
    "  echo 'keelscaled still running after stop timeout; sending SIGKILL' >&2\n"
    "  for _p in $(pidof keelscaled 2>/dev/null || true); do\n"
    "    kill -9 \"$_p\" 2>/dev/null || true\n"
    "  done\n"
    "  sleep 1\n"
    "  _ka=0\n"
    "  for _p in $(pidof keelscaled 2>/dev/null || true); do\n"
    "    if [ ! -r \"/proc/$_p/status\" ]; then\n"
    "      [ -d \"/proc/$_p\" ] && _ka=1\n"
    "      [ \"$_ka\" = \"1\" ] || continue\n"
    "      break\n"
    "    fi\n"
    "    if ! _uid=$(awk '/^Uid:/{print $2; exit}' \"/proc/$_p/status\" 2>/dev/null); then\n"
    "      [ -d \"/proc/$_p\" ] && _ka=1\n"
    "      [ \"$_ka\" = \"1\" ] || continue\n"
    "      break\n"
    "    fi\n"
    "    [ \"$_uid\" = \"0\" ] && { _ka=1; break; }\n"
    "  done\n"
    "fi\n"
    "if [ \"$_ka\" = \"1\" ]; then\n"
    "  echo 'keelscaled unkillable; aborting uninstall (kill-switch protects binary and network)' >&2\n"
    "  exit 1\n"
    "fi\n"
    "_ts=0\n"
    "for _p in $(pidof tailscaled 2>/dev/null || true); do\n"
    "  if [ ! -r \"/proc/$_p/status\" ]; then\n"
    "    [ -d \"/proc/$_p\" ] && _ts=1\n"
    "    [ \"$_ts\" = \"1\" ] || continue\n"
    "    break\n"
    "  fi\n"
    "  if ! _uid=$(awk '/^Uid:/{print $2; exit}' \"/proc/$_p/status\" 2>/dev/null); then\n"
    "    [ -d \"/proc/$_p\" ] && _ts=1\n"
    "    [ \"$_ts\" = \"1\" ] || continue\n"
    "    break\n"
    "  fi\n"
    "  [ \"$_uid\" = \"0\" ] && { _ts=1; break; }\n"
    "done\n"
    "if [ \"$_ka\" = \"0\" ] && [ -x /usr/local/bin/keelscaled ] && [ \"$_ts\" = \"0\" ] && { [ -e /etc/keelscale/state.json ] || [ ! -f /etc/tailscale/tailscaled.state ]; }; then\n"
    "  if ! /usr/local/bin/keelscaled cleanup-net --force --socket /var/run/keelscale/keelscaled.sock --tun tailscale0 --state-dir /etc/keelscale 2>/dev/null; then\n"
    "    echo 'keelscaled cleanup-net failed; aborting uninstall to avoid leaving kill-switch rules' >&2\n"
    "    exit 1\n"
    "  fi\n"
    "fi\n"
    "exit 0\n"
).encode("utf-8")

# opkg passes PKG_UPGRADE=1 to postinst during upgrades; match apk post-install vs post-upgrade.
ipk_postinst = (
    "#!/bin/sh\n"
    "[ -n \"${IPKG_INSTROOT:-}\" ] && exit 0\n"
    "for _d in /etc/keelscale /var/run/keelscale; do\n"
    "  [ -L \"$_d\" ] && exit 1\n"
    "  mkdir -p -m 0700 \"$_d\" || exit 1\n"
    "  [ -d \"$_d\" ] && [ ! -L \"$_d\" ] && chmod 0700 \"$_d\" || exit 1\n"
    "done\n"
    "for _p in $(pidof tailscaled 2>/dev/null || true); do\n"
    "  if [ ! -r \"/proc/$_p/status\" ]; then\n"
    "    [ -d \"/proc/$_p\" ] && exit 0\n"
    "    continue\n"
    "  fi\n"
    "  if ! _uid=$(awk '/^Uid:/{print $2; exit}' \"/proc/$_p/status\" 2>/dev/null); then\n"
    "    [ -d \"/proc/$_p\" ] && exit 0\n"
    "    continue\n"
    "  fi\n"
    "  [ \"$_uid\" = \"0\" ] && exit 0\n"
    "done\n"
    "if [ -f /etc/keelscale/state.json ] || [ ! -f /etc/tailscale/tailscaled.state ]; then\n"
    "  if [ -x /etc/init.d/tailscale ]; then\n"
    "    /etc/init.d/tailscale disable 2>/dev/null || true\n"
    "  fi\n"
    "  if [ -x /etc/init.d/keelscaled ]; then\n"
    "    /etc/init.d/keelscaled enable 2>/dev/null || true\n"
    "    if [ ! -L /var/run/keelscale-deploy ] && [ ! -e /var/run/keelscale-deploy/no-restart ]; then\n"
    "      if /etc/init.d/keelscaled running 2>/dev/null; then\n"
    "        /etc/init.d/keelscaled restart 2>/dev/null || true\n"
    "      elif [ \"${PKG_UPGRADE:-0}\" != \"1\" ]; then\n"
    "        /etc/init.d/keelscaled start 2>/dev/null || true\n"
    "      fi\n"
    "    fi\n"
    "  fi\n"
    "fi\n"
    "exit 0\n"
).encode("utf-8")

ctrl_buf = io.BytesIO()
with tarfile.open(fileobj=ctrl_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
    for name, body, mode in [
        (".PKGINFO", pkginfo, 0o644),
        (".post-install", apk_post_install, 0o755),
        (".post-upgrade", apk_post_upgrade, 0o755),
        (".pre-deinstall", apk_pre_deinstall, 0o755),
    ]:
        tf.addfile(make_tarinfo(name, mode, size=len(body)), io.BytesIO(body))

ctrl_raw = ctrl_buf.getvalue()
end = len(ctrl_raw)
while end >= 512 and ctrl_raw[end - 512 : end] == b"\x00" * 512:
    end -= 512
if end == 0:
    fail("APK control tar unexpectedly empty after EOF trimming")
apk_ctrl_gz = gzip.compress(ctrl_raw[:end], compresslevel=9, mtime=0)

apk_out = os.path.join(out_dir, f"keelscale-{version}-r{release}-{arch}.apk")
with open(apk_out, "wb") as fh:
    fh.write(apk_ctrl_gz)
    fh.write(apk_data_gz)

# ---------------------------------------------------------------------------
# 2) OpenWrt 24.10 / opkg IPK package
#    Format: tar.gz containing ./debian-binary, ./control.tar.gz, ./data.tar.gz
# ---------------------------------------------------------------------------
ipk_data_gz = gzip.compress(build_data_tar(with_apk_pax=False), compresslevel=9, mtime=0)

ipk_control = (
    f"Package: keelscale\n"
    f"Version: {version}-{release}\n"
    f"Depends: kmod-tun, firewall4\n"
    f"Section: net\n"
    f"Architecture: {arch}\n"
    f"Installed-Size: {installed_size}\n"
    f"License: BSD-3-Clause\n"
    f"Description: Keelscale pure-Rust Tailscale-compatible daemon and CLI\n"
).encode("utf-8")
ipk_conffiles = b"/etc/keelscale/\n"

ipk_ctrl_buf = io.BytesIO()
with tarfile.open(fileobj=ipk_ctrl_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
    for name, body, mode in [
        ("./control", ipk_control, 0o644),
        ("./conffiles", ipk_conffiles, 0o644),
        ("./postinst", ipk_postinst, 0o755),
        ("./prerm", ipk_prerm, 0o755),
    ]:
        tf.addfile(make_tarinfo(name, mode, size=len(body)), io.BytesIO(body))
ipk_ctrl_gz = gzip.compress(ipk_ctrl_buf.getvalue(), compresslevel=9, mtime=0)

ipk_top_buf = io.BytesIO()
with tarfile.open(fileobj=ipk_top_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
    for name, body in [
        ("./debian-binary", b"2.0\n"),
        ("./control.tar.gz", ipk_ctrl_gz),
        ("./data.tar.gz", ipk_data_gz),
    ]:
        tf.addfile(make_tarinfo(name, 0o644, size=len(body)), io.BytesIO(body))
ipk_out = os.path.join(out_dir, f"keelscale_{version}-{release}_{arch}.ipk")
with open(ipk_out, "wb") as fh:
    fh.write(gzip.compress(ipk_top_buf.getvalue(), compresslevel=9, mtime=0))

# ---------------------------------------------------------------------------
# 3) Explicit (non-assert) structural self-verification for APK v2 and IPK
# ---------------------------------------------------------------------------
REQUIRED_FILES = {name for name, _, _ in FILES}
REQUIRED_SYMLINKS = dict(SYMLINKS)

def verify_apk(path: str) -> None:
    raw = read_bytes(path)
    d1 = zlib.decompressobj(16 + zlib.MAX_WBITS)
    ctrl_bytes = d1.decompress(raw) + d1.flush()
    rem = d1.unused_data
    if not rem:
        fail("APK missing second gzip stream (data.tar.gz)")
    if len(ctrl_bytes) == 0 or len(ctrl_bytes) % 512 != 0 or ctrl_bytes[-512:] == b"\x00" * 512:
        fail("APK control tar must be non-empty 512B-aligned without trailing zero EOF blocks")
    d2 = zlib.decompressobj(16 + zlib.MAX_WBITS)
    data_bytes = d2.decompress(rem) + d2.flush()
    if d2.unused_data:
        fail("APK has unexpected trailing bytes after data.tar.gz")

    with tarfile.open(fileobj=io.BytesIO(ctrl_bytes + b"\x00" * 1024), mode="r:") as ctf:
        names = set(ctf.getnames())
        for req in (".PKGINFO", ".post-install", ".post-upgrade", ".pre-deinstall"):
            if req not in names:
                fail(f"APK control missing {req}")
        info_txt = ctf.extractfile(".PKGINFO").read().decode("utf-8")
        expected_hash = hashlib.sha256(rem).hexdigest()
        if f"datahash = {expected_hash}\n" not in info_txt:
            fail("APK datahash mismatch")
        apk_deps = [
            line.split("=", 1)[1].strip()
            for line in info_txt.splitlines()
            if line.startswith("depend =")
        ]
        if apk_deps != ["kmod-tun", "firewall4"]:
            fail(f"APK unexpected depend list: {apk_deps}")

    seen_dirs = set()
    seen_all = set()
    found_files = set()
    found_symlinks = {}
    with tarfile.open(fileobj=io.BytesIO(data_bytes), mode="r:") as dtf:
        for member in dtf.getmembers():
            norm = member.name.rstrip("/")
            if not norm or norm.startswith("/") or ".." in norm.split("/"):
                fail(f"APK unsafe member path: {member.name}")
            if norm in seen_all:
                fail(f"APK duplicate member: {norm}")
            seen_all.add(norm)
            parent = os.path.dirname(norm)
            if parent and parent not in seen_dirs:
                fail(f"APK missing parent dir {parent} before {member.name}")
            if member.isdir():
                seen_dirs.add(norm)
                if norm == "etc/keelscale" and (member.mode & 0o777) != 0o700:
                    fail(f"APK etc/keelscale mode {oct(member.mode)} != 0o700")
            elif member.isfile():
                body = dtf.extractfile(member).read()
                got = member.pax_headers.get("APK-TOOLS.checksum.SHA1")
                want = hashlib.sha1(body).hexdigest()
                if got != want:
                    fail(f"APK SHA1 PAX mismatch for {member.name}: {got} != {want}")
                found_files.add(norm)
            elif member.issym():
                got = member.pax_headers.get("APK-TOOLS.checksum.SHA1")
                want = hashlib.sha1(member.linkname.encode("utf-8")).hexdigest()
                if got != want:
                    fail(f"APK symlink SHA1 PAX mismatch for {member.name}")
                found_symlinks[norm] = member.linkname
    if not REQUIRED_FILES <= found_files:
        fail(f"APK missing payload files: {REQUIRED_FILES - found_files}")
    if found_symlinks != REQUIRED_SYMLINKS:
        fail(f"APK symlinks mismatch: {found_symlinks} != {REQUIRED_SYMLINKS}")

def verify_ipk(path: str) -> None:
    with tarfile.open(path, mode="r:gz") as tf:
        names = set(tf.getnames())
        req_top = {"./debian-binary", "./control.tar.gz", "./data.tar.gz"}
        if not req_top <= names:
            fail(f"IPK missing core members: {req_top - names}")
        if tf.extractfile("./debian-binary").read() != b"2.0\n":
            fail("IPK invalid debian-binary")
        ctrl_gz = tf.extractfile("./control.tar.gz").read()
        data_gz = tf.extractfile("./data.tar.gz").read()
    with tarfile.open(fileobj=io.BytesIO(ctrl_gz), mode="r:gz") as ctf:
        cnames = set(ctf.getnames())
        req_ctrl = {"./control", "./conffiles", "./postinst", "./prerm"}
        if not req_ctrl <= cnames:
            fail(f"IPK control.tar.gz missing members: {req_ctrl - cnames}")
        ctrl_txt = ctf.extractfile("./control").read().decode("utf-8")
        if "\nDepends: kmod-tun, firewall4\n" not in ctrl_txt:
            fail("IPK control unexpected Depends line")
    with tarfile.open(fileobj=io.BytesIO(data_gz), mode="r:gz") as dtf:
        members = dtf.getmembers()
        dfiles = {m.name.rstrip("/") for m in members if m.isfile()}
        dsymlinks = {m.name.rstrip("/"): m.linkname for m in members if m.issym()}
        if not REQUIRED_FILES <= dfiles:
            fail(f"IPK data.tar.gz missing payload files: {REQUIRED_FILES - dfiles}")
        if dsymlinks != REQUIRED_SYMLINKS:
            fail(f"IPK data.tar.gz symlinks mismatch: {dsymlinks} != {REQUIRED_SYMLINKS}")

verify_apk(apk_out)
verify_ipk(ipk_out)
print(f"Verified APK ({os.path.getsize(apk_out)} B): {apk_out}")
print(f"Verified IPK ({os.path.getsize(ipk_out)} B): {ipk_out}")
PY
