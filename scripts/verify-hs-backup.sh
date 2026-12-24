#!/bin/sh
# Offline disaster-recovery verifier for Headscale off-host backups:
# fetches (or reads locally) the latest `db-<STAMP>.sqlite` + `cfg-<STAMP>.tgz` +
# `sha256-<STAMP>.txt` snapshot, validates SHA-256 + `PRAGMA integrity_check` + archive
# safety, rewrites runtime listen/TLS/derp-URL keys for an isolated `--network none`
# container, runs `headscale configtest` + cold-boots `headscale serve`, verifies users,
# node keys/IPs, and approved routes, and prints wall-clock RTO.
#
# Usage:
#   scripts/verify-hs-backup.sh [--stamp YYYYMMDD-HHMMSS] [--local-dir DIR] [--image IMAGE] [--min-nodes N] [--allow-legacy-no-noise-key]
set -eu
umask 077

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
FLEET_ENV_EXPLICIT=0
FLEET_ENV_DUAL_WARN=0
if [ -n "${KEEL_FLEET_ENV:-}" ]; then
  FLEET_ENV="$KEEL_FLEET_ENV"
  FLEET_ENV_EXPLICIT=1
elif [ -e "$REPO_ROOT/private/fleet.env" ] || [ -L "$REPO_ROOT/private/fleet.env" ]; then
  FLEET_ENV="$REPO_ROOT/private/fleet.env"
  if [ -e "$REPO_ROOT/scripts/fleet.env" ] || [ -L "$REPO_ROOT/scripts/fleet.env" ]; then
    FLEET_ENV_DUAL_WARN=1
  fi
elif [ -e "$REPO_ROOT/scripts/fleet.env" ] || [ -L "$REPO_ROOT/scripts/fleet.env" ]; then
  FLEET_ENV="$REPO_ROOT/scripts/fleet.env"
else
  FLEET_ENV="$REPO_ROOT/private/fleet.env"
fi

WANT_STAMP=""
LOCAL_DIR=""
HS_IMAGE_ARG=""
MIN_NODES_ARG=""
ALLOW_LEGACY_NO_NOISE_KEY=0

usage() {
  cat <<'EOF'
Usage: verify-hs-backup.sh [--stamp YYYYMMDD-HHMMSS] [--local-dir DIR] [--image IMAGE] [--min-nodes N] [--allow-legacy-no-noise-key]

Verify a Headscale off-host backup snapshot by cold-booting Headscale in an isolated
`--network none` Docker container and measuring wall-clock RTO.

Options:
  --stamp STAMP                Verify a specific snapshot timestamp (YYYYMMDD-HHMMSS); defaults to newest
  --local-dir DIR              Read snapshot files from DIR instead of SSHing to the offsite backup host
  --image IMAGE                Headscale container image (default: ${HS_IMAGE:-ghcr.io/juanfont/headscale:v0.29.6})
  --min-nodes N                Minimum expected registered nodes in restored DB (default: FLEET_MIN_NODES_ONLINE or 1)
  --allow-legacy-no-noise-key  Accept historical 2-file snapshots created before noise-<STAMP>.key backups
  -h, --help                   Show this help and exit
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --stamp)
      [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: missing value for --stamp" >&2; exit 2; }
      WANT_STAMP="$2"
      shift 2
      ;;
    --stamp=*)
      WANT_STAMP="${1#--stamp=}"
      [ -n "$WANT_STAMP" ] || { echo "ERROR: missing value for --stamp=" >&2; exit 2; }
      shift
      ;;
    --local-dir)
      [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: missing value for --local-dir" >&2; exit 2; }
      LOCAL_DIR="$2"
      shift 2
      ;;
    --local-dir=*)
      LOCAL_DIR="${1#--local-dir=}"
      [ -n "$LOCAL_DIR" ] || { echo "ERROR: missing value for --local-dir=" >&2; exit 2; }
      shift
      ;;
    --image)
      [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: missing value for --image" >&2; exit 2; }
      HS_IMAGE_ARG="$2"
      shift 2
      ;;
    --image=*)
      HS_IMAGE_ARG="${1#--image=}"
      [ -n "$HS_IMAGE_ARG" ] || { echo "ERROR: missing value for --image=" >&2; exit 2; }
      shift
      ;;
    --min-nodes)
      [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: missing value for --min-nodes" >&2; exit 2; }
      MIN_NODES_ARG="$2"
      shift 2
      ;;
    --min-nodes=*)
      MIN_NODES_ARG="${1#--min-nodes=}"
      [ -n "$MIN_NODES_ARG" ] || { echo "ERROR: missing value for --min-nodes=" >&2; exit 2; }
      shift
      ;;
    --allow-legacy-no-noise-key)
      ALLOW_LEGACY_NO_NOISE_KEY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

validate_stamp() {
  case "$1" in
    [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9]) ;;
    *)
      echo "ERROR: Invalid --stamp '$1' (expected YYYYMMDD-HHMMSS)" >&2
      exit 2
      ;;
  esac
}

if [ -n "$WANT_STAMP" ]; then
  validate_stamp "$WANT_STAMP"
fi

if [ -n "$MIN_NODES_ARG" ]; then
  case "$MIN_NODES_ARG" in
    ""|0*|*[!0-9]*)
      echo "ERROR: Invalid --min-nodes '$MIN_NODES_ARG'" >&2
      exit 2
      ;;
  esac
fi

if [ -z "$LOCAL_DIR" ]; then
  if [ "$FLEET_ENV_DUAL_WARN" = "1" ]; then
    echo "[verify-hs-backup] WARN: both private/fleet.env and scripts/fleet.env exist; using private/fleet.env" >&2
  fi
  case "$FLEET_ENV" in
    */*) _fe_path="$FLEET_ENV" ;;
    *)   _fe_path="./$FLEET_ENV" ;;
  esac
  if [ "$FLEET_ENV_EXPLICIT" = "1" ] || [ -e "$_fe_path" ] || [ -L "$_fe_path" ]; then
    if [ -L "$_fe_path" ]; then
      echo "ERROR: Fleet inventory must not be a symlink: ${FLEET_ENV}" >&2
      exit 2
    fi
    if [ ! -f "$_fe_path" ]; then
      echo "ERROR: Fleet inventory is not a regular file: ${FLEET_ENV}" >&2
      exit 2
    fi
    if [ ! -r "$_fe_path" ]; then
      echo "ERROR: Fleet inventory exists but is not readable: ${FLEET_ENV}" >&2
      exit 2
    fi
    _fe_mode=$(ls -ldL "$_fe_path" 2>/dev/null | awk '{print $1}' || true)
    case "$_fe_mode" in
      ""|????------*) ;;
      *)
        echo "ERROR: Fleet inventory '${FLEET_ENV}' has permissive mode (${_fe_mode}); run: chmod 0600 '${FLEET_ENV}'" >&2
        exit 2
        ;;
    esac
    # shellcheck disable=SC1090
    . "$_fe_path"
  fi
fi

HS_IMAGE="${HS_IMAGE_ARG:-${HS_IMAGE:-ghcr.io/juanfont/headscale:v0.29.6}}"
MIN_NODES="${MIN_NODES_ARG:-${FLEET_MIN_NODES_ONLINE:-1}}"
case "$MIN_NODES" in
  ""|0*|*[!0-9]*)
    echo "ERROR: Invalid minimum node count '$MIN_NODES'" >&2
    exit 2
    ;;
esac

in_word_list() {
  _iw_want="$1"
  _iw_glob=0
  case "$-" in *f*) _iw_glob=1 ;; esac
  set -f
  for _item in $2; do
    if [ "$_item" = "$_iw_want" ]; then
      [ "$_iw_glob" = "1" ] || set +f
      return 0
    fi
  done
  [ "$_iw_glob" = "1" ] || set +f
  return 1
}

if [ -n "$LOCAL_DIR" ]; then
  # Offline --local-dir mode never uses SSH; do not require SSH host-key config.
  SSH_BASE=""
elif [ -n "${FLEET_SSH_KNOWN_HOSTS:-}" ]; then
  case "$FLEET_SSH_KNOWN_HOSTS" in
    /*) ;;
    *) echo "ERROR: FLEET_SSH_KNOWN_HOSTS must be an absolute path: $FLEET_SSH_KNOWN_HOSTS" >&2; exit 2 ;;
  esac
  case "${FLEET_SSH_KNOWN_HOSTS}/" in
    */../*|*/./*|*//*) echo "ERROR: Invalid FLEET_SSH_KNOWN_HOSTS path: $FLEET_SSH_KNOWN_HOSTS" >&2; exit 2 ;;
  esac
  case "$FLEET_SSH_KNOWN_HOSTS" in
    *[!A-Za-z0-9./_-]*) echo "ERROR: Invalid characters in FLEET_SSH_KNOWN_HOSTS: $FLEET_SSH_KNOWN_HOSTS" >&2; exit 2 ;;
  esac
  [ -f "$FLEET_SSH_KNOWN_HOSTS" ] && [ ! -L "$FLEET_SSH_KNOWN_HOSTS" ] && [ -r "$FLEET_SSH_KNOWN_HOSTS" ] || {
    echo "ERROR: FLEET_SSH_KNOWN_HOSTS must be a readable non-symlink file: $FLEET_SSH_KNOWN_HOSTS" >&2
    exit 2
  }
  [ "$(stat -c %u "$FLEET_SSH_KNOWN_HOSTS" 2>/dev/null || stat -f %u "$FLEET_SSH_KNOWN_HOSTS" 2>/dev/null || true)" = "$(id -u)" ] || {
    echo "ERROR: FLEET_SSH_KNOWN_HOSTS must be owned by uid $(id -u): $FLEET_SSH_KNOWN_HOSTS" >&2
    exit 2
  }
  _kh_dir=$(dirname "$FLEET_SSH_KNOWN_HOSTS")
  [ -d "$_kh_dir" ] && [ ! -L "$_kh_dir" ] || {
    echo "ERROR: FLEET_SSH_KNOWN_HOSTS parent must be a real directory: $_kh_dir" >&2
    exit 2
  }
  [ "$(stat -c %u "$_kh_dir" 2>/dev/null || stat -f %u "$_kh_dir" 2>/dev/null || true)" = "$(id -u)" ] || {
    echo "ERROR: FLEET_SSH_KNOWN_HOSTS parent must be owned by uid $(id -u): $_kh_dir" >&2
    exit 2
  }
  case "$(ls -ld "$_kh_dir" 2>/dev/null | awk '{print $1}' || true)" in
    ?????w*|????????w*) echo "ERROR: FLEET_SSH_KNOWN_HOSTS parent must not be group/world writable: $_kh_dir" >&2; exit 2 ;;
  esac
  SSH_BASE="-o ConnectTimeout=10 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile=${FLEET_SSH_KNOWN_HOSTS}"
elif [ "${KEEL_ALLOW_SSH_TOFU:-0}" = "1" ]; then
  echo "WARN: KEEL_ALLOW_SSH_TOFU=1: SSH host-key checking is using TOFU (accept-new)" >&2
  SSH_BASE="-o ConnectTimeout=10 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=accept-new"
else
  echo "ERROR: FLEET_SSH_KNOWN_HOSTS is required for fail-closed SSH host-key checking; set it to a trusted known_hosts file (or set KEEL_ALLOW_SSH_TOFU=1 to explicitly opt in to TOFU)" >&2
  exit 2
fi
ssh_spec_for() {
  _ss_node="$1"
  _ss_raw=""
  while IFS= read -r _ss_line || [ -n "$_ss_line" ]; do
    _ss_line="${_ss_line#"${_ss_line%%[![:space:]]*}"}"
    case "$_ss_line" in
      ""|\#*) continue ;;
      "${_ss_node}":*)
        _ss_raw="${_ss_line#*:}"
        _ss_raw="${_ss_raw#"${_ss_raw%%[![:space:]]*}"}"
        break
        ;;
    esac
  done <<EOF
${FLEET_SSH_OVERRIDES:-}
EOF
  printf '%s\n' "${_ss_raw:-$_ss_node}"
}

validate_ssh_target() {
  _vs_raw="$1"
  _vs_want=""
  _vs_host_seen=0
  _vs_glob=0
  case "$_vs_raw" in
    *[\'\"\\\;\|\&\$\`\<\>\(\)\*\?\[]*|*"]"*)
      echo "ERROR: Unsafe characters in SSH target: '$_vs_raw'" >&2
      exit 2
      ;;
  esac
  case "$-" in *f*) _vs_glob=1 ;; esac
  set -f
  for _vs_tok in $_vs_raw; do
    if [ -n "$_vs_want" ]; then
      case "$_vs_want" in
        port)
          case "$_vs_tok" in
            ""|0*|*[!0-9]*) [ "$_vs_glob" = "1" ] || set +f; echo "ERROR: Invalid SSH port '$_vs_tok' in '$_vs_raw'" >&2; exit 2 ;;
          esac
          [ "${#_vs_tok}" -le 5 ] && [ "$_vs_tok" -le 65535 ] || { [ "$_vs_glob" = "1" ] || set +f; echo "ERROR: Out-of-range SSH port '$_vs_tok'" >&2; exit 2; }
          ;;
        user)
          case "$_vs_tok" in
            ""|-*|*[!a-zA-Z0-9._-]*) [ "$_vs_glob" = "1" ] || set +f; echo "ERROR: Invalid SSH user '$_vs_tok' in '$_vs_raw'" >&2; exit 2 ;;
          esac
          ;;
      esac
      _vs_want=""
      continue
    fi
    case "$_vs_tok" in
      -p) _vs_want="port" ;;
      -l) _vs_want="user" ;;
      -4|-6) ;;
      -*) [ "$_vs_glob" = "1" ] || set +f; echo "ERROR: Disallowed SSH option '$_vs_tok' in '$_vs_raw'" >&2; exit 2 ;;
      *)
        [ "$_vs_host_seen" = "0" ] || { [ "$_vs_glob" = "1" ] || set +f; echo "ERROR: Unexpected extra SSH target token '$_vs_tok'" >&2; exit 2; }
        case "$_vs_tok" in
          *@*@*|*@|*:*|@*|*[!a-zA-Z0-9.@_:-]*)
            [ "$_vs_glob" = "1" ] || set +f
            echo "ERROR: Invalid SSH host specification '$_vs_tok'" >&2
            exit 2
            ;;
        esac
        _vs_host_seen=1
        ;;
    esac
  done
  [ "$_vs_glob" = "1" ] || set +f
  [ -z "$_vs_want" ] || { echo "ERROR: Missing value after SSH flag in '$_vs_raw'" >&2; exit 2; }
  [ "$_vs_host_seen" = "1" ] || { echo "ERROR: Missing SSH hostname in '$_vs_raw'" >&2; exit 2; }
}

ssh_n() {
  _sn_host="$1"; shift
  _sn_spec=$(ssh_spec_for "$_sn_host")
  validate_ssh_target "$_sn_spec"
  set -f
  # shellcheck disable=SC2086
  set -- $SSH_BASE $_sn_spec "$@"
  set +f
  ssh -n "$@"
}

if [ -n "$LOCAL_DIR" ]; then
  [ -d "$LOCAL_DIR" ] && [ -r "$LOCAL_DIR" ] || {
    echo "ERROR: Local snapshot directory not readable: $LOCAL_DIR" >&2
    exit 2
  }
  SOURCE_LABEL="local:$(CDPATH='' cd -- "$LOCAL_DIR" && pwd)"
else
  if [ "${FLEET_CONFIGURED:-0}" != "1" ] || [ -z "${HS_STANDBY_INTL_HOST:-}" ]; then
    echo "ERROR: Fleet inventory not configured (${FLEET_ENV}). Pass --local-dir or copy scripts/fleet.env.example to private/fleet.env." >&2
    exit 2
  fi
  OFFSITE_BK_HOST="${SMOKE_OFFSITE_BACKUP_HOST:-$HS_STANDBY_INTL_HOST}"
  OFFSITE_BK_DIR="${HS_BACKUP_OFFSITE_DIR:-/var/backups/headscale}"
  case "$OFFSITE_BK_HOST" in
    -*|*@*@*|*@|*:*|@*|*[!A-Za-z0-9.@_:-]*|"")
      echo "ERROR: Unsafe offsite backup host '$OFFSITE_BK_HOST'" >&2
      exit 2
      ;;
  esac
  validate_ssh_target "$(ssh_spec_for "$OFFSITE_BK_HOST")"
  case "$OFFSITE_BK_DIR" in
    /*) ;;
    *) echo "ERROR: Invalid HS_BACKUP_OFFSITE_DIR '$OFFSITE_BK_DIR'" >&2; exit 2 ;;
  esac
  case "$OFFSITE_BK_DIR" in
    /|""|*..*|*[!A-Za-z0-9._/-]*)
      echo "ERROR: Unsafe HS_BACKUP_OFFSITE_DIR '$OFFSITE_BK_DIR'" >&2
      exit 2
      ;;
  esac
  SOURCE_LABEL="${OFFSITE_BK_HOST}:${OFFSITE_BK_DIR}"
fi

for _req_cmd in docker sqlite3 tar python3; do
  if ! command -v "$_req_cmd" >/dev/null 2>&1; then
    echo "ERROR: Required command not found in PATH: $_req_cmd" >&2
    exit 2
  fi
done
if ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon is not reachable (start Docker and retry)" >&2
  exit 2
fi

TMPD=""
CTR_NAME="keel-hs-restore-$$"
VOL_ETC="${CTR_NAME}-etc"
VOL_LIB="${CTR_NAME}-lib"
VOL_RUN="${CTR_NAME}-run"
DRILL_FAILED=0

cleanup() {
  _rc=$?
  set +e
  if [ "$_rc" -ne 0 ] || [ "$DRILL_FAILED" -ne 0 ]; then
    if docker inspect "$CTR_NAME" >/dev/null 2>&1; then
      echo "----- $CTR_NAME (last 40 log lines) -----" >&2
      # Redact every long token-like run instead of matching only a few key names; the
      # previous GNU-only `gi` sed flag also failed on BSD/macOS. POSIX sed -E is portable.
      docker logs --tail 40 "$CTR_NAME" 2>&1 | sed -E 's/[A-Za-z0-9_+\/=:-]{16,}/<redacted>/g' >&2 || true
    fi
  fi
  docker rm -f "$CTR_NAME" >/dev/null 2>&1 || true
  docker volume rm -f "$VOL_ETC" "$VOL_LIB" "$VOL_RUN" >/dev/null 2>&1 || true
  if [ -n "${TMPD:-}" ] && [ -d "$TMPD" ]; then
    chmod -R u+rwX "$TMPD" 2>/dev/null || true
    rm -rf -- "$TMPD"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 141' PIPE
trap 'exit 143' HUP TERM

T0_MS=$(python3 -c 'import time; print(int(time.time() * 1000))')

TMPD=$(mktemp -d "${TMPDIR:-/tmp}/keel-hs-restore.XXXXXX")
chmod 0700 "$TMPD"
mkdir -m 0700 "$TMPD/raw" "$TMPD/etc" "$TMPD/drill-etc" "$TMPD/var_lib" "$TMPD/var_run"
chmod 0755 "$TMPD/var_run"
docker rm -f "$CTR_NAME" >/dev/null 2>&1 || true
docker volume rm -f "$VOL_ETC" "$VOL_LIB" "$VOL_RUN" >/dev/null 2>&1 || true

if [ -n "$LOCAL_DIR" ]; then
  _src_dir=$(CDPATH='' cd -- "$LOCAL_DIR" && pwd)
  if [ -n "$WANT_STAMP" ]; then
    STAMP="$WANT_STAMP"
  else
    _newest=$(find "$_src_dir" -maxdepth 1 -type f -name 'sha256-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9].txt' | LC_ALL=C sort | tail -n 1 || true)
    [ -n "$_newest" ] || { echo "ERROR: No sha256-*.txt snapshot found in $_src_dir" >&2; exit 1; }
    _base=$(basename "$_newest")
    STAMP="${_base#sha256-}"
    STAMP="${STAMP%.txt}"
    validate_stamp "$STAMP"
  fi
  for _f in "sha256-${STAMP}.txt" "db-${STAMP}.sqlite" "cfg-${STAMP}.tgz"; do
    [ -f "$_src_dir/$_f" ] && [ ! -L "$_src_dir/$_f" ] || {
      echo "ERROR: Missing or symlinked snapshot artifact: $_src_dir/$_f" >&2
      exit 1
    }
    cp -p "$_src_dir/$_f" "$TMPD/raw/$_f"
    chmod 0600 "$TMPD/raw/$_f"
  done
  if [ -f "$_src_dir/noise-${STAMP}.key" ] && [ ! -L "$_src_dir/noise-${STAMP}.key" ]; then
    cp -p "$_src_dir/noise-${STAMP}.key" "$TMPD/raw/noise-${STAMP}.key"
    chmod 0600 "$TMPD/raw/noise-${STAMP}.key"
  elif [ -L "$_src_dir/noise-${STAMP}.key" ]; then
    echo "ERROR: Symlinked noise key artifact: $_src_dir/noise-${STAMP}.key" >&2
    exit 1
  elif [ "$ALLOW_LEGACY_NO_NOISE_KEY" != "1" ]; then
    echo "ERROR: Missing snapshot noise-${STAMP}.key (pass --allow-legacy-no-noise-key for legacy 2-file snapshots)" >&2
    exit 1
  fi
else
  offsite_bk_pfx=""
  if in_word_list "$OFFSITE_BK_HOST" "${HS_SUDO_HOSTS:-}" || in_word_list "$OFFSITE_BK_HOST" "${FLEET_SMOKE_SUDO_NODES:-}"; then
    offsite_bk_pfx="sudo -n "
  fi
  ssh_n "$OFFSITE_BK_HOST" "${offsite_bk_pfx}sh -eu -c '
    cd \"\$1\"
    if [ -n \"\$2\" ]; then
      stamp=\"\$2\"
    else
      newest=\$(find . -maxdepth 1 -type f -name '\''sha256-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9].txt'\'' | LC_ALL=C sort | tail -n 1 || true)
      [ -n \"\$newest\" ] || { echo \"ERROR: no sha256-*.txt in \$1\" >&2; exit 1; }
      newest=\${newest#./}
      stamp=\${newest#sha256-}
      stamp=\${stamp%.txt}
    fi
    case \"\$stamp\" in
      [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9]) ;;
      *) echo \"ERROR: invalid remote stamp \$stamp\" >&2; exit 1 ;;
    esac
    for rf in \"sha256-\${stamp}.txt\" \"db-\${stamp}.sqlite\" \"cfg-\${stamp}.tgz\"; do
      [ -f \"\$rf\" ] && [ ! -L \"\$rf\" ] || { echo \"ERROR: missing remote artifact \$rf\" >&2; exit 1; }
    done
    if [ -f \"noise-\${stamp}.key\" ] && [ ! -L \"noise-\${stamp}.key\" ]; then
      tar -cf - \"sha256-\${stamp}.txt\" \"db-\${stamp}.sqlite\" \"cfg-\${stamp}.tgz\" \"noise-\${stamp}.key\"
    elif [ -L \"noise-\${stamp}.key\" ]; then
      echo \"ERROR: symlinked remote noise-\${stamp}.key\" >&2
      exit 1
    elif [ \"\$3\" = \"1\" ]; then
      tar -cf - \"sha256-\${stamp}.txt\" \"db-\${stamp}.sqlite\" \"cfg-\${stamp}.tgz\"
    else
      echo \"ERROR: missing remote artifact noise-\${stamp}.key\" >&2
      exit 1
    fi
  ' _ '$OFFSITE_BK_DIR' '$WANT_STAMP' '$ALLOW_LEGACY_NO_NOISE_KEY'" | head -c 268435457 > "$TMPD/bundle.tar"
  _bundle_bytes=$(wc -c < "$TMPD/bundle.tar" | tr -d ' ')
  if [ "$_bundle_bytes" -eq 0 ] || [ "$_bundle_bytes" -gt 268435456 ]; then
    echo "ERROR: Remote snapshot bundle empty or exceeds 268435456 byte limit (${_bundle_bytes}B)" >&2
    exit 1
  fi
  python3 - "$TMPD/bundle.tar" "$TMPD/raw" "$ALLOW_LEGACY_NO_NOISE_KEY" "$WANT_STAMP" <<'PY'
import os, pathlib, re, sys, tarfile

tar_path = pathlib.Path(sys.argv[1])
dest_root = pathlib.Path(sys.argv[2]).resolve()
allow_legacy = sys.argv[3] == "1"
want_stamp = sys.argv[4]

name_re = re.compile(r"^(sha256|db|cfg|noise)-([0-9]{8}-[0-9]{6})\.(txt|sqlite|tgz|key)$")
expected_ext = {"sha256": "txt", "db": "sqlite", "cfg": "tgz", "noise": "key"}
max_total_bytes = 256 * 1024 * 1024
max_members = 8

with tarfile.open(tar_path, "r:") as tf:
    seen = set()
    stamps = set()
    total_bytes = 0
    count = 0
    for m in tf:
        count += 1
        if count > max_members:
            raise SystemExit(f"ERROR: snapshot bundle exceeds {max_members} member limit")
        if "/" in m.name or m.name in ("", ".", ".."):
            raise SystemExit(f"ERROR: unsafe member name in snapshot bundle: {m.name!r}")
        if not m.isfile():
            raise SystemExit(f"ERROR: disallowed non-regular entry in snapshot bundle: {m.name!r}")
        if m.issparse() or any(k.startswith("GNU.sparse.") for k in m.pax_headers):
            raise SystemExit(f"ERROR: sparse member disallowed in snapshot bundle: {m.name!r}")
        match = name_re.match(m.name)
        if not match or expected_ext[match.group(1)] != match.group(3):
            raise SystemExit(f"ERROR: unexpected file in snapshot bundle: {m.name!r}")
        if want_stamp and match.group(2) != want_stamp:
            raise SystemExit(f"ERROR: bundle stamp {match.group(2)} != requested {want_stamp}")
        if m.name in seen:
            raise SystemExit(f"ERROR: duplicate member in snapshot bundle: {m.name!r}")
        seen.add(m.name)
        stamps.add(match.group(2))
        if m.size < 0 or total_bytes + m.size > max_total_bytes:
            raise SystemExit(f"ERROR: snapshot bundle exceeds {max_total_bytes} byte limit")
        src = tf.extractfile(m)
        if src is None:
            raise SystemExit(f"ERROR: unreadable bundle member {m.name!r}")
        out_path = (dest_root / m.name).resolve()
        if out_path.parent != dest_root:
            raise SystemExit(f"ERROR: escaped raw directory for {m.name!r}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(out_path, flags, 0o600)
        written = 0
        try:
            with os.fdopen(fd, "wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > m.size or total_bytes + written > max_total_bytes:
                        raise SystemExit(f"ERROR: bundle member {m.name!r} exceeded declared byte limit")
                    dst.write(chunk)
        finally:
            src.close()
        if written != m.size:
            raise SystemExit(f"ERROR: truncated bundle member {m.name!r}")
        total_bytes += written
        os.chmod(out_path, 0o600)
    if not seen:
        raise SystemExit("ERROR: empty remote snapshot bundle")
    if len(stamps) != 1:
        raise SystemExit(f"ERROR: inconsistent snapshot timestamps in bundle: {sorted(stamps)}")
    stamp = next(iter(stamps))
    for req in (f"sha256-{stamp}.txt", f"db-{stamp}.sqlite", f"cfg-{stamp}.tgz"):
        if req not in seen:
            raise SystemExit(f"ERROR: missing required file {req} in snapshot bundle")
    if not allow_legacy and f"noise-{stamp}.key" not in seen:
        raise SystemExit(f"ERROR: missing noise-{stamp}.key in snapshot bundle")
PY
  rm -f "$TMPD/bundle.tar"

  set -- "$TMPD/raw"/sha256-*.txt
  if [ "$#" -ne 1 ] || [ ! -f "$1" ] || [ -L "$1" ]; then
    echo "ERROR: Expected exactly 1 regular sha256-*.txt manifest in downloaded snapshot" >&2
    exit 1
  fi
  _base=$(basename "$1")
  STAMP="${_base#sha256-}"
  STAMP="${STAMP%.txt}"
  validate_stamp "$STAMP"
  if [ -n "$WANT_STAMP" ] && [ "$STAMP" != "$WANT_STAMP" ]; then
    echo "ERROR: Downloaded snapshot stamp '$STAMP' != requested '$WANT_STAMP'" >&2
    exit 1
  fi
fi

NOISE_SRC="$TMPD/raw/noise-${STAMP}.key"
HAVE_NOISE_KEY=0
if [ -f "$NOISE_SRC" ] && [ ! -L "$NOISE_SRC" ]; then
  chmod 0600 "$NOISE_SRC"
  HAVE_NOISE_KEY=1
elif [ "$ALLOW_LEGACY_NO_NOISE_KEY" = "1" ]; then
  echo "[verify-hs-backup] WARN: legacy 2-file snapshot without noise-${STAMP}.key" >&2
else
  echo "ERROR: Missing noise-${STAMP}.key in downloaded snapshot" >&2
  exit 1
fi

# 1) Verify SHA-256 manifest strictly in pure Python stdlib
python3 - "$TMPD/raw" "$STAMP" "$ALLOW_LEGACY_NO_NOISE_KEY" <<'PY'
import hashlib, pathlib, re, sys

raw = pathlib.Path(sys.argv[1])
stamp = sys.argv[2]
allow_legacy = sys.argv[3] == "1"
manifest = raw / f"sha256-{stamp}.txt"
if manifest.is_symlink() or not manifest.is_file():
    raise SystemExit(f"ERROR: manifest missing or symlinked: {manifest}")

expected_names = {f"db-{stamp}.sqlite", f"cfg-{stamp}.tgz"}
noise_name = f"noise-{stamp}.key"
noise_path = raw / noise_name
if noise_path.exists():
    expected_names.add(noise_name)
elif not allow_legacy:
    raise SystemExit(f"ERROR: missing noise key {noise_path}")

seen = {}

for line_no, line in enumerate(manifest.read_text(encoding="utf-8").splitlines(), 1):
    if not line.strip():
        continue
    m = re.fullmatch(r"([0-9a-f]{64})  ([^\s/]+)", line.strip())
    if not m:
        raise SystemExit(f"ERROR: malformed sha256 line {line_no}: {line!r}")
    digest, name = m.group(1), m.group(2)
    if name not in expected_names or name in seen:
        raise SystemExit(f"ERROR: unexpected or duplicate manifest entry {name!r}")
    seen[name] = digest

if set(seen) != expected_names:
    raise SystemExit(f"ERROR: incomplete manifest entries: {sorted(seen)} != {sorted(expected_names)}")

for name, want in seen.items():
    p = raw / name
    if p.is_symlink() or not p.is_file():
        raise SystemExit(f"ERROR: artifact missing or symlinked: {p}")
    h = hashlib.sha256()
    with p.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    got = h.hexdigest()
    if got != want:
        raise SystemExit(f"ERROR: sha256 mismatch for {name}: got {got}, expected {want}")
PY

# 2) Verify SQLite consistency, foreign keys, and node keys directly
DB_SRC="$TMPD/raw/db-${STAMP}.sqlite"
DB_CHK=$(sqlite3 -init /dev/null -batch -noheader -list -cmd ".timeout 5000" "$DB_SRC" "PRAGMA integrity_check;")
if [ "$DB_CHK" != "ok" ]; then
  echo "ERROR: SQLite PRAGMA integrity_check failed: $DB_CHK" >&2
  exit 1
fi
DB_FK=$(sqlite3 -init /dev/null -batch -noheader -list -cmd ".timeout 5000" "$DB_SRC" "PRAGMA foreign_key_check;")
if [ -n "$DB_FK" ]; then
  echo "ERROR: SQLite PRAGMA foreign_key_check failed: $DB_FK" >&2
  exit 1
fi
DB_NODE_KEYS=$(sqlite3 -init /dev/null -batch -noheader -list -cmd ".timeout 5000" "$DB_SRC" "SELECT coalesce(node_key, '') FROM nodes;")
python3 - "$DB_NODE_KEYS" <<'PY'
import re, sys

for idx, raw in enumerate(sys.argv[1].splitlines()):
    nk = raw.strip().lower()
    if not re.fullmatch(r"nodekey:(?!0{64})[0-9a-f]{64}", nk):
        raise SystemExit(f"ERROR: invalid SQLite nodes.node_key at row {idx}: {raw!r}")
PY
DB_BYTES=$(wc -c < "$DB_SRC" | tr -d ' ')

# 3) Safely unpack config archive (regular files & dirs only; bounded gzip/tar; reject symlinks/hardlinks/sparse/traversal)
python3 - "$TMPD/raw/cfg-${STAMP}.tgz" "$TMPD/etc" <<'PY'
import os, pathlib, sys, tarfile, tempfile, zlib

MAX_CFG_BYTES = 64 * 1024 * 1024
MAX_CFG_MEMBERS = 512
CHUNK = 65536

tgz_path = pathlib.Path(sys.argv[1])
dest_root = pathlib.Path(sys.argv[2]).resolve()

def gunzip_limited(path, out_fh):
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    total = 0
    with open(path, "rb") as src:
        while True:
            chunk = src.read(CHUNK)
            if not chunk:
                break
            data = dec.decompress(chunk, MAX_CFG_BYTES - total + 1)
            total += len(data)
            if total > MAX_CFG_BYTES:
                raise SystemExit(f"ERROR: decompressed config archive exceeds {MAX_CFG_BYTES} bytes")
            out_fh.write(data)
            if dec.eof:
                rest = dec.unused_data + src.read(1)
                if rest:
                    raise SystemExit("ERROR: trailing data after gzip stream in config archive")
                break
    if not dec.eof:
        raise SystemExit("ERROR: truncated gzip stream in config archive")
    if dec.unconsumed_tail:
        raise SystemExit(f"ERROR: decompressed config archive exceeds {MAX_CFG_BYTES} bytes")
    tail = dec.flush()
    total += len(tail)
    if total > MAX_CFG_BYTES:
        raise SystemExit(f"ERROR: decompressed config archive exceeds {MAX_CFG_BYTES} bytes")
    if tail:
        out_fh.write(tail)
    if dec.unused_data:
        raise SystemExit("ERROR: trailing data after gzip stream in config archive")

with tempfile.TemporaryFile() as tar_tmp:
    gunzip_limited(tgz_path, tar_tmp)
    tar_tmp.seek(0)
    with tarfile.open(fileobj=tar_tmp, mode="r:") as tf:
        count = 0
        extracted = 0
        seen_files = set()
        for m in tf:
            count += 1
            if count > MAX_CFG_MEMBERS:
                raise SystemExit(f"ERROR: config archive exceeds {MAX_CFG_MEMBERS} members")
            if m.issparse() or any(k.startswith("GNU.sparse.") for k in (m.pax_headers or {})):
                raise SystemExit(f"ERROR: disallowed sparse archive entry {m.name!r}")
            rel = pathlib.PurePosixPath(m.name)
            if rel.is_absolute() or ".." in rel.parts or "\x00" in m.name:
                raise SystemExit(f"ERROR: unsafe archive path {m.name!r}")
            if not (m.isfile() or m.isdir()):
                raise SystemExit(f"ERROR: disallowed non-regular archive entry {m.name!r} (type={m.type!r})")
            target = (dest_root / rel).resolve()
            if target != dest_root and dest_root not in target.parents:
                raise SystemExit(f"ERROR: escaped destination root for {m.name!r}")
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, 0o700)
            else:
                if m.size < 0 or m.size > MAX_CFG_BYTES or extracted + m.size > MAX_CFG_BYTES:
                    raise SystemExit(f"ERROR: archive entry {m.name!r} exceeds size limit")
                if target in seen_files:
                    raise SystemExit(f"ERROR: duplicate archive file entry {m.name!r}")
                seen_files.add(target)
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(m)
                if src is None:
                    raise SystemExit(f"ERROR: unreadable archive file {m.name!r}")
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(target, flags, 0o600)
                written = 0
                with src, os.fdopen(fd, "wb") as dst:
                    while True:
                        buf = src.read(CHUNK)
                        if not buf:
                            break
                        written += len(buf)
                        extracted += len(buf)
                        if written > m.size or extracted > MAX_CFG_BYTES:
                            raise SystemExit(f"ERROR: archive entry {m.name!r} exceeded declared/total limit")
                        dst.write(buf)
                os.chmod(target, 0o600)
        if count == 0:
            raise SystemExit("ERROR: empty config tarball")

cfg = dest_root / "config.yaml"
if not cfg.is_file():
    raise SystemExit("ERROR: config.yaml missing from config archive")
PY

cp -R "$TMPD/etc/." "$TMPD/drill-etc/"
cp -p "$DB_SRC" "$TMPD/var_lib/db.sqlite"
chmod 0600 "$TMPD/var_lib/db.sqlite"
NOISE_BEFORE_SHA=""
if [ "$HAVE_NOISE_KEY" = "1" ]; then
  cp -p "$NOISE_SRC" "$TMPD/var_lib/noise_private.key"
  chmod 0600 "$TMPD/var_lib/noise_private.key"
  NOISE_BEFORE_SHA=$(python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$TMPD/var_lib/noise_private.key")
fi

# 4) Rewrite only container-local endpoint/TLS/DERP-fetch fields using stdlib Python
python3 - "$TMPD/drill-etc/config.yaml" <<'PY'
import pathlib, re, sys

cfg_path = pathlib.Path(sys.argv[1])
lines = cfg_path.read_text(encoding="utf-8").splitlines(keepends=True)

top_replacements = {
    "server_url": "server_url: http://127.0.0.1:8080\n",
    "listen_addr": "listen_addr: 127.0.0.1:8080\n",
    "metrics_listen_addr": "metrics_listen_addr: 127.0.0.1:9090\n",
    "grpc_listen_addr": "grpc_listen_addr: 127.0.0.1:50443\n",
    "tls_letsencrypt_hostname": 'tls_letsencrypt_hostname: ""\n',
    "tls_cert_path": 'tls_cert_path: ""\n',
    "tls_key_path": 'tls_key_path: ""\n',
    "unix_socket": "unix_socket: /var/run/headscale/headscale.sock\n",
}

out = []
section = None
section_child_indent = None
urls_indent = None
saw_top = set()
saw_oidc_only_start = False

def flush_oidc_if_needed(cur_section, child_indent, seen_flag):
    if cur_section == "oidc" and child_indent is not None and not seen_flag:
        out.append(f"{' ' * child_indent}only_start_if_oidc_is_available: false\n")

for line in lines:
    stripped = line.lstrip(" \t")
    indent = len(line) - len(stripped)
    nonempty = stripped.strip()

    if urls_indent is not None:
        if not nonempty or stripped.startswith("#") or indent > urls_indent or (indent == urls_indent and stripped.startswith("-")):
            continue
        urls_indent = None

    if indent == 0 and nonempty and not stripped.startswith("#"):
        flush_oidc_if_needed(section, section_child_indent, saw_oidc_only_start)
        m = re.match(r"^([A-Za-z0-9_]+):", stripped)
        key = m.group(1) if m else None
        section = key
        section_child_indent = None
        if key == "oidc":
            saw_oidc_only_start = False
        if key in top_replacements:
            out.append(top_replacements[key])
            saw_top.add(key)
            continue

    if section in ("derp", "oidc") and indent > 0 and nonempty and not stripped.startswith("#"):
        if section_child_indent is None or indent < section_child_indent:
            section_child_indent = indent
        if indent == section_child_indent:
            m = re.match(r"^([A-Za-z0-9_]+):", stripped)
            key = m.group(1) if m else None
            if section == "derp" and key == "urls":
                out.append(f"{' ' * indent}urls: []\n")
                if re.match(r"^urls:\s*(#.*)?$", stripped):
                    urls_indent = indent
                continue
            if section == "derp" and key == "auto_update_enabled":
                out.append(f"{' ' * indent}auto_update_enabled: false\n")
                continue
            if section == "oidc" and key == "only_start_if_oidc_is_available":
                out.append(f"{' ' * indent}only_start_if_oidc_is_available: false\n")
                saw_oidc_only_start = True
                continue

    out.append(line)

flush_oidc_if_needed(section, section_child_indent, saw_oidc_only_start)

if out and not out[-1].endswith("\n"):
    out[-1] += "\n"

for key, val in top_replacements.items():
    if key not in saw_top:
        out.append(val)

cfg_path.write_text("".join(out), encoding="utf-8")
PY

# 5) Populate isolated Docker volumes (avoids VM bind-mount path restrictions), validate
# config, and cold-boot Headscale under `--network none`
docker volume create "$VOL_ETC" >/dev/null
docker volume create "$VOL_LIB" >/dev/null
docker volume create "$VOL_RUN" >/dev/null
docker create --name "$CTR_NAME" --network none \
  -v "$VOL_ETC":/etc/headscale \
  -v "$VOL_LIB":/var/lib/headscale \
  -v "$VOL_RUN":/var/run/headscale \
  "$HS_IMAGE" serve >/dev/null
docker cp "$TMPD/drill-etc/." "$CTR_NAME":/etc/headscale/ >/dev/null
docker cp "$TMPD/var_lib/db.sqlite" "$CTR_NAME":/var/lib/headscale/db.sqlite >/dev/null
if [ "$HAVE_NOISE_KEY" = "1" ]; then
  docker cp "$TMPD/var_lib/noise_private.key" "$CTR_NAME":/var/lib/headscale/noise_private.key >/dev/null
fi

if ! docker run --rm --network none \
  -v "$VOL_ETC":/etc/headscale:ro \
  -v "$VOL_LIB":/var/lib/headscale \
  -v "$VOL_RUN":/var/run/headscale \
  "$HS_IMAGE" configtest >/dev/null 2>&1; then
  DRILL_FAILED=1
  echo "ERROR: headscale configtest failed against restored snapshot ($STAMP)" >&2
  docker run --rm --network none \
    -v "$VOL_ETC":/etc/headscale:ro \
    -v "$VOL_LIB":/var/lib/headscale \
    -v "$VOL_RUN":/var/run/headscale \
    "$HS_IMAGE" configtest >&2 || true
  exit 1
fi

docker start "$CTR_NAME" >/dev/null

_ready=0
_i=0
while [ "$_i" -lt 40 ]; do
  if docker exec "$CTR_NAME" headscale health >/dev/null 2>&1; then
    _ready=1
    break
  fi
  python3 -c 'import time; time.sleep(0.25)'
  _i=$((_i + 1))
done
if [ "$_ready" -ne 1 ]; then
  DRILL_FAILED=1
  echo "ERROR: Restored Headscale did not pass health check within 10s (stamp=$STAMP)" >&2
  exit 1
fi

if [ "$HAVE_NOISE_KEY" = "1" ]; then
  docker cp "$CTR_NAME":/var/lib/headscale/noise_private.key "$TMPD/noise.after" >/dev/null
  NOISE_AFTER_SHA=$(python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$TMPD/noise.after")
  if [ "$NOISE_AFTER_SHA" != "$NOISE_BEFORE_SHA" ]; then
    DRILL_FAILED=1
    echo "ERROR: Restored Headscale regenerated/altered noise_private.key ($NOISE_AFTER_SHA != $NOISE_BEFORE_SHA)" >&2
    exit 1
  fi
fi

NODES_JSON=$(docker exec "$CTR_NAME" headscale nodes list -o json)
USERS_JSON=$(docker exec "$CTR_NAME" headscale users list -o json)

COUNTS=$(python3 - "$NODES_JSON" "$USERS_JSON" "$MIN_NODES" <<'PY'
import json, re, sys

nodes = json.loads(sys.argv[1])
users = json.loads(sys.argv[2])
min_nodes = int(sys.argv[3])

if isinstance(nodes, dict):
    nodes = nodes.get("nodes", [])
if isinstance(users, dict):
    users = users.get("users", [])

if not isinstance(nodes, list) or not isinstance(users, list):
    raise SystemExit("ERROR: unexpected JSON shape from restored headscale CLI")
if len(users) < 1:
    raise SystemExit("ERROR: restored database has 0 users")
if len(nodes) < min_nodes:
    raise SystemExit(f"ERROR: restored database has {len(nodes)} nodes (< min {min_nodes})")

approved_routes = 0
for idx, node in enumerate(nodes):
    node_key = (node.get("node_key") or "").strip()
    ips = node.get("ip_addresses") or []
    if not node_key:
        raise SystemExit(f"ERROR: node[{idx}] has empty node_key")
    if node_key.lower().startswith("nodekey:") and not re.fullmatch(r"nodekey:(?!0{64})[0-9a-f]{64}", node_key.lower()):
        raise SystemExit(f"ERROR: node[{idx}] has invalid node_key: {node_key!r}")
    if not ips:
        raise SystemExit(f"ERROR: node[{idx}] has empty ip_addresses")
    routes = node.get("approved_routes") or []
    approved_routes += len(routes)

print(f"{len(users)} {len(nodes)} {approved_routes}")
PY
)
set -f
# shellcheck disable=SC2086
set -- $COUNTS
set +f
USER_CNT="$1"
NODE_CNT="$2"
ROUTE_CNT="$3"

T1_MS=$(python3 -c 'import time; print(int(time.time() * 1000))')
RTO_MS=$((T1_MS - T0_MS))

printf '[verify-hs-backup] PASS stamp=%s source=%s db_bytes=%s integrity=ok configtest=ok health=ok noise_key=%s users=%s nodes=%s approved_routes=%s rto_ms=%s\n' \
  "$STAMP" "$SOURCE_LABEL" "$DB_BYTES" "$([ "$HAVE_NOISE_KEY" = "1" ] && echo ok || echo legacy)" "$USER_CNT" "$NODE_CNT" "$ROUTE_CNT" "$RTO_MS"
