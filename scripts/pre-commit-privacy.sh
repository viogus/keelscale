#!/bin/sh
# Guard against accidentally committing private configs, keys, or fleet-specific
# identifiers into the public repository.
#
# Usage:
#   scripts/pre-commit-privacy.sh [--require-patterns]                    # Scan staged files (default)
#   scripts/pre-commit-privacy.sh --all [--require-patterns]              # Scan index files & reachable history
#   scripts/pre-commit-privacy.sh --commit-msg FILE [--require-patterns]  # Scan a commit message file
#   scripts/pre-commit-privacy.sh --install-hook                          # Install pre-commit, pre-merge-commit, commit-msg hooks
#
# Environment / git config:
#   KEEL_PRIVACY_PATTERNS            Path to external regex deny-list (overrides git config `keel.privacyPatterns` & `private/leak-patterns.txt`)
#   KEEL_REQUIRE_PRIVACY_PATTERNS=1  Fail closed (exit 2) if no local leak-patterns rules were loaded (same as `--require-patterns` or `git config --bool keel.requirePrivacyPatterns true`)
set -eu
CDPATH=''
unset CDPATH

MODE="staged"
MSG_FILE=""
REQUIRE_PATTERNS="0"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --all)
      [ "$MODE" = "staged" ] || { echo "Conflicting modes: $MODE and --all" >&2; exit 2; }
      MODE="all"
      shift
      ;;
    --commit-msg)
      [ "$MODE" = "staged" ] || { echo "Conflicting modes: $MODE and --commit-msg" >&2; exit 2; }
      [ "$#" -ge 2 ] && [ -n "${2:-}" ] || { echo "Usage: $0 --commit-msg FILE [--require-patterns]" >&2; exit 2; }
      MODE="commit-msg"
      MSG_FILE="$2"
      shift 2
      ;;
    --install-hook)
      [ "$MODE" = "staged" ] || { echo "Conflicting modes: $MODE and --install-hook" >&2; exit 2; }
      MODE="install"
      shift
      ;;
    --require-patterns)
      REQUIRE_PATTERNS="1"
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--all|--commit-msg FILE|--install-hook] [--require-patterns]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ "$MODE" = "install" ] && [ "$REQUIRE_PATTERNS" = "1" ]; then
  echo "Usage: $0 --install-hook does not accept --require-patterns" >&2
  exit 2
fi

REPO_ROOT=$(git rev-parse --show-toplevel 2>/dev/null) || {
  echo "ERROR: must run inside a git repository" >&2
  exit 2
}

resolve_git_path() {
  _gp=$(git -C "$REPO_ROOT" rev-parse --git-path "$1")
  case "$_gp" in
    /*) printf '%s\n' "$_gp" ;;
    *)  printf '%s\n' "$REPO_ROOT/$_gp" ;;
  esac
}

if [ "$MODE" = "install" ]; then
  PRE_HOOK=$(resolve_git_path hooks/pre-commit)
  MERGE_HOOK=$(resolve_git_path hooks/pre-merge-commit)
  MSG_HOOK=$(resolve_git_path hooks/commit-msg)
  mkdir -p "$(dirname "$PRE_HOOK")" "$(dirname "$MERGE_HOOK")" "$(dirname "$MSG_HOOK")"

  cat >"$PRE_HOOK" <<'EOF'
#!/bin/sh
set -eu
REPO_ROOT=$(git rev-parse --show-toplevel)
if [ -x "$REPO_ROOT/scripts/pre-commit-privacy.sh" ]; then
  exec "$REPO_ROOT/scripts/pre-commit-privacy.sh"
fi
exec sh "$REPO_ROOT/scripts/pre-commit-privacy.sh"
EOF
  chmod 0755 "$PRE_HOOK"

  cat >"$MERGE_HOOK" <<'EOF'
#!/bin/sh
set -eu
REPO_ROOT=$(git rev-parse --show-toplevel)
if [ -x "$REPO_ROOT/scripts/pre-commit-privacy.sh" ]; then
  exec "$REPO_ROOT/scripts/pre-commit-privacy.sh"
fi
exec sh "$REPO_ROOT/scripts/pre-commit-privacy.sh"
EOF
  chmod 0755 "$MERGE_HOOK"

  cat >"$MSG_HOOK" <<'EOF'
#!/bin/sh
set -eu
REPO_ROOT=$(git rev-parse --show-toplevel)
if [ -x "$REPO_ROOT/scripts/pre-commit-privacy.sh" ]; then
  exec "$REPO_ROOT/scripts/pre-commit-privacy.sh" --commit-msg "$1"
fi
exec sh "$REPO_ROOT/scripts/pre-commit-privacy.sh" --commit-msg "$1"
EOF
  chmod 0755 "$MSG_HOOK"

  echo "[pre-commit-privacy] installed hooks at $PRE_HOOK, $MERGE_HOOK, and $MSG_HOOK"
  exit 0
fi

command -v python3 >/dev/null 2>&1 || {
  echo "ERROR: python3 is required for privacy scanning" >&2
  exit 2
}

exec python3 - "$REPO_ROOT" "$MODE" "$MSG_FILE" "$REQUIRE_PATTERNS" <<'PY'
import bz2
import hashlib
import io
import lzma
import os
import pathlib
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
import zlib

repo_root = pathlib.Path(sys.argv[1]).resolve()
mode = sys.argv[2]
msg_file_arg = sys.argv[3]
require_patterns = sys.argv[4] == "1"

req_env = os.environ.get("KEEL_REQUIRE_PRIVACY_PATTERNS", "").strip().lower()
if req_env in ("1", "true", "yes", "on"):
    require_patterns = True
else:
    req_cfg = subprocess.run(
        ["git", "-C", str(repo_root), "config", "--bool", "--get", "keel.requirePrivacyPatterns"],
        capture_output=True,
        text=True,
    )
    if req_cfg.returncode == 0 and req_cfg.stdout.strip().lower() == "true":
        require_patterns = True

patterns_env = os.environ.get("KEEL_PRIVACY_PATTERNS", "").strip()
patterns_cfg = ""
if not patterns_env:
    cfg_res = subprocess.run(
        ["git", "-C", str(repo_root), "config", "--path", "--get", "keel.privacyPatterns"],
        capture_output=True,
        text=True,
    )
    if cfg_res.returncode == 0:
        patterns_cfg = cfg_res.stdout.strip()
    elif cfg_res.returncode not in (0, 1):
        print(f"ERROR: invalid git config keel.privacyPatterns: {cfg_res.stderr.strip()}", file=sys.stderr)
        sys.exit(2)

private_entry = repo_root / "private"
has_private_entry = private_entry.exists() or private_entry.is_symlink()

if patterns_env:
    patterns_file = pathlib.Path(patterns_env)
    if not patterns_file.is_file():
        print(
            f"ERROR: KEEL_PRIVACY_PATTERNS is set but does not name a readable regular file: {patterns_file}",
            file=sys.stderr,
        )
        sys.exit(2)
elif patterns_cfg:
    patterns_file = pathlib.Path(patterns_cfg)
    if not patterns_file.is_file():
        print(
            f"ERROR: git config keel.privacyPatterns is set but does not name a readable regular file: {patterns_file}",
            file=sys.stderr,
        )
        sys.exit(2)
else:
    if has_private_entry:
        if not private_entry.is_dir():
            print(
                f"ERROR: private entry in {repo_root} is not a readable directory (broken symlink or file): {private_entry}",
                file=sys.stderr,
            )
            sys.exit(2)
        patterns_file = private_entry / "leak-patterns.txt"
        if not patterns_file.is_file():
            print(
                f"ERROR: private/ exists in {repo_root} but leak patterns file is missing: {patterns_file}",
                file=sys.stderr,
            )
            sys.exit(2)
    else:
        patterns_file = None

# Built-in secret patterns (strictly generic; zero personal identifiers live here).
builtin_checks = [
    (
        "pem-private-key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |AGE )?PRIVATE" r" KEY-----"
            r"|-----BEGIN (?:PGP|SSH2 ENCRYPTED) PRIVATE" r" KEY BLOCK-----"
        ),
    ),
    ("age-secret-key", re.compile(r"\bAGE-SECRET-KEY-1[A-Z0-9]{20,}\b")),
    (
        "github-aws-token",
        re.compile(
            r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|gho_[A-Za-z0-9]{30,}|ghs_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16})\b"
        ),
    ),
    (
        "tailscale-live-key",
        re.compile(r"\btskey-[A-Za-z0-9]+-[A-Za-z0-9_-]{8,}\b"),
    ),
    (
        "headscale-preauth-key",
        re.compile(
            r"\bhskey-(?:auth|api)-(?!(?:EXAMPLE|test|dummy|fake|secret|redacted)(?![A-Za-z0-9_-]))[A-Za-z0-9_-]{12,}\b"
        ),
    ),
    ("wireguard-hex-privkey", re.compile(r"\bprivkey:(?!0{64}|[fF]{64}|1{64})[0-9a-fA-F]{64}\b")),
    (
        "cloudflare-dns-token",
        re.compile(
            r"(?i)(?:dns_cloudflare_api_token|cf_api_token)\s*[:=]\s*(?!YOUR_|<|example|REDACTED|changeme)\S+"
        ),
    ),
]

local_checks = []
if patterns_file is not None:
    try:
        pattern_lines = patterns_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        print(f"ERROR: cannot read leak patterns file {patterns_file}: {exc}", file=sys.stderr)
        sys.exit(2)

    for lineno, raw_line in enumerate(pattern_lines, 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "\t" in line:
            label, rx = line.split("\t", 1)
            label = label.strip() or rx.strip()
            rx = rx.strip()
        else:
            label = line
            rx = line
        if rx:
            try:
                local_checks.append((label, re.compile(rx, re.IGNORECASE)))
            except re.error as exc:
                print(f"ERROR: invalid regex in {patterns_file}:{lineno}: {exc}", file=sys.stderr)
                sys.exit(2)

    if not local_checks:
        print(f"ERROR: leak patterns file loaded 0 rules (refusing fail-open): {patterns_file}", file=sys.stderr)
        sys.exit(2)

if require_patterns and not local_checks:
    print(
        "ERROR: --require-patterns / KEEL_REQUIRE_PRIVACY_PATTERNS set, but 0 local leak patterns were loaded",
        file=sys.stderr,
    )
    sys.exit(2)

all_checks = builtin_checks + local_checks

ALLOWED_CIDR_GZIP_PATHS = {"crates/ts_bart/benches/common/prefixes.txt.gz"}
CIDR_LINE_RE = re.compile(rb"^(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}/[0-9]{1,2}|[0-9A-Fa-f:]+/[0-9]{1,3})$")
PINNED_ZSTD_SHA256 = {
    "crates/ts_control_serde/fuzz/corpus/parse_map_response/map_zstd":
        "dfe11ef5d53fd593d3e4a6a408716d54789563042b4b26660d6cb7d9eeb64fce",
}
# Exact historical git blob OIDs from v0.8.7..v0.9.1 unit tests that used synthetic `tskey-*`
# placeholder fixtures before they were replaced with `keel-*fixture*` strings. Only the
# `tailscale-live-key` rule is exempted on these exact historical OIDs (every live/staged file
# and every other rule on these blobs remains strictly enforced).
RETIRED_TSKEY_FIXTURE_HISTORY_BLOBS = {
    "fc7799e6eb598d51ca0feefbe2505c6a91e9e508",
    "e589790bf1d738e1ab1d3dc974201d994f617ab6",
    "7e214a638569b581ddab0a034e8db404575452d5",
    "032e7b7a9f30c9c3a6c63c755a23c070847d9bac",
    "cb52c3b3f6b9313057981ef09db1eda6551d7684",
    "d2e4bfb0e0477980a8289a031d1d5fbcd741432b",
    "241c26c1429c48950a944611f11d50007f20bf77",
    "b7a5928c60990dbb61bffaad759186a6e84e6690",
    "f9e8210655fffe8a085c6cdf9c0507466e85b874",
    "75ef52af4ad11066d35e59d029f7813bd1b34127",
}
MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024
WIDE_CHUNK_STEP_BYTES = 1024 * 1024
WIDE_CHUNK_OVERLAP_BYTES = 4096
MAX_ARCHIVE_DEPTH = 4
BZIP2_MAGIC_RE = re.compile(rb"^BZh[1-9]\x31\x41\x59\x26\x53\x59")
XZ_MAGIC = b"\xfd7zXZ\x00"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
ZIP_MAGIC = b"PK\x03\x04"
SEVENZ_MAGIC = b"7z\xbc\xaf\x27\x1c"
RAR_MAGIC = b"Rar!\x1a\x07"
LZ4_MAGIC = b"\x04\x22\x4d\x18"

# Exact Git status comment boilerplate stripped by interactive `git commit`.
GIT_BOILERPLATE_RE = re.compile(
    r"^#(?:"
    r"$|"
    r" Please enter the commit message|"
    r" Lines starting with '#' will be|"
    r" with '#' will be ignored|"
    r" On branch |"
    r" Your branch |"
    r" HEAD detached|"
    r" Changes to be committed:|"
    r" Changes not staged for commit:|"
    r" Untracked files:|"
    r" Initial commit|"
    r" \(use \"git |"
    r"\t(?:new file|modified|deleted|renamed|copied|typechange|both ):   "
    r")"
)


def normalize_rel(rel: str) -> str:
    norm = rel.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _strip_backup_suffixes(name: str) -> str:
    cur = name
    while True:
        stripped = False
        for suf in ("~", ".bak", ".old", ".orig", ".prev", ".tmp", ".swp", ".swo"):
            if cur.endswith(suf) and len(cur) > len(suf):
                cur = cur[:-len(suf)]
                stripped = True
                break
        if not stripped:
            return cur


def forbidden_reason(norm: str):
    parts = [p for p in norm.split("/") if p]
    if any(p.lower() in ("private", ".scratch") for p in parts):
        return "private workspace or scratch directory"
    if norm.lower() == "scripts/fleet.env":
        return "private fleet inventory"
    base = parts[-1] if parts else norm
    low_base = base.lower()
    stem_base = _strip_backup_suffixes(low_base)
    for candidate in (low_base, stem_base):
        if (candidate == ".env" or candidate.startswith(".env.") or candidate.endswith(".env")) and not candidate.endswith(
            ".env.example"
        ):
            return "dotenv configuration file"
        if (
            candidate in ("state.json", "cf.ini", "authorized_keys", "known_hosts")
            or candidate.startswith(("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"))
            or candidate.endswith((
                ".key",
                ".pem",
                ".p12",
                ".pfx",
                ".sock",
                ".state",
                ".sqlite",
                ".sqlite3",
                ".sqlite-wal",
                ".sqlite-shm",
                ".db",
                ".pcap",
                ".pcapng",
                ".ovpn",
                ".kdbx",
            ))
        ):
            return "private key, socket, database, capture, or runtime state file"
    return None


def scan_text_lines(display_name: str, text: str, violations: list) -> None:
    for lineno, line in enumerate(text.splitlines(), 1):
        for label, cre in all_checks:
            if cre.search(line):
                violations.append((display_name, lineno, label, line.strip()[:120]))


def scan_string(display_name: str, lineno: int, s: str, violations: list) -> None:
    for label, cre in all_checks:
        if cre.search(s):
            violations.append((display_name, lineno, label, s.strip()[:120]))


def decompress_gzip_bounded(blob: bytes, limit: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    total_out = 0
    out = bytearray()
    rem = bytes(blob)
    while rem:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        pos = 0
        while pos < len(rem) and not dec.eof:
            end = min(pos + 65536, len(rem))
            piece = dec.decompress(rem[pos:end], limit - total_out + 1)
            pos = end
            out.extend(piece)
            total_out += len(piece)
            if total_out > limit or dec.unconsumed_tail:
                raise ValueError(f"gzip payload exceeds {limit} byte limit")
        tail = dec.flush(limit - total_out + 1)
        out.extend(tail)
        total_out += len(tail)
        if total_out > limit or dec.unconsumed_tail:
            raise ValueError(f"gzip payload exceeds {limit} byte limit")
        if not dec.eof:
            raise ValueError("truncated gzip stream")
        rem = dec.unused_data + rem[pos:]
        if rem and not rem.startswith(b"\x1f\x8b"):
            raise ValueError("trailing non-gzip data after gzip member")
    return bytes(out)


def decompress_bz2_bounded(blob: bytes, limit: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    dec = bz2.BZ2Decompressor()
    out = bytearray()
    pos = 0
    while pos < len(blob):
        end = min(pos + 65536, len(blob))
        piece = dec.decompress(blob[pos:end], max_length=limit - len(out) + 1)
        out.extend(piece)
        pos = end
        if len(out) > limit:
            raise ValueError(f"bz2 payload exceeds {limit} byte limit")
    return bytes(out)


def decompress_xz_bounded(blob: bytes, limit: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    dec = lzma.LZMADecompressor()
    out = bytearray()
    pos = 0
    while pos < len(blob):
        end = min(pos + 65536, len(blob))
        piece = dec.decompress(blob[pos:end], max_length=limit - len(out) + 1)
        out.extend(piece)
        pos = end
        if len(out) > limit:
            raise ValueError(f"xz payload exceeds {limit} byte limit")
    return bytes(out)


def is_tar_payload(norm: str, blob: bytes) -> bool:
    if norm.lower().endswith(".tar"):
        return True
    if len(blob) >= 512 and blob[257:263] in (b"ustar\x00", b"ustar "):
        return True
    return False


def scan_tar_payload(norm: str, blob: bytes, violations: list, depth: int) -> None:
    total = 0
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:") as tf:
        for m in tf.getmembers():
            m_norm = normalize_rel(m.name)
            scan_string(f"{norm}!{m_norm}", 0, m_norm, violations)
            if m_norm.startswith("/") or ".." in m_norm.split("/"):
                violations.append((norm, 0, "unsafe-tar-member", f"tar member path escapes root: {m.name}"))
                continue
            reason = forbidden_reason(m_norm)
            if reason is not None:
                violations.append((f"{norm}!{m_norm}", 0, "forbidden-tar-member", reason))
            if m.issym():
                check_symlink(f"{norm}!{m_norm}", m.linkname.encode("utf-8", errors="replace"), violations)
                continue
            if m.islnk():
                check_symlink(f"{norm}!{m_norm}", m.linkname.encode("utf-8", errors="replace"), violations)
                continue
            if m.isdir():
                continue
            if not m.isfile():
                violations.append((f"{norm}!{m_norm}", 0, "disallowed-tar-entry", f"unsupported tar member type {m.type!r}"))
                continue
            if m.size < 0 or total + m.size > MAX_DECOMPRESSED_BYTES:
                raise ValueError(f"tar extracted members exceed {MAX_DECOMPRESSED_BYTES} byte limit")
            total += m.size
            f = tf.extractfile(m)
            if f is None:
                violations.append((f"{norm}!{m_norm}", 0, "unreadable-tar-member", "extractfile returned None"))
                continue
            scan_blob(f"{norm}!{m_norm}", f.read(), violations, depth + 1)


def scan_zip_payload(norm: str, blob: bytes, violations: list, depth: int) -> None:
    total = 0
    with zipfile.ZipFile(io.BytesIO(blob), "r") as zf:
        for info in zf.infolist():
            z_norm = normalize_rel(info.filename)
            scan_string(f"{norm}!{z_norm}", 0, z_norm, violations)
            if z_norm.startswith("/") or ".." in z_norm.split("/"):
                violations.append((norm, 0, "unsafe-zip-member", f"zip member path escapes root: {info.filename}"))
                continue
            reason = forbidden_reason(z_norm)
            if reason is not None:
                violations.append((f"{norm}!{z_norm}", 0, "forbidden-zip-member", reason))
            if info.flag_bits & 0x1:
                violations.append((f"{norm}!{z_norm}", 0, "encrypted-zip-member", "encrypted zip archive member cannot be inspected"))
                continue
            if info.is_dir():
                continue
            if info.file_size < 0 or total + info.file_size > MAX_DECOMPRESSED_BYTES:
                raise ValueError(f"zip extracted members exceed {MAX_DECOMPRESSED_BYTES} byte limit")
            with zf.open(info, "r") as zmember:
                data = zmember.read(MAX_DECOMPRESSED_BYTES - total + 1)
            total += len(data)
            if total > MAX_DECOMPRESSED_BYTES:
                raise ValueError(f"zip extracted members exceed {MAX_DECOMPRESSED_BYTES} byte limit")
            scan_blob(f"{norm}!{z_norm}", data, violations, depth + 1)


def scan_wide_nul_blob(norm: str, blob: bytes, violations: list) -> None:
    if len(blob) > MAX_DECOMPRESSED_BYTES:
        violations.append(
            (
                norm,
                0,
                "oversized-nul-blob",
                f"binary/wide-char blob ({len(blob)} bytes) exceeds {MAX_DECOMPRESSED_BYTES} byte inspection limit",
            )
        )
        return

    for chunk in blob.split(b"\x00"):
        if len(chunk) >= 2:
            scan_text_lines(norm, chunk.decode("utf-8", errors="ignore"), violations)

    # Scan UTF-16LE/BE and UTF-32LE/BE across overlapping 1 MiB windows so files > 2 MiB cannot
    # smuggle wide-character secrets past the hook (`[L-12]`).
    pos = 0
    total_len = len(blob)
    while pos < total_len:
        window = blob[pos : min(total_len, pos + WIDE_CHUNK_STEP_BYTES + WIDE_CHUNK_OVERLAP_BYTES)]
        for enc in ("utf-16-le", "utf-16-be"):
            for off in (0, 1):
                seg = window[off:]
                seg = seg[: len(seg) - (len(seg) % 2)]
                if seg:
                    scan_text_lines(norm, seg.decode(enc, errors="ignore"), violations)
        for enc in ("utf-32-le", "utf-32-be"):
            for off in (0, 1, 2, 3):
                seg = window[off:]
                seg = seg[: len(seg) - (len(seg) % 4)]
                if seg:
                    scan_text_lines(norm, seg.decode(enc, errors="ignore"), violations)
        if pos + WIDE_CHUNK_STEP_BYTES >= total_len:
            break
        pos += WIDE_CHUNK_STEP_BYTES


def scan_blob(norm: str, blob: bytes, violations: list, depth: int = 0) -> None:
    low_norm = norm.lower()

    if norm in ALLOWED_CIDR_GZIP_PATHS and depth == 0:
        try:
            raw_cidr = decompress_gzip_bounded(blob)
            non_empty = 0
            for idx, ln in enumerate(raw_cidr.splitlines(), 1):
                if not ln:
                    continue
                non_empty += 1
                if not CIDR_LINE_RE.match(ln):
                    violations.append((norm, idx, "invalid-cidr-gzip", ln[:120].decode("utf-8", errors="replace")))
                    break
            if non_empty == 0:
                violations.append((norm, 0, "empty-cidr-gzip", "allowlisted CIDR gzip payload is empty"))
        except (zlib.error, ValueError) as exc:
            violations.append((norm, 0, "gzip-inspect-error", str(exc)))
        return

    if depth <= MAX_ARCHIVE_DEPTH:
        if low_norm.endswith((".gz", ".tgz")) or blob.startswith(b"\x1f\x8b"):
            try:
                inner = decompress_gzip_bounded(blob)
                scan_blob(norm, inner, violations, depth + 1)
            except (zlib.error, ValueError) as exc:
                violations.append((norm, 0, "gzip-inspect-error", str(exc)))
            return

        if low_norm.endswith((".bz2", ".tbz2")) or BZIP2_MAGIC_RE.match(blob):
            try:
                inner = decompress_bz2_bounded(blob)
                scan_blob(norm, inner, violations, depth + 1)
            except (OSError, EOFError, ValueError) as exc:
                violations.append((norm, 0, "bz2-inspect-error", str(exc)))
            return

        if low_norm.endswith((".xz", ".txz")) or blob.startswith(XZ_MAGIC):
            try:
                inner = decompress_xz_bounded(blob)
                scan_blob(norm, inner, violations, depth + 1)
            except (lzma.LZMAError, EOFError, ValueError) as exc:
                violations.append((norm, 0, "xz-inspect-error", str(exc)))
            return

        if low_norm.endswith((".zip", ".apk", ".ipk")) or blob.startswith(ZIP_MAGIC):
            try:
                scan_zip_payload(norm, blob, violations, depth)
            except (zipfile.BadZipFile, ValueError) as exc:
                violations.append((norm, 0, "zip-inspect-error", str(exc)))
            return

        if is_tar_payload(norm, blob):
            try:
                scan_tar_payload(norm, blob, violations, depth)
            except (tarfile.TarError, EOFError, ValueError) as exc:
                violations.append((norm, 0, "tar-inspect-error", str(exc)))
            return

        if low_norm.endswith((".7z", ".rar", ".lz4")) or blob.startswith(
            (SEVENZ_MAGIC, RAR_MAGIC, LZ4_MAGIC)
        ):
            violations.append(
                (
                    norm,
                    0,
                    "uninspected-archive",
                    f"opaque archive payload {norm} (.7z/.rar/.lz4) cannot be deep-inspected and is forbidden",
                )
            )
            return

        if low_norm.endswith(".zst") or blob.startswith(ZSTD_MAGIC):
            expected_sha = PINNED_ZSTD_SHA256.get(norm)
            actual_sha = hashlib.sha256(blob).hexdigest()
            if expected_sha is not None and actual_sha == expected_sha:
                scan_wide_nul_blob(norm, blob, violations)
                return
            zstd_bin = shutil.which("zstd")
            if zstd_bin:
                proc = subprocess.run([zstd_bin, "-dc", "--no-progress"], input=blob, capture_output=True)
                if proc.returncode != 0:
                    violations.append((norm, 0, "zstd-inspect-error", proc.stderr.decode("utf-8", errors="replace")[:120]))
                    return
                if len(proc.stdout) > MAX_DECOMPRESSED_BYTES:
                    violations.append((norm, 0, "zstd-inspect-error", "decompressed zstd exceeds limit"))
                    return
                scan_blob(norm, proc.stdout, violations, depth + 1)
                return
            violations.append((norm, 0, "uninspected-zstd", f"zstd payload {norm} (sha256={actual_sha}) is not pinned and cannot be decoded"))
            return
    else:
        violations.append((norm, 0, "archive-depth-exceeded", f"nested archive exceeded depth {MAX_ARCHIVE_DEPTH}"))
        return

    # Check 4-byte UTF-32 BOMs BEFORE 2-byte UTF-16 BOMs (`\xff\xfe\x00\x00` starts with `\xff\xfe`).
    if blob.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        scan_text_lines(norm, blob.decode("utf-32", errors="replace"), violations)
        return
    if blob.startswith((b"\xff\xfe", b"\xfe\xff")):
        scan_text_lines(norm, blob.decode("utf-16", errors="replace"), violations)
        return

    if b"\x00" in blob:
        scan_wide_nul_blob(norm, blob, violations)
        return

    scan_text_lines(norm, blob.decode("utf-8", errors="replace"), violations)


def check_symlink(norm: str, target_bytes: bytes, violations: list) -> None:
    target = target_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
    scan_string(f"{norm} -> {target}", 0, target, violations)
    if target.startswith("/"):
        violations.append((norm, 0, "forbidden-symlink", f"absolute symlink target is forbidden: {target}"))
        return
    base_dir = posixpath.dirname(norm)
    resolved = posixpath.normpath(posixpath.join(base_dir, target) if base_dir else target)
    if resolved == ".." or resolved.startswith("../"):
        violations.append((norm, 0, "forbidden-symlink", f"symlink escapes repository root: {target}"))
        return
    reason = forbidden_reason(resolved)
    if reason is not None:
        violations.append((norm, 0, "forbidden-symlink", f"symlink resolves into {reason}: {resolved}"))


def scan_git_ident(violations: list) -> None:
    for var_name in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
        try:
            raw_ident = subprocess.check_output(
                ["git", "-C", str(repo_root), "var", var_name],
                stderr=subprocess.STDOUT,
            ).decode("utf-8", errors="replace").strip()
        except subprocess.CalledProcessError as exc:
            err_msg = exc.output.decode("utf-8", errors="replace").strip() if exc.output else str(exc.returncode)
            violations.append((var_name, 0, "git-ident-error", f"git var {var_name} failed: {err_msg}"))
            continue
        ident = re.sub(r"\s+\d+\s+[+-]\d{4}$", "", raw_ident)
        scan_string(var_name, 0, ident, violations)


class GitCatFileBatch:
    def __init__(self, root: pathlib.Path):
        self.proc = subprocess.Popen(
            ["git", "-C", str(root), "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )

    def read_object(self, oid: str):
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(f"{oid}\n".encode("ascii"))
        self.proc.stdin.flush()
        hdr = self.proc.stdout.readline().decode("utf-8", errors="replace").rstrip("\r\n")
        parts = hdr.split()
        if len(parts) < 3 or parts[1] == "missing":
            return None, None
        obj_type = parts[1]
        size = int(parts[2])
        body = self.proc.stdout.read(size)
        if len(body) != size:
            raise EOFError(f"short read from git cat-file --batch for {oid}")
        nl = self.proc.stdout.read(1)
        if nl != b"\n":
            raise ValueError(f"malformed cat-file trailer for {oid}")
        return obj_type, body

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.wait()


def scan_commit_history(violations: list, seen_blobs: set, cat_file: GitCatFileBatch) -> None:
    has_head = (
        subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", "HEAD"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
        == 0
    )
    if not has_head:
        return

    try:
        raw_refs = subprocess.check_output(
            [
                "git",
                "-C",
                str(repo_root),
                "for-each-ref",
                "--format=%(refname)%09%(objecttype)%09%(objectname)",
                "refs/heads",
                "refs/tags",
                "refs/notes",
            ],
            stderr=subprocess.STDOUT,
        ).decode("utf-8", errors="replace")
    except subprocess.CalledProcessError as exc:
        err_msg = exc.output.decode("utf-8", errors="replace").strip() if exc.output else str(exc.returncode)
        violations.append(("git-refs", 0, "git-for-each-ref-error", err_msg))
        return

    for line in raw_refs.splitlines():
        if not line:
            continue
        rname, otype, oid = line.split("\t", 2)
        scan_string(f"ref:{rname}", 0, rname, violations)
        if otype == "tag":
            _, tag_body = cat_file.read_object(oid)
            if tag_body is not None:
                scan_text_lines(f"tag:{rname}", tag_body.decode("utf-8", errors="replace"), violations)

    try:
        raw_log = subprocess.check_output(
            [
                "git",
                "-C",
                str(repo_root),
                "log",
                "--branches",
                "--tags",
                "HEAD",
                "--format=%H%x1f%an <%ae>%x1f%cn <%ce>%x1f%B%x1e",
            ],
            stderr=subprocess.STDOUT,
        ).decode("utf-8", errors="replace")
    except subprocess.CalledProcessError as exc:
        err_msg = exc.output.decode("utf-8", errors="replace").strip() if exc.output else str(exc.returncode)
        violations.append(("git-history", 0, "git-log-error", f"git log failed: {err_msg}"))
        return

    for raw_rec in raw_log.split("\x1e"):
        rec = raw_rec.strip("\r\n")
        if not rec:
            continue
        fields = rec.split("\x1f", 3)
        if len(fields) != 4:
            violations.append(("git-history", 0, "git-log-parse-error", "malformed git log record"))
            continue
        sha, author, committer, body = fields
        short_sha = sha[:12]
        scan_string(f"commit:{short_sha}(author)", 0, author, violations)
        scan_string(f"commit:{short_sha}(committer)", 0, committer, violations)
        scan_text_lines(f"commit:{short_sha}(msg)", body, violations)

    try:
        raw_objs = subprocess.check_output(
            ["git", "-C", str(repo_root), "rev-list", "--branches", "--tags", "HEAD", "--objects"],
            stderr=subprocess.STDOUT,
        ).decode("utf-8", errors="replace")
    except subprocess.CalledProcessError as exc:
        err_msg = exc.output.decode("utf-8", errors="replace").strip() if exc.output else str(exc.returncode)
        violations.append(("git-objects", 0, "git-rev-list-error", err_msg))
        return

    for line in raw_objs.splitlines():
        if not line:
            continue
        parts = line.split(" ", 1)
        oid = parts[0]
        obj_path = normalize_rel(parts[1]) if len(parts) > 1 else oid[:12]
        if oid in seen_blobs:
            continue
        seen_blobs.add(oid)
        otype, body = cat_file.read_object(oid)
        if otype != "blob" or body is None:
            continue
        reason = forbidden_reason(obj_path)
        if reason is not None:
            violations.append((f"history:{oid[:12]}({obj_path})", 0, "forbidden-historical-path", reason))
            continue
        scan_string(f"history:{oid[:12]}({obj_path})", 0, obj_path, violations)
        hist_violations = []
        scan_blob(f"history:{oid[:12]}({obj_path})", body, hist_violations)
        if oid in RETIRED_TSKEY_FIXTURE_HISTORY_BLOBS:
            hist_violations = [v for v in hist_violations if v[2] != "tailscale-live-key"]
        violations.extend(hist_violations)


if mode == "commit-msg":
    msg_path = pathlib.Path(msg_file_arg)
    if not msg_path.is_file():
        print(f"ERROR: commit message file not found: {msg_path}", file=sys.stderr)
        sys.exit(2)
    raw_msg = msg_path.read_text(encoding="utf-8", errors="replace")
    violations = []
    scan_git_ident(violations)
    for lineno, line in enumerate(raw_msg.splitlines(), 1):
        if GIT_BOILERPLATE_RE.match(line):
            continue
        for label, cre in all_checks:
            if cre.search(line):
                violations.append(("commit-msg", lineno, label, line.strip()[:120]))
    if violations:
        for loc, lineno, label, detail in violations:
            print(f"PRIVACY/SECRET BLOCK: {loc}:{lineno} matched [{label}] -> {detail}", file=sys.stderr)
        sys.exit(1)
    print(f"[pre-commit-privacy] OK: commit message clean ({len(local_checks)} local patterns loaded)")
    sys.exit(0)

entries = []
if mode == "staged":
    cmd = ["git", "-C", str(repo_root), "diff", "--cached", "--no-renames", "--raw", "-z", "--diff-filter=ACMRT"]
    tokens = [p for p in subprocess.check_output(cmd).split(b"\x00") if p]
    idx = 0
    while idx < len(tokens):
        meta = tokens[idx].decode("ascii", errors="replace")
        idx += 1
        if not meta.startswith(":"):
            continue
        fields = meta[1:].split()
        if len(fields) < 5:
            continue
        new_mode = fields[1]
        new_sha = fields[3]
        status = fields[4]
        if idx >= len(tokens):
            break
        rel_path = tokens[idx].decode("utf-8", errors="surrogateescape")
        idx += 1
        if status.startswith(("R", "C")) and idx < len(tokens):
            rel_path = tokens[idx].decode("utf-8", errors="surrogateescape")
            idx += 1
        entries.append((new_mode, new_sha, rel_path))
else:
    cmd = ["git", "-C", str(repo_root), "ls-files", "--stage", "-z"]
    for rec in subprocess.check_output(cmd).split(b"\x00"):
        if not rec or b"\t" not in rec:
            continue
        hdr, path_b = rec.split(b"\t", 1)
        hdr_parts = hdr.decode("ascii", errors="replace").split()
        file_mode = hdr_parts[0] if hdr_parts else "100644"
        file_sha = hdr_parts[1] if len(hdr_parts) > 1 else ""
        entries.append((file_mode, file_sha, path_b.decode("utf-8", errors="surrogateescape")))

violations = []
scanned = 0
seen_blobs = set()
cat_file = GitCatFileBatch(repo_root)

try:
    if mode == "staged":
        scan_git_ident(violations)

    for file_mode, file_sha, rel in entries:
        scanned += 1
        norm = normalize_rel(rel)

        reason = forbidden_reason(norm)
        if reason is not None:
            violations.append((norm, 0, "forbidden-path", reason))
            continue

        scan_string(norm, 0, norm, violations)

        if file_mode == "160000":
            violations.append((norm, 0, "forbidden-gitlink", "embedded gitlink / submodule entry is forbidden"))
            continue

        if not file_sha or re.fullmatch(r"0+", file_sha):
            violations.append((norm, 0, "missing-blob-sha", f"missing object SHA for {norm}"))
            continue

        seen_blobs.add(file_sha)
        otype, blob = cat_file.read_object(file_sha)
        if otype != "blob" or blob is None:
            violations.append((norm, 0, "unreadable-git-object", f"git cat-file failed for {norm} ({file_sha})"))
            continue

        if file_mode == "120000":
            check_symlink(norm, blob, violations)
            continue

        scan_blob(norm, blob, violations)

    if mode == "all":
        scan_commit_history(violations, seen_blobs, cat_file)
finally:
    cat_file.close()

if violations:
    for rel, lineno, label, detail in violations:
        loc = f"{rel}:{lineno}" if lineno > 0 else rel
        print(f"PRIVACY/SECRET BLOCK: {loc} matched [{label}] -> {detail}", file=sys.stderr)
    sys.exit(1)

print(f"[pre-commit-privacy] OK: scanned {scanned} file(s), 0 issues ({len(local_checks)} local patterns loaded)")
PY
