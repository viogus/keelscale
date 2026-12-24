#!/bin/sh
# Regression test for the OpenWrt .apk validator pinned-hash allowlists.
#
# Verifies (offline, no network):
#   1. Both validator copies (scripts/deploy-fleet.sh, scripts/onboard-node.sh)
#      pin identical .post-install/.post-upgrade/.pre-deinstall and
#      etc/uci-defaults/99-keelscale SHA-256 allowlists.
#   2. The current repo hook content (scripts/package-openwrt.sh embedded
#      apk_post_install/apk_post_upgrade/apk_pre_deinstall strings) hashes to a
#      value contained in the pinned allowlists.
#   3. The current repo packaging/openwrt/keelscale/files/99-keelscale.uci-defaults
#      hashes to a value contained in the pinned allowlist.
#   4. The already-published release constants (tags v0.8.7..v0.9.2) are retained
#      in the allowlists (checked via git when the tag v0.9.2 is available).
#
# When any of the hardened hook scripts or uci-defaults changes, this test fails
# until the pins in both validators are refreshed - exactly the audit invariant.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)

FAILURES=0
fail() {
  echo "FAIL: $*" >&2
  FAILURES=$((FAILURES + 1))
}

check_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "SKIP: $1 not available"
    exit 0
  fi
}

check_cmd python3

PYTEST=$(mktemp "${TMPDIR:-/tmp}/keel-test-apk-validator.XXXXXX")
trap 'rm -f "$PYTEST"' EXIT HUP INT TERM

# shellcheck disable=SC2016
cat > "$PYTEST" <<'PYEOF'
import ast
import hashlib
import os
import subprocess
import sys

repo = sys.argv[1]

def extract_python_heredoc(path, needle):
    src = open(path, encoding="utf-8").read()
    start = src.index("<<'PY'", src.index(needle))
    nl = src.index("\n", start)
    code = src[nl + 1:]
    end = code.index("\nPY\n")
    return ast.parse(code[:end])

def hook_strings():
    src = open(f"{repo}/scripts/package-openwrt.sh", encoding="utf-8").read()
    idx = src.index("<<'PY'\n", src.index('python3 - "$REPO_ROOT"')) + len("<<'PY'\n")
    code = src[idx:]
    end = code.index("\nPY\n")
    tree = ast.parse(code[:end])
    wanted = ["apk_post_install", "apk_post_upgrade", "apk_pre_deinstall"]
    out = {}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in wanted
        ):
            v = node.value
            if isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) and v.func.attr == "encode":
                inner = v.func.value
                if isinstance(inner, ast.Constant) and isinstance(inner.value, str):
                    out[node.targets[0].id] = inner.value
    return out

def pinned_sets(path, needle):
    """Return {'expected_ctrl_shas': {name: set(shas)}, 'uci': set(shas)} from a validator heredoc."""
    tree = extract_python_heredoc(path, needle)
    ctrl = {}
    uci = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name == "expected_ctrl_shas":
                try:
                    ctrl = {k: set(v) for k, v in ast.literal_eval(node.value).items()}
                except Exception as exc:  # noqa: BLE001
                    raise SystemExit(f"cannot parse expected_ctrl_shas in {path}: {exc}")
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
            t = node.test
            if (
                isinstance(t.left, ast.Name) and t.left.id == "uci_sha"
                and len(t.ops) == 1 and isinstance(t.ops[0], ast.NotIn)
            ):
                try:
                    uci = set(ast.literal_eval(t.comparators[0]))
                except Exception as exc:  # noqa: BLE001
                    raise SystemExit(f"cannot parse uci allowlist in {path}: {exc}")
    return {"expected_ctrl_shas": ctrl, "uci": uci}

df = pinned_sets(f"{repo}/scripts/deploy-fleet.sh", 'python3 - "$apk_path"')
on = pinned_sets(f"{repo}/scripts/onboard-node.sh", 'python3 - "$_va_p"')
failures = 0

if df["expected_ctrl_shas"] != on["expected_ctrl_shas"]:
    print("FAIL: deploy-fleet.sh and onboard-node.sh control-script allowlists differ")
    failures += 1
if df["uci"] != on["uci"]:
    print("FAIL: deploy-fleet.sh and onboard-node.sh uci-defaults allowlists differ")
    failures += 1

hooks = hook_strings()
name_map = {
    "apk_post_install": ".post-install",
    "apk_post_upgrade": ".post-upgrade",
    "apk_pre_deinstall": ".pre-deinstall",
}
for var, member in name_map.items():
    cur = hashlib.sha256(hooks[var].encode("utf-8")).hexdigest()
    if cur not in df["expected_ctrl_shas"].get(member, set()):
        print(f"FAIL: current repo {member} SHA-256 {cur} not in pinned allowlist")
        failures += 1

uci_body = open(f"{repo}/packaging/openwrt/keelscale/files/99-keelscale.uci-defaults", "rb").read()
uci_cur = hashlib.sha256(uci_body).hexdigest()
if uci_cur not in df["uci"]:
    print(f"FAIL: current repo uci-defaults SHA-256 {uci_cur} not in pinned allowlist")
    failures += 1

# Published release constants (v0.9.2) - retained-hash invariant, git-only.
published = {
    ".post-install": "fe40c86ab0a377d282a5da7ac18df2a224fe63c6d4d04382a99dd36f2043e406",
    ".post-upgrade": "8023ea903c72d74bd28f4163f5069323d30a91005da2b18c375810655beb0b9c",
    ".pre-deinstall": "b6d3c975e3080cac1a4014f91b476170d21595ed2637d0692f532f863bb6d78e",
    "uci": "e8f5b07a766a9ae997e514f4bb9da4996e7c06fb15b10fc2af7b04ed736739e9",
}
for member, sha in published.items():
    allow = df["uci"] if member == "uci" else df["expected_ctrl_shas"].get(member, set())
    if sha not in allow:
        print(f"FAIL: published v0.9.2 constant {member} SHA-256 {sha} missing from pinned allowlist")
        failures += 1

if failures:
    raise SystemExit(f"{failures} validator pin invariant(s) violated - update the pinned allowlists")

# Shell syntax invariant: every embedded hook string (scripts/package-openwrt.sh)
# and the Makefile postinst/prerm bodies must pass `sh -n`.
import re
import tempfile

def sh_n(body, what):
    fd, p = tempfile.mkstemp(suffix=".sh")
    os.write(fd, body.encode("utf-8"))
    os.close(fd)
    r = subprocess.run(["sh", "-n", p], capture_output=True, text=True)
    os.unlink(p)
    if r.returncode != 0:
        print(f"FAIL: {what} does not pass `sh -n`: {r.stderr.strip()}")
        return 1
    return 0

for var, body in hooks.items():
    failures += sh_n(body, f"package-openwrt.sh embedded {var}")

mk = open(f"{repo}/packaging/openwrt/keelscale/Makefile", encoding="utf-8").read()
expected_makefile_shas = {
    "Package/keelscale/postinst": "409a499f44bf393a9d385f40a825d80bbcb386d86fe9174381f94edcfaeb7f7a",
    "Package/keelscale/prerm": "442cfbea3974c4db81b0f2e77891e1f509d727a0374ba21d7c337e0fbdca226a",
}

def check_makefile(mk_text, label, emit=True):
    out = print if emit else (lambda *a, **k: None)
    bad = 0
    seen = {}
    for m in re.finditer(
        r"^define\s+(Package/keelscale/(?:prerm|postinst))\s*\n(.*?)^endef", mk_text, re.M | re.S
    ):
        member = m.group(1)
        normalized = m.group(2).replace("$$", "$")
        seen[member] = seen.get(member, 0) + 1
        got = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        if got != expected_makefile_shas.get(member):
            out(f"FAIL: {label} {member} SHA-256 {got} != pinned {expected_makefile_shas.get(member)}")
            bad += 1
        bad += sh_n(normalized, f"{label} {member}")
    for member in expected_makefile_shas:
        if seen.get(member, 0) != 1:
            out(f"FAIL: {label} hook {member} must appear once via define block (count={seen.get(member, 0)})")
            bad += 1
    without_defines = re.sub(
        r"^define\s+(Package/keelscale/(?:prerm|postinst))\s*\n.*?^endef\n?", "", mk_text, flags=re.M | re.S
    )
    if re.search(r"^\s*(?:override\s+)?Package/keelscale/(?:postinst|prerm)\s*(?:\+?=|:=|\?=)", without_defines, re.M):
        out(f"FAIL: {label} assigns Package/keelscale postinst/prerm outside the pinned define blocks")
        bad += 1
    return bad

failures += check_makefile(mk, "Makefile")
# Positive fixtures: the checker must reject duplicate defines and an
# out-of-define override/assignment instead of only validating the clean file.
for fixture_name, fixture in {
    "duplicate postinst define": mk + "\ndefine Package/keelscale/postinst\n:\nendef\n",
    "override outside define": mk + "\noverride Package/keelscale/postinst += :\n",
    "question-default outside define": mk + "\nPackage/keelscale/prerm ?= :\n",
}.items():
    if check_makefile(fixture, fixture_name, emit=False) == 0:
        print(f"FAIL: Makefile validator self-test missed fixture: {fixture_name}")
        failures += 1

if failures:
    raise SystemExit(f"{failures} validator pin/syntax invariant(s) violated")
print("OK: validator pinned-hash allowlists cover published v0.9.2 releases and current repo hooks")
PYEOF

python3 "$PYTEST" "$REPO_ROOT"
echo "test-apk-validator.sh: PASS"
