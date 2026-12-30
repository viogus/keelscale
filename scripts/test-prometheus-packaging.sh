#!/bin/sh
# Offline POSIX + pure-stdlib Python 3 regression tests for `packaging/prometheus/*`.
# Zero external PyPI / PyYAML dependencies required.
set -eu
CDPATH=''
unset CDPATH

REPO_ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
PROM_DIR="$REPO_ROOT/packaging/prometheus"
PROM_CFG="$PROM_DIR/prometheus.example.yml"
PROM_RULES="$PROM_DIR/keelscale-alerts.rules.yml"
EXPORT_SCRIPT="$PROM_DIR/export-node-metrics.sh"
PROM_README="$PROM_DIR/README.md"

fail() {
  echo "[test-prometheus-packaging] FAIL: $*" >&2
  exit 1
}

command -v python3 >/dev/null 2>&1 || fail "python3 is required"

# 1. Verify required packaging/prometheus/* files exist and have expected permissions.
[ -f "$PROM_CFG" ] || fail "missing $PROM_CFG"
[ -f "$PROM_RULES" ] || fail "missing $PROM_RULES"
[ -x "$EXPORT_SCRIPT" ] || fail "missing or non-executable $EXPORT_SCRIPT"
[ -f "$PROM_README" ] || fail "missing $PROM_README"

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning "$EXPORT_SCRIPT" "$0" || fail "shellcheck reported warnings"
fi

TMP_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/keel-test-prom-pkg.XXXXXX")
cleanup() {
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT INT TERM HUP

# 2. Pure-stdlib Python 3 YAML structure, zero-PII endpoint, and 100% source-metric parity check.
python3 - "$REPO_ROOT" "$TMP_ROOT" <<'PY'
import ipaddress
import pathlib
import re
import sys

repo_root = pathlib.Path(sys.argv[1]).resolve()
tmp_root = pathlib.Path(sys.argv[2]).resolve()
prom_dir = repo_root / "packaging" / "prometheus"


class YamlError(ValueError):
    pass


def strip_inline_comment(line: str) -> str:
    in_sq = False
    in_dq = False
    esc = False
    for idx, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if in_dq:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_dq = False
        elif in_sq:
            if ch == "'":
                in_sq = False
        else:
            if ch == '"':
                in_dq = True
            elif ch == "'":
                in_sq = True
            elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
                return line[:idx].rstrip()
    if in_sq or in_dq:
        raise YamlError(f"unclosed quoted string in line: {line!r}")
    return line.rstrip()


def parse_scalar(token: str):
    tok = token.strip()
    if not tok:
        return ""
    if tok.startswith("[") and tok.endswith("]"):
        inner = tok[1:-1].strip()
        if not inner:
            return []
        items = []
        cur = []
        in_sq = False
        in_dq = False
        esc = False
        for ch in inner:
            if esc:
                cur.append(ch)
                esc = False
                continue
            if in_dq:
                cur.append(ch)
                if ch == "\\":
                    esc = True
                elif ch == '"':
                    in_dq = False
            elif in_sq:
                cur.append(ch)
                if ch == "'":
                    in_sq = False
            else:
                if ch == '"':
                    in_dq = True
                    cur.append(ch)
                elif ch == "'":
                    in_sq = True
                    cur.append(ch)
                elif ch == ",":
                    items.append(parse_scalar("".join(cur)))
                    cur = []
                else:
                    cur.append(ch)
        if in_sq or in_dq:
            raise YamlError(f"unclosed quote in flow sequence: {tok!r}")
        tail = "".join(cur).strip()
        if tail:
            items.append(parse_scalar(tail))
        return items
    if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
        out = []
        i = 1
        end = len(tok) - 1
        while i < end:
            ch = tok[i]
            if ch == "\\":
                i += 1
                if i >= end:
                    raise YamlError(f"trailing escape in string: {tok!r}")
                esc_ch = tok[i]
                escapes = {'"': '"', "\\": "\\", "n": "\n", "t": "\t", "r": "\r"}
                out.append(escapes.get(esc_ch, "\\" + esc_ch))
            else:
                out.append(ch)
            i += 1
        return "".join(out)
    if len(tok) >= 2 and tok[0] == "'" and tok[-1] == "'":
        return tok[1:-1].replace("''", "'")
    if tok in ("true", "True"):
        return True
    if tok in ("false", "False"):
        return False
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)", tok):
        return int(tok)
    return tok


def split_key_val(content: str, lineno: int):
    in_sq = False
    in_dq = False
    esc = False
    for idx, ch in enumerate(content):
        if esc:
            esc = False
            continue
        if in_dq:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_dq = False
        elif in_sq:
            if ch == "'":
                in_sq = False
        else:
            if ch == '"':
                in_dq = True
            elif ch == "'":
                in_sq = True
            elif ch == ":" and (idx + 1 == len(content) or content[idx + 1].isspace()):
                key = content[:idx].strip()
                if not key:
                    raise YamlError(f"line {lineno}: empty mapping key")
                val = content[idx + 1 :].strip()
                return key, val
    raise YamlError(f"line {lineno}: expected 'key: value' mapping entry, got {content!r}")


def parse_yaml_subset(text: str):
    raw_lines = text.splitlines()
    entries = []
    idx = 0
    while idx < len(raw_lines):
        raw = raw_lines[idx]
        lineno = idx + 1
        leading = len(raw) - len(raw.lstrip(" \t"))
        if "\t" in raw[:leading]:
            raise YamlError(f"line {lineno}: tab indentation is forbidden in YAML")
        cleaned = strip_inline_comment(raw)
        if not cleaned.strip():
            idx += 1
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        content = cleaned[indent:]
        # Handle block scalar (`|` or `>`) on `key: |` / `key: >`
        if not content.startswith("-") and ":" in content:
            try:
                k, v = split_key_val(content, lineno)
            except YamlError:
                k, v = None, None
            if k is not None and v in ("|", "|-", ">", ">-"):
                fold = v.startswith(">")
                strip_end = v.endswith("-")
                idx += 1
                block_lines = []
                block_indent = None
                while idx < len(raw_lines):
                    braw = raw_lines[idx]
                    if not braw.strip():
                        block_lines.append("")
                        idx += 1
                        continue
                    blead = len(braw) - len(braw.lstrip(" \t"))
                    if "\t" in braw[:blead]:
                        raise YamlError(f"line {idx + 1}: tab indentation in block scalar")
                    bind = len(braw) - len(braw.lstrip(" "))
                    if bind <= indent:
                        break
                    if block_indent is None:
                        block_indent = bind
                    elif bind < block_indent:
                        raise YamlError(f"line {idx + 1}: inconsistent block scalar indentation")
                    block_lines.append(braw[block_indent:])
                    idx += 1
                if not block_lines:
                    raise YamlError(f"line {lineno}: empty block scalar for key {k!r}")
                while block_lines and block_lines[-1] == "":
                    block_lines.pop()
                sep = " " if fold else "\n"
                joined = sep.join(block_lines)
                if not strip_end:
                    joined += "\n"
                entries.append((indent, lineno, ("kv_scalar", k, joined)))
                continue
        entries.append((indent, lineno, content))
        idx += 1

    if not entries:
        raise YamlError("empty YAML document")

    def parse_block(pos: int, min_indent: int):
        indent, lineno, first = entries[pos]
        if indent < min_indent:
            raise YamlError(f"line {lineno}: unexpected dedent ({indent} < {min_indent})")
        is_seq = isinstance(first, str) and (first == "-" or first.startswith("- "))
        if is_seq:
            seq = []
            while pos < len(entries):
                cur_ind, cur_line, cur = entries[pos]
                if cur_ind < indent:
                    break
                if cur_ind > indent:
                    raise YamlError(f"line {cur_line}: unexpected indent {cur_ind} in sequence (expected {indent})")
                if not (isinstance(cur, str) and (cur == "-" or cur.startswith("- "))):
                    break
                rest = cur[1:].strip()
                pos += 1
                if not rest:
                    if pos >= len(entries) or entries[pos][0] <= indent:
                        raise YamlError(f"line {cur_line}: empty sequence item")
                    item, pos = parse_block(pos, indent + 1)
                    seq.append(item)
                elif ":" in rest and not (rest.startswith('"') or rest.startswith("'") or rest.startswith("[")):
                    # Check whether `rest` is `key: val` starting an inline mapping item
                    try:
                        k, v = split_key_val(rest, cur_line)
                        is_kv = True
                    except YamlError:
                        is_kv = False
                    if is_kv:
                        item_map = {}
                        item_indent = indent + 2
                        if v == "":
                            if pos >= len(entries) or entries[pos][0] <= indent:
                                raise YamlError(f"line {cur_line}: key {k!r} has empty value")
                            child, pos = parse_block(pos, indent + 1)
                            item_map[k] = child
                        else:
                            item_map[k] = parse_scalar(v)
                        while pos < len(entries) and entries[pos][0] >= item_indent:
                            sub_ind, sub_line, sub = entries[pos]
                            if sub_ind != item_indent:
                                raise YamlError(
                                    f"line {sub_line}: inconsistent mapping indent {sub_ind} (expected {item_indent})"
                                )
                            if isinstance(sub, tuple) and sub[0] == "kv_scalar":
                                _, sk, sv = sub
                                if sk in item_map:
                                    raise YamlError(f"line {sub_line}: duplicate mapping key {sk!r}")
                                item_map[sk] = sv
                                pos += 1
                                continue
                            if isinstance(sub, str) and (sub == "-" or sub.startswith("- ")):
                                raise YamlError(f"line {sub_line}: unexpected list item inside mapping")
                            sk, sv = split_key_val(sub, sub_line)
                            if sk in item_map:
                                raise YamlError(f"line {sub_line}: duplicate mapping key {sk!r}")
                            pos += 1
                            if sv == "":
                                if pos >= len(entries) or entries[pos][0] <= item_indent:
                                    raise YamlError(f"line {sub_line}: key {sk!r} has empty value")
                                child, pos = parse_block(pos, item_indent + 1)
                                item_map[sk] = child
                            else:
                                item_map[sk] = parse_scalar(sv)
                        seq.append(item_map)
                    else:
                        seq.append(parse_scalar(rest))
                else:
                    seq.append(parse_scalar(rest))
            return seq, pos
        else:
            mapping = {}
            while pos < len(entries):
                cur_ind, cur_line, cur = entries[pos]
                if cur_ind < indent:
                    break
                if cur_ind > indent:
                    raise YamlError(f"line {cur_line}: unexpected indent {cur_ind} in mapping (expected {indent})")
                if isinstance(cur, tuple) and cur[0] == "kv_scalar":
                    _, k, v = cur
                    if k in mapping:
                        raise YamlError(f"line {cur_line}: duplicate mapping key {k!r}")
                    mapping[k] = v
                    pos += 1
                    continue
                if isinstance(cur, str) and (cur == "-" or cur.startswith("- ")):
                    break
                k, v = split_key_val(cur, cur_line)
                if k in mapping:
                    raise YamlError(f"line {cur_line}: duplicate mapping key {k!r}")
                pos += 1
                if v == "":
                    if pos >= len(entries) or entries[pos][0] <= indent:
                        raise YamlError(f"line {cur_line}: key {k!r} has empty value")
                    child, pos = parse_block(pos, indent + 1)
                    mapping[k] = child
                else:
                    mapping[k] = parse_scalar(v)
            return mapping, pos

    doc, end_pos = parse_block(0, 0)
    if end_pos != len(entries):
        _, rem_line, rem = entries[end_pos]
        raise YamlError(f"line {rem_line}: trailing unparsed YAML content: {rem!r}")
    return doc


# Extract ground-truth exported metric names from Rust sources.
METRIC_SOURCES = [
    repo_root / "crates" / "keel-control" / "src" / "metrics.rs",
    repo_root / "src" / "daemon" / "queries.rs",
    repo_root / "crates" / "ts_magicsock" / "src" / "metrics.rs",
    repo_root / "crates" / "ts_runtime" / "src" / "tun_actor.rs",
    repo_root / "crates" / "ts_dataplane" / "src" / "lib.rs",
    repo_root / "src" / "derper" / "metrics.rs",
]

TYPE_RE = re.compile(r"# TYPE ([a-zA-Z_:][a-zA-Z0-9_:]*) (?:gauge|counter)\b")
NEW_METRIC_RE = re.compile(r'Metric::new_(?:counter|gauge)\(\s*"([a-zA-Z_:][a-zA-Z0-9_:]*)"\s*,?\s*\)')

known_metrics = set()
for src_path in METRIC_SOURCES:
    if not src_path.is_file():
        raise SystemExit(f"missing expected Rust metric source file: {src_path}")
    src_txt = src_path.read_text(encoding="utf-8")
    known_metrics.update(TYPE_RE.findall(src_txt))
    known_metrics.update(NEW_METRIC_RE.findall(src_txt))

for expected_prefix in ("keel_control_", "keelscaled_", "keel_derper_", "magicsock_", "tstun_"):
    if not any(m.startswith(expected_prefix) for m in known_metrics):
        raise SystemExit(f"failed to extract any {expected_prefix}* metrics from Rust sources")

PROM_DURATION_RE = re.compile(r"^[0-9]+(?:ms|s|m|h|d|w|y)$")
KEEL_METRIC_ID_RE = re.compile(
    r"\b((?:keel_control_|keelscaled_|keel_derper_|magicsock_|tstun_)[a-z0-9_]+)\b"
)
STRING_LITERAL_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')


def check_balanced_promql(expr: str, alert_name: str) -> None:
    stripped = STRING_LITERAL_RE.sub('""', expr)
    pairs = {")": "(", "]": "[", "}": "{"}
    stack = []
    for ch in stripped:
        if ch in "([{":
            stack.append(ch)
        elif ch in pairs:
            if not stack or stack[-1] != pairs[ch]:
                raise ValueError(f"alert {alert_name}: unbalanced {ch!r} in expr: {expr!r}")
            stack.pop()
    if stack:
        raise ValueError(f"alert {alert_name}: unclosed {stack[-1]!r} in expr: {expr!r}")


def validate_rules_doc(doc, known: set) -> set:
    if not isinstance(doc, dict) or "groups" not in doc:
        raise ValueError("rules YAML must be a mapping containing 'groups'")
    groups = doc["groups"]
    if not isinstance(groups, list) or not groups:
        raise ValueError("'groups' must be a non-empty list")
    seen_groups = set()
    seen_alerts = set()
    referenced_metrics = set()

    for grp in groups:
        if not isinstance(grp, dict):
            raise ValueError("each group in 'groups' must be a mapping")
        gname = grp.get("name")
        if not isinstance(gname, str) or not gname.strip():
            raise ValueError("group missing non-empty 'name'")
        if gname in seen_groups:
            raise ValueError(f"duplicate rule group name: {gname!r}")
        seen_groups.add(gname)

        rules = grp.get("rules")
        if not isinstance(rules, list) or not rules:
            raise ValueError(f"group {gname!r} must contain a non-empty 'rules' list")

        for rule in rules:
            if not isinstance(rule, dict):
                raise ValueError(f"group {gname!r} contains non-mapping rule")
            alert = rule.get("alert")
            if not isinstance(alert, str) or not re.fullmatch(r"[A-Z][A-Za-z0-9]+", alert):
                raise ValueError(f"invalid or missing CamelCase alert name: {alert!r}")
            if alert in seen_alerts:
                raise ValueError(f"duplicate alert name: {alert!r}")
            seen_alerts.add(alert)

            expr = rule.get("expr")
            if not isinstance(expr, str) or not expr.strip():
                raise ValueError(f"alert {alert}: missing non-empty 'expr'")
            check_balanced_promql(expr, alert)

            dur = rule.get("for")
            if not isinstance(dur, str) or not PROM_DURATION_RE.fullmatch(dur.strip()):
                raise ValueError(f"alert {alert}: invalid 'for' duration {dur!r}")

            labels = rule.get("labels")
            if not isinstance(labels, dict):
                raise ValueError(f"alert {alert}: missing 'labels' mapping")
            sev = labels.get("severity")
            if sev not in ("warning", "critical"):
                raise ValueError(f"alert {alert}: labels.severity must be 'warning' or 'critical' (got {sev!r})")

            ann = rule.get("annotations")
            if not isinstance(ann, dict):
                raise ValueError(f"alert {alert}: missing 'annotations' mapping")
            for field in ("summary", "description"):
                val = ann.get(field)
                if not isinstance(val, str) or not val.strip():
                    raise ValueError(f"alert {alert}: missing non-empty annotations.{field}")

            expr_no_strings = STRING_LITERAL_RE.sub('""', expr)
            for m_id in KEEL_METRIC_ID_RE.findall(expr_no_strings):
                if m_id not in known:
                    raise ValueError(
                        f"alert {alert}: PromQL metric {m_id!r} is NOT exported in Rust sources!"
                    )
                referenced_metrics.add(m_id)

    return referenced_metrics


def validate_prom_cfg_doc(doc) -> set:
    if not isinstance(doc, dict):
        raise ValueError("prometheus.example.yml must be a top-level mapping")
    glob = doc.get("global")
    if not isinstance(glob, dict):
        raise ValueError("prometheus.example.yml missing 'global' mapping")
    for k in ("scrape_interval", "evaluation_interval"):
        v = glob.get(k)
        if not isinstance(v, str) or not PROM_DURATION_RE.fullmatch(v):
            raise ValueError(f"prometheus.example.yml global.{k} invalid duration: {v!r}")

    rfiles = doc.get("rule_files")
    if not isinstance(rfiles, list) or not any(
        isinstance(x, str) and x.endswith("keelscale-alerts.rules.yml") for x in rfiles
    ):
        raise ValueError("prometheus.example.yml 'rule_files' must reference keelscale-alerts.rules.yml")

    sconfigs = doc.get("scrape_configs")
    if not isinstance(sconfigs, list) or len(sconfigs) < 3:
        raise ValueError("prometheus.example.yml 'scrape_configs' must list at least 3 tier jobs")

    seen_jobs = set()
    seen_ports = set()
    saw_bearer_file = False
    saw_tls_cfg = False
    for sc in sconfigs:
        if not isinstance(sc, dict):
            raise ValueError("each entry in scrape_configs must be a mapping")
        jname = sc.get("job_name")
        if not isinstance(jname, str) or not jname.strip():
            raise ValueError("scrape_config missing non-empty job_name")
        if jname in seen_jobs:
            raise ValueError(f"duplicate job_name in prometheus.example.yml: {jname!r}")
        seen_jobs.add(jname)

        scheme = sc.get("scheme", "http")
        if scheme not in ("http", "https"):
            raise ValueError(f"job {jname}: invalid scheme {scheme!r}")
        if "authorization" in sc:
            auth = sc["authorization"]
            if not isinstance(auth, dict) or not auth.get("credentials_file"):
                raise ValueError(f"job {jname}: authorization must use credentials_file (zero inline secrets)")
            if "credentials" in auth:
                raise ValueError(f"job {jname}: inline authorization.credentials is forbidden")
            saw_bearer_file = True
        if "bearer_token" in sc:
            raise ValueError(f"job {jname}: inline bearer_token is forbidden")
        if "tls_config" in sc:
            if not isinstance(sc["tls_config"], dict):
                raise ValueError(f"job {jname}: tls_config must be a mapping")
            saw_tls_cfg = True

        st_list = sc.get("static_configs")
        if not isinstance(st_list, list) or not st_list:
            raise ValueError(f"job {jname}: missing non-empty static_configs")
        for st in st_list:
            if not isinstance(st, dict) or not isinstance(st.get("targets"), list) or not st["targets"]:
                raise ValueError(f"job {jname}: each static_config must have non-empty targets list")
            for tgt in st["targets"]:
                if not isinstance(tgt, str) or ":" not in tgt:
                    raise ValueError(f"job {jname}: invalid host:port target {tgt!r}")
                port_str = tgt.rsplit(":", 1)[1]
                if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
                    raise ValueError(f"job {jname}: invalid target port in {tgt!r}")
                seen_ports.add(int(port_str))

    for req_port in (9091, 9093):
        if req_port not in seen_ports:
            raise ValueError(f"prometheus.example.yml missing tier port :{req_port}")
    if 9092 not in seen_ports and 9100 not in seen_ports:
        raise ValueError("prometheus.example.yml must cover keelscaled (:9092 or :9100 node_exporter)")
    if not saw_bearer_file or not saw_tls_cfg:
        raise ValueError(
            "prometheus.example.yml must include non-loopback TLS + authorization.credentials_file example"
        )
    return seen_jobs


ALLOWED_V4_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/32"),
    ipaddress.ip_network("192.0.2.0/24"),     # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # RFC 5737 TEST-NET-3
    ipaddress.ip_network("100.64.0.0/10"),    # RFC 6598 Tailscale overlay doc addresses
]
ALLOWED_V6_NETS = [
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("2001:db8::/32"),         # RFC 3849 documentation IPv6
    ipaddress.ip_network("fd7a:115c:a1e0::/48"),   # Tailscale ULA overlay doc addresses
]
IPV4_RE = re.compile(r"(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9.])")
IPV6_CAND_RE = re.compile(r"(?<![A-Za-z0-9:])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![A-Za-z0-9:])")
DOMAIN_RE = re.compile(
    r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b",
    re.IGNORECASE,
)
NON_DOMAIN_SUFFIXES = (
    ".yml",
    ".yaml",
    ".prom",
    ".sh",
    ".rs",
    ".md",
    ".json",
    ".hujson",
    ".crt",
    ".key",
    ".pem",
    ".token",
    ".sock",
    ".service",
    ".timer",
    ".openrc",
    ".procd",
    ".tmp",
    ".lock",
    ".pid",
)


def audit_zero_pii_text(name: str, text: str) -> None:
    for m in IPV4_RE.finditer(text):
        cand = m.group(1)
        try:
            ip = ipaddress.IPv4Address(cand)
        except ValueError:
            continue
        if not any(ip in net for net in ALLOWED_V4_NETS):
            raise ValueError(f"{name}: non-RFC5737/loopback/overlay IPv4 literal forbidden: {cand}")

    for m in IPV6_CAND_RE.finditer(text):
        cand6 = m.group(1)
        try:
            ip6 = ipaddress.IPv6Address(cand6)
        except ValueError:
            continue
        if not any(ip6 in net for net in ALLOWED_V6_NETS):
            raise ValueError(f"{name}: non-RFC3849/loopback/ULA IPv6 literal forbidden: {cand6}")

    for m in DOMAIN_RE.finditer(text):
        dom = m.group(1).lower()
        parts = dom.split(".")
        if all(part.isdigit() for part in parts):
            continue
        # Per RFC 3696 section 2, DNS TLDs are never purely numeric (filters 'X.509', 'v0.9.11', etc.).
        tld = parts[-1]
        if tld.isdigit() or len(tld) < 2:
            continue
        if dom.endswith(NON_DOMAIN_SUFFIXES) or tld == "xxxxxx":
            continue
        # Ignore Prometheus/code dotted identifiers like `labels.severity`, `annotations.summary`, `collector.textfile.directory`
        if dom.startswith(("labels.", "annotations.", "global.", "authorization.", "tls_config.", "collector.")):
            continue
        if dom in ("github.com", "prometheus.io"):
            continue
        if not (
            dom in ("example.com", "example.net", "example.org", "localhost")
            or dom.endswith((".example.com", ".example.net", ".example.org", ".example", ".localhost"))
        ):
            raise ValueError(f"{name}: non-RFC2606 domain identifier forbidden: {dom!r}")


# Self-test validator fail-closed behavior against negative mutations first!
bad_metric_yaml = """
groups:
  - name: test_group
    rules:
      - alert: TypoMetricAlert
        expr: keel_control_nonexistent_typo_metric == 0
        for: 2m
        labels:
          severity: critical
        annotations:
          summary: "s"
          description: "d"
"""
try:
    validate_rules_doc(parse_yaml_subset(bad_metric_yaml), known_metrics)
except ValueError as exc:
    assert "keel_control_nonexistent_typo_metric" in str(exc), exc
else:
    raise SystemExit("validator failed to reject nonexistent PromQL metric typo!")

dup_alert_yaml = """
groups:
  - name: g1
    rules:
      - alert: DupAlert
        expr: keelscaled_up == 0
        for: 1m
        labels:
          severity: warning
        annotations:
          summary: "s"
          description: "d"
      - alert: DupAlert
        expr: keelscaled_up == 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "s"
          description: "d"
"""
try:
    validate_rules_doc(parse_yaml_subset(dup_alert_yaml), known_metrics)
except ValueError as exc:
    assert "duplicate alert name" in str(exc), exc
else:
    raise SystemExit("validator failed to reject duplicate alert names!")

try:
    audit_zero_pii_text("neg-ip", "targets: ['10.20.30.40:9091']")
except ValueError:
    pass
else:
    raise SystemExit("zero-PII auditor failed to reject RFC1918 IP 10.20.30.40!")

try:
    audit_zero_pii_text("neg-ip6", "targets: ['[2606:4700:4700::1111]:9091']")
except ValueError:
    pass
else:
    raise SystemExit("zero-PII auditor failed to reject public IPv6 2606:4700:4700::1111!")

# Now validate the real packaging/prometheus/* files.
cfg_text = (prom_dir / "prometheus.example.yml").read_text(encoding="utf-8")
rules_text = (prom_dir / "keelscale-alerts.rules.yml").read_text(encoding="utf-8")
export_text = (prom_dir / "export-node-metrics.sh").read_text(encoding="utf-8")
readme_text = (prom_dir / "README.md").read_text(encoding="utf-8")

for fname, ftext in [
    ("prometheus.example.yml", cfg_text),
    ("keelscale-alerts.rules.yml", rules_text),
    ("export-node-metrics.sh", export_text),
    ("README.md", readme_text),
]:
    audit_zero_pii_text(fname, ftext)

cfg_doc = parse_yaml_subset(cfg_text)
jobs = validate_prom_cfg_doc(cfg_doc)

rules_doc = parse_yaml_subset(rules_text)
ref_metrics = validate_rules_doc(rules_doc, known_metrics)

REQUIRED_ALERT_METRICS = {
    "keel_control_state_persistence_healthy",
    "keel_control_authorized_keys_sync_healthy",
    "keel_control_ha_unhealthy_routers",
    "keel_control_tls_cert_remaining_seconds",
    "keel_control_reloads_total",
    "keelscaled_up",
    "magicsock_mtu_blackhole_detected",
    "magicsock_mtu_blackhole_cleared",
    "keel_derper_client_verification_enabled",
    "keel_derper_tls_cert_remaining_seconds",
    "keel_derper_reloads_total",
}
missing_req = sorted(REQUIRED_ALERT_METRICS - ref_metrics)
if missing_req:
    raise SystemExit(f"keelscale-alerts.rules.yml is missing required metrics: {missing_req}")

print(
    f"ok: YAML & PromQL parity verified ({len(jobs)} scrape jobs, "
    f"{len(ref_metrics)}/{len(known_metrics)} source-verified Keelscale metrics referenced, 0 PII)"
)
PY

# 3. Behavioral regression suite for `packaging/prometheus/export-node-metrics.sh` under /bin/sh & dash.
file_mode_octal() {
  python3 -c 'import os, sys; print(oct(os.lstat(sys.argv[1]).st_mode & 0o777)[2:])' "$1"
}

assert_no_tmp_leftovers() {
  _dir="$1"
  _left=$(find "$_dir" -maxdepth 1 -name '.*.tmp.*' -o -name '*.tmp.*' | wc -l)
  [ "$((_left + 0))" -eq 0 ] || fail "leftover staging temp files found in $_dir"
}

run_exporter_suite() {
  _sh_bin="$1"
  _sub="$TMP_ROOT/run_$(basename -- "$_sh_bin")"
  rm -rf "$_sub"
  mkdir -p "$_sub/bin" "$_sub/textfile" "$_sub/other"

  # Mock keel binary controlled via KEEL_MOCK_MODE env var.
  MOCK_KEEL="$_sub/bin/keel"
  cat >"$MOCK_KEEL" <<'EOF'
#!/bin/sh
set -eu
if [ "${1:-}" != "debug" ] || [ "${2:-}" != "metrics" ] || [ "$#" -ne 2 ]; then
  echo "unexpected args: $*" >&2
  exit 64
fi
case "${KEEL_MOCK_MODE:-ok}" in
  ok)
    cat <<'PROM'
# HELP keelscaled_build_info Static build metadata for keelscaled.
# TYPE keelscaled_build_info gauge
keelscaled_build_info{version="0.9.11"} 1
# HELP keelscaled_uptime_seconds Monotonic seconds elapsed since keelscaled started.
# TYPE keelscaled_uptime_seconds gauge
keelscaled_uptime_seconds 42
# HELP keelscaled_up 1 if the tailnet engine is in Running state, 0 otherwise.
# TYPE keelscaled_up gauge
keelscaled_up 1
# TYPE magicsock_mtu_blackhole_detected counter
magicsock_mtu_blackhole_detected 0
# TYPE magicsock_mtu_blackhole_cleared counter
magicsock_mtu_blackhole_cleared 0
PROM
    ;;
  down_valid)
    cat <<'PROM'
# HELP keelscaled_up 1 if the tailnet engine is in Running state, 0 otherwise.
# TYPE keelscaled_up gauge
keelscaled_up 0
PROM
    ;;
  fail_exit)
    echo "daemon socket /var/run/keelscale/keelscaled.sock unavailable" >&2
    exit 1
    ;;
  empty)
    exit 0
    ;;
  missing_up)
    cat <<'PROM'
# HELP keelscaled_build_info Static build metadata for keelscaled.
# TYPE keelscaled_build_info gauge
keelscaled_build_info{version="0.9.11"} 1
PROM
    ;;
  missing_sample)
    cat <<'PROM'
# HELP keelscaled_up 1 if the tailnet engine is in Running state, 0 otherwise.
# TYPE keelscaled_up gauge
PROM
    ;;
  no_trailing_nl)
    printf '# TYPE keelscaled_up gauge\nkeelscaled_up 1'
    ;;
  garbage_line)
    printf '# TYPE keelscaled_up gauge\nkeelscaled_up 1\nNOT VALID PROMETHEUS LINE\n'
    ;;
  *)
    exit 2
    ;;
esac
EOF
  chmod 0755 "$MOCK_KEEL"

  OUT_FILE="$_sub/textfile/keelscale.prom"

  # Case A: --help exits 0
  "$_sh_bin" "$EXPORT_SCRIPT" --help >"$_sub/help.out" 2>&1 || fail "($_sh_bin) --help failed"
  grep -q '^Usage:' "$_sub/help.out" || fail "($_sh_bin) --help missing Usage:"

  # Case B: Valid `keel debug metrics` writes atomic 0644 keelscale.prom with trailing newline
  KEEL_MOCK_MODE=ok "$_sh_bin" "$EXPORT_SCRIPT" --out "$OUT_FILE" --keel-bin "$MOCK_KEEL" \
    || fail "($_sh_bin) valid export failed"
  [ -f "$OUT_FILE" ] && [ ! -L "$OUT_FILE" ] || fail "($_sh_bin) $OUT_FILE not created as regular file"
  _mode=$(file_mode_octal "$OUT_FILE")
  [ "$_mode" = "644" ] || fail "($_sh_bin) expected mode 644 on $OUT_FILE, got $_mode"
  grep -q '^keelscaled_up 1$' "$OUT_FILE" || fail "($_sh_bin) missing keelscaled_up 1 in $OUT_FILE"
  assert_no_tmp_leftovers "$_sub/textfile"
  cp "$OUT_FILE" "$_sub/expected_preserved.prom"

  # Case C: Daemon failure / empty / truncated / missing-newline / garbage preserves old .prom untouched
  for bad_mode in fail_exit empty missing_up missing_sample no_trailing_nl garbage_line; do
    _rc=0
    KEEL_MOCK_MODE="$bad_mode" "$_sh_bin" "$EXPORT_SCRIPT" --out "$OUT_FILE" --keel-bin "$MOCK_KEEL" \
      >"$_sub/err_${bad_mode}.out" 2>&1 || _rc=$?
    [ "$_rc" -ne 0 ] || fail "($_sh_bin) mode '$bad_mode' unexpectedly succeeded"
    cmp -s "$OUT_FILE" "$_sub/expected_preserved.prom" \
      || fail "($_sh_bin) mode '$bad_mode' corrupted existing $OUT_FILE"
    assert_no_tmp_leftovers "$_sub/textfile"
  done

  # Case D: Canonical BusyBox symlink layout (`bin_bb/keel -> keelscaled`) succeeds
  mkdir -p "$_sub/bin_bb"
  cp "$MOCK_KEEL" "$_sub/bin_bb/keelscaled"
  chmod 0755 "$_sub/bin_bb/keelscaled"
  ln -s keelscaled "$_sub/bin_bb/keel"
  KEEL_MOCK_MODE=down_valid "$_sh_bin" "$EXPORT_SCRIPT" --out "$OUT_FILE" --keel-bin "$_sub/bin_bb/keel" \
    || fail "($_sh_bin) BusyBox keel -> keelscaled symlink layout failed"
  grep -q '^keelscaled_up 0$' "$OUT_FILE" || fail "($_sh_bin) expected keelscaled_up 0 update"
  cp "$OUT_FILE" "$_sub/expected_preserved.prom"

  # Case E: Symlinked or non-regular --out target (existing victim + dangling + directory) refuses with exit 2
  printf 'DO_NOT_TOUCH\n' >"$_sub/other/victim.txt"
  ln -s "$_sub/other/victim.txt" "$_sub/textfile/sym_existing.prom"
  ln -s "$_sub/other/nonexistent.txt" "$_sub/textfile/sym_dangling.prom"
  mkdir -p "$_sub/textfile/dir_as_out.prom"
  for sym_out in \
    "$_sub/textfile/sym_existing.prom" \
    "$_sub/textfile/sym_dangling.prom" \
    "$_sub/textfile/dir_as_out.prom"; do
    _rc=0
    KEEL_MOCK_MODE=ok "$_sh_bin" "$EXPORT_SCRIPT" --out "$sym_out" --keel-bin "$MOCK_KEEL" \
      >"$_sub/sym_out.err" 2>&1 || _rc=$?
    [ "$_rc" -eq 2 ] || fail "($_sh_bin) expected rc=2 for non-regular/symlinked --out $sym_out, got rc=$_rc"
  done
  [ "$(cat "$_sub/other/victim.txt")" = "DO_NOT_TOUCH" ] || fail "($_sh_bin) victim file modified via symlink"
  [ ! -e "$_sub/other/nonexistent.txt" ] || fail "($_sh_bin) dangling symlink target was created"

  # Case F: Symlinked --out parent dir and symlinked intermediate ancestor dir refuse with exit 2
  mkdir -p "$_sub/other/real_sub"
  ln -s "$_sub/other" "$_sub/sym_dir"
  for bad_dir_out in "$_sub/sym_dir/keelscale.prom" "$_sub/sym_dir/real_sub/keelscale.prom"; do
    _rc=0
    KEEL_MOCK_MODE=ok "$_sh_bin" "$EXPORT_SCRIPT" --out "$bad_dir_out" --keel-bin "$MOCK_KEEL" \
      >"$_sub/sym_dir.err" 2>&1 || _rc=$?
    [ "$_rc" -eq 2 ] || fail "($_sh_bin) expected rc=2 for symlinked dir path $bad_dir_out, got rc=$_rc"
  done

  # Case G: Traversal (`..`), relative paths, and invalid flags refuse with exit 2
  for bad_arg_case in \
    "rel:keelscale.prom:$MOCK_KEEL" \
    "trav_out:$_sub/textfile/../textfile/keelscale.prom:$MOCK_KEEL" \
    "trav_bin:$OUT_FILE:$_sub/bin/../bin/keel" \
    "missing_dir:$_sub/no_such_dir/keelscale.prom:$MOCK_KEEL"; do
    _case_out=$(printf '%s' "$bad_arg_case" | cut -d: -f2)
    _case_bin=$(printf '%s' "$bad_arg_case" | cut -d: -f3)
    _rc=0
    KEEL_MOCK_MODE=ok "$_sh_bin" "$EXPORT_SCRIPT" --out "$_case_out" --keel-bin "$_case_bin" \
      >"$_sub/bad_arg.err" 2>&1 || _rc=$?
    [ "$_rc" -eq 2 ] || fail "($_sh_bin) expected rc=2 for $bad_arg_case, got rc=$_rc"
  done
  _rc=0
  "$_sh_bin" "$EXPORT_SCRIPT" --bogus-flag >"$_sub/bogus.err" 2>&1 || _rc=$?
  [ "$_rc" -eq 2 ] || fail "($_sh_bin) expected rc=2 for --bogus-flag, got rc=$_rc"

  # Case H: Arbitrary symlinked --keel-bin and symlinked --keel-bin parent dir refuse with exit 2
  ln -s "$MOCK_KEEL" "$_sub/bin/keel-arbitrary-link"
  mkdir -p "$_sub/bin_evil"
  ln -s "$MOCK_KEEL" "$_sub/bin_evil/keel"
  ln -s "$_sub/bin" "$_sub/sym_bin_dir"
  for bad_bin in "$_sub/bin/keel-arbitrary-link" "$_sub/bin_evil/keel" "$_sub/sym_bin_dir/keel"; do
    _rc=0
    KEEL_MOCK_MODE=ok "$_sh_bin" "$EXPORT_SCRIPT" --out "$OUT_FILE" --keel-bin "$bad_bin" \
      >"$_sub/bad_bin.err" 2>&1 || _rc=$?
    [ "$_rc" -eq 2 ] || fail "($_sh_bin) expected rc=2 for untrusted symlink --keel-bin $bad_bin, got rc=$_rc"
  done
  cmp -s "$OUT_FILE" "$_sub/expected_preserved.prom" \
    || fail "($_sh_bin) existing $OUT_FILE changed after rejected --keel-bin tests"

  echo "ok: export-node-metrics.sh passed all atomic/truncation/symlink/traversal cases under $_sh_bin"
}

run_exporter_suite "/bin/sh"
if command -v dash >/dev/null 2>&1; then
  run_exporter_suite "$(command -v dash)"
fi

echo "[test-prometheus-packaging] PASS"
