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
  chmod -R u+rwx "$TMP_ROOT" 2>/dev/null || true
  rm -rf -- "$TMP_ROOT"
}
trap cleanup EXIT INT TERM HUP

# 2. Pure-stdlib Python 3 YAML structure, per-job transport/auth, zero-PII endpoint, and
#    100% source-metric / type / label / closed-enum / annotation parity check.
python3 - "$REPO_ROOT" <<'PY'
import ipaddress
import pathlib
import re
import subprocess
import sys

if len(sys.argv) != 2:
    raise SystemExit(f"usage: {sys.argv[0]} <repo_root>")

repo_root = pathlib.Path(sys.argv[1]).resolve()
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


def unquote_double_quoted(raw: str, err_ctx: str) -> str:
    if len(raw) < 2 or raw[0] != '"' or raw[-1] != '"':
        raise YamlError(f"{err_ctx}: malformed double-quoted token {raw!r}")
    out = []
    i = 1
    end = len(raw) - 1
    while i < end:
        ch = raw[i]
        if ch == "\\":
            i += 1
            if i >= end:
                raise YamlError(f"{err_ctx}: trailing escape in {raw!r}")
            esc_ch = raw[i]
            escapes = {'"': '"', "\\": "\\", "n": "\n", "t": "\t", "r": "\r"}
            out.append(escapes.get(esc_ch, "\\" + esc_ch))
        elif ch == '"':
            raise YamlError(f"{err_ctx}: unexpected unescaped interior quote in {raw!r}")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def unquote_single_quoted(raw: str, err_ctx: str) -> str:
    if len(raw) < 2 or raw[0] != "'" or raw[-1] != "'":
        raise YamlError(f"{err_ctx}: malformed single-quoted token {raw!r}")
    out = []
    i = 1
    end = len(raw) - 1
    while i < end:
        ch = raw[i]
        if ch == "'":
            if i + 1 < end and raw[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            raise YamlError(f"{err_ctx}: unexpected unescaped interior quote in {raw!r}")
        out.append(ch)
        i += 1
    return "".join(out)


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
        idx = 0
        while idx < len(inner):
            ch = inner[idx]
            if esc:
                cur.append(ch)
                esc = False
                idx += 1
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
                    if idx + 1 < len(inner) and inner[idx + 1] == "'":
                        cur.append("'")
                        idx += 2
                        continue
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
            idx += 1
        if in_sq or in_dq:
            raise YamlError(f"unclosed quote in flow sequence: {tok!r}")
        tail = "".join(cur).strip()
        if tail:
            items.append(parse_scalar(tail))
        return items
    if tok[0] == '"':
        return unquote_double_quoted(tok, "YAML scalar")
    if tok[0] == "'":
        return unquote_single_quoted(tok, "YAML scalar")
    if tok in ("true", "True", "TRUE"):
        return True
    if tok in ("false", "False", "FALSE"):
        return False
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)", tok):
        return int(tok)
    return tok


BLOCK_SCALAR_HEADERS = ("|", "|-", "|+", ">", ">-", ">+")


def unquote_yaml_key(raw_key: str, lineno: int) -> str:
    if not raw_key:
        raise YamlError(f"line {lineno}: empty mapping key")
    q = raw_key[0]
    if q == '"':
        key = unquote_double_quoted(raw_key, f"line {lineno} mapping key")
        if not key:
            raise YamlError(f"line {lineno}: empty mapping key")
        return key
    if q == "'":
        key = unquote_single_quoted(raw_key, f"line {lineno} mapping key")
        if not key:
            raise YamlError(f"line {lineno}: empty mapping key")
        return key
    if '"' in raw_key or "'" in raw_key or "[" in raw_key or "]" in raw_key:
        raise YamlError(f"line {lineno}: unexpected quote or bracket in unquoted mapping key {raw_key!r}")
    return raw_key


def find_unquoted_colon(content: str, lineno: int) -> int:
    """Return index of first unquoted `:` followed by whitespace or EOL, or `-1` if none."""
    in_sq = False
    in_dq = False
    esc = False
    bracket_depth = 0
    idx = 0
    n = len(content)
    while idx < n:
        ch = content[idx]
        if esc:
            esc = False
            idx += 1
            continue
        if in_dq:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_dq = False
        elif in_sq:
            if ch == "'":
                if idx + 1 < n and content[idx + 1] == "'":
                    idx += 2
                    continue
                in_sq = False
        else:
            if ch == '"':
                in_dq = True
            elif ch == "'":
                in_sq = True
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]" and bracket_depth > 0:
                bracket_depth -= 1
            elif bracket_depth == 0 and ch == ":" and (idx + 1 == n or content[idx + 1].isspace()):
                return idx
        idx += 1
    if in_sq or in_dq:
        raise YamlError(f"line {lineno}: unclosed quoted string in {content!r}")
    return -1


def split_key_val(content: str, lineno: int):
    colon_idx = find_unquoted_colon(content, lineno)
    if colon_idx == -1:
        raise YamlError(f"line {lineno}: expected 'key: value' mapping entry, got {content!r}")
    raw_key = content[:colon_idx].strip()
    key = unquote_yaml_key(raw_key, lineno)
    val = content[colon_idx + 1 :].strip()
    return key, val


def fold_block_lines(lines: list) -> str:
    out = []
    para = []
    empty_run = 0
    for ln in lines:
        if ln == "":
            if para:
                out.append(" ".join(para))
                para = []
            empty_run += 1
        else:
            if empty_run > 0:
                out.append("\n" * empty_run)
                empty_run = 0
            para.append(ln)
    if para:
        out.append(" ".join(para))
    res = []
    for idx, piece in enumerate(out):
        if piece.startswith("\n") or (idx > 0 and out[idx - 1].startswith("\n")):
            res.append(piece)
        elif idx > 0:
            res.append("\n" + piece)
        else:
            res.append(piece)
    return "".join(res)


def consume_block_scalar(
    raw_lines: list,
    start_idx: int,
    parent_indent: int,
    header: str,
    header_lineno: int,
) -> tuple:
    fold = header.startswith(">")
    chomp = "strip" if header.endswith("-") else ("keep" if header.endswith("+") else "clip")
    idx = start_idx
    raw_collected = []
    block_indent = None
    while idx < len(raw_lines):
        braw = raw_lines[idx]
        blead = len(braw) - len(braw.lstrip(" \t"))
        if "\t" in braw[:blead] and (block_indent is None or "\t" in braw[: min(blead, block_indent)]):
            raise YamlError(f"line {idx + 1}: tab indentation in block scalar")
        if not braw.strip():
            raw_collected.append((idx + 1, None, braw))
            idx += 1
            continue
        bind = len(braw) - len(braw.lstrip(" "))
        if bind <= parent_indent:
            break
        if block_indent is None:
            block_indent = bind
            for prev_line, _, prev_raw in raw_collected:
                if len(prev_raw) > block_indent:
                    raise YamlError(
                        f"line {prev_line}: leading blank line indent exceeds block scalar indent"
                    )
        elif bind < block_indent:
            raise YamlError(f"line {idx + 1}: inconsistent block scalar indentation")
        raw_collected.append((idx + 1, bind, braw))
        idx += 1

    if block_indent is None:
        raise YamlError(f"line {header_lineno}: empty block scalar ({header!r})")

    block_lines = []
    for _, bind, braw in raw_collected:
        if bind is None:
            block_lines.append(braw[block_indent:] if len(braw) > block_indent else "")
        else:
            block_lines.append(braw[block_indent:])

    trailing_empty = 0
    while block_lines and block_lines[-1] == "":
        block_lines.pop()
        trailing_empty += 1

    body = fold_block_lines(block_lines) if fold else "\n".join(block_lines)
    if chomp == "strip":
        joined = body
    elif chomp == "keep":
        joined = body + "\n" + ("\n" * trailing_empty)
    else:
        joined = body + "\n"
    return joined, idx


def parse_yaml_subset(text: str):
    raw_lines = text.splitlines()
    entries = []
    saw_doc_start = False
    saw_doc_end = False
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

        if indent == 0 and content == "---":
            if entries or saw_doc_start or saw_doc_end:
                raise YamlError(f"line {lineno}: multiple YAML documents are not supported")
            saw_doc_start = True
            idx += 1
            continue
        if indent == 0 and content == "...":
            if saw_doc_end:
                raise YamlError(f"line {lineno}: duplicate '...' document-end marker")
            saw_doc_end = True
            idx += 1
            continue
        if saw_doc_end:
            raise YamlError(f"line {lineno}: unexpected YAML content after '...' document-end marker")

        if content == "-" or content.startswith("- "):
            after_dash = content[1:]
            spaces_after_dash = len(after_dash) - len(after_dash.lstrip(" "))
            rest = after_dash.strip()
            if rest in BLOCK_SCALAR_HEADERS:
                joined, idx = consume_block_scalar(raw_lines, idx + 1, indent, rest, lineno)
                entries.append((indent, lineno, ("seq_scalar", joined)))
                continue
            colon_idx = find_unquoted_colon(rest, lineno)
            if colon_idx != -1:
                k = unquote_yaml_key(rest[:colon_idx].strip(), lineno)
                v = rest[colon_idx + 1 :].strip()
                if v in BLOCK_SCALAR_HEADERS:
                    item_indent = indent + 1 + spaces_after_dash
                    joined, idx = consume_block_scalar(raw_lines, idx + 1, item_indent, v, lineno)
                    entries.append((indent, lineno, ("seq_kv_scalar", item_indent, k, joined)))
                    continue
        else:
            colon_idx = find_unquoted_colon(content, lineno)
            if colon_idx != -1:
                k = unquote_yaml_key(content[:colon_idx].strip(), lineno)
                v = content[colon_idx + 1 :].strip()
                if v in BLOCK_SCALAR_HEADERS:
                    joined, idx = consume_block_scalar(raw_lines, idx + 1, indent, v, lineno)
                    entries.append((indent, lineno, ("kv_scalar", k, joined)))
                    continue
        entries.append((indent, lineno, content))
        idx += 1

    if not entries:
        raise YamlError("empty YAML document")

    def is_seq_entry(entry) -> bool:
        if isinstance(entry, str):
            return entry == "-" or entry.startswith("- ")
        return isinstance(entry, tuple) and entry[0] in ("seq_scalar", "seq_kv_scalar")

    def parse_seq_item_siblings(pos: int, item_indent: int, item_map: dict) -> int:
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
            if is_seq_entry(sub):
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
        return pos

    def parse_block(pos: int, min_indent: int):
        indent, lineno, first = entries[pos]
        if indent < min_indent:
            raise YamlError(f"line {lineno}: unexpected dedent ({indent} < {min_indent})")
        if is_seq_entry(first):
            seq = []
            while pos < len(entries):
                cur_ind, cur_line, cur = entries[pos]
                if cur_ind < indent:
                    break
                if cur_ind > indent:
                    raise YamlError(f"line {cur_line}: unexpected indent {cur_ind} in sequence (expected {indent})")
                if not is_seq_entry(cur):
                    break
                if isinstance(cur, tuple) and cur[0] == "seq_scalar":
                    seq.append(cur[1])
                    pos += 1
                    continue
                if isinstance(cur, tuple) and cur[0] == "seq_kv_scalar":
                    _, item_indent, k, v = cur
                    item_map = {k: v}
                    pos = parse_seq_item_siblings(pos + 1, item_indent, item_map)
                    seq.append(item_map)
                    continue
                after_dash = cur[1:]
                spaces_after_dash = len(after_dash) - len(after_dash.lstrip(" "))
                rest = after_dash.strip()
                pos += 1
                if not rest:
                    if pos >= len(entries) or entries[pos][0] <= indent:
                        raise YamlError(f"line {cur_line}: empty sequence item")
                    item, pos = parse_block(pos, indent + 1)
                    seq.append(item)
                else:
                    colon_idx = find_unquoted_colon(rest, cur_line)
                    if colon_idx != -1:
                        k = unquote_yaml_key(rest[:colon_idx].strip(), cur_line)
                        v = rest[colon_idx + 1 :].strip()
                        item_map = {}
                        item_indent = indent + 1 + spaces_after_dash
                        if v == "":
                            if pos >= len(entries) or entries[pos][0] <= item_indent:
                                raise YamlError(f"line {cur_line}: key {k!r} has empty value")
                            child, pos = parse_block(pos, item_indent + 1)
                            item_map[k] = child
                        else:
                            item_map[k] = parse_scalar(v)
                        pos = parse_seq_item_siblings(pos, item_indent, item_map)
                        seq.append(item_map)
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
                if is_seq_entry(cur):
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


# ── Ground-truth Rust metric + type + label + closed-enum schema extraction ──
METRIC_SOURCES = [
    repo_root / "crates" / "keel-control" / "src" / "metrics.rs",
    repo_root / "src" / "daemon" / "queries.rs",
    repo_root / "crates" / "ts_magicsock" / "src" / "metrics.rs",
    repo_root / "crates" / "ts_runtime" / "src" / "tun_actor.rs",
    repo_root / "crates" / "ts_dataplane" / "src" / "lib.rs",
    repo_root / "src" / "derper" / "metrics.rs",
]

TYPE_DECL_RE = re.compile(r"# TYPE ([a-zA-Z_:][a-zA-Z0-9_:]*) (gauge|counter)\b")
NEW_METRIC_TYPED_RE = re.compile(
    r'Metric::new_(counter|gauge)\(\s*"([a-zA-Z_:][a-zA-Z0-9_:]*)"\s*,?\s*\)'
)
ENUM_ALL_BLOCK_RE = re.compile(
    r"impl\s+([A-Za-z0-9_]+)\s*\{\s*const\s+ALL\s*:[^=]+=\s*\[(.*?)\];",
    re.DOTALL,
)
ENUM_PAIR_RE = re.compile(r'\(\s*Self::[A-Za-z0-9_]+\s*,\s*"([^"]+)"\s*\)')
FOR_ENUM_VAR_RE = re.compile(
    r"for\s+\(\s*[A-Za-z0-9_]+\s*,\s*([A-Za-z0-9_]+)\s*\)\s+in\s+([A-Za-z0-9_]+)::ALL\s*\{"
)
SAMPLE_BRACE_RE = re.compile(
    r"\b((?:keel_control_|keelscaled_|keel_derper_)[a-z0-9_]+)\{\{((?:\{[A-Za-z0-9_]+\}|[^}])*)\}\}"
)
LABEL_KV_FMT_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)=\\"(?:\{([A-Za-z0-9_]+)\}|([^"\\]+))\\"')


RUST_CHAR_LIT_RE = re.compile(
    r"'(?:[^'\\\n\r\t]|\\(?:['\"\\nrt0]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,24}\}))'"
)


def find_rust_brace_block_end(txt: str, open_brace_idx: int) -> int:
    """Return index of matching `}` for `{` at `open_brace_idx`, skipping comments and string/char literals."""
    if open_brace_idx >= len(txt) or txt[open_brace_idx] != "{":
        raise SystemExit(f"expected '{{' at offset {open_brace_idx}")
    depth = 0
    i = open_brace_idx
    n = len(txt)
    while i < n:
        ch = txt[i]
        # Line comment `// ...`
        if ch == "/" and i + 1 < n and txt[i + 1] == "/":
            nl = txt.find("\n", i + 2)
            if nl == -1:
                break
            i = nl + 1
            continue
        # Block comment `/* ... */` (nestable in Rust)
        if ch == "/" and i + 1 < n and txt[i + 1] == "*":
            cdepth = 1
            i += 2
            while i + 1 < n and cdepth > 0:
                if txt[i] == "/" and txt[i + 1] == "*":
                    cdepth += 1
                    i += 2
                elif txt[i] == "*" and txt[i + 1] == "/":
                    cdepth -= 1
                    i += 2
                else:
                    i += 1
            continue
        # Raw string literal `r#"..."#` / `r"..."` (including `br...` / `cr...`)
        if ch == "r" and i + 1 < n and txt[i + 1] in ('"', "#"):
            prev_ok = (
                i == 0
                or not (txt[i - 1].isalnum() or txt[i - 1] == "_")
                or (
                    txt[i - 1] in ("b", "c")
                    and (i < 2 or not (txt[i - 2].isalnum() or txt[i - 2] == "_"))
                )
            )
            if prev_ok:
                j = i + 1
                hashes = 0
                while j < n and txt[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and txt[j] == '"':
                    closing = '"' + ("#" * hashes)
                    end_q = txt.find(closing, j + 1)
                    if end_q == -1:
                        raise SystemExit("unterminated raw string literal in Rust source")
                    i = end_q + len(closing)
                    continue
        # Normal string literal `"..."`
        if ch == '"':
            i += 1
            while i < n:
                if txt[i] == "\\":
                    i += 2
                    continue
                if txt[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        # Char / byte-char literal (`'x'`, `'\n'`, `'\''`, `'\\'`, `'\x7b'`, `'\u{7b}'`, `'💬'`),
        # without misparsing `'lifetime` tokens.
        if ch == "'":
            m_char = RUST_CHAR_LIT_RE.match(txt, i)
            if m_char is not None:
                i = m_char.end()
                continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise SystemExit(f"unclosed '{{' block starting at offset {open_brace_idx}")


def extract_rust_metric_schema() -> dict:
    # schema[metric_name] = (metric_type, {label_name: set_of_enum_values_or_None_if_open})
    schema = {}
    for src_path in METRIC_SOURCES:
        if not src_path.is_file():
            raise SystemExit(f"missing expected Rust metric source file: {src_path}")
        txt = src_path.read_text(encoding="utf-8")

        for mtype, mname in NEW_METRIC_TYPED_RE.findall(txt):
            schema[mname] = (mtype, {})

        for mname, mtype in TYPE_DECL_RE.findall(txt):
            schema.setdefault(mname, (mtype, {}))

        enum_tables = {}
        for ename, body in ENUM_ALL_BLOCK_RE.findall(txt):
            vals = set(ENUM_PAIR_RE.findall(body))
            if not vals:
                raise SystemExit(f"failed parsing {ename}::ALL values in {src_path}")
            enum_tables[ename] = vals

        scoped_enum_loops = []
        for fm in FOR_ENUM_VAR_RE.finditer(txt):
            var_name, ename = fm.group(1), fm.group(2)
            if ename not in enum_tables:
                raise SystemExit(f"unknown enum {ename}::ALL for loop var {var_name} in {src_path}")
            open_idx = fm.end() - 1
            close_idx = find_rust_brace_block_end(txt, open_idx)
            scoped_enum_loops.append((open_idx, close_idx, var_name, enum_tables[ename]))

        for sm in SAMPLE_BRACE_RE.finditer(txt):
            mname, raw_labels = sm.group(1), sm.group(2)
            sample_pos = sm.start()
            if mname not in schema:
                raise SystemExit(f"sample {mname} found without # TYPE in {src_path}")
            _, ldict = schema[mname]
            pairs = LABEL_KV_FMT_RE.findall(raw_labels)
            if not pairs:
                raise SystemExit(f"unparsed label format {raw_labels!r} on {mname} in {src_path}")

            # Resolve loop bindings strictly from enclosing `for ... in <Enum>::ALL { ... }` block(s),
            # sorted outer-to-inner so innermost scope wins on shadowed variable names.
            enclosing = [
                loop_entry
                for loop_entry in scoped_enum_loops
                if loop_entry[0] < sample_pos < loop_entry[1]
            ]
            enclosing.sort(key=lambda item: item[0])
            local_var_to_enum = {vname: evals for _, _, vname, evals in enclosing}

            for lkey, interp_var, literal_val in pairs:
                if interp_var:
                    if interp_var in local_var_to_enum:
                        cur = ldict.get(lkey, set())
                        if cur is not None:
                            ldict[lkey] = set(cur) | set(local_var_to_enum[interp_var])
                    elif "version" in interp_var:
                        ldict[lkey] = None  # open string (build version)
                    else:
                        raise SystemExit(
                            f"unresolved interpolated label var {{{interp_var}}} on {mname} in {src_path}"
                        )
                else:
                    if lkey in ldict and ldict[lkey] is None:
                        continue
                    ldict.setdefault(lkey, set()).add(literal_val)

    for expected_prefix in ("keel_control_", "keelscaled_", "keel_derper_", "magicsock_", "tstun_"):
        if not any(m.startswith(expected_prefix) for m in schema):
            raise SystemExit(f"failed to extract any {expected_prefix}* metrics from Rust sources")

    expected_labeled_metrics = {
        "keel_control_build_info": ("gauge", {"version": None}),
        "keel_control_nodes": ("gauge", {"kind": {"static", "dynamic", "ephemeral"}}),
        "keel_control_sessions_active": (
            "gauge",
            {"stage": {"preauth", "unauth_h2", "authed_static", "authed_dynamic"}},
        ),
        "keel_control_stage_evictions_total": ("counter", {"stage": {"preauth", "unauth_h2"}}),
        "keel_control_rate_limited_connections_total": (
            "counter",
            {"stage": {"preauth", "unauth_h2", "session_ip"}},
        ),
        "keel_control_noise_handshakes_total": ("counter", {"result": {"ok", "err"}}),
        "keel_control_rpc_requests_total": (
            "counter",
            {
                "endpoint": {"key", "health", "register", "map_poll", "map_stream", "ping_response"},
                "result": {"ok", "rejected", "rate_limited", "error"},
            },
        ),
        "keel_control_reloads_total": (
            "counter",
            {"target": {"manifest", "tls"}, "result": {"ok", "err"}},
        ),
        "keel_control_last_reload_success_timestamp_seconds": (
            "gauge",
            {"target": {"manifest", "tls"}},
        ),
        "keelscaled_build_info": ("gauge", {"version": None}),
        "keel_derper_build_info": ("gauge", {"version": None}),
        "keel_derper_handshakes_total": (
            "counter",
            {"result": {"ok", "unauthorized", "rate_limited", "error"}},
        ),
        "keel_derper_reloads_total": (
            "counter",
            {"target": {"tls", "authorized_keys"}, "result": {"ok", "err"}},
        ),
    }
    actual_labeled_metrics = {k: v for k, v in schema.items() if v[1]}
    if actual_labeled_metrics != expected_labeled_metrics:
        raise SystemExit(
            f"labeled metric schema mismatch:\n  actual={actual_labeled_metrics}\n  expected={expected_labeled_metrics}"
        )
    return schema


metric_schema = extract_rust_metric_schema()

UNIVERSAL_SCRAPE_LABELS = {"job", "instance"}
ALLOWED_EXTERNAL_METRICS = {
    "up": ("gauge", {}),
    "node_textfile_mtime_seconds": ("gauge", {"file": None}),
    "node_textfile_scrape_error": ("gauge", {}),
}
FULL_SCHEMA = {**metric_schema, **ALLOWED_EXTERNAL_METRICS}

PROM_DURATION_RE = re.compile(r"^[0-9]+(?:ms|s|m|h|d|w|y)$")
RANGE_LITERAL_RE = re.compile(r"\[([^\[\]]*)\]")
RANGE_INNER_RE = re.compile(r"^[0-9]+(?:ms|s|m|h|d|w|y)(?::(?:[0-9]+(?:ms|s|m|h|d|w|y))?)?$")
STRING_LITERAL_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`')
LABEL_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
MATCHER_RE = re.compile(
    r'^([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)\s*("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`)$'
)
ANNOTATION_LABEL_VAR_RE = re.compile(r"\{\{([^}]*)\}\}")
DOLLAR_LABELS_FIELD_RE = re.compile(r"\$labels(?:\.([A-Za-z0-9_]+)|(\S*))")

PROMQL_AGGREGATORS = {
    "sum",
    "min",
    "max",
    "avg",
    "group",
    "stddev",
    "stdvar",
    "count",
    "count_values",
    "bottomk",
    "topk",
    "quantile",
}
PROMQL_FUNCTIONS = {
    "abs",
    "absent",
    "absent_over_time",
    "ceil",
    "changes",
    "clamp",
    "clamp_max",
    "clamp_min",
    "day_of_month",
    "day_of_week",
    "day_of_year",
    "days_in_month",
    "delta",
    "deriv",
    "exp",
    "floor",
    "histogram_count",
    "histogram_sum",
    "histogram_fraction",
    "histogram_quantile",
    "holt_winters",
    "hour",
    "idelta",
    "increase",
    "irate",
    "label_join",
    "label_replace",
    "ln",
    "log2",
    "log10",
    "minute",
    "month",
    "predict_linear",
    "rate",
    "resets",
    "round",
    "scalar",
    "sgn",
    "sort",
    "sort_desc",
    "sqrt",
    "time",
    "timestamp",
    "vector",
    "year",
    "avg_over_time",
    "min_over_time",
    "max_over_time",
    "sum_over_time",
    "count_over_time",
    "quantile_over_time",
    "stddev_over_time",
    "stdvar_over_time",
    "last_over_time",
    "present_over_time",
}
PROMQL_CALLABLES = PROMQL_AGGREGATORS | PROMQL_FUNCTIONS
PROMQL_MODIFIER_CLAUSES = {"by", "without", "on", "ignoring", "group_left", "group_right"}
PROMQL_BINARY_OR_SPECIAL = {"and", "or", "unless", "bool", "offset", "inf", "nan"}
COUNTER_ONLY_FUNCS = {"rate", "irate", "increase"}


def check_quotes_and_balance(expr: str, alert_name: str) -> None:
    in_sq = False
    in_dq = False
    in_bt = False
    esc = False
    pairs = {")": "(", "]": "[", "}": "{"}
    stack = []
    for ch in expr:
        if esc:
            esc = False
            continue
        if in_dq:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_dq = False
        elif in_sq:
            if ch == "\\":
                esc = True
            elif ch == "'":
                in_sq = False
        elif in_bt:
            if ch == "`":
                in_bt = False
        else:
            if ch == '"':
                in_dq = True
            elif ch == "'":
                in_sq = True
            elif ch == "`":
                in_bt = True
            elif ch in "([{":
                stack.append(ch)
            elif ch in pairs:
                if not stack or stack[-1] != pairs[ch]:
                    raise ValueError(f"alert {alert_name}: unbalanced {ch!r} in expr: {expr!r}")
                stack.pop()
    if in_sq or in_dq or in_bt:
        raise ValueError(f"alert {alert_name}: unclosed string literal in expr: {expr!r}")
    if stack:
        raise ValueError(f"alert {alert_name}: unclosed {stack[-1]!r} in expr: {expr!r}")


def unquote_promql_str(lit: str) -> str:
    if lit.startswith("`") and lit.endswith("`"):
        return lit[1:-1]
    if lit.startswith("'") and lit.endswith("'"):
        return re.sub(r"\\(['\\])", r"\1", lit[1:-1])
    if lit.startswith('"') and lit.endswith('"'):
        out = []
        i = 1
        end = len(lit) - 1
        while i < end:
            if lit[i] == "\\" and i + 1 < end:
                i += 1
                esc_map = {'"': '"', "\\": "\\", "n": "\n", "t": "\t", "r": "\r"}
                out.append(esc_map.get(lit[i], lit[i]))
            else:
                out.append(lit[i])
            i += 1
        return "".join(out)
    raise ValueError(f"invalid quoted literal: {lit!r}")


def split_top_level_commas(inner: str) -> list:
    parts = []
    cur = []
    in_sq = in_dq = in_bt = esc = False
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
            if ch == "\\":
                esc = True
            elif ch == "'":
                in_sq = False
        elif in_bt:
            cur.append(ch)
            if ch == "`":
                in_bt = False
        else:
            if ch == '"':
                in_dq = True
                cur.append(ch)
            elif ch == "'":
                in_sq = True
                cur.append(ch)
            elif ch == "`":
                in_bt = True
                cur.append(ch)
            elif ch == ",":
                parts.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def iter_selector_spans(expr: str):
    """Yield (start, end, preceding_metric_or_None, inner_text) for every `{...}` outside strings."""
    in_sq = in_dq = in_bt = esc = False
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if esc:
            esc = False
            i += 1
            continue
        if in_dq:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_dq = False
            i += 1
            continue
        if in_sq:
            if ch == "\\":
                esc = True
            elif ch == "'":
                in_sq = False
            i += 1
            continue
        if in_bt:
            if ch == "`":
                in_bt = False
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == "`":
            in_bt = True
            i += 1
            continue
        if ch == "{":
            j = i + 1
            s_sq = s_dq = s_bt = s_esc = False
            while j < n:
                c2 = expr[j]
                if s_esc:
                    s_esc = False
                    j += 1
                    continue
                if s_dq:
                    if c2 == "\\":
                        s_esc = True
                    elif c2 == '"':
                        s_dq = False
                elif s_sq:
                    if c2 == "\\":
                        s_esc = True
                    elif c2 == "'":
                        s_sq = False
                elif s_bt:
                    if c2 == "`":
                        s_bt = False
                else:
                    if c2 == '"':
                        s_dq = True
                    elif c2 == "'":
                        s_sq = True
                    elif c2 == "`":
                        s_bt = True
                    elif c2 == "}":
                        break
                j += 1
            prefix = expr[:i].rstrip()
            m_prev = re.search(r"([A-Za-z_:][A-Za-z0-9_:]*)$", prefix)
            metric_name = m_prev.group(1) if m_prev else None
            yield (i, j + 1, metric_name, expr[i + 1 : j])
            i = j + 1
            continue
        i += 1


HOST_IDENTITY_LABEL_KEYS = {
    "instance",
    "host",
    "hostname",
    "domain",
    "server_name",
    "target",
    "targets",
    "job",
    "job_name",
    "job-name",
}


def validate_promql_selectors(expr: str, alert_name: str) -> None:
    for _, _, metric_name, inner in iter_selector_spans(expr):
        matchers = split_top_level_commas(inner)
        target_metric = metric_name
        parsed_matchers = []
        for raw_m in matchers:
            mm = MATCHER_RE.fullmatch(raw_m)
            if not mm:
                raise ValueError(f"alert {alert_name}: invalid label matcher {raw_m!r} in expr {expr!r}")
            lkey, op, raw_val = mm.group(1), mm.group(2), mm.group(3)
            lval = unquote_promql_str(raw_val)
            if lkey == "__name__" and op == "=":
                target_metric = lval
            parsed_matchers.append((lkey, op, lval))

        if target_metric is None:
            raise ValueError(f"alert {alert_name}: bare label selector {{{inner}}} missing metric name")
        if target_metric not in FULL_SCHEMA:
            raise ValueError(
                f"alert {alert_name}: selector metric {target_metric!r} is not an exported Rust or allowed external metric"
            )
        _, m_labels = FULL_SCHEMA[target_metric]
        allowed_keys = set(m_labels.keys()) | UNIVERSAL_SCRAPE_LABELS | {"__name__"}
        for lkey, op, lval in parsed_matchers:
            if lkey not in allowed_keys:
                raise ValueError(
                    f"alert {alert_name}: metric {target_metric!r} does not export label {lkey!r} (allowed: {sorted(allowed_keys)})"
                )
            if lkey in m_labels and m_labels[lkey] is not None:
                enum_vals = m_labels[lkey]
                if op in ("=", "!="):
                    if lval not in enum_vals:
                        raise ValueError(
                            f"alert {alert_name}: metric {target_metric!r} label {lkey!r}={lval!r} not in exported enum {sorted(enum_vals)}"
                        )
                else:
                    try:
                        rx = re.compile(f"^(?:{lval})$")
                    except re.error as exc:
                        raise ValueError(f"alert {alert_name}: invalid label regex {lval!r}: {exc}") from exc
                    if not any(rx.search(ev) for ev in enum_vals):
                        raise ValueError(
                            f"alert {alert_name}: metric {target_metric!r} regex {lkey}{op}{lval!r} matches 0 exported enum values {sorted(enum_vals)}"
                        )
            elif lkey.lower() in HOST_IDENTITY_LABEL_KEYS:
                audit_strict_host_label_value(f"alert {alert_name} selector {lkey}", lval)


def mask_selectors_and_strings(expr: str) -> str:
    # Mask `{...}` selector interiors first so label names/values are not scanned as bare metrics.
    chars = list(expr)
    for start, end, _, _ in iter_selector_spans(expr):
        for k in range(start, end):
            chars[k] = " "
    no_sel = "".join(chars)
    return STRING_LITERAL_RE.sub('""', no_sel)


def extract_call_arg_span(s: str, open_paren_idx: int) -> str:
    depth = 0
    for idx in range(open_paren_idx, len(s)):
        if s[idx] == "(":
            depth += 1
        elif s[idx] == ")":
            depth -= 1
            if depth == 0:
                return s[open_paren_idx + 1 : idx]
    raise ValueError("unbalanced parentheses")


def validate_promql_tokens_and_types(expr: str, alert_name: str) -> set:
    masked = mask_selectors_and_strings(expr)

    # 1. Validate every `[...]` range/subquery duration literal before stripping.
    for rm in RANGE_LITERAL_RE.finditer(masked):
        r_inner = rm.group(1).strip()
        if not RANGE_INNER_RE.fullmatch(r_inner):
            raise ValueError(f"alert {alert_name}: invalid PromQL range duration [{r_inner}] in {expr!r}")

    # 2. Validate counter-only functions (`rate`, `irate`, `increase`).
    for fm in re.finditer(r"\b(rate|irate|increase)\s*\(", masked):
        fname = fm.group(1)
        open_idx = fm.end() - 1
        arg = extract_call_arg_span(masked, open_idx)
        if not RANGE_LITERAL_RE.search(arg):
            raise ValueError(f"alert {alert_name}: {fname}(...) requires a range vector in {expr!r}")
        arg_clean = RANGE_LITERAL_RE.sub(" ", arg)
        arg_clean = re.sub(r"(?<![A-Za-z0-9_:])[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?(?![A-Za-z0-9_:])", " ", arg_clean)
        inner_ids = [
            tok
            for tok in re.findall(r"[A-Za-z_:][A-Za-z0-9_:]*", arg_clean)
            if tok not in PROMQL_CALLABLES and tok.lower() not in PROMQL_BINARY_OR_SPECIAL
        ]
        if not inner_ids:
            raise ValueError(f"alert {alert_name}: {fname}(...) wraps 0 metrics in {expr!r}")
        for mid in inner_ids:
            if mid not in FULL_SCHEMA:
                raise ValueError(f"alert {alert_name}: unknown metric {mid!r} inside {fname}(...)")
            mtype, _ = FULL_SCHEMA[mid]
            if mtype != "counter":
                raise ValueError(
                    f"alert {alert_name}: {fname}({mid}[...]) wraps a {mtype}, but {fname}() requires a counter"
                )

    # 3. Validate & strip `(by|without|on|ignoring|group_left|group_right) (...)` label-list clauses.
    clause_re = re.compile(r"\b(by|without|on|ignoring|group_left|group_right)\s*\(([^()]*)\)", re.IGNORECASE)
    clause_labels = []
    for cm in clause_re.finditer(masked):
        raw_ll = cm.group(2).strip()
        if raw_ll:
            for lname in [x.strip() for x in raw_ll.split(",") if x.strip()]:
                if not LABEL_NAME_RE.fullmatch(lname):
                    raise ValueError(f"alert {alert_name}: invalid label {lname!r} in {cm.group(0)!r}")
                clause_labels.append(lname)
    stripped = clause_re.sub(" ", masked)

    # 4. Strip range vectors, `offset <dur>`, and numeric literals.
    stripped = RANGE_LITERAL_RE.sub(" ", stripped)
    stripped = re.sub(r"\boffset\s+-?[0-9]+(?:ms|s|m|h|d|w|y)\b", " ", stripped, flags=re.IGNORECASE)
    stripped = re.sub(r"\b0x[0-9a-fA-F]+\b", " ", stripped)
    stripped = re.sub(
        r"(?<![A-Za-z0-9_:])[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?(?![A-Za-z0-9_:])",
        " ",
        stripped,
    )

    # 5. Every remaining identifier must be a known PromQL callable, binary keyword, or exact metric.
    referenced_keel = set()
    referenced_all = set()
    for tm in re.finditer(r"[A-Za-z_:][A-Za-z0-9_:]*", stripped):
        tok = tm.group(0)
        rest = stripped[tm.end() :].lstrip()
        is_call = rest.startswith("(")
        if tok.lower() in PROMQL_BINARY_OR_SPECIAL or tok.lower() in PROMQL_MODIFIER_CLAUSES:
            continue
        if is_call:
            if tok.lower() in PROMQL_AGGREGATORS or tok in PROMQL_FUNCTIONS:
                continue
            raise ValueError(f"alert {alert_name}: unknown PromQL function or aggregator {tok!r} in {expr!r}")
        if tok not in FULL_SCHEMA:
            raise ValueError(
                f"alert {alert_name}: unknown or misspelled metric identifier {tok!r} in {expr!r}"
            )
        referenced_all.add(tok)
        if tok in metric_schema:
            referenced_keel.add(tok)

    # Verify every label used in `by/without/on/ignoring` exists on at least one referenced metric.
    possible_expr_labels = set(UNIVERSAL_SCRAPE_LABELS)
    for mid in referenced_all:
        possible_expr_labels.update(FULL_SCHEMA[mid][1].keys())
    for lname in clause_labels:
        if lname not in possible_expr_labels:
            raise ValueError(
                f"alert {alert_name}: grouping/matching label {lname!r} is not exported by any metric in expr"
            )

    return referenced_keel


def split_top_level_keyword(s: str, kw: str) -> list:
    """Split PromQL `s` at top-level binary keyword `kw` (outside `()`, `{}`, `[]`)."""
    out = []
    depth = 0
    last = 0
    i = 0
    n = len(s)
    kw_len = len(kw)
    while i < n:
        ch = s[i]
        if ch in "([{":
            depth += 1
            i += 1
            continue
        if ch in ")]}":
            depth -= 1
            i += 1
            continue
        if depth == 0 and s[i : i + kw_len].lower() == kw:
            before_ok = i == 0 or not (s[i - 1].isalnum() or s[i - 1] in "_:")
            after_idx = i + kw_len
            after_ok = after_idx == n or not (s[after_idx].isalnum() or s[after_idx] in "_:")
            if before_ok and after_ok:
                out.append(s[last:i].strip())
                last = after_idx
                i = after_idx
                continue
        i += 1
    out.append(s[last:].strip())
    return [p for p in out if p]


def strip_outer_parens(s: str) -> str:
    cur = s.strip()
    while cur.startswith("(") and cur.endswith(")"):
        depth = 0
        wraps_all = True
        for idx, ch in enumerate(cur):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx != len(cur) - 1:
                    wraps_all = False
                    break
        if wraps_all:
            cur = cur[1:-1].strip()
        else:
            break
    return cur


def metrics_labels_union(fragment: str) -> set:
    clause_re = re.compile(r"\b(by|without|on|ignoring|group_left|group_right)\s*\(([^()]*)\)", re.IGNORECASE)
    s = RANGE_LITERAL_RE.sub(" ", clause_re.sub(" ", fragment))
    found = set()
    for tok in re.findall(r"[A-Za-z_:][A-Za-z0-9_:]*", s):
        if tok in FULL_SCHEMA:
            found.update(UNIVERSAL_SCRAPE_LABELS)
            found.update(FULL_SCHEMA[tok][1].keys())
    return found


def branch_surviving_labels(branch: str) -> set:
    b = strip_outer_parens(branch)
    # For `LHS unless ...` or `LHS and ...`, Prometheus preserves LHS labels.
    for kw in ("unless", "and"):
        parts = split_top_level_keyword(b, kw)
        if len(parts) > 1:
            return branch_surviving_labels(parts[0])

    agg_names = "|".join(sorted(PROMQL_AGGREGATORS, key=len, reverse=True))
    m_by_pre = re.search(
        rf"\b(?:{agg_names})\s+by\s*\(([^()]*)\)\s*\(",
        b,
        flags=re.IGNORECASE,
    )
    if m_by_pre:
        by_set = {x.strip() for x in m_by_pre.group(1).split(",") if x.strip()}
        return by_set & metrics_labels_union(b)

    m_without_pre = re.search(
        rf"\b(?:{agg_names})\s+without\s*\(([^()]*)\)\s*\(",
        b,
        flags=re.IGNORECASE,
    )
    if m_without_pre:
        wo_set = {x.strip() for x in m_without_pre.group(1).split(",") if x.strip()}
        return metrics_labels_union(b) - wo_set

    m_bare_agg = re.search(rf"\b({agg_names})\s*\(", b, flags=re.IGNORECASE)
    if m_bare_agg:
        open_idx = m_bare_agg.end() - 1
        span = extract_call_arg_span(b, open_idx)
        close_idx = open_idx + len(span) + 1
        after = b[close_idx:].lstrip()
        m_post_by = re.match(r"^by\s*\(([^()]*)\)", after, flags=re.IGNORECASE)
        if m_post_by:
            by_set = {x.strip() for x in m_post_by.group(1).split(",") if x.strip()}
            return by_set & metrics_labels_union(b)
        m_post_wo = re.match(r"^without\s*\(([^()]*)\)", after, flags=re.IGNORECASE)
        if m_post_wo:
            wo_set = {x.strip() for x in m_post_wo.group(1).split(",") if x.strip()}
            return metrics_labels_union(b) - wo_set
        return set()

    return metrics_labels_union(b)


def surviving_labels_for_expr(expr: str) -> set:
    masked = mask_selectors_and_strings(expr)
    or_branches = split_top_level_keyword(masked, "or")
    branch_sets = [branch_surviving_labels(br) for br in or_branches]
    if not branch_sets:
        return set()
    common = set(branch_sets[0])
    for s in branch_sets[1:]:
        common &= s
    return common


def validate_annotation_templates(ann: dict, expr: str, alert_name: str) -> None:
    surviving = surviving_labels_for_expr(expr)
    for field, text in ann.items():
        if not isinstance(text, str):
            continue
        for tm in ANNOTATION_LABEL_VAR_RE.finditer(text):
            inner = tm.group(1)
            for dm in DOLLAR_LABELS_FIELD_RE.finditer(inner):
                good_field, bad_tail = dm.group(1), dm.group(2)
                if not good_field:
                    raise ValueError(
                        f"alert {alert_name}: malformed $labels reference {bad_tail!r} in annotations.{field}"
                    )
                if good_field not in surviving:
                    raise ValueError(
                        f"alert {alert_name}: annotations.{field} references {{{{ $labels.{good_field} }}}}, "
                        f"which does not survive expr (surviving labels: {sorted(surviving)})"
                    )


def validate_rules_doc(doc) -> tuple:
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
            check_quotes_and_balance(expr, alert)
            validate_promql_selectors(expr, alert)
            for sm_lit in STRING_LITERAL_RE.finditer(expr):
                audit_promql_string_literal(
                    f"alert {alert} expr string literal",
                    unquote_promql_str(sm_lit.group(0)),
                )
            referenced_metrics.update(validate_promql_tokens_and_types(expr, alert))

            dur = rule.get("for")
            if not isinstance(dur, str) or not PROM_DURATION_RE.fullmatch(dur.strip()):
                raise ValueError(f"alert {alert}: invalid 'for' duration {dur!r}")

            labels = rule.get("labels")
            if not isinstance(labels, dict):
                raise ValueError(f"alert {alert}: missing 'labels' mapping")
            sev = labels.get("severity")
            if sev not in ("warning", "critical"):
                raise ValueError(f"alert {alert}: labels.severity must be 'warning' or 'critical' (got {sev!r})")
            for lk, lv in labels.items():
                if not isinstance(lk, str) or not LABEL_NAME_RE.fullmatch(lk) or not isinstance(lv, str):
                    raise ValueError(f"alert {alert}: invalid label entry {lk!r}: {lv!r}")
                if lk.lower() in HOST_IDENTITY_LABEL_KEYS:
                    audit_strict_host_label_value(f"alert {alert} labels.{lk}", lv)
                else:
                    audit_zero_pii_text(f"alert {alert} labels.{lk}", lv)

            ann = rule.get("annotations")
            if not isinstance(ann, dict):
                raise ValueError(f"alert {alert}: missing 'annotations' mapping")
            for field in ("summary", "description"):
                val = ann.get(field)
                if not isinstance(val, str) or not val.strip():
                    raise ValueError(f"alert {alert}: missing non-empty annotations.{field}")
            validate_annotation_templates(ann, expr, alert)

    return referenced_metrics, seen_alerts


LOOPBACK_V4 = ipaddress.ip_network("127.0.0.0/8")
OVERLAY_V4 = ipaddress.ip_network("100.64.0.0/10")
LOOPBACK_V6 = ipaddress.ip_network("::1/128")
OVERLAY_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
KEEL_DAEMON_METRICS_PORTS = {9091, 9092, 9093}


def parse_host_port(target: str, jname: str) -> tuple:
    t = target.strip()
    if t.startswith("["):
        rb = t.find("]")
        if rb <= 1 or rb + 1 >= len(t) or t[rb + 1] != ":":
            raise ValueError(f"job {jname}: invalid bracketed IPv6 target {target!r}")
        host = t[1:rb]
        if "%" in host:
            raise ValueError(f"job {jname}: bracketed IPv6 target with zone id is forbidden: {target!r}")
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValueError(
                f"job {jname}: bracketed target host must be a bare IPv6 literal: {target!r}"
            ) from exc
        port_str = t[rb + 2 :]
    else:
        if t.count(":") != 1:
            raise ValueError(f"job {jname}: invalid host:port target {target!r}")
        host, port_str = t.rsplit(":", 1)
    if not host or not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
        raise ValueError(f"job {jname}: invalid host or port in target {target!r}")
    return host, int(port_str)


DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def is_allowed_rfc2606_domain(raw_host: str) -> bool:
    if not isinstance(raw_host, str) or not raw_host or any(ch.isspace() for ch in raw_host):
        return False
    if raw_host.endswith(".."):
        return False
    h = raw_host[:-1].lower() if raw_host.endswith(".") else raw_host.lower()
    if not h or len(h) > 253:
        return False
    labels = h.split(".")
    if not all(DNS_LABEL_RE.fullmatch(lbl) for lbl in labels):
        return False
    return h in ("localhost", "example.com", "example.net", "example.org") or h.endswith(
        (".example.com", ".example.net", ".example.org", ".example", ".localhost")
    )


def classify_target_host(host: str) -> tuple:
    """Return (is_loopback, is_overlay, is_ip_literal)."""
    norm = host[:-1].lower() if host.endswith(".") and not host.endswith("..") else host.lower()
    if norm == "localhost" or norm.endswith(".localhost"):
        return True, False, False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False, False, False
    if isinstance(ip, ipaddress.IPv4Address):
        return (ip in LOOPBACK_V4), (ip in OVERLAY_V4), True
    return (ip in LOOPBACK_V6), (ip in OVERLAY_V6), True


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
    if "external_labels" in glob:
        ext_labels = glob["external_labels"]
        if not isinstance(ext_labels, dict):
            raise ValueError("prometheus.example.yml global.external_labels must be a mapping")
        for lk, lv in ext_labels.items():
            if not isinstance(lk, str) or not LABEL_NAME_RE.fullmatch(lk) or not isinstance(lv, str):
                raise ValueError(
                    f"prometheus.example.yml invalid global.external_labels entry {lk!r}: {lv!r}"
                )
            if lk.lower() in HOST_IDENTITY_LABEL_KEYS:
                audit_strict_host_label_value(f"global.external_labels.{lk}", lv)
            else:
                audit_zero_pii_text(f"global.external_labels.{lk}", lv)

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
        audit_strict_host_label_value("scrape_configs.job_name", jname)
        if jname in seen_jobs:
            raise ValueError(f"duplicate job_name in prometheus.example.yml: {jname!r}")
        seen_jobs.add(jname)

        explicit_scheme = sc.get("scheme")
        scheme = explicit_scheme if explicit_scheme is not None else "http"
        if scheme not in ("http", "https"):
            raise ValueError(f"job {jname}: invalid scheme {scheme!r}")

        has_bearer_file = False
        if "authorization" in sc:
            auth = sc["authorization"]
            if not isinstance(auth, dict) or not auth.get("credentials_file"):
                raise ValueError(f"job {jname}: authorization must use credentials_file (zero inline secrets)")
            if str(auth.get("type", "Bearer")).lower() != "bearer":
                raise ValueError(f"job {jname}: authorization.type must be Bearer")
            if "credentials" in auth:
                raise ValueError(f"job {jname}: inline authorization.credentials is forbidden")
            has_bearer_file = True
            saw_bearer_file = True
        if "bearer_token" in sc:
            raise ValueError(f"job {jname}: inline bearer_token is forbidden")

        has_valid_tls_cfg = False
        if "tls_config" in sc:
            tls_cfg = sc["tls_config"]
            if not isinstance(tls_cfg, dict) or not tls_cfg:
                raise ValueError(f"job {jname}: tls_config must be a non-empty mapping")
            if tls_cfg.get("insecure_skip_verify") is True:
                raise ValueError(f"job {jname}: tls_config.insecure_skip_verify: true is forbidden")
            if "server_name" in tls_cfg:
                sname = tls_cfg["server_name"]
                if not isinstance(sname, str) or not is_allowed_rfc2606_domain(sname):
                    raise ValueError(
                        f"job {jname}: tls_config.server_name must be a non-empty RFC 2606 / localhost hostname, got {sname!r}"
                    )
            has_valid_tls_cfg = True
            saw_tls_cfg = True

        st_list = sc.get("static_configs")
        if not isinstance(st_list, list) or not st_list:
            raise ValueError(f"job {jname}: missing non-empty static_configs")
        for st in st_list:
            if not isinstance(st, dict) or not isinstance(st.get("targets"), list) or not st["targets"]:
                raise ValueError(f"job {jname}: each static_config must have non-empty targets list")
            if "labels" in st:
                st_labels = st["labels"]
                if not isinstance(st_labels, dict):
                    raise ValueError(f"job {jname}: static_configs.labels must be a mapping")
                for lk, lv in st_labels.items():
                    if not isinstance(lk, str) or not LABEL_NAME_RE.fullmatch(lk) or not isinstance(lv, str):
                        raise ValueError(f"job {jname}: invalid static_configs.labels entry {lk!r}: {lv!r}")
                    if lk.lower() in HOST_IDENTITY_LABEL_KEYS:
                        audit_strict_host_label_value(f"job {jname} static_configs.labels.{lk}", lv)
                    else:
                        audit_zero_pii_text(f"job {jname} static_configs.labels.{lk}", lv)
            for tgt in st["targets"]:
                if not isinstance(tgt, str):
                    raise ValueError(f"job {jname}: non-string target {tgt!r}")
                host, port = parse_host_port(tgt, jname)
                seen_ports.add(port)
                is_loopback, is_overlay, is_ip_lit = classify_target_host(host)
                if is_ip_lit:
                    ip_obj = ipaddress.ip_address(host)
                    allowed_nets = (
                        ALLOWED_V4_NETS if isinstance(ip_obj, ipaddress.IPv4Address) else ALLOWED_V6_NETS
                    )
                    if not any(ip_obj in net for net in allowed_nets):
                        raise ValueError(
                            f"job {jname}: target {tgt!r} uses non-RFC5737/3849/loopback/overlay IP {host!r}"
                        )
                elif not is_allowed_rfc2606_domain(host):
                    raise ValueError(
                        f"job {jname}: target {tgt!r} uses non-RFC2606 hostname {host!r}"
                    )

                # Per-job transport security invariant: non-loopback & non-overlay targets must use
                # explicit `scheme: https` + `tls_config` (never plain-HTTP over public/WAN networks).
                if not is_loopback and not is_overlay:
                    if explicit_scheme != "https" or not has_valid_tls_cfg:
                        raise ValueError(
                            f"job {jname}: off-overlay non-loopback target {tgt!r} requires explicit scheme: https and tls_config"
                        )

                # Per-job Keelscale daemon auth invariant: non-loopback :9091/:9092/:9093 targets
                # (including overlay `100.64.0.x:9092`) always require Bearer `credentials_file`.
                if not is_loopback and port in KEEL_DAEMON_METRICS_PORTS:
                    if not has_bearer_file:
                        raise ValueError(
                            f"job {jname}: non-loopback Keelscale metrics target {tgt!r} requires authorization.credentials_file"
                        )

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
    LOOPBACK_V4,
    ipaddress.ip_network("0.0.0.0/32"),
    ipaddress.ip_network("192.0.2.0/24"),     # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # RFC 5737 TEST-NET-3
    OVERLAY_V4,                               # RFC 6598 Tailscale overlay doc addresses
]
ALLOWED_V6_NETS = [
    LOOPBACK_V6,
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("2001:db8::/32"),    # RFC 3849 documentation IPv6
    OVERLAY_V6,                               # Tailscale ULA overlay doc addresses
]
IPV4_RE = re.compile(r"(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9.])")
IPV6_CAND_RE = re.compile(r"(?<![A-Za-z0-9:])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![A-Za-z0-9:])")
DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?<!(?<=[A-Za-z0-9_])-)"
    r"([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*"
    r"\.(?:[A-Za-z]{2,63}|[Xx][Nn]--[A-Za-z0-9-]{1,58}[A-Za-z0-9]))"
    r"(?![A-Za-z0-9_-])"
)
REGEX_ESCAPED_DOT_RE = re.compile(r"\[\\*\.\]|\\+\.")
TRAILING_SUBLABEL_RE = re.compile(r"\.[A-Za-z0-9_-]")
NON_DOMAIN_SUFFIXES = (
    ".yml",
    ".yaml",
    ".prom",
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
# `.sh`, `.rs`, and `.md` are real two-letter ccTLDs; exempt strictly ACTUAL repository filenames
# (`REPO_CCTLD_FILENAMES`) used as 2-label bare filenames outside URL authorities, host/instance/target
# fields, PromQL string literals, regex-escaped dots, and `host:port` / `host/path` / `host?query` targets.
CCTLD_FILE_SUFFIXES = (".sh", ".rs", ".md")


def discover_repo_cctld_filenames(root: pathlib.Path) -> frozenset:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        rel_paths = [ln for ln in proc.stdout.splitlines() if ln]
        if rel_paths:
            return frozenset(
                pathlib.PurePosixPath(rel).name.lower()
                for rel in rel_paths
                if pathlib.PurePosixPath(rel).suffix.lower() in CCTLD_FILE_SUFFIXES
            )
    except (OSError, subprocess.SubprocessError):
        pass
    excluded_parts = {".git", "target", ".superpowers"}
    return frozenset(
        p.name.lower()
        for p in root.rglob("*")
        if p.is_file()
        and not (excluded_parts & set(p.relative_to(root).parts))
        and p.suffix.lower() in CCTLD_FILE_SUFFIXES
    )


REPO_CCTLD_FILENAMES = discover_repo_cctld_filenames(repo_root)
REQUIRED_REPO_CCTLD_SAMPLE = {
    "export-node-metrics.sh",
    "test-prometheus-packaging.sh",
    "readme.md",
    "queries.rs",
}
if not REQUIRED_REPO_CCTLD_SAMPLE.issubset(REPO_CCTLD_FILENAMES):
    raise SystemExit(
        f"REPO_CCTLD_FILENAMES missing expected repo files: {REQUIRED_REPO_CCTLD_SAMPLE - REPO_CCTLD_FILENAMES}"
    )

URL_AUTHORITY_PREFIX_RE = re.compile(r"(?:://|(?<!:)//)[^/\s'\"`()\[\]<>]*$")
AT_HOST_PREFIX_RE = re.compile(r"@[^/\s'\"`()\[\]<>]*$")
HOST_KEY_NAMES_PAT = (
    r"(?:server_name|server-name|host|hostname|domain|instance|targets?|job(?:[_-]name)?|expr)"
)
YAML_META_ITEM_PAT = r"(?:&[A-Za-z0-9_-]+|!<[^>\s]+>|![!A-Za-z0-9_/-]*)"
YAML_ANCHOR_OR_TAG_RE = re.compile(rf"^{YAML_META_ITEM_PAT}(?=$|[\s\[\"'`{{|>])")
YAML_TAG_TOKEN_RE = re.compile(r"^(?:!<[^>\s]+>|![!A-Za-z0-9_/-]*)$")
YAML_DOC_MARKER_RE = re.compile(r"^(?:---|\.\.\.)(?=$|[ \t])")
BLOCK_SCALAR_HEADER_FULL_RE = re.compile(r"^[|>](?:([1-9])[-+]?|[-+]([1-9])?)?$")
YAML_LEADING_PROPS_PAT = rf"(?:{YAML_META_ITEM_PAT}[ \t]+)*"
HOST_KEY_TOKEN_PAT = rf"{YAML_LEADING_PROPS_PAT}['\"`]?{HOST_KEY_NAMES_PAT}['\"`]?"
HOST_ASSIGN_START_RE = re.compile(
    rf"(?:"
    rf"(?P<yaml_colon>"
    rf"(?:^[ \t]*(?:-(?:[ \t]+|\r?\n[ \t]*))*|[{{,][ \t]*)"
    rf"(?:"
    rf"{HOST_KEY_TOKEN_PAT}[ \t]*:(?!//)"
    rf"|\?[ \t]+{HOST_KEY_TOKEN_PAT}[ \t]*(?:\r?\n[ \t]*)?:(?!//)"
    rf")"
    rf")"
    rf"|(?P<eq>(?:(?<![.\w-])|--)['\"`]?{HOST_KEY_NAMES_PAT}['\"`]?\s*(?:=~|!~|!=|=))"
    rf"|(?P<cli_space>--{HOST_KEY_NAMES_PAT}(?=[ \t]|\\\r?\n))"
    rf")",
    re.IGNORECASE | re.MULTILINE,
)
FLOW_MAP_NEXT_KEY_RE = re.compile(
    rf",\s*(?:\?[ \t]+)?{YAML_LEADING_PROPS_PAT}['\"`]?[A-Za-z0-9_-]+['\"`]?\s*:"
)
PROMQL_LABEL_FN_START_RE = re.compile(r"\blabel_(?:replace|join)\s*\(")
LEADING_SEQ_DASHES_RE = re.compile(r"^(?:-(?:[ \t]+|$))+")
ANCESTOR_HOST_KEY_RE = re.compile(
    rf"^(?:\?[ \t]+)?{HOST_KEY_TOKEN_PAT}[ \t]*:(?!//)",
    re.IGNORECASE,
)
EXPLICIT_Q_HOST_KEY_LINE_RE = re.compile(
    rf"^\?[ \t]+{HOST_KEY_TOKEN_PAT}[ \t]*(?:#.*)?$",
    re.IGNORECASE,
)


def normalize_regex_escaped_dots(text: str) -> str:
    return REGEX_ESCAPED_DOT_RE.sub(".", text)


def normalize_regex_escaped_dots_with_offsets(text: str) -> tuple:
    """Return `(normalized_text, frozenset_of_normalized_dot_offsets)`."""
    chunks = []
    dot_offsets = set()
    out_len = 0
    last = 0
    for m in REGEX_ESCAPED_DOT_RE.finditer(text):
        prefix_chunk = text[last : m.start()]
        chunks.append(prefix_chunk)
        out_len += len(prefix_chunk)
        dot_offsets.add(out_len)
        chunks.append(".")
        out_len += 1
        last = m.end()
    chunks.append(text[last:])
    return "".join(chunks), frozenset(dot_offsets)


def find_closed_markdown_inline_code_end(text: str, bt_idx: int, limit_end: int) -> int:
    """If `text[bt_idx]` starts a closed same-line Markdown inline code span ending before
    `limit_end`, return the index immediately after its closing backtick run; else `-1`."""
    tick_end = bt_idx
    while tick_end < limit_end and text[tick_end] == "`":
        tick_end += 1
    tick_len = tick_end - bt_idx
    k = tick_end
    while k < limit_end:
        if text[k] == "`":
            run_end = k
            while run_end < limit_end and text[run_end] == "`":
                run_end += 1
            if run_end - k == tick_len:
                return run_end
            k = run_end
            continue
        k += 1
    return -1


def is_yaml_quote_open_boundary(text: str, quote_idx: int, min_idx: int = 0) -> bool:
    """Return True if `'` or `"` at `quote_idx` sits at a YAML 1.2 scalar start boundary."""
    if quote_idx <= min_idx or quote_idx == 0:
        return True
    line_start = text.rfind("\n", min_idx, quote_idx) + 1
    scan_start = line_start if line_start > min_idx else min_idx
    seg = text[scan_start:quote_idx]
    n = len(seg)
    k = 0
    if (
        scan_start == line_start
        and n >= 4
        and seg.startswith("---")
        and seg[3] in (" ", "\t")
    ):
        k = 4
    at_boundary = True
    just_closed_quote = False
    while k < n:
        ch = seg[k]
        if ch in (" ", "\t"):
            k += 1
            continue
        if ch in ("[", "{", ","):
            at_boundary = True
            just_closed_quote = False
            k += 1
            continue
        if ch in ("]", "}"):
            at_boundary = False
            just_closed_quote = False
            k += 1
            continue
        if ch == ":" and (just_closed_quote or (k + 1 < n and seg[k + 1] in (" ", "\t"))):
            at_boundary = True
            just_closed_quote = False
            k += 1
            continue
        if ch == "`":
            bt_end = find_closed_markdown_inline_code_end(seg, k, n)
            if bt_end != -1:
                at_boundary = False
                just_closed_quote = False
                k = bt_end
                continue
        if at_boundary:
            if ch == '"':
                k += 1
                while k < n:
                    if seg[k] == "\\":
                        k += 2
                        continue
                    if seg[k] == '"':
                        k += 1
                        break
                    k += 1
                at_boundary = False
                just_closed_quote = True
                continue
            if ch == "'":
                k += 1
                while k < n:
                    if seg[k : k + 2] == "''":
                        k += 2
                        continue
                    if seg[k] == "'":
                        k += 1
                        break
                    k += 1
                at_boundary = False
                just_closed_quote = True
                continue
            if ch in ("-", "?") and k + 1 < n and seg[k + 1] in (" ", "\t"):
                at_boundary = True
                just_closed_quote = False
                k += 2
                continue
            if ch in ("!", "&"):
                m_meta = YAML_ANCHOR_OR_TAG_RE.match(seg[k:])
                if m_meta:
                    k += m_meta.end()
                    at_boundary = True
                    just_closed_quote = False
                    continue
            at_boundary = False
            just_closed_quote = False
            k += 1
            continue
        just_closed_quote = False
        k += 1
    return at_boundary


def is_outer_quote_open_boundary(text: str, quote_idx: int, min_idx: int = 0) -> bool:
    """Return True if `'` or `"` at `quote_idx` can open an outer YAML, CLI, or Markdown-code quote."""
    if is_yaml_quote_open_boundary(text, quote_idx, min_idx):
        return True
    prev = text[quote_idx - 1]
    if prev.isspace() or prev in ("=", "`"):
        return True
    # Accept CLI short-option glued quotes such as `curl -G -d'query=...'`.
    k = quote_idx - 1
    if text[k].isalnum():
        while k > min_idx and text[k].isalnum():
            k -= 1
        if text[k] == "-" and (k == min_idx or text[k - 1].isspace() or text[k - 1] in "([{`"):
            return True
    return False


def find_unquoted_comment_offset(
    text: str,
    span_start: int,
    span_end: int,
    yaml_single_quote: bool = True,
) -> int:
    """Return absolute index in `text` of first unquoted `#` in `[span_start, span_end)`
    where `j == 0 or text[j - 1].isspace()`, or `-1` if none."""
    in_sq = in_dq = False
    j = span_start
    while j < span_end:
        ch = text[j]
        if in_dq:
            if ch == "\\":
                j += 2
                continue
            if ch == '"':
                in_dq = False
        elif in_sq:
            if yaml_single_quote:
                if text[j : j + 2] == "''":
                    j += 2
                    continue
                if ch == "'":
                    in_sq = False
            else:
                if ch == "\\" and j + 1 < span_end:
                    j += 2
                    continue
                if text[j : j + 2] == "''":
                    j += 2
                    continue
                if ch == "'":
                    in_sq = False
        else:
            if ch == "`":
                bt_end = find_closed_markdown_inline_code_end(text, j, span_end)
                if bt_end != -1:
                    j = bt_end
                    continue
            if ch == '"' and is_yaml_quote_open_boundary(text, j, span_start):
                in_dq = True
            elif ch == "'" and is_yaml_quote_open_boundary(text, j, span_start):
                in_sq = True
            elif ch == "#" and (j == 0 or text[j - 1].isspace()):
                return j
        j += 1
    return -1


def find_top_level_yaml_colon(segment: str) -> int:
    """Return index of top-level unquoted YAML `:` (followed by space/tab/EOL) in `segment`, or `-1`."""
    in_sq = in_dq = False
    bracket_depth = brace_depth = 0
    found = -1
    n = len(segment)
    j = 0
    while j < n:
        ch = segment[j]
        if in_dq:
            if ch == "\\":
                j += 2
                continue
            if ch == '"':
                in_dq = False
        elif in_sq:
            if segment[j : j + 2] == "''":
                j += 2
                continue
            if ch == "'":
                in_sq = False
        else:
            if ch == '"' and is_yaml_quote_open_boundary(segment, j, 0):
                in_dq = True
            elif ch == "'" and is_yaml_quote_open_boundary(segment, j, 0):
                in_sq = True
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]" and bracket_depth > 0:
                bracket_depth -= 1
            elif ch == "{":
                brace_depth += 1
            elif ch == "}" and brace_depth > 0:
                brace_depth -= 1
            elif (
                bracket_depth == 0
                and brace_depth == 0
                and ch == ":"
                and (j + 1 == n or segment[j + 1] in (" ", "\t"))
            ):
                found = j
                break
        j += 1
    if in_sq or in_dq or bracket_depth != 0 or brace_depth != 0:
        return -1
    return found


def line_pending_yaml_value_parent_col(code_without_comment: str) -> object:
    """If `code_without_comment` ends with a YAML mapping `key:` (or explicit `:`) or sequence `-`
    awaiting a value on a subsequent line, return that key/dash's `parent_col`; otherwise `None`."""
    line_col, stripped = expand_leading_indent(code_without_comment)
    stripped = stripped.rstrip(" \t\r")
    if not stripped:
        return None

    col = line_col
    rest = stripped
    parent_col = line_col

    if col == 0 and (rest == "---" or rest.startswith("--- ") or rest.startswith("---\t")):
        idx = 3
        col = 3
        while idx < len(rest) and rest[idx] in (" ", "\t"):
            if rest[idx] == "\t":
                col = (col // 8 + 1) * 8
            else:
                col += 1
            idx += 1
        rest = rest[idx:]
        if not rest:
            return None

    saw_dash = False
    while rest == "-" or rest.startswith("- ") or rest.startswith("-\t"):
        saw_dash = True
        parent_col = col
        idx = 1
        col += 1
        while idx < len(rest) and rest[idx] in (" ", "\t"):
            if rest[idx] == "\t":
                col = (col // 8 + 1) * 8
            else:
                col += 1
            idx += 1
        rest = rest[idx:]

    if saw_dash:
        tmp = rest
        while tmp:
            m_meta = YAML_ANCHOR_OR_TAG_RE.match(tmp)
            if not m_meta:
                break
            tmp = tmp[m_meta.end() :].lstrip(" \t")
        if not tmp:
            return parent_col

    if rest == "?" or rest.startswith("? ") or rest.startswith("?\t"):
        parent_col = col
        idx = 1
        col += 1
        while idx < len(rest) and rest[idx] in (" ", "\t"):
            if rest[idx] == "\t":
                col = (col // 8 + 1) * 8
            else:
                col += 1
            idx += 1
        rest = rest[idx:]

    colon_idx = find_top_level_yaml_colon(rest)
    if colon_idx != -1:
        parent_col = col
        after_colon = rest[colon_idx + 1 :].lstrip(" \t")
        while after_colon:
            m_meta = YAML_ANCHOR_OR_TAG_RE.match(after_colon)
            if not m_meta:
                break
            after_colon = after_colon[m_meta.end() :].lstrip(" \t")
        if not after_colon:
            return parent_col
    return None


def line_opens_yaml_block_scalar(
    code_without_comment: str,
    pending_parent_col: object = None,
) -> object:
    """If `code_without_comment` ends with a YAML 1.2 block-scalar header (`|` / `>`),
    return `(parent_col, content_col_or_None)`; otherwise return `None`."""
    line_col, stripped = expand_leading_indent(code_without_comment)
    stripped = stripped.rstrip(" \t\r")
    if not stripped:
        return None

    col = line_col
    rest = stripped
    parent_col = line_col
    has_node_intro = False

    if col == 0 and (rest == "---" or rest.startswith("--- ") or rest.startswith("---\t")):
        has_node_intro = True
        parent_col = 0
        idx = 3
        col = 3
        while idx < len(rest) and rest[idx] in (" ", "\t"):
            if rest[idx] == "\t":
                col = (col // 8 + 1) * 8
            else:
                col += 1
            idx += 1
        rest = rest[idx:]

    while rest == "-" or rest.startswith("- ") or rest.startswith("-\t"):
        has_node_intro = True
        parent_col = col
        idx = 1
        col += 1
        while idx < len(rest) and rest[idx] in (" ", "\t"):
            if rest[idx] == "\t":
                col = (col // 8 + 1) * 8
            else:
                col += 1
            idx += 1
        rest = rest[idx:]

    if rest == "?" or rest.startswith("? ") or rest.startswith("?\t"):
        has_node_intro = True
        parent_col = col
        idx = 1
        col += 1
        while idx < len(rest) and rest[idx] in (" ", "\t"):
            if rest[idx] == "\t":
                col = (col // 8 + 1) * 8
            else:
                col += 1
            idx += 1
        rest = rest[idx:]

    colon_idx = find_top_level_yaml_colon(rest)
    if colon_idx != -1:
        has_node_intro = True
        parent_col = col
        rest = rest[colon_idx + 1 :].lstrip(" \t")

    if not has_node_intro:
        if pending_parent_col is None or line_col <= pending_parent_col:
            return None
        parent_col = pending_parent_col
        has_node_intro = True

    if not rest:
        return None

    while rest:
        m_meta = YAML_ANCHOR_OR_TAG_RE.match(rest)
        if not m_meta:
            break
        rest = rest[m_meta.end() :].lstrip(" \t")

    m_hdr = BLOCK_SCALAR_HEADER_FULL_RE.match(rest)
    if not m_hdr:
        return None
    d_str = m_hdr.group(1) or m_hdr.group(2)
    content_col = (parent_col + int(d_str)) if d_str else None
    return (parent_col, content_col)


def scan_outer_quote_line(
    text: str,
    line_start: int,
    scan_end: int,
    in_sq: bool,
    in_dq: bool,
) -> tuple:
    """Scan `text[line_start:scan_end]` tracking outer single/double quote state across lines.
    Returns `(in_sq, in_dq, hit_comment)`."""
    j = line_start
    while j < scan_end:
        ch = text[j]
        if in_dq:
            if ch == "\\":
                j += 2
                continue
            if ch == '"':
                in_dq = False
        elif in_sq:
            if text[j : j + 4] == "'\\''":
                j += 4
                continue
            if text[j : j + 2] == "''":
                j += 2
                continue
            if ch == "'":
                in_sq = False
        else:
            if ch == "`":
                bt_end = find_closed_markdown_inline_code_end(text, j, scan_end)
                if bt_end != -1:
                    j = bt_end
                    continue
            if ch == "#" and (j == 0 or text[j - 1].isspace()):
                return False, False, True
            if text[j : j + 2] == "//" and (j == 0 or text[j - 1].isspace()):
                return False, False, True
            if ch == '"' and is_outer_quote_open_boundary(text, j, line_start):
                in_dq = True
            elif ch == "'" and is_outer_quote_open_boundary(text, j, line_start):
                in_sq = True
        j += 1
    return in_sq, in_dq, False


def is_offset_in_outer_single_quote(text: str, target_pos: int) -> bool:
    """Return True if `target_pos` lies inside an outer single-quoted YAML/CLI literal."""
    in_block_scalar = False
    block_parent_col = 0
    block_content_col = None
    block_in_sq = False
    block_in_dq = False
    pending_block_parent_col = None
    in_sq = in_dq = False
    flow_brace_depth = 0
    flow_bracket_depth = 0

    line_start = 0
    n = len(text)
    while line_start <= target_pos and line_start < n:
        nl = text.find("\n", line_start)
        line_end = n if nl == -1 else nl
        raw_line = text[line_start:line_end]
        raw_line_nocr = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        line_col, stripped = expand_leading_indent(raw_line_nocr)

        if in_block_scalar:
            if line_col == 0 and YAML_DOC_MARKER_RE.match(stripped):
                in_block_scalar = False
                block_content_col = None
                block_in_sq = block_in_dq = False
                pending_block_parent_col = None
            elif not stripped:
                if target_pos <= line_end:
                    return block_in_sq
                line_start = line_end + 1
                continue
            else:
                if block_content_col is None:
                    if line_col > block_parent_col:
                        block_content_col = line_col
                    else:
                        in_block_scalar = False
                if in_block_scalar and line_col >= block_content_col:
                    scan_end = min(line_end, target_pos)
                    block_in_sq, block_in_dq, hit_comment = scan_outer_quote_line(
                        text, line_start, scan_end, block_in_sq, block_in_dq
                    )
                    if target_pos <= line_end:
                        return False if hit_comment else block_in_sq
                    line_start = line_end + 1
                    continue
                in_block_scalar = False
                block_content_col = None
                block_in_sq = block_in_dq = False
                pending_block_parent_col = None

        scan_end = min(line_end, target_pos)
        comment_idx = -1
        j = line_start
        while j < scan_end:
            ch = text[j]
            if in_dq:
                if ch == "\\":
                    j += 2
                    continue
                if ch == '"':
                    in_dq = False
            elif in_sq:
                if text[j : j + 4] == "'\\''":
                    j += 4
                    continue
                if text[j : j + 2] == "''":
                    j += 2
                    continue
                if ch == "'":
                    in_sq = False
            else:
                if ch == "`":
                    bt_end = find_closed_markdown_inline_code_end(text, j, scan_end)
                    if bt_end != -1:
                        j = bt_end
                        continue
                if ch == "#" and (j == 0 or text[j - 1].isspace()):
                    if target_pos <= line_end:
                        return False
                    comment_idx = j
                    break
                if text[j : j + 2] == "//" and (j == 0 or text[j - 1].isspace()):
                    if target_pos <= line_end:
                        return False
                    comment_idx = j
                    break
                if ch == '"' and is_outer_quote_open_boundary(text, j, line_start):
                    in_dq = True
                elif ch == "'" and is_outer_quote_open_boundary(text, j, line_start):
                    in_sq = True
                elif ch == "{":
                    flow_brace_depth += 1
                elif ch == "}" and flow_brace_depth > 0:
                    flow_brace_depth -= 1
                elif ch == "[":
                    flow_bracket_depth += 1
                elif ch == "]" and flow_bracket_depth > 0:
                    flow_bracket_depth -= 1
            j += 1

        if target_pos <= line_end:
            return in_sq

        if not in_sq and not in_dq and flow_brace_depth == 0 and flow_bracket_depth == 0:
            code_part = text[line_start:comment_idx] if comment_idx != -1 else raw_line_nocr
            bs = line_opens_yaml_block_scalar(code_part, pending_block_parent_col)
            if bs is not None:
                in_block_scalar = True
                block_parent_col, block_content_col = bs
                block_in_sq = block_in_dq = False
                pending_block_parent_col = None
            elif code_part.strip():
                pending_block_parent_col = line_pending_yaml_value_parent_col(code_part)
        else:
            pending_block_parent_col = None

        line_start = line_end + 1

    return in_sq


def has_doubled_or_shell_sq_dst_label(after_open_paren: str) -> bool:
    """Scan past argument 1 of `label_join`/`label_replace` (quote- and bracket-aware across
    `()`, `[]`, `{}`) to the first top-level `,` and return True if argument 2 (`dst_label`)
    starts with `''` followed by a non-`[,)\\s]` char or starts with `'\\''`."""
    n = len(after_open_paren)
    j = 0
    paren_depth = bracket_depth = brace_depth = 0
    in_dq = in_sq = in_bt = in_dsq = in_sh_sq = False
    comma_idx = -1
    while j < n:
        ch = after_open_paren[j]
        if in_dq:
            if ch == "\\":
                j += 2
                continue
            if ch == '"':
                in_dq = False
        elif in_dsq:
            if ch == "\\":
                j += 2
                continue
            if after_open_paren[j : j + 2] == "''":
                in_dsq = False
                j += 2
                continue
            if ch == "'":
                return False
        elif in_sh_sq:
            if after_open_paren[j : j + 4] == "'\\''":
                in_sh_sq = False
                j += 4
                continue
            if ch == "'":
                return False
        elif in_sq:
            if ch == "\\" and j + 1 < n and after_open_paren[j + 1] in ("'", "\\"):
                j += 2
                continue
            if ch == "'":
                in_sq = False
        elif in_bt:
            if ch == "`":
                in_bt = False
        else:
            if after_open_paren[j : j + 4] == "'\\''":
                in_sh_sq = True
                j += 4
                continue
            if (
                after_open_paren[j : j + 2] == "''"
                and j + 2 < n
                and after_open_paren[j + 2] not in (",", ")", "}", "]", " ", "\t", "\n", "\r")
            ):
                in_dsq = True
                j += 2
                continue
            if ch == '"':
                in_dq = True
            elif ch == "'":
                in_sq = True
            elif ch == "`":
                in_bt = True
            elif ch == "(":
                paren_depth += 1
            elif ch == ")":
                if paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
                    return False
                if paren_depth > 0:
                    paren_depth -= 1
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]" and bracket_depth > 0:
                bracket_depth -= 1
            elif ch == "{":
                brace_depth += 1
            elif ch == "}" and brace_depth > 0:
                brace_depth -= 1
            elif ch == "," and paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
                comma_idx = j
                break
        j += 1
    if comma_idx == -1:
        return False
    dst = after_open_paren[comma_idx + 1 :].lstrip()
    if dst.startswith("'\\''"):
        return True
    if dst.startswith("''") and len(dst) >= 3 and dst[2] not in (",", ")", " ", "\t", "\n", "\r"):
        return True
    return False


def is_inside_promql_label_fn(prefix: str) -> bool:
    """Return True if `len(prefix)` lies inside an unclosed `label_replace(...)` or `label_join(...)`."""
    n = len(prefix)
    for m in PROMQL_LABEL_FN_START_RE.finditer(prefix):
        dsq_mode = is_offset_in_outer_single_quote(prefix, m.start()) or (
            has_doubled_or_shell_sq_dst_label(prefix[m.end() :])
        )
        depth = 1
        j = m.end()
        in_dq = in_sq = in_bt = in_dsq = in_sh_sq = False
        in_esc_q = ""
        while j < n and depth > 0:
            ch = prefix[j]
            if in_dsq:
                if ch == "\\":
                    bs_end = j
                    while bs_end < n and prefix[bs_end] == "\\":
                        bs_end += 1
                    bs_count = bs_end - j
                    if prefix[bs_end : bs_end + 2] == "''":
                        if bs_count % 2 == 1:
                            j = bs_end + 2
                            continue
                        in_dsq = False
                        j = bs_end + 2
                        continue
                    j = bs_end
                    continue
                if prefix[j : j + 2] == "''":
                    in_dsq = False
                    j += 2
                    continue
                if ch == "'":
                    depth = 0
                    break
                j += 1
                continue
            if in_sh_sq:
                if prefix[j : j + 4] == "'\\''":
                    in_sh_sq = False
                    j += 4
                    continue
                if ch == "'":
                    depth = 0
                    break
                j += 1
                continue
            if in_esc_q:
                if ch == "\\":
                    bs_end = j
                    while bs_end < n and prefix[bs_end] == "\\":
                        bs_end += 1
                    bs_count = bs_end - j
                    if bs_end < n and prefix[bs_end] == in_esc_q:
                        if bs_count % 4 == 3:
                            j = bs_end + 1
                            continue
                        in_esc_q = ""
                        j = bs_end + 1
                        continue
                    j = bs_end
                    continue
                if ch == in_esc_q:
                    in_esc_q = ""
                j += 1
                continue
            if in_dq:
                if ch == "\\":
                    j += 2
                    continue
                if ch == '"':
                    in_dq = False
            elif in_sq:
                if ch == "\\" and j + 1 < n and prefix[j + 1] in ("'", "\\"):
                    j += 2
                    continue
                if ch == "'":
                    in_sq = False
            elif in_bt:
                if ch == "`":
                    in_bt = False
            else:
                if dsq_mode:
                    if prefix[j : j + 2] == "''":
                        in_dsq = True
                        j += 2
                        continue
                    if prefix[j : j + 4] == "'\\''":
                        in_sh_sq = True
                        j += 4
                        continue
                    if ch == "'":
                        depth = 0
                        break
                if ch == "\\" and j + 1 < n and prefix[j + 1] in ('"', "'"):
                    in_esc_q = prefix[j + 1]
                    j += 2
                    continue
                if ch == '"':
                    in_dq = True
                elif ch == "'":
                    in_sq = True
                elif ch == "`":
                    in_bt = True
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            j += 1
        if depth > 0:
            return True
    return False


def expand_leading_indent(line: str) -> tuple:
    """Return `(visual_col, stripped_content)` expanding leading tabs to 8-column stops."""
    col = 0
    idx = 0
    n = len(line)
    while idx < n:
        ch = line[idx]
        if ch == " ":
            col += 1
        elif ch == "\t":
            col = (col // 8 + 1) * 8
        else:
            break
        idx += 1
    return col, line[idx:]


def split_seq_dashes_and_eff_col(line: str) -> tuple:
    """Return `(line_col, is_seq, eff_key_col, after_dashes)` with tab-aware column accounting."""
    line_col, stripped = expand_leading_indent(line)
    m_dash = LEADING_SEQ_DASHES_RE.match(stripped)
    if not m_dash:
        return line_col, False, line_col, stripped
    col = line_col
    for ch in m_dash.group(0):
        if ch == "\t":
            col = (col // 8 + 1) * 8
        else:
            col += 1
    return line_col, True, col, stripped[m_dash.end() :]


def skip_yaml_meta_and_ws(
    text: str,
    pos: int,
    limit: int,
    allow_newlines: bool,
    allow_yaml_meta: bool = True,
    allow_shell_backslash_nl: bool = False,
) -> int:
    i = pos
    while i < limit:
        if text[i] in (" ", "\t") or (allow_newlines and text[i] in ("\n", "\r")):
            i += 1
            continue
        if allow_shell_backslash_nl and text[i] == "\\":
            if i + 1 < limit and text[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < limit and text[i + 1 : i + 3] == "\r\n":
                i += 3
                continue
        if allow_newlines and text[i] == "#" and (i == 0 or text[i - 1].isspace()):
            nl = text.find("\n", i)
            if nl == -1 or nl >= limit:
                break
            i = nl + 1
            continue
        if allow_yaml_meta:
            m_meta = YAML_ANCHOR_OR_TAG_RE.match(text[i:limit])
            if m_meta:
                i += m_meta.end()
                continue
        break
    return i


def is_pos_in_open_flow_mapping(text: str, pos: int) -> bool:
    """Return True if `pos` lies inside an unclosed YAML `{ ... }` flow mapping."""
    in_block_scalar = False
    block_parent_col = 0
    block_content_col = None
    pending_block_parent_col = None
    in_sq = in_dq = False
    flow_brace_depth = 0
    flow_bracket_depth = 0

    line_start = 0
    n = len(text)
    while line_start <= pos and line_start < n:
        nl = text.find("\n", line_start)
        line_end = n if nl == -1 else nl
        raw_line = text[line_start:line_end]
        raw_line_nocr = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        line_col, stripped = expand_leading_indent(raw_line_nocr)

        if in_block_scalar:
            if line_col == 0 and YAML_DOC_MARKER_RE.match(stripped):
                in_block_scalar = False
                block_content_col = None
                pending_block_parent_col = None
                flow_brace_depth = 0
                flow_bracket_depth = 0
            elif not stripped:
                if pos <= line_end:
                    return False
                line_start = line_end + 1
                continue
            else:
                if block_content_col is None:
                    if line_col > block_parent_col:
                        block_content_col = line_col
                    else:
                        in_block_scalar = False
                if in_block_scalar and line_col >= block_content_col:
                    if pos <= line_end:
                        return False
                    line_start = line_end + 1
                    continue
                in_block_scalar = False
                block_content_col = None
                pending_block_parent_col = None

        if not in_sq and not in_dq and line_col == 0 and YAML_DOC_MARKER_RE.match(stripped):
            flow_brace_depth = 0
            flow_bracket_depth = 0
            pending_block_parent_col = None

        scan_end = min(line_end, pos)
        comment_idx = -1
        j = line_start
        while j < scan_end:
            ch = text[j]
            if in_dq:
                if ch == "\\":
                    j += 2
                    continue
                if ch == '"':
                    in_dq = False
            elif in_sq:
                if text[j : j + 2] == "''":
                    j += 2
                    continue
                if ch == "'":
                    in_sq = False
            else:
                if ch == "`":
                    bt_end = find_closed_markdown_inline_code_end(text, j, scan_end)
                    if bt_end != -1:
                        j = bt_end
                        continue
                if ch == "#" and (j == 0 or text[j - 1].isspace()):
                    comment_idx = j
                    if pos <= line_end:
                        return False
                    break
                if ch == '"' and is_yaml_quote_open_boundary(text, j, line_start):
                    in_dq = True
                elif ch == "'" and is_yaml_quote_open_boundary(text, j, line_start):
                    in_sq = True
                elif ch == "{":
                    flow_brace_depth += 1
                elif ch == "}":
                    if flow_brace_depth > 0:
                        flow_brace_depth -= 1
                elif ch == "[":
                    flow_bracket_depth += 1
                elif ch == "]":
                    if flow_bracket_depth > 0:
                        flow_bracket_depth -= 1
            j += 1

        if pos <= line_end:
            return flow_brace_depth > 0 and not (in_sq or in_dq)

        if not in_sq and not in_dq and flow_brace_depth == 0 and flow_bracket_depth == 0:
            code_part = text[line_start:comment_idx] if comment_idx != -1 else raw_line_nocr
            bs = line_opens_yaml_block_scalar(code_part, pending_block_parent_col)
            if bs is not None:
                in_block_scalar = True
                block_parent_col, block_content_col = bs
                pending_block_parent_col = None
            elif code_part.strip():
                pending_block_parent_col = line_pending_yaml_value_parent_col(code_part)
        else:
            pending_block_parent_col = None

        line_start = line_end + 1

    return flow_brace_depth > 0 and not (in_sq or in_dq)


def flow_mapping_plain_reaches_target(text: str, start_idx: int, target_start: int) -> bool:
    """Scan a flow-mapping `{ ... }` plain value across newlines until unquoted `,` or `}`."""
    nested_depth = 0
    j = start_idx
    in_sq = in_dq = False
    while j < target_start:
        ch = text[j]
        if in_dq:
            if ch == "\\":
                j += 2
                continue
            if ch == '"':
                in_dq = False
        elif in_sq:
            if text[j : j + 2] == "''":
                j += 2
                continue
            if ch == "'":
                in_sq = False
        else:
            if ch == "#" and (j == 0 or text[j - 1].isspace()):
                nl = text.find("\n", j)
                if nl == -1 or nl >= target_start:
                    return False
                j = nl + 1
                continue
            if ch == '"' and is_yaml_quote_open_boundary(text, j, start_idx):
                in_dq = True
            elif ch == "'" and is_yaml_quote_open_boundary(text, j, start_idx):
                in_sq = True
            elif ch in ("{", "["):
                nested_depth += 1
            elif ch in ("}", "]"):
                if nested_depth == 0:
                    return False
                nested_depth -= 1
            elif ch == "," and nested_depth == 0:
                return False
        j += 1
    return True


def host_assignment_reaches_target(text: str, op_kind: str, val_start: int, target_start: int) -> bool:
    """Scan forward strictly from one matched host-key operator `val_start` to `target_start`."""
    if op_kind == "cli_space":
        i = skip_yaml_meta_and_ws(
            text,
            val_start,
            target_start,
            allow_newlines=False,
            allow_yaml_meta=False,
            allow_shell_backslash_nl=True,
        )
    elif op_kind == "eq":
        i = skip_yaml_meta_and_ws(
            text,
            val_start,
            target_start,
            allow_newlines=False,
            allow_yaml_meta=False,
            allow_shell_backslash_nl=True,
        )
        if i < target_start and text[i] in ("\n", "\r"):
            i_nl = skip_yaml_meta_and_ws(
                text,
                i,
                target_start,
                allow_newlines=True,
                allow_yaml_meta=False,
                allow_shell_backslash_nl=True,
            )
            if i_nl < target_start and (
                text[i_nl] in ('"', "'", "`")
                or text[i_nl : i_nl + 2] in ('\\"', "\\'", "''")
            ):
                i = i_nl
    else:
        i = skip_yaml_meta_and_ws(
            text,
            val_start,
            target_start,
            allow_newlines=False,
            allow_yaml_meta=True,
        )
        if i < target_start and (
            text[i] in ("\n", "\r")
            or (text[i] == "#" and (i == 0 or text[i - 1].isspace()))
        ):
            i_nl = skip_yaml_meta_and_ws(
                text,
                i,
                target_start,
                allow_newlines=True,
                allow_yaml_meta=True,
            )
            if i_nl < target_start and text[i_nl] in ("[", '"', "'", "`"):
                i = i_nl

    if i >= target_start:
        return True

    # 1. Escaped inner quotes (`eq` / `cli_space` only): `\"...\"` or `\'...\'`
    #    (single-line or multiline, preserving backslash parity `\\\"` vs `\"`).
    if (
        op_kind in ("eq", "cli_space")
        and i + 1 < target_start
        and text[i] == "\\"
        and text[i + 1] in ('"', "'")
    ):
        eq_ch = text[i + 1]
        j = i + 2
        while j < target_start:
            if text[j] == "\\":
                bs_end = j
                while bs_end < len(text) and text[bs_end] == "\\":
                    bs_end += 1
                bs_count = bs_end - j
                if bs_end < len(text) and text[bs_end] == eq_ch:
                    # `\\\"` (3 mod 4) decodes to escaped `\"` inside inner string -> stays open;
                    # `\"` (1 mod 4) closes inner quote, and even `bs_count` closes outer quote.
                    if bs_count % 4 == 3:
                        j = bs_end + 1
                        continue
                    return False
                j = bs_end
                continue
            if text[j] == eq_ch:
                return False
            j += 1
        return True

    # 2. Doubled single-quote inner string (`eq` / `cli_space` only) inside outer YAML single-quoted
    #    scalar (`expr: 'up{instance=''foo|\n  queries.rs''} == 0'`).
    if op_kind in ("eq", "cli_space") and i + 1 < target_start and text[i : i + 2] == "''":
        j = i + 2
        while j < target_start:
            if text[j] == "\\":
                bs_end = j
                while bs_end < len(text) and text[bs_end] == "\\":
                    bs_end += 1
                bs_count = bs_end - j
                if text[bs_end : bs_end + 2] == "''":
                    if bs_count % 2 == 1:
                        j = bs_end + 2
                        continue
                    return False
                j = bs_end
                continue
            if text[j : j + 2] == "''" or text[j] == "'":
                return False
            j += 1
        return True

    # 3. Standard quoted value (`"..."`, `'...'`, or `` `...` ``).
    #    Under `yaml_colon`, single quotes obey strict YAML 1.2 (`\` is always literal; only `''`
    #    escapes `'`, and a lone `'` closes the string).
    if text[i] in ('"', "'", "`"):
        q = text[i]
        j = i + 1
        while j < target_start:
            ch = text[j]
            if q == '"':
                if ch == "\\":
                    j += 2
                    continue
                if ch == '"':
                    return False
            elif q == "'":
                if op_kind == "yaml_colon":
                    if text[j : j + 2] == "''":
                        j += 2
                        continue
                    if ch == "'":
                        return False
                else:
                    if text[j : j + 2] == "''" or (
                        ch == "\\" and j + 1 < len(text) and text[j + 1] in ("'", "\\")
                    ):
                        j += 2
                        continue
                    if ch == "'":
                        return False
            else:
                if ch == "`":
                    return False
            j += 1
        return True

    # 4. Flow sequence `[...]` (single-line or multiline).
    if text[i] == "[":
        depth = 0
        j = i
        in_sq = in_dq = False
        while j < target_start:
            ch = text[j]
            if in_dq:
                if ch == "\\":
                    j += 2
                    continue
                if ch == '"':
                    in_dq = False
            elif in_sq:
                if text[j : j + 2] == "''":
                    j += 2
                    continue
                if ch == "'":
                    in_sq = False
            else:
                if ch == "#" and (j == 0 or text[j - 1].isspace()):
                    nl = text.find("\n", j)
                    if nl == -1 or nl >= target_start:
                        return False
                    j = nl + 1
                    continue
                if ch == '"' and is_yaml_quote_open_boundary(text, j, i):
                    in_dq = True
                elif ch == "'" and is_yaml_quote_open_boundary(text, j, i):
                    in_sq = True
                elif ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth <= 0:
                        return False
            j += 1
        return depth > 0

    # 5. Unquoted value.
    span = text[i:target_start]
    if op_kind in ("eq", "cli_space"):
        return re.fullmatch(r"[A-Za-z0-9_.,:|~-]*", span) is not None

    # `yaml_colon` inside an open `{ ... }` flow mapping continues across newlines until `,` or `}`:
    if is_pos_in_open_flow_mapping(text, val_start):
        return flow_mapping_plain_reaches_target(text, i, target_start)

    if "\n" not in span:
        if find_unquoted_comment_offset(text, i, target_start) != -1:
            return False
        if "}" in span or FLOW_MAP_NEXT_KEY_RE.search(span):
            return False
        return True

    return False


def is_in_host_assigned_context(text: str, start: int) -> bool:
    """Scan forward strictly from candidate host/target/instance/job/expr assignments prior to `start`."""
    for hm in HOST_ASSIGN_START_RE.finditer(text, 0, start):
        if hm.group("yaml_colon") is not None:
            op_kind = "yaml_colon"
        elif hm.group("eq") is not None:
            op_kind = "eq"
        else:
            op_kind = "cli_space"
        if host_assignment_reaches_target(text, op_kind, hm.end(), start):
            return True
    return False


def line_has_unquoted_mapping_colon(after_dashes: str) -> bool:
    """Return True if `after_dashes` has a top-level unquoted YAML `key:` colon outside `#` comments."""
    if not after_dashes:
        return False
    comment_off = find_unquoted_comment_offset(after_dashes, 0, len(after_dashes))
    end = comment_off if comment_off != -1 else len(after_dashes)
    in_sq = in_dq = False
    bracket_depth = brace_depth = 0
    j = 0
    while j < end:
        ch = after_dashes[j]
        if in_dq:
            if ch == "\\":
                j += 2
                continue
            if ch == '"':
                in_dq = False
        elif in_sq:
            if after_dashes[j : j + 2] == "''":
                j += 2
                continue
            if ch == "'":
                in_sq = False
        else:
            if ch == '"' and is_yaml_quote_open_boundary(after_dashes, j, 0):
                in_dq = True
            elif ch == "'" and is_yaml_quote_open_boundary(after_dashes, j, 0):
                in_sq = True
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]" and bracket_depth > 0:
                bracket_depth -= 1
            elif ch == "{":
                brace_depth += 1
            elif ch == "}" and brace_depth > 0:
                brace_depth -= 1
            elif (
                bracket_depth == 0
                and brace_depth == 0
                and ch == ":"
                and (j + 1 == len(after_dashes) or after_dashes[j + 1].isspace())
            ):
                return True
        j += 1
    return False


def is_yaml_comment_from_ancestor(text: str, after_colon_abs: int, target_start: int) -> bool:
    """Return True if `target_start` lies in an unquoted YAML `#` comment relative to `after_colon_abs`."""
    n = len(text)
    anc_line_start = text.rfind("\n", 0, after_colon_abs) + 1
    nl = text.find("\n", after_colon_abs)
    anc_line_end = n if nl == -1 else nl

    in_block_scalar = False
    block_parent_col = 0
    block_content_col = None
    pending_block_parent_col = None
    in_sq = in_dq = False
    flow_brace_depth = 0
    flow_bracket_depth = 0

    scan_end = min(anc_line_end, target_start)
    comment_idx = -1
    j = after_colon_abs
    while j < scan_end:
        ch = text[j]
        if in_dq:
            if ch == "\\":
                j += 2
                continue
            if ch == '"':
                in_dq = False
        elif in_sq:
            if text[j : j + 2] == "''":
                j += 2
                continue
            if ch == "'":
                in_sq = False
        else:
            if ch == "`":
                bt_end = find_closed_markdown_inline_code_end(text, j, scan_end)
                if bt_end != -1:
                    j = bt_end
                    continue
            if ch == "#" and (j == 0 or text[j - 1].isspace()):
                if target_start <= anc_line_end:
                    return True
                comment_idx = j
                break
            if ch == '"' and is_yaml_quote_open_boundary(text, j, after_colon_abs):
                in_dq = True
            elif ch == "'" and is_yaml_quote_open_boundary(text, j, after_colon_abs):
                in_sq = True
            elif ch == "{":
                flow_brace_depth += 1
            elif ch == "}" and flow_brace_depth > 0:
                flow_brace_depth -= 1
            elif ch == "[":
                flow_bracket_depth += 1
            elif ch == "]" and flow_bracket_depth > 0:
                flow_bracket_depth -= 1
        j += 1

    if target_start <= anc_line_end:
        return False

    if not in_sq and not in_dq and flow_brace_depth == 0 and flow_bracket_depth == 0:
        anc_raw = text[anc_line_start : (comment_idx if comment_idx != -1 else anc_line_end)]
        if anc_raw.endswith("\r"):
            anc_raw = anc_raw[:-1]
        bs = line_opens_yaml_block_scalar(anc_raw)
        if bs is not None:
            in_block_scalar = True
            block_parent_col, block_content_col = bs
        elif anc_raw.strip():
            pending_block_parent_col = line_pending_yaml_value_parent_col(anc_raw)

    line_start = anc_line_end + 1
    while line_start <= target_start and line_start < n:
        nl = text.find("\n", line_start)
        line_end = n if nl == -1 else nl
        raw_line = text[line_start:line_end]
        raw_line_nocr = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        line_col, stripped = expand_leading_indent(raw_line_nocr)

        if in_block_scalar:
            if line_col == 0 and YAML_DOC_MARKER_RE.match(stripped):
                in_block_scalar = False
                block_content_col = None
                pending_block_parent_col = None
            elif not stripped:
                if target_start <= line_end:
                    return False
                line_start = line_end + 1
                continue
            else:
                if block_content_col is None:
                    if line_col > block_parent_col:
                        block_content_col = line_col
                    else:
                        in_block_scalar = False
                if in_block_scalar and line_col >= block_content_col:
                    if target_start <= line_end:
                        return False
                    line_start = line_end + 1
                    continue
                in_block_scalar = False
                block_content_col = None
                pending_block_parent_col = None

        scan_end = min(line_end, target_start)
        comment_idx = -1
        j = line_start
        while j < scan_end:
            ch = text[j]
            if in_dq:
                if ch == "\\":
                    j += 2
                    continue
                if ch == '"':
                    in_dq = False
            elif in_sq:
                if text[j : j + 2] == "''":
                    j += 2
                    continue
                if ch == "'":
                    in_sq = False
            else:
                if ch == "`":
                    bt_end = find_closed_markdown_inline_code_end(text, j, scan_end)
                    if bt_end != -1:
                        j = bt_end
                        continue
                if ch == "#" and (j == 0 or text[j - 1].isspace()):
                    if target_start <= line_end:
                        return True
                    comment_idx = j
                    break
                if ch == '"' and is_yaml_quote_open_boundary(text, j, line_start):
                    in_dq = True
                elif ch == "'" and is_yaml_quote_open_boundary(text, j, line_start):
                    in_sq = True
                elif ch == "{":
                    flow_brace_depth += 1
                elif ch == "}" and flow_brace_depth > 0:
                    flow_brace_depth -= 1
                elif ch == "[":
                    flow_bracket_depth += 1
                elif ch == "]" and flow_bracket_depth > 0:
                    flow_bracket_depth -= 1
            j += 1

        if target_start <= line_end:
            return False

        if not in_sq and not in_dq and flow_brace_depth == 0 and flow_bracket_depth == 0:
            code_part = text[line_start:comment_idx] if comment_idx != -1 else raw_line_nocr
            bs = line_opens_yaml_block_scalar(code_part, pending_block_parent_col)
            if bs is not None:
                in_block_scalar = True
                block_parent_col, block_content_col = bs
                pending_block_parent_col = None
            elif code_part.strip():
                pending_block_parent_col = line_pending_yaml_value_parent_col(code_part)
        else:
            pending_block_parent_col = None

        line_start = line_end + 1

    return False


def match_ancestor_host_key_after_colon(
    text: str,
    prev_start: int,
    prev_line: str,
    prev_eff_key_col: int,
    prev_after_dashes: str,
) -> int:
    """Return absolute index right after `:` if `prev_line` is a host mapping key, else `-1`."""
    if not prev_after_dashes:
        return -1
    m_anc = ANCESTOR_HOST_KEY_RE.match(prev_after_dashes)
    if m_anc:
        return prev_start + (len(prev_line) - len(prev_after_dashes)) + m_anc.end()
    if prev_after_dashes.startswith(":") and not prev_after_dashes.startswith("://"):
        q_pos = prev_start - 1
        while q_pos >= 0:
            q_start = text.rfind("\n", 0, q_pos) + 1
            q_line = text[q_start:q_pos]
            q_pos = q_start - 1
            _, q_stripped = expand_leading_indent(q_line)
            if not q_stripped or q_stripped.startswith("#"):
                continue
            _, _, q_eff_col, q_after_dashes = split_seq_dashes_and_eff_col(q_line)
            if q_eff_col == prev_eff_key_col and EXPLICIT_Q_HOST_KEY_LINE_RE.match(q_after_dashes):
                return prev_start + (len(prev_line) - len(prev_after_dashes)) + 1
            break
    return -1


def has_enclosing_host_key(text: str, line_start: int, target_start: int, cur_line: str) -> bool:
    """Walk upward across YAML block sequences and indented scalars with exact compact `- key:` columns."""
    cur_col, is_cur_seq, cur_eff_key_col, cur_after_dashes = split_seq_dashes_and_eff_col(cur_line)

    cur_after_colon = match_ancestor_host_key_after_colon(
        text, line_start, cur_line, cur_eff_key_col, cur_after_dashes
    )
    if cur_after_colon != -1:
        if (
            target_start >= cur_after_colon
            and not is_pos_in_open_flow_mapping(text, cur_after_colon)
            and not is_yaml_comment_from_ancestor(text, cur_after_colon, target_start)
        ):
            return True

    if cur_col == 0 and not is_cur_seq:
        return False

    has_mapping_boundary = (not is_cur_seq) and line_has_unquoted_mapping_colon(cur_after_dashes)
    ceiling_indent = cur_col
    in_seq_at_indent = cur_col if is_cur_seq else None
    pos = line_start - 1
    while pos >= 0:
        prev_start = text.rfind("\n", 0, pos) + 1
        prev_line = text[prev_start:pos]
        pos = prev_start - 1
        _, prev_stripped = expand_leading_indent(prev_line)
        if not prev_stripped or prev_stripped.startswith("#"):
            continue
        prev_col, prev_is_seq, prev_eff_key_col, prev_after_dashes = split_seq_dashes_and_eff_col(
            prev_line
        )
        if in_seq_at_indent is not None:
            if prev_col > in_seq_at_indent:
                continue
            if prev_col == in_seq_at_indent and prev_is_seq:
                continue
            if prev_after_dashes and prev_eff_key_col <= in_seq_at_indent:
                anc_after_colon = match_ancestor_host_key_after_colon(
                    text, prev_start, prev_line, prev_eff_key_col, prev_after_dashes
                )
                if (
                    anc_after_colon != -1
                    and not is_pos_in_open_flow_mapping(text, anc_after_colon)
                    and not is_yaml_comment_from_ancestor(text, anc_after_colon, target_start)
                ):
                    return True
            if line_has_unquoted_mapping_colon(prev_after_dashes):
                has_mapping_boundary = True
            ceiling_indent = prev_col
            in_seq_at_indent = prev_col if prev_is_seq else None
            if ceiling_indent == 0 and in_seq_at_indent is None:
                break
            continue

        if ceiling_indent == 0:
            break
        if prev_col >= ceiling_indent:
            continue
        # For pure scalar continuation lines (`has_mapping_boundary` False), any line indented deeper
        # than `- host:`'s dash column (`prev_col < ceiling_indent`) belongs to `- host:`; once an
        # intermediate mapping key boundary is crossed (`has_mapping_boundary` True), require
        # `prev_eff_key_col < ceiling_indent` so sibling keys under `- targets:` / `- host:` pass.
        bound_col = prev_eff_key_col if has_mapping_boundary else prev_col
        if prev_after_dashes and bound_col < ceiling_indent:
            anc_after_colon = match_ancestor_host_key_after_colon(
                text, prev_start, prev_line, prev_eff_key_col, prev_after_dashes
            )
            if (
                anc_after_colon != -1
                and not is_pos_in_open_flow_mapping(text, anc_after_colon)
                and not is_yaml_comment_from_ancestor(text, anc_after_colon, target_start)
            ):
                return True
        if line_has_unquoted_mapping_colon(prev_after_dashes):
            has_mapping_boundary = True
        ceiling_indent = prev_col
        in_seq_at_indent = prev_col if prev_is_seq else None
        if ceiling_indent == 0 and in_seq_at_indent is None:
            break
    return False


def is_bare_cctld_filename(text: str, start: int, end: int, parts: list, dom: str) -> bool:
    if not dom.endswith(CCTLD_FILE_SUFFIXES) or len(parts) != 2:
        return False
    if dom not in REPO_CCTLD_FILENAMES:
        return False
    prefix = text[:start]
    if prefix.endswith("."):
        return False
    if URL_AUTHORITY_PREFIX_RE.search(prefix) or AT_HOST_PREFIX_RE.search(prefix):
        return False
    suffix = text[end:]
    if (
        TRAILING_SUBLABEL_RE.match(suffix)
        or re.match(r"\.?:\d", suffix)
        or re.match(r"\.?/", suffix)
        or re.match(r"\.?\?", suffix)
    ):
        return False
    if is_inside_promql_label_fn(prefix):
        return False
    if is_in_host_assigned_context(text, start):
        return False
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", start)
    if line_end == -1:
        line_end = len(text)
    cur_line = text[line_start:line_end]
    if has_enclosing_host_key(text, line_start, start, cur_line):
        return False
    return True


def audit_ip_literals(name: str, text: str) -> None:
    for candidate in (
        (text, normalize_regex_escaped_dots(text))
        if REGEX_ESCAPED_DOT_RE.search(text)
        else (text,)
    ):
        for m in IPV4_RE.finditer(candidate):
            cand = m.group(1)
            try:
                ip = ipaddress.IPv4Address(cand)
            except ValueError:
                continue
            if not any(ip in net for net in ALLOWED_V4_NETS):
                raise ValueError(
                    f"{name}: non-RFC5737/loopback/overlay IPv4 literal forbidden: {cand}"
                )

        for m in IPV6_CAND_RE.finditer(candidate):
            cand6 = m.group(1)
            try:
                ip6 = ipaddress.IPv6Address(cand6)
            except ValueError:
                continue
            if not any(ip6 in net for net in ALLOWED_V6_NETS):
                raise ValueError(f"{name}: non-RFC3849/loopback/ULA IPv6 literal forbidden: {cand6}")


def audit_strict_host_label_value(name: str, text: str) -> None:
    """Audit a host/instance/server_name/job value with zero filename or ccTLD exemptions."""
    audit_ip_literals(name, text)
    for candidate in (
        (text, normalize_regex_escaped_dots(text))
        if REGEX_ESCAPED_DOT_RE.search(text)
        else (text,)
    ):
        for m in DOMAIN_RE.finditer(candidate):
            dom = m.group(1).lower()
            parts = dom.split(".")
            if all(part.isdigit() for part in parts):
                continue
            tld = parts[-1]
            if tld.isdigit() or len(tld) < 2:
                continue
            has_trailing_sublabel = TRAILING_SUBLABEL_RE.match(candidate[m.end(1) :]) is not None
            if has_trailing_sublabel or not (
                dom in ("example.com", "example.net", "example.org", "localhost")
                or dom.endswith(
                    (".example.com", ".example.net", ".example.org", ".example", ".localhost")
                )
            ):
                raise ValueError(
                    f"{name}: non-RFC2606 domain identifier forbidden in host/instance field: {dom!r}"
                )


def audit_promql_string_literal(name: str, text: str) -> None:
    """Audit a PromQL string literal (allowing `.prom` textfile suffixes, zero `.sh`/`.rs`/`.md` exemptions)."""
    audit_ip_literals(name, text)
    for candidate in (
        (text, normalize_regex_escaped_dots(text))
        if REGEX_ESCAPED_DOT_RE.search(text)
        else (text,)
    ):
        for m in DOMAIN_RE.finditer(candidate):
            dom = m.group(1).lower()
            parts = dom.split(".")
            if all(part.isdigit() for part in parts):
                continue
            tld = parts[-1]
            if tld.isdigit() or len(tld) < 2:
                continue
            has_trailing_sublabel = TRAILING_SUBLABEL_RE.match(candidate[m.end(1) :]) is not None
            if not has_trailing_sublabel and dom.endswith(NON_DOMAIN_SUFFIXES):
                continue
            if has_trailing_sublabel or not (
                dom in ("example.com", "example.net", "example.org", "localhost")
                or dom.endswith(
                    (".example.com", ".example.net", ".example.org", ".example", ".localhost")
                )
            ):
                raise ValueError(
                    f"{name}: non-RFC2606 domain identifier forbidden in PromQL string literal: {dom!r}"
                )


def audit_zero_pii_text(name: str, text: str) -> None:
    audit_ip_literals(name, text)
    scan_views = [(text, frozenset())]
    if REGEX_ESCAPED_DOT_RE.search(text):
        scan_views.append(normalize_regex_escaped_dots_with_offsets(text))
    for candidate, escaped_dot_offsets in scan_views:
        for m in DOMAIN_RE.finditer(candidate):
            dom = m.group(1).lower()
            parts = dom.split(".")
            if all(part.isdigit() for part in parts):
                continue
            tld = parts[-1]
            if tld.isdigit() or len(tld) < 2:
                continue
            if dom.endswith(NON_DOMAIN_SUFFIXES) or tld == "xxxxxx":
                continue
            span_has_escaped_dot = any(
                m.start(1) <= off < m.end(1) for off in escaped_dot_offsets
            )
            if not span_has_escaped_dot and is_bare_cctld_filename(
                candidate, m.start(1), m.end(1), parts, dom
            ):
                continue
            if dom.startswith(
                ("labels.", "annotations.", "global.", "authorization.", "tls_config.", "collector.")
            ):
                continue
            has_trailing_sublabel = TRAILING_SUBLABEL_RE.match(candidate[m.end(1) :]) is not None
            if not has_trailing_sublabel and dom in ("github.com", "prometheus.io"):
                continue
            if has_trailing_sublabel or not (
                dom in ("example.com", "example.net", "example.org", "localhost")
                or dom.endswith(
                    (".example.com", ".example.net", ".example.org", ".example", ".localhost")
                )
            ):
                raise ValueError(f"{name}: non-RFC2606 domain identifier forbidden: {dom!r}")


CHANGELOG_RULE_COUNT_RE = re.compile(
    r"`(\d+)`\s+zero-PII\s+(?:PromQL|Prometheus)\s+alert\s+rules"
)


def extract_topmost_changelog_section(cl_txt: str) -> str:
    headings = list(re.finditer(r"^## \[([^\]]+)\]", cl_txt, flags=re.MULTILINE))
    if not headings:
        return ""
    for idx, heading in enumerate(headings):
        start = heading.start()
        end = headings[idx + 1].start() if idx + 1 < len(headings) else len(cl_txt)
        sec = cl_txt[start:end]
        if heading.group(1).strip().lower() == "unreleased":
            if CHANGELOG_RULE_COUNT_RE.search(sec):
                return sec
            continue
        return sec
    return ""


def verify_changelog_rule_count(cl_txt: str, actual_count: int) -> None:
    top_sec = extract_topmost_changelog_section(cl_txt)
    for m_cnt in CHANGELOG_RULE_COUNT_RE.finditer(top_sec):
        cited = int(m_cnt.group(1))
        if cited != actual_count:
            raise ValueError(
                f"CHANGELOG.md topmost release section cites `{cited}` zero-PII alert rules, "
                f"but keelscale-alerts.rules.yml defines {actual_count}"
            )


# ── Self-test validator fail-closed behavior against negative mutations ──
def make_single_rule_yaml(
    expr: str,
    summary: str = "s",
    description: str = "d",
    alert: str = "TestAlert",
) -> str:
    return f"""
groups:
  - name: test_group
    rules:
      - alert: {alert}
        expr: '{expr}'
        for: 2m
        labels:
          severity: critical
        annotations:
          summary: "{summary}"
          description: "{description}"
"""


NEGATIVE_RULE_CASES = [
    ("same-prefix typo", make_single_rule_yaml("keel_control_nonexistent_typo_metric == 0"), "keel_control_nonexistent_typo_metric"),
    ("wrong-prefix typo keelscale_up", make_single_rule_yaml("keelscale_up == 0"), "keelscale_up"),
    ("wrong-prefix typo keel_derp_*", make_single_rule_yaml("keel_derp_clients_active == 0"), "keel_derp_clients_active"),
    ("wrong-prefix typo magicsoc_*", make_single_rule_yaml("rate(magicsoc_send_udp_error[5m]) > 1"), "magicsoc_send_udp_error"),
    ("mixed-case typo keelscaled_Up", make_single_rule_yaml("keelscaled_Up == 0"), "keelscaled_Up"),
    ("backtick string metric bypass", make_single_rule_yaml("up{job=`keel-control`} == 0 and bogus_metric == 1"), "bogus_metric"),
    ("function typo increse()", make_single_rule_yaml("increse(keel_control_reloads_total[5m]) > 0"), "increse"),
    ("external metric typo", make_single_rule_yaml("node_textfile_mtime_second > 300"), "node_textfile_mtime_second"),
    ("label-name typo resul", make_single_rule_yaml('increase(keel_control_reloads_total{resul="err"}[5m]) > 0'), "resul"),
    ("unexpected label on keelscaled_up", make_single_rule_yaml('keelscaled_up{bad="1"} == 0'), "bad"),
    ("scrape label typo jobs", make_single_rule_yaml('up{jobs=~"keel.*"} == 0'), "jobs"),
    ("closed-enum value typo result=error", make_single_rule_yaml('increase(keel_control_reloads_total{result="error"}[5m]) > 0'), "error"),
    ("derper handshake shadowed enum result=tls", make_single_rule_yaml('rate(keel_derper_handshakes_total{result="tls"}[5m]) > 1'), "tls"),
    ("derper handshake result=err vs error", make_single_rule_yaml('rate(keel_derper_handshakes_total{result="err"}[5m]) > 1'), "err"),
    ("gauge inside increase()", make_single_rule_yaml("increase(keelscaled_up[5m]) > 0"), "requires a counter"),
    ("gauge inside rate()", make_single_rule_yaml("rate(keel_control_nodes_online[5m]) > 0"), "requires a counter"),
    (
        "dropped instance label after max by (job)",
        make_single_rule_yaml('max by (job) (up{job=~"keel-control.*"}) == 0', summary="down {{ $labels.instance }}"),
        "$labels.instance",
    ),
    (
        "nonexistent annotation label",
        make_single_rule_yaml("keelscaled_up == 0", description="bad {{ $labels.nonexistent }}"),
        "$labels.nonexistent",
    ),
    (
        "private ccTLD instance= matcher in PromQL expr",
        make_single_rule_yaml('up{instance="corp.sh"} == 0'),
        "corp.sh",
    ),
    (
        "private ccTLD instance=~ regex matcher in PromQL expr",
        make_single_rule_yaml('up{instance=~"foo|corp.rs"} == 0'),
        "corp.rs",
    ),
    (
        "private ccTLD rule labels.instance",
        make_single_rule_yaml("keelscaled_up == 0").replace(
            "severity: critical", "severity: critical\n          instance: corp.sh"
        ),
        "corp.sh",
    ),
    (
        "private ccTLD rule labels.host folded scalar",
        make_single_rule_yaml("keelscaled_up == 0").replace(
            "severity: critical", "severity: critical\n          host: >-\n            relay\n            corp.sh"
        ),
        "corp.sh",
    ),
    (
        "regex-escaped dot ccTLD in PromQL instance=~",
        make_single_rule_yaml('up{instance=~"corp\\\\.sh:9100"} == 0'),
        "corp.sh",
    ),
    (
        "backtick regex-escaped dot 3-label ccTLD in PromQL instance=~",
        make_single_rule_yaml("up{instance=~`control\\.corp\\.rs:9093`} == 0"),
        "control.corp.rs",
    ),
    (
        "bracket-escaped dot ccTLD in PromQL instance!~",
        make_single_rule_yaml('up{instance!~"corp[.]rs:9093"} == 0'),
        "corp.rs",
    ),
    (
        "regex-escaped RFC1918 IP in PromQL instance=~",
        make_single_rule_yaml('up{instance=~"10\\\\.20\\\\.30\\\\.40:9100"} == 0'),
        "10.20.30.40",
    ),
    (
        "underscore ccTLD host in PromQL instance=",
        make_single_rule_yaml('up{instance="edge_hk.sh:9100"} == 0'),
        "edge_hk.sh",
    ),
    (
        "private ccTLD in label_replace()",
        make_single_rule_yaml('label_replace(up, "instance", "corp.sh", "job", ".*") == 0'),
        "corp.sh",
    ),
    (
        "repo filename abused in label_replace()",
        make_single_rule_yaml('label_replace(up, "instance", "queries.rs", "job", ".*") == 0'),
        "queries.rs",
    ),
    (
        "private ccTLD in up{job=...}",
        make_single_rule_yaml('up{job="corp.sh"} == 0'),
        "corp.sh",
    ),
    (
        "repo filename abused in up{job=...}",
        make_single_rule_yaml('up{job="queries.rs"} == 0'),
        "queries.rs",
    ),
    (
        "repo filename abused in rule.labels.job",
        make_single_rule_yaml("keelscaled_up == 0").replace(
            "severity: critical", "severity: critical\n          job: queries.rs"
        ),
        "queries.rs",
    ),
    (
        "bracket-backslash-escaped dot [\\\\.] ccTLD in PromQL instance=~",
        make_single_rule_yaml('up{instance=~"corp[\\\\.]sh:9100"} == 0'),
        "corp.sh",
    ),
    (
        "backtick bracket-escaped dot [\\.] ccTLD in PromQL instance=~",
        make_single_rule_yaml("up{instance=~`corp[\\.]rs:9093`} == 0"),
        "corp.rs",
    ),
    (
        "bracket-backslash-escaped RFC1918 IP in PromQL instance=~",
        make_single_rule_yaml('up{instance=~"10[\\\\.]20[\\\\.]30[\\\\.]40:9100"} == 0'),
        "10.20.30.40",
    ),
    (
        "Punycode IDN TLD in PromQL instance=",
        make_single_rule_yaml('up{instance="edge_hk.xn--fiqs8s:9100"} == 0'),
        "edge_hk.xn--fiqs8s",
    ),
    (
        "nested label_replace(rate(...), ...) abusing repo filename",
        make_single_rule_yaml(
            'label_replace(rate(keel_control_reloads_total[5m]), "instance", "queries.rs", "job", ".*") > 0'
        ),
        "queries.rs",
    ),
    (
        "nested label_join(sum(...), ...) abusing repo filename",
        make_single_rule_yaml('label_join(sum(up), "host", ".", "queries.rs") > 0'),
        "queries.rs",
    ),
    (
        "repo filename in non-host label matcher inside expr",
        make_single_rule_yaml('keelscaled_build_info{version="queries.rs"} == 0'),
        "queries.rs",
    ),
    (
        "repo script filename in node_textfile_mtime_seconds{file=...}",
        make_single_rule_yaml('node_textfile_mtime_seconds{file="export-node-metrics.sh"} > 300'),
        "export-node-metrics.sh",
    ),
]

for case_desc, bad_yaml, expected_substr in NEGATIVE_RULE_CASES:
    try:
        validate_rules_doc(parse_yaml_subset(bad_yaml))
    except ValueError as exc:
        if expected_substr not in str(exc):
            raise SystemExit(
                f"negative self-test ({case_desc}) raised unexpected error {exc!r} (wanted {expected_substr!r})"
            )
    else:
        raise SystemExit(f"validator failed to reject negative rule case: {case_desc}")

# Positive self-tests ensuring valid `keel_derper_handshakes_total` and `keel_control_rpc_requests_total`
# closed-enum values (e.g. `result="error"`, `result="unauthorized"`) are accepted cleanly.
for pos_expr in (
    'rate(keel_derper_handshakes_total{result="error"}[5m]) > 1',
    'rate(keel_derper_handshakes_total{result="unauthorized"}[5m]) > 1',
    'rate(keel_control_rpc_requests_total{endpoint="register",result="rate_limited"}[5m]) > 1',
):
    validate_rules_doc(parse_yaml_subset(make_single_rule_yaml(pos_expr)))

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
    validate_rules_doc(parse_yaml_subset(dup_alert_yaml))
except ValueError as exc:
    assert "duplicate alert name" in str(exc), exc
else:
    raise SystemExit("validator failed to reject duplicate alert names!")

bad_plain_http_wan_cfg = """
global:
  scrape_interval: 15s
  evaluation_interval: 15s
rule_files:
  - /etc/prometheus/rules/keelscale-alerts.rules.yml
scrape_configs:
  - job_name: keel-control
    scheme: http
    static_configs:
      - targets: ["127.0.0.1:9091"]
  - job_name: node-exporter-wan-insecure
    scheme: http
    static_configs:
      - targets: ["198.51.100.20:9100"]
  - job_name: keel-derper-remote
    scheme: https
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/tok
    tls_config:
      ca_file: /etc/prometheus/certs/ca.pem
    static_configs:
      - targets: ["198.51.100.30:9093"]
"""
try:
    validate_prom_cfg_doc(parse_yaml_subset(bad_plain_http_wan_cfg))
except ValueError as exc:
    assert "198.51.100.20:9100" in str(exc), exc
else:
    raise SystemExit("validator failed to reject plain-HTTP WAN scrape target 198.51.100.20:9100!")

bad_unauthed_overlay_daemon_cfg = bad_plain_http_wan_cfg.replace(
    "198.51.100.20:9100", "100.64.0.20:9092"
)
try:
    validate_prom_cfg_doc(parse_yaml_subset(bad_unauthed_overlay_daemon_cfg))
except ValueError as exc:
    assert "authorization.credentials_file" in str(exc), exc
else:
    raise SystemExit("validator failed to reject unauthenticated non-loopback :9092 scrape target!")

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

# Negative self-tests for ccTLD domains/URLs/targets (`.sh`, `.rs`, `.md`) — testing BOTH non-repo
# ccTLDs (`corp.sh`, `edge_hk.sh`, `api_1.rs`) AND real repo filenames (`queries.rs`, `README.md`)
# abused in host/URL/target/PromQL positions — plus positive bare-repo-filename checks.
for neg_cctld_case in (
    "https://control.corp.sh",
    "https://corp.sh",
    "https://queries.rs",
    "http://corp.rs/metrics",
    "wss://relay.md/derp",
    "//corp.sh/metrics",
    "//readme.md/api",
    "derp.corp.rs:9093",
    "corp.rs:9093",
    "queries.rs:9093",
    '"relay.sh.:9093"',
    '"queries.rs.:9093"',
    "corp.rs./metrics",
    "readme.md./metrics",
    "api.internal.md",
    "control.corp.sh",
    "bare unreferenced non-repo domain corp.sh in prose",
    "server_name: corp.sh",
    "server_name: queries.rs",
    '"server_name": corp.sh',
    '\'server_name\': "queries.rs"',
    "server_name: |-\n  corp.sh",
    "server_name: |2-\n  queries.rs",
    "server_name: |-2\n  queries.rs",
    "server_name: >2+\n  queries.rs",
    "server_name: !!str |-\n  corp.sh",
    "server_name: !!str |-\n  queries.rs",
    "  server_name: |-\n\tqueries.rs",
    "server_name:\n  corp.rs",
    'server_name:\n  "queries.rs"',
    "server_name:\n  'queries.rs'",
    'labels:\n  host: |-\n    "queries.rs"',
    "labels:\n  host: >-\n    relay\n    queries.rs",
    "labels:\n  host: >-\n    relay queries.rs",
    "labels:\n  host: primary\n    corp.sh",
    "labels:\n  host: primary\n    queries.rs",
    "host: 'relay''s\n  corp.sh'",
    "host: 'relay''s\n  queries.rs'",
    "labels: {\n  host:\n  corp.sh\n}",
    "labels: {\n  host:\n  queries.rs\n}",
    "labels:\n  instance: queries.rs",
    'Prometheus node\'s config:\ntargets: [\n  "127.0.0.1:9091",\n  "corp.rs"\n]',
    'Prometheus node\'s config:\ntargets: [\n  "127.0.0.1:9091",\n  "queries.rs"\n]',
    'targets: ["queries.rs"]',
    'targets: ["127.0.0.1:9091", "queries.rs"]',
    'targets: [\n  "127.0.0.1:9091",\n  "queries.rs"\n]',
    'targets:\n  ["127.0.0.1:9091", "queries.rs"]',
    'targets: !!seq [\n  "corp.rs"\n]',
    'targets: !!seq [\n  "queries.rs"\n]',
    "targets: &t\n  - \"127.0.0.1:9091\"\n  - corp.md",
    "targets: &t\n  - \"127.0.0.1:9091\"\n  - readme.md",
    "- - targets:\n      - queries.rs",
    "targets:\n  - readme.md",
    'targets:\n  - "127.0.0.1:9091"\n  - readme.md',
    'targets:\n  - "127.0.0.1:9091"\n  - "queries.rs"',
    'targets:\n- "127.0.0.1:9091"\n- export-node-metrics.sh',
    "static_configs:\n  - targets:\n      - '127.0.0.1:9091'\n      - readme.md",
    "expr: 'up{instance=\"queries.rs\"} == 0'",
    "expr: 'up{instance=~\"foo|queries.rs\"} == 0'",
    "expr: 'up{instance!=\"queries.rs\"} == 0'",
    "expr: 'up{instance!~\"foo|readme.md\"} == 0'",
    'expr: "up{instance=\\"corp.sh\\"} == 0"',
    'expr: "up{instance=\\"queries.rs\\"} == 0"',
    "expr: 'up{instance=''corp.sh''} == 0'",
    "expr: 'up{instance=''queries.rs''} == 0'",
    'up{\ninstance=~\n"foo|queries.rs"\n} == 0',
    'labels: {\nhost:\n"queries.rs"\n}',
    "expr: 'up{instance=~\"corp\\\\.sh:9100\"} == 0'",
    "expr: 'up{instance=~`control\\.corp\\.rs:9093`} == 0'",
    "expr: 'up{instance=~\"corp[.]rs:9093\"} == 0'",
    "expr: 'up{instance=~\"10\\\\.20\\\\.30\\\\.40:9100\"} == 0'",
    "expr: 'up{instance=\"edge_hk.sh:9100\"} == 0'",
    "expr: 'label_replace(up, \"instance\", \"corp.sh\", \"job\", \".*\") == 0'",
    "expr: 'label_replace(up, \"instance\", \"queries.rs\", \"job\", \".*\") == 0'",
    "expr: 'up{job=\"corp.sh\"} == 0'",
    "expr: 'up{job=\"queries.rs\"} == 0'",
    "--host=queries.rs",
    "--host=foo,queries.rs",
    "--host queries.rs",
    '--host "relay queries.rs"',
    'cmd --host=\\"queries.rs\\"',
    'HOST="queries.rs"',
    'INSTANCE="queries.rs"',
    "https://api_1.rs",
    "https://api_1.corp.rs",
    "https://node_1.foo.sh?x=1",
    "ssh root@node_1.corp.sh",
    "ssh root@queries.rs",
    "node_1.queries.rs",
    ".queries.rs",
    "bad-.queries.rs",
    "export-node-metrics.sh?token=abc",
    "export-node-metrics.sh.?token=abc",
    # Fix Round 4: `#` comment edge cases & multi-word plain host values
    "server_name:#queries.rs",
    "host: primary queries.rs",
    "host: primary, queries.rs",
    "# https://queries.rs",
    "# root@queries.rs",
    "# queries.rs:9093",
    "# queries.rs/metrics",
    "# queries.rs?x=1",
    "# corp.sh",
    "server_name: |-\n  # queries.rs",
    'targets:\n  - "foo\n    # export-node-metrics.sh"',
    # Fix Round 4: Punycode IDN TLDs (`xn--...`) & 3rd+ label suffixes after 2-label repo filenames
    "https://corp.xn--fiqs8s",
    "relay.xn--j6w193g:9093",
    'up{instance="edge_hk.xn--fiqs8s:9100"} == 0',
    "labels:\n  host: corp.xn--p1ai",
    "https://evil.example.com.xn--fiqs8s",
    "queries.rs.xn--fiqs8s",
    "relay.rs.node_1",
    "derp.rs.s3-ap",
    "queries.rs.123",
    "evil.example.com.node_1",
    # Fix Round 4: `[\\.]` / `[\.]` escaped dots & escaped dots inside repo filenames
    'up{instance=~"corp[\\\\.]sh:9100"} == 0',
    "up{instance=~`corp[\\.]rs:9093`} == 0",
    "10[\\.]20[\\.]30[\\.]40",
    "queries\\\\.rs",
    "relay[.]rs",
    "derp[\\\\.]rs",
    "see export-node-metrics.sh and queries\\\\.rs",
    # Fix Round 4: `job` / `job_name` / `expr` & nested `label_replace` / `label_join`
    "job_name: corp.sh",
    "job_name: relay.rs",
    "job-name: queries.rs",
    "labels:\n  job: queries.rs",
    "expr: 'keelscaled_build_info{version=\"queries.rs\"} == 0'",
    'expr: "up{instance=\\"foo|\n  queries.rs\\"} == 0"',
    "expr: 'up{instance=''foo|\n  queries.rs''} == 0'",
    '"up{instance=\\"foo|\n  queries.rs\\"} == 0"',
    '"up{instance=\\"a\\\\\\"b|\n  queries.rs\\"} == 0"',
    "'up{instance=''foo\\''s|\n  queries.rs''} == 0'",
    'label_replace(rate(keel_control_reloads_total[5m]), "instance", "queries.rs", "job", ".*")',
    'label_join(sum(up), "host", ".", "queries.rs")',
    'label_join(sum(up), "host", ")", "queries.rs")',
    # Fix Round 4: > 4 KiB flow sequence, YAML single-quote '''queries.rs', anchors/tags, `? key`, shell `\\\n`
    'targets: [\n' + '  "127.0.0.1:9091",\n' * 300 + '  "queries.rs"\n]',
    "host: '''queries.rs'",
    'targets: !!seq[\n  "queries.rs"\n]',
    'targets: &t[\n  "queries.rs"\n]',
    'targets: !<seq> [\n  "queries.rs"\n]',
    'server_name: !!str"foo\nqueries.rs"',
    'server_name: !!str"queries.rs"',
    "&h host: queries.rs",
    "!!str server_name: |-\n  queries.rs",
    "&t targets:\n  - queries.rs",
    "? host\n: queries.rs",
    "? host\n: |-\n  queries.rs",
    "? targets\n:\n  - queries.rs",
    "keel --host \\\n  queries.rs",
    'keel --host \\\n  "queries.rs"',
    "HOST=\\\nqueries.rs",
    # Fix Round 4: flow-mapping `{ ... }` multiline plain values & compact `- host: |-` continuations
    "labels: { host: primary\n  queries.rs }",
    "labels: {\n  host:\n  relay\n  queries.rs\n}",
    "Prometheus node's config:\nlabels: {\n  host: primary\n  queries.rs\n}",
    "items:\n  - host: |-\n   queries.rs",
    "items:\n  - host: |-\n    queries.rs",
    "items:\n  - host: relay\n    queries.rs",
    "items:\n  -   host: |-\n     queries.rs",
    # Fix Round 5: sequence-item block scalars (`- |-`, `- >-`), mid-token apostrophe quote boundaries
    # (`a'b`, `node's`), and YAML/CLI doubled single quotes `''...''` inside `label_join` / `label_replace`
    "static_configs:\n  - targets:\n      - |-\n        # queries.rs",
    "static_configs:\n  - targets:\n      - >-\n        relay\n        # export-node-metrics.sh",
    "static_configs:\n  - targets:\n      - &a !!str |2-\n        # queries.rs",
    "items:\n  - host: |2-\n      localhost\n      # queries.rs",
    "targets:\n  - a'b\n  - '127.0.0.1:9100\n    # queries.rs'",
    'targets:\n  - a\'b\n  - "127.0.0.1:9100\'\n    # export-node-metrics.sh"',
    "labels: { note: node's, host: primary\n  queries.rs }",
    "note: node's { host: primary\n  queries.rs }",
    "'label_join(sum(up), ''host'', '')'', ''queries.rs'')'",
    "query: 'label_join(sum(up), ''host'', '')'', ''queries.rs'')'",
    "curl -G --data-urlencode 'query=label_join(sum(up), ''host'', '')'', ''queries.rs'')' http://127.0.0.1:9090/api/v1/query",
    "label_join(sum(up), 'host', '', 'queries.rs')",
    "'label_join(sum(up), ''host'', '''', ''queries.rs'')'",
    "'label_join(sum(up), ''foo\\''s'', '')'', ''queries.rs'')'",
    "curl -G -d'query=label_join(sum(up), ''queries.rs'', '')'', ''job'')' http://127.0.0.1:9090/api/v1/query",
    # T6-P1 negative cases: compact `- key: |-` / `- key: |2-` column accounting and next-line block scalar header
    "items:\n  - note: |-\n    labels: { host: primary\n      queries.rs }",
    "rules:\n  - expr: |2-\n      keelscaled_up == 0\n    labels: { host: primary\n      queries.rs }",
    "server_name:\n  |-\n    # queries.rs",
    # T6-P2 negative cases: mid-plain-scalar apostrophe and closed Markdown inline code `` ` ' ` ``
    "targets:\n  - --'b\n  - '127.0.0.1:9100\n    # queries.rs'",
    "targets:\n  - a:'b\n  - '127.0.0.1:9100\n    # queries.rs'",
    "targets:\n  - (node)'s\n  - '127.0.0.1:9100\n    # queries.rs'",
    "targets:\n  - foo 'bar\n  - '127.0.0.1:9100\n    # queries.rs'",
    "labels: { note: foo 'bar, host: primary\n  queries.rs }",
    "Note ` ' ` quote in Markdown:\nlabels: { host: primary\n  queries.rs }",
    "Note ` ' ` quote in Markdown:\nlabel_join(sum(up), 'host', '', 'queries.rs')",
    # T6-P3 negative cases: quote/bracket-aware arg-1 scan, CLI `-d'...'`, Markdown backtick, block-scalar multiline quote
    'curl -G -d\'query=label_join(up{job="keel"}, \'\'host\'\', \'\')\'\', \'\'queries.rs\'\')\' http://127.0.0.1:9090/api/v1/query',
    "curl -G -d'query=label_join(sum by (a, b) (up), ''host'', '')'', ''queries.rs'')' http://127.0.0.1:9090/api/v1/query",
    "curl -G -d'query=label_join(sum(up), '\\''host'\\'', '\\'')'\\'', '\\''queries.rs'\\'')' http://127.0.0.1:9090/api/v1/query",
    'Run `\'label_join(up{job="keel"}, \'\'host\'\', \'\')\'\', \'\'queries.rs\'\')\'`',
    'example: |-\n  curl -G --data-urlencode \'query=\n    label_join(up{job="keel"}, \'\'host\'\', \'\')\'\', \'\'queries.rs\'\')\'',
    "label_join(max by (job, instance) (up), ''host'', '')'', ''queries.rs'')",
):
    try:
        audit_zero_pii_text("neg-cctld", neg_cctld_case)
    except ValueError:
        pass
    else:
        raise SystemExit(f"zero-PII auditor failed to reject ccTLD domain/URL/target: {neg_cctld_case!r}")

for pos_filename_case in (
    "run `sh scripts/test-prometheus-packaging.sh` and `/usr/local/bin/export-node-metrics.sh`",
    "relative `./export-node-metrics.sh` and `../README.md` and `crates/ts_magicsock/src/relay_server.rs`",
    "defined in `src/derper/metrics.rs` and See queries.rs. End of sentence. README.md explains more.",
    "documented in `packaging/prometheus/README.md#threshold-tuning-notes`",
    "upstream docs at https://github.com/viogus/keelscale/blob/main/README.md",
    "// Rust comment referencing queries.rs and node's ARCHITECTURE.md",
    (
        "static_configs:\n"
        "  - targets:\n"
        '      - "127.0.0.1:9100"\n'
        "    labels:\n"
        "      collector_script: export-node-metrics.sh\n"
    ),
    (
        "items:\n"
        "  - - targets:\n"
        '        - "127.0.0.1:9100"\n'
        "      labels:\n"
        "        collector_script: export-node-metrics.sh\n"
    ),
    # Fix Round 4 positive cases: YAML `#` comments, YAML 1.2 `''` / `'foo\'`, flow-mapping siblings,
    # compact `- targets:` / `- host:` sibling keys, and mixed unescaped repo filename + escaped RFC 2606
    "server_name: control.example.com # see README.md",
    "labels: { host: localhost, collector_script: export-node-metrics.sh }",
    "labels: {\n  host: localhost,\n  collector_script: export-node-metrics.sh\n}",
    (
        "static_configs:\n"
        "  - targets:\n"
        "      # populated via export-node-metrics.sh\n"
        '      - "127.0.0.1:9100"\n'
    ),
    'static_configs:\n  - targets: ["127.0.0.1:9100"] # via export-node-metrics.sh\n',
    "expr: 'keelscaled_up == 0' # verified by test-prometheus-packaging.sh",
    "server_name: '' # see README.md",
    "labels: { host: '', collector_script: export-node-metrics.sh }",
    "labels: { host: 'foo\\', collector_script: export-node-metrics.sh }",
    (
        "static_configs:\n"
        "  - targets:\n"
        '      - "127.0.0.1:9100"\n'
        "    note: |-\n"
        "      export-node-metrics.sh\n"
    ),
    (
        "static_configs:\n"
        "  - host: localhost\n"
        "    collector_script: export-node-metrics.sh\n"
    ),
    "see export-node-metrics.sh and derp\\.example\\.com",
    "HOST=\n./export-node-metrics.sh",
    # Fix Round 5 positive cases: terminated compact `- host: |-` / `- expr: |-` sibling `#` comments,
    # mid-token apostrophe before `#` comment / flow-map comma, `{` inside YAML block scalar, and
    # closed outer single-quoted `label_join(..., ''...'' )` before trailing `#` comment
    "items:\n  - host: |-\n      localhost\n    # see README.md\n    port: 9091",
    "rules:\n  - expr: |-\n      keelscaled_up == 0\n    # verified by test-prometheus-packaging.sh\n    alert: TestAlert",
    (
        "static_configs:\n"
        "  - targets:\n"
        "      - |-\n"
        "        127.0.0.1:9100\n"
        "      # populated via export-node-metrics.sh\n"
    ),
    "job_name: node's-exporter # see README.md",
    "labels: { host: node's, collector_script: export-node-metrics.sh }",
    "description: |-\n  if (bad) {\nhost: localhost\nnote: see README.md",
    "---\ndescription: |-\n  {\n---\nhost: localhost\nnote: see README.md",
    "'label_join(sum(up), ''host'', '')'', ''example.com'') == 0' # see export-node-metrics.sh",
    # T6-P1 positive cases: terminated compact `- host: |2-` / empty `- host: |-` sibling comment and next-line `|-`
    "items:\n  - host: |2-\n      localhost\n    # queries.rs",
    "items:\n  - host: |-\n    # see README.md\n    port: 9091",
    "description:\n  |-\n    if (bad) {\nhost: localhost\nnote: see README.md",
    "Note:\n> blockquote line\nhost: localhost\nnote: see README.md",
    # T6-P2 positive cases: mid-plain-scalar apostrophe before `#` comment and closed Markdown inline `` `{` ``
    "job_name: foo 'bar # see README.md",
    "job_name: (node)'s-exporter # see README.md",
    "In PromQL `{` opens a label selector.\nhost: localhost\nnote: see README.md",
    # T6-P3 positive case: normal single-quoted `label_join` with empty separator before trailing `#` comment
    "label_join(sum(up), 'host', '', 'example.com') # see export-node-metrics.sh",
):
    audit_zero_pii_text("pos-filename", pos_filename_case)

# Negative & positive self-tests for `validate_prom_cfg_doc` hostname and `tls_config.server_name` RFC 2606 checks.
base_valid_prom_cfg = """
global:
  scrape_interval: 15s
  evaluation_interval: 15s
rule_files:
  - /etc/prometheus/rules/keelscale-alerts.rules.yml
scrape_configs:
  - job_name: keel-control
    scheme: http
    static_configs:
      - targets: ["localhost.:9091"]
  - job_name: node-exporter
    scheme: http
    static_configs:
      - targets: ["127.0.0.1:9100"]
  - job_name: keel-derper-remote
    scheme: https
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/tok
    tls_config:
      ca_file: /etc/prometheus/certs/ca.pem
      server_name: derp1.example.com.
    static_configs:
      - targets: ["derp1.example.com.:9093"]
"""
validate_prom_cfg_doc(parse_yaml_subset(base_valid_prom_cfg))

for bad_prom_host_cfg, expected_err in (
    (
        base_valid_prom_cfg.replace("server_name: derp1.example.com.", "server_name: |-\n        corp.sh"),
        "tls_config.server_name",
    ),
    (
        base_valid_prom_cfg.replace("server_name: derp1.example.com.", '"server_name": corp.rs'),
        "tls_config.server_name",
    ),
    (
        base_valid_prom_cfg.replace("server_name: derp1.example.com.", 'server_name: ""'),
        "tls_config.server_name",
    ),
    (
        base_valid_prom_cfg.replace('targets: ["derp1.example.com.:9093"]', 'targets: ["relay.sh.:9093"]'),
        "non-RFC2606 hostname",
    ),
    (
        base_valid_prom_cfg.replace('targets: ["derp1.example.com.:9093"]', 'targets: ["corp.rs:9093"]'),
        "non-RFC2606 hostname",
    ),
    (
        base_valid_prom_cfg.replace(
            'targets: ["127.0.0.1:9100"]',
            'targets: ["127.0.0.1:9100"]\n        labels:\n          host: corp.sh',
        ),
        "static_configs.labels.host",
    ),
    (
        base_valid_prom_cfg.replace(
            'targets: ["127.0.0.1:9100"]',
            'targets: ["127.0.0.1:9100"]\n        labels:\n          instance: corp.rs',
        ),
        "static_configs.labels.instance",
    ),
    (
        base_valid_prom_cfg.replace(
            "  evaluation_interval: 15s",
            "  evaluation_interval: 15s\n  external_labels:\n    host: corp.sh",
        ),
        "global.external_labels.host",
    ),
    (
        base_valid_prom_cfg.replace(
            "  evaluation_interval: 15s",
            "  evaluation_interval: 15s\n  external_labels:\n    job: queries.rs",
        ),
        "global.external_labels.job",
    ),
    (
        base_valid_prom_cfg.replace(
            'targets: ["127.0.0.1:9100"]',
            'targets: ["127.0.0.1:9100"]\n        labels:\n          job: queries.rs',
        ),
        "static_configs.labels.job",
    ),
    (
        base_valid_prom_cfg.replace(
            'targets: ["127.0.0.1:9100"]',
            'targets: ["127.0.0.1:9100"]\n        labels:\n          host: corp.xn--p1ai',
        ),
        "static_configs.labels.host",
    ),
    (
        base_valid_prom_cfg.replace("job_name: node-exporter", "job_name: corp.sh"),
        "scrape_configs.job_name",
    ),
    (
        base_valid_prom_cfg.replace("job_name: node-exporter", "job_name: relay.rs"),
        "scrape_configs.job_name",
    ),
):
    try:
        validate_prom_cfg_doc(parse_yaml_subset(bad_prom_host_cfg))
    except ValueError as exc:
        assert expected_err in str(exc), (expected_err, exc)
    else:
        raise SystemExit(
            f"validate_prom_cfg_doc failed to reject non-RFC2606 host/server_name case ({expected_err}):\n{bad_prom_host_cfg}"
        )

# Positive & negative self-tests for YAML subset features:
# uppercase TRUE/FALSE, `---`/`...` markers, quoted mapping keys, variable `-   key: val` indent,
# and block scalars (`|`, `|-`, `|+`, `>`, `>-`, `>+`) in mappings and sequence items.
assert parse_scalar("TRUE") is True, "expected TRUE -> True"
assert parse_scalar("FALSE") is False, "expected FALSE -> False"
assert parse_scalar('"TRUE"') == "TRUE", 'expected quoted "TRUE" -> str'
assert parse_scalar("'FALSE'") == "FALSE", "expected quoted 'FALSE' -> str"

yaml_subset_doc = parse_yaml_subset(
    """# leading comment
---
"quoted_top": TRUE
'single_quoted:key': FALSE
'escaped''quote': 42
block_keep: |+
  alpha
  beta

seq_blocks:
  - |-
    item1_a
    item1_b
  - >+
    folded_a
    folded_b

  -   "alert": VariableIndentAlert
      'expr': >-
        keelscaled_up
        == 0
      "notes": |
        line1
        line2
      nested:
        "inner_flag": TRUE
  -   lead_block: |-
        first_key_block_1
        first_key_block_2
      sibling: ok
...
# trailing comment
"""
)
assert yaml_subset_doc["quoted_top"] is True, yaml_subset_doc
assert yaml_subset_doc["single_quoted:key"] is False, yaml_subset_doc
assert yaml_subset_doc["escaped'quote"] == 42, yaml_subset_doc
assert yaml_subset_doc["block_keep"] == "alpha\nbeta\n\n", repr(yaml_subset_doc["block_keep"])
assert yaml_subset_doc["seq_blocks"][0] == "item1_a\nitem1_b", repr(yaml_subset_doc["seq_blocks"][0])
assert yaml_subset_doc["seq_blocks"][1] == "folded_a folded_b\n\n", repr(yaml_subset_doc["seq_blocks"][1])
assert yaml_subset_doc["seq_blocks"][2] == {
    "alert": "VariableIndentAlert",
    "expr": "keelscaled_up == 0",
    "notes": "line1\nline2\n",
    "nested": {"inner_flag": True},
}, yaml_subset_doc["seq_blocks"][2]
assert yaml_subset_doc["seq_blocks"][3] == {
    "lead_block": "first_key_block_1\nfirst_key_block_2",
    "sibling": "ok",
}, yaml_subset_doc["seq_blocks"][3]

for bad_yaml_doc_case in (
    "---\na: 1\n---\nb: 2\n",
    "---\na: 1\n...\nb: 2\n",
    '"": "bar"\n',
    "'': 1\n",
    '"foo"bar: 1\n',
    'items:\n  - "": "bar"\n',
    "items:\n  - '': 1\n",
    'items:\n  - "foo"bar: 1\n',
    "items:\n  - 'foo'bar: 1\n",
    'items:\n  - "": |-\n      body\n',
    'items:\n  - "foo"bar: |-\n      body\n',
    "items:\n  - [a]: 1\n",
    'a: "foo" "bar"\n',
    "a: 'foo' 'bar'\n",
    'a: "foo"bar\n',
    "a: 'foo'bar\n",
    'items:\n  - "foo" "bar"\n',
    "items:\n  - 'foo' 'bar'\n",
    'items: ["foo" "bar"]\n',
):
    try:
        parse_yaml_subset(bad_yaml_doc_case)
    except YamlError:
        pass
    else:
        raise SystemExit(
            f"parse_yaml_subset failed to reject invalid YAML construct: {bad_yaml_doc_case!r}"
        )

# Self-test `find_rust_brace_block_end` with hex/unicode/escaped char literals + lifetimes.
rust_brace_fixture = (
    "for (v, lbl) in MyEnum::ALL {\n"
    "    let arr = ['\\x7b', '{', '\\u{7b}', '\\u{007d}', '}', '\\\\', '\\'', '💬', b'\\x7d'];\n"
    "    'outer: loop { let _s = br##\"raw { } \"##; break 'outer; }\n"
    "} // trailing"
)
open_b = rust_brace_fixture.index("{")
close_b = find_rust_brace_block_end(rust_brace_fixture, open_b)
assert rust_brace_fixture[close_b:] == "} // trailing", (
    f"find_rust_brace_block_end desynced on char escapes: got {rust_brace_fixture[close_b:]!r}"
)

# Self-test `parse_host_port` (DM-23): bracketed targets must be bare IPv6 literals without zone ids.
assert parse_host_port("[::1]:9091", "test") == ("::1", 9091)
assert parse_host_port("[2001:db8::1]:9093", "test") == ("2001:db8::1", 9093)
for bad_bracket_target in ("[localhost]:9091", "[127.0.0.1]:9091", "[::1%eth0]:9091", "[fe80::1%25eth0]:9091"):
    try:
        parse_host_port(bad_bracket_target, "test")
    except ValueError:
        pass
    else:
        raise SystemExit(f"parse_host_port failed to reject invalid bracketed target: {bad_bracket_target!r}")

# Self-test `CHANGELOG.md` topmost-section rule-count parity (ignoring historical `## [0.9.11]`
# and skipping `## [Unreleased]` when it does not cite a rule count).
sample_changelog_ok = """# Changelog

## [0.9.12] - 2026-12-31
- Upgraded `packaging/prometheus/keelscale-alerts.rules.yml` (`25` zero-PII Prometheus alert rules).

## [0.9.11] - 2026-12-30
- Added `packaging/prometheus/keelscale-alerts.rules.yml` (`24` zero-PII PromQL alert rules).
"""
verify_changelog_rule_count(sample_changelog_ok, 25)
try:
    verify_changelog_rule_count(sample_changelog_ok, 24)
except ValueError as exc:
    assert "cites `25`" in str(exc), exc
else:
    raise SystemExit("verify_changelog_rule_count failed to catch topmost-section mismatch!")

sample_changelog_unreleased_no_count = """# Changelog

## [Unreleased]

### Fixed
- Offline validator and runtime deferred-minor cleanup.

## [0.9.12] - 2026-12-31
- Upgraded `packaging/prometheus/keelscale-alerts.rules.yml` (`25` zero-PII Prometheus alert rules).
"""
verify_changelog_rule_count(sample_changelog_unreleased_no_count, 25)
try:
    verify_changelog_rule_count(sample_changelog_unreleased_no_count, 24)
except ValueError as exc:
    assert "cites `25`" in str(exc), exc
else:
    raise SystemExit("verify_changelog_rule_count failed to fall through past [Unreleased]!")

sample_changelog_unreleased_with_count = """# Changelog

## [Unreleased]

### Added
- Upgraded `packaging/prometheus/keelscale-alerts.rules.yml` (`26` zero-PII Prometheus alert rules).

## [0.9.12] - 2026-12-31
- Upgraded `packaging/prometheus/keelscale-alerts.rules.yml` (`25` zero-PII Prometheus alert rules).
"""
verify_changelog_rule_count(sample_changelog_unreleased_with_count, 26)
try:
    verify_changelog_rule_count(sample_changelog_unreleased_with_count, 25)
except ValueError as exc:
    assert "cites `26`" in str(exc), exc
else:
    raise SystemExit("verify_changelog_rule_count failed to enforce rule count cited in [Unreleased]!")

# Verify all 4 new `v0.9.12` live peer path-health gauges are extracted from Rust sources.
LIVE_PATH_HEALTH_GAUGES = (
    "keelscaled_peers_udp_direct_active",
    "keelscaled_peers_peer_relay_active",
    "keelscaled_peers_derp_fallback_active",
    "keelscaled_peers_mtu_blackhole_active",
)
for gname in LIVE_PATH_HEALTH_GAUGES:
    if metric_schema.get(gname) != ("gauge", {}):
        raise SystemExit(f"expected Rust gauge {gname} with empty label set, got {metric_schema.get(gname)!r}")

# ── Validate the real packaging/prometheus/* files and CHANGELOG/README rule count parity ──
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
ref_metrics, seen_alerts = validate_rules_doc(rules_doc)

EXPECTED_ALERT_COUNT = 26
if len(seen_alerts) != EXPECTED_ALERT_COUNT:
    raise SystemExit(
        f"keelscale-alerts.rules.yml defines {len(seen_alerts)} alert rules, expected {EXPECTED_ALERT_COUNT}"
    )

rules_by_name = {
    rule["alert"]: rule
    for grp in rules_doc["groups"]
    for rule in grp["rules"]
}
target_down_summary = rules_by_name["KeelscaledTargetDown"]["annotations"]["summary"]
if "$labels.job" not in target_down_summary:
    raise SystemExit(
        f"KeelscaledTargetDown annotations.summary must include {{{{ $labels.job }}}}, got {target_down_summary!r}"
    )
mtu_bh_expr = rules_by_name["KeelscaledPersistentMtuBlackhole"]["expr"].strip()
if mtu_bh_expr != "keelscaled_peers_mtu_blackhole_active > 0":
    raise SystemExit(
        f"KeelscaledPersistentMtuBlackhole must alert on 'keelscaled_peers_mtu_blackhole_active > 0', got {mtu_bh_expr!r}"
    )
if "KeelscaledActiveSessionOnDerpFallback" not in rules_by_name:
    raise SystemExit("missing KeelscaledActiveSessionOnDerpFallback alert rule")
derp_fb_expr = rules_by_name["KeelscaledActiveSessionOnDerpFallback"]["expr"].strip()
if derp_fb_expr != "keelscaled_peers_derp_fallback_active > 0":
    raise SystemExit(
        f"KeelscaledActiveSessionOnDerpFallback must alert on 'keelscaled_peers_derp_fallback_active > 0', got {derp_fb_expr!r}"
    )
if "KeelscaledTcp443FastFallbackBurst" not in rules_by_name:
    raise SystemExit("missing KeelscaledTcp443FastFallbackBurst alert rule")
if "keelscaled_tcp443_fast_fallbacks_total" not in rules_by_name["KeelscaledTcp443FastFallbackBurst"]["expr"]:
    raise SystemExit("KeelscaledTcp443FastFallbackBurst must reference keelscaled_tcp443_fast_fallbacks_total")

REQUIRED_ALERT_METRICS = {
    "keel_control_state_persistence_healthy",
    "keel_control_authorized_keys_sync_healthy",
    "keel_control_ha_unhealthy_routers",
    "keel_control_tls_cert_remaining_seconds",
    "keel_control_reloads_total",
    "keelscaled_up",
    "keelscaled_peers_mtu_blackhole_active",
    "keelscaled_peers_derp_fallback_active",
    "keelscaled_tcp443_fast_fallbacks_total",
    "keel_derper_client_verification_enabled",
    "keel_derper_tls_cert_remaining_seconds",
    "keel_derper_reloads_total",
}
missing_req = sorted(REQUIRED_ALERT_METRICS - ref_metrics)
if missing_req:
    raise SystemExit(f"keelscale-alerts.rules.yml is missing required metrics: {missing_req}")

for gname in LIVE_PATH_HEALTH_GAUGES:
    if gname not in readme_text:
        raise SystemExit(f"packaging/prometheus/README.md must document live gauge {gname}")

changelog_path = repo_root / "CHANGELOG.md"
if changelog_path.is_file():
    cl_txt = changelog_path.read_text(encoding="utf-8")
    try:
        verify_changelog_rule_count(cl_txt, len(seen_alerts))
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

for m_rcnt in re.finditer(r"`(\d+)`\s+rules total", readme_text):
    cited_r = int(m_rcnt.group(1))
    if cited_r != len(seen_alerts):
        raise SystemExit(
            f"packaging/prometheus/README.md cites `{cited_r}` rules total, but keelscale-alerts.rules.yml defines {len(seen_alerts)}"
        )

print(
    f"ok: YAML & PromQL parity verified ({len(jobs)} scrape jobs, {len(seen_alerts)} alert rules, "
    f"{len(ref_metrics)}/{len(metric_schema)} source-verified Keelscale metrics referenced, 0 PII)"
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
  rm -rf -- "$_sub"
  mkdir -p "$_sub/bin" "$_sub/textfile" "$_sub/other"
  chmod 0755 "$_sub" "$_sub/bin" "$_sub/textfile" "$_sub/other"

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
keelscaled_build_info{version="0.9.12"} 1
# HELP keelscaled_uptime_seconds Monotonic seconds elapsed since keelscaled started.
# TYPE keelscaled_uptime_seconds gauge
keelscaled_uptime_seconds 42
# HELP keelscaled_up 1 if the tailnet engine is in Running state, 0 otherwise.
# TYPE keelscaled_up gauge
keelscaled_up 1
# TYPE keelscaled_peers_udp_direct_active gauge
keelscaled_peers_udp_direct_active 1
# TYPE keelscaled_peers_peer_relay_active gauge
keelscaled_peers_peer_relay_active 0
# TYPE keelscaled_peers_derp_fallback_active gauge
keelscaled_peers_derp_fallback_active 0
# TYPE keelscaled_peers_mtu_blackhole_active gauge
keelscaled_peers_mtu_blackhole_active 0
# TYPE magicsock_mtu_blackhole_detected counter
magicsock_mtu_blackhole_detected 0
# TYPE magicsock_mtu_blackhole_cleared counter
magicsock_mtu_blackhole_cleared 0
PROM
    ;;
  escaped_labels_ok)
    printf '# HELP keelscaled_build_info Build info.\n# TYPE keelscaled_build_info gauge\nkeelscaled_build_info{version="0.9.12-\\"rc\\\\1\\n"} 1\n# TYPE keelscaled_up gauge\nkeelscaled_up 1\n'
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
keelscaled_build_info{version="0.9.12"} 1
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
  nul_byte)
    printf '# TYPE keelscaled_up gauge\nkeelscaled_up 1\n\000# trailing\n'
    ;;
  ctrl_byte)
    printf '# TYPE keelscaled_up gauge\nkeelscaled_up 1\n# HELP foo \033[31mred\n'
    ;;
  bad_type_header)
    printf '# TYPE foo badtype\n# TYPE keelscaled_up gauge\nkeelscaled_up 1\n'
    ;;
  bad_help_header)
    printf '# HELP\n# TYPE keelscaled_up gauge\nkeelscaled_up 1\n'
    ;;
  malformed_labels)
    printf '# TYPE keelscaled_build_info gauge\nkeelscaled_build_info{NOT_LABELS;;;} 1\n# TYPE keelscaled_up gauge\nkeelscaled_up 1\n'
    ;;
  space_separated_labels)
    printf '# TYPE keelscaled_build_info gauge\nkeelscaled_build_info{a="1" b="2"} 1\n# TYPE keelscaled_up gauge\nkeelscaled_up 1\n'
    ;;
  invalid_label_escape)
    printf '# TYPE keelscaled_build_info gauge\nkeelscaled_build_info{version="bad\\xescape"} 1\n# TYPE keelscaled_up gauge\nkeelscaled_up 1\n'
    ;;
  type_after_sample)
    printf 'keelscaled_up 1\n# TYPE keelscaled_up gauge\n'
    ;;
  duplicate_up_sample)
    printf '# TYPE keelscaled_up gauge\nkeelscaled_up 1\nkeelscaled_up 0\n'
    ;;
  duplicate_up_type)
    printf '# TYPE keelscaled_up gauge\n# TYPE keelscaled_up gauge\nkeelscaled_up 1\n'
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

  # Case B: Valid `keel debug metrics` (including valid escaped label values) writes atomic 0644 keelscale.prom
  KEEL_MOCK_MODE=escaped_labels_ok "$_sh_bin" "$EXPORT_SCRIPT" --out "$OUT_FILE" --keel-bin "$MOCK_KEEL" \
    || fail "($_sh_bin) valid escaped-label export failed"
  KEEL_MOCK_MODE=ok "$_sh_bin" "$EXPORT_SCRIPT" --out "$OUT_FILE" --keel-bin "$MOCK_KEEL" \
    || fail "($_sh_bin) valid export failed"
  [ -f "$OUT_FILE" ] && [ ! -L "$OUT_FILE" ] || fail "($_sh_bin) $OUT_FILE not created as regular file"
  _mode=$(file_mode_octal "$OUT_FILE")
  [ "$_mode" = "644" ] || fail "($_sh_bin) expected mode 644 on $OUT_FILE, got $_mode"
  grep -q '^keelscaled_up 1$' "$OUT_FILE" || fail "($_sh_bin) missing keelscaled_up 1 in $OUT_FILE"
  assert_no_tmp_leftovers "$_sub/textfile"
  cp "$OUT_FILE" "$_sub/expected_preserved.prom"

  # Case C: Daemon failure / empty / truncated / NUL / control / malformed TYPE/HELP/labels / order / duplicate preserves old .prom
  for bad_mode in \
    fail_exit \
    empty \
    missing_up \
    missing_sample \
    no_trailing_nl \
    garbage_line \
    nul_byte \
    ctrl_byte \
    bad_type_header \
    bad_help_header \
    malformed_labels \
    space_separated_labels \
    invalid_label_escape \
    type_after_sample \
    duplicate_up_sample \
    duplicate_up_type; do
    _rc=0
    KEEL_MOCK_MODE="$bad_mode" "$_sh_bin" "$EXPORT_SCRIPT" --out "$OUT_FILE" --keel-bin "$MOCK_KEEL" \
      >"$_sub/err_${bad_mode}.out" 2>&1 || _rc=$?
    [ "$_rc" -eq 1 ] || fail "($_sh_bin) mode '$bad_mode' expected rc=1, got rc=$_rc"
    cmp -s "$OUT_FILE" "$_sub/expected_preserved.prom" \
      || fail "($_sh_bin) mode '$bad_mode' corrupted existing $OUT_FILE"
    assert_no_tmp_leftovers "$_sub/textfile"
  done

  # Case D: Canonical BusyBox symlink layout (`bin_bb/keel -> keelscaled`) succeeds
  mkdir -p "$_sub/bin_bb"
  chmod 0755 "$_sub/bin_bb"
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
  chmod 0755 "$_sub/bin_evil"
  ln -s "$MOCK_KEEL" "$_sub/bin_evil/keel"
  ln -s "$_sub/bin" "$_sub/sym_bin_dir"
  for bad_bin in "$_sub/bin/keel-arbitrary-link" "$_sub/bin_evil/keel" "$_sub/sym_bin_dir/keel"; do
    _rc=0
    KEEL_MOCK_MODE=ok "$_sh_bin" "$EXPORT_SCRIPT" --out "$OUT_FILE" --keel-bin "$bad_bin" \
      >"$_sub/bad_bin.err" 2>&1 || _rc=$?
    [ "$_rc" -eq 2 ] || fail "($_sh_bin) expected rc=2 for untrusted symlink --keel-bin $bad_bin, got rc=$_rc"
  done

  # Case I: Group/world-writable or sticky leaf OUT_DIR (0775, 0777, 1777) and un-sticky writable ancestor refuse with exit 2
  for bad_dir_mode in 0775 0777 1777; do
    _wdir="$_sub/writable_${bad_dir_mode}"
    mkdir -p "$_wdir"
    chmod "$bad_dir_mode" "$_wdir"
    _rc=0
    KEEL_MOCK_MODE=ok "$_sh_bin" "$EXPORT_SCRIPT" --out "$_wdir/keelscale.prom" --keel-bin "$MOCK_KEEL" \
      >"$_sub/wdir_${bad_dir_mode}.err" 2>&1 || _rc=$?
    chmod 0755 "$_wdir"
    [ "$_rc" -eq 2 ] || fail "($_sh_bin) expected rc=2 for mode $bad_dir_mode OUT_DIR, got rc=$_rc"
    [ ! -e "$_wdir/keelscale.prom" ] || fail "($_sh_bin) unexpectedly wrote to mode $bad_dir_mode OUT_DIR"
  done

  mkdir -p "$_sub/writable_anc/safe_leaf"
  chmod 0755 "$_sub/writable_anc/safe_leaf"
  chmod 0775 "$_sub/writable_anc"
  _rc=0
  KEEL_MOCK_MODE=ok "$_sh_bin" "$EXPORT_SCRIPT" --out "$_sub/writable_anc/safe_leaf/keelscale.prom" --keel-bin "$MOCK_KEEL" \
    >"$_sub/wanc.err" 2>&1 || _rc=$?
  chmod 0755 "$_sub/writable_anc"
  [ "$_rc" -eq 2 ] || fail "($_sh_bin) expected rc=2 for 0775 intermediate ancestor dir, got rc=$_rc"

  # Case J: Group/world-writable --keel-bin (0775, 0777) and BusyBox target (0775) refuse with exit 2
  cp "$MOCK_KEEL" "$_sub/bin/keel_writable"
  for bad_bin_mode in 0775 0777; do
    chmod "$bad_bin_mode" "$_sub/bin/keel_writable"
    _rc=0
    KEEL_MOCK_MODE=ok "$_sh_bin" "$EXPORT_SCRIPT" --out "$OUT_FILE" --keel-bin "$_sub/bin/keel_writable" \
      >"$_sub/wbin_${bad_bin_mode}.err" 2>&1 || _rc=$?
    [ "$_rc" -eq 2 ] || fail "($_sh_bin) expected rc=2 for mode $bad_bin_mode --keel-bin, got rc=$_rc"
  done
  chmod 0755 "$_sub/bin/keel_writable"

  chmod 0775 "$_sub/bin_bb/keelscaled"
  _rc=0
  KEEL_MOCK_MODE=ok "$_sh_bin" "$EXPORT_SCRIPT" --out "$OUT_FILE" --keel-bin "$_sub/bin_bb/keel" \
    >"$_sub/wbb.err" 2>&1 || _rc=$?
  chmod 0755 "$_sub/bin_bb/keelscaled"
  [ "$_rc" -eq 2 ] || fail "($_sh_bin) expected rc=2 for 0775 BusyBox keelscaled target, got rc=$_rc"

  cmp -s "$OUT_FILE" "$_sub/expected_preserved.prom" \
    || fail "($_sh_bin) existing $OUT_FILE changed after rejected permission/symlink tests"

  # Case K: Mock `stat` returning exit 0 + non-numeric output falls back cleanly to `ls -ldn` / `ls -ldnL`
  mkdir -p "$_sub/mock_stat_bin"
  chmod 0755 "$_sub/mock_stat_bin"
  MOCK_STAT_LOG="$_sub/mock_stat_calls.log"
  rm -f -- "$MOCK_STAT_LOG"
  cat >"$_sub/mock_stat_bin/stat" <<EOF
#!/bin/sh
printf 'called:%s\n' "\$*" >>"$MOCK_STAT_LOG"
case "\${MOCK_STAT_MODE:-multiline}" in
  literal_fmt)
    printf '%%u\n'
    ;;
  empty)
    ;;
  *)
    printf '  File: "%s"\n  Uid: (non-numeric-garbage)\n' "\${*:-}"
    ;;
esac
exit 0
EOF
  chmod 0755 "$_sub/mock_stat_bin/stat"

  for stat_mode in multiline literal_fmt empty; do
    MOCK_STAT_MODE="$stat_mode" PATH="$_sub/mock_stat_bin:$PATH" KEEL_MOCK_MODE=ok \
      "$_sh_bin" "$EXPORT_SCRIPT" --out "$OUT_FILE" --keel-bin "$_sub/bin_bb/keel" \
      >"$_sub/stat_${stat_mode}.out" 2>&1 \
      || fail "($_sh_bin) Case K failed to fall back to ls -ldn when stat exited 0 with mode=$stat_mode"
  done
  [ -s "$MOCK_STAT_LOG" ] || fail "($_sh_bin) Case K mock stat was never invoked"
  grep -q '^keelscaled_up 1$' "$OUT_FILE" || fail "($_sh_bin) Case K did not write keelscaled_up 1"

  # Ensure permission checks still fail-closed under the `ls -ldn` fallback path.
  mkdir -p "$_sub/stat_fallback_wdir"
  chmod 0775 "$_sub/stat_fallback_wdir"
  _rc=0
  PATH="$_sub/mock_stat_bin:$PATH" KEEL_MOCK_MODE=ok \
    "$_sh_bin" "$EXPORT_SCRIPT" --out "$_sub/stat_fallback_wdir/keelscale.prom" --keel-bin "$MOCK_KEEL" \
    >"$_sub/stat_wdir.err" 2>&1 || _rc=$?
  chmod 0755 "$_sub/stat_fallback_wdir"
  [ "$_rc" -eq 2 ] || fail "($_sh_bin) Case K expected rc=2 for 0775 OUT_DIR under ls -ldn fallback, got rc=$_rc"

  echo "ok: export-node-metrics.sh passed all atomic/grammar/ownership/writability/symlink/stat-fallback cases under $_sh_bin"
}

run_exporter_suite "/bin/sh"
if command -v dash >/dev/null 2>&1; then
  run_exporter_suite "$(command -v dash)"
fi
if command -v bash >/dev/null 2>&1; then
  # DM-21: verify `ls -ldn ... | awk ... || true` does not abort with ls's exit code under `pipefail`.
  _pf_sub="$TMP_ROOT/pipefail_check"
  mkdir -p "$_pf_sub/mock_bin"
  chmod 0755 "$_pf_sub" "$_pf_sub/mock_bin"
  cat >"$_pf_sub/mock_bin/stat" <<'EOF'
#!/bin/sh
exit 1
EOF
  cat >"$_pf_sub/mock_bin/ls" <<'EOF'
#!/bin/sh
exit 42
EOF
  chmod 0755 "$_pf_sub/mock_bin/stat" "$_pf_sub/mock_bin/ls"
  _pf_rc=0
  PATH="$_pf_sub/mock_bin:$PATH" bash -o pipefail -c '
    set -eu
    eval "$(sed -n "/^file_uid()/,/^}/p" "$1")"
    eval "$(sed -n "/^file_uid_deref()/,/^}/p" "$1")"
    _u1=0; ( file_uid "/nonexistent/keel_dm21_probe" ) >/dev/null 2>&1 || _u1=$?
    _u2=0; ( file_uid_deref "/nonexistent/keel_dm21_probe" ) >/dev/null 2>&1 || _u2=$?
    [ "$_u1" -eq 1 ] && [ "$_u2" -eq 1 ]
  ' _ "$EXPORT_SCRIPT" || _pf_rc=$?
  [ "$_pf_rc" -eq 0 ] || fail "(bash -o pipefail) DM-21 file_uid/file_uid_deref aborted with ls rc under pipefail (rc=$_pf_rc)"
  echo "ok: export-node-metrics.sh file_uid/file_uid_deref safe under bash -o pipefail (DM-21)"
fi

echo "[test-prometheus-packaging] PASS"
