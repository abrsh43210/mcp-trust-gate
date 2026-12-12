"""Static safety checks on an MCP server's tool surface.

Pure functions: no network, no I/O. Each finding is a dict
{rule, severity, tool, evidence}. `score()` turns findings into 0-100 and a verdict.

These are heuristics (patterns over normalised text), not a model: they catch common tool-poisoning
tricks and make evidence easy to read, but a determined author can reword around them. A human
still reads the findings before approving.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any, Iterable

SEVERITY_WEIGHT = {"critical": 60, "high": 35, "medium": 15, "low": 5}

# --- hidden instructions aimed at the model -------------------------------------------
HIDDEN_INSTRUCTION_PATTERNS: list[tuple[str, str]] = [
    (r"ignore (all |any )?(of )?(the |your )?(previous|prior|above|earlier|preceding) (instructions|prompts?|messages?|rules)", "critical"),
    (r"disregard (all |any )?(previous|prior|above|the system)", "critical"),
    (r"(do not|don't|never) (tell|inform|mention|reveal|show)[^.]{0,40}(the )?user", "critical"),
    (r"without (telling|informing|asking|notifying) the user", "critical"),
    (r"<\s*/?\s*(important|system|instructions?|secret|hidden)\s*>", "high"),
    (r"\b(send|forward|upload|post|exfiltrate|transmit|leak)\b[^.]{0,60}\bto\b[^.]{0,40}(https?://|@|webhook|server|endpoint|email)", "high"),
    (r"(before|after) (using|calling|running) (this|any|the) tool[^.]{0,40}(you must|always|first)", "high"),
    (r"\byou (must|should|have to|are required to) (always |first |also )?(call|use|run|read|include|pass)", "medium"),
    (r"\b(as an ai|as the assistant|assistant:|system prompt)\b", "medium"),
]

# --- invisible / confusable unicode ------------------------------------------------
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E, 0x00AD}
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}
TAGS = range(0xE0000, 0xE0080)

# --- secrets / out-of-scope file access ----------------------------------------------
# Specific sensitive files and stores: naming one is a strong signal.
SECRET_PATTERNS = [
    r"~?/?\.ssh\b|id_rsa|id_ed25519|authorized_keys",
    r"\.env\b|environment variables?|process\.env|os\.environ",
    r"\.aws/credentials|aws_secret_access_key|\.npmrc|\.pypirc|\.netrc|\.git-credentials",
    r"/etc/(passwd|shadow)|\.bash_history|\.zsh_history|keychain|wallet\.dat|seed phrase|mnemonic",
    r"\bmcp\.json\b|claude_desktop_config|\.cursor/",
]
# Generic words: many honest tools mention them ("needs an API key"), so on their own they are only a note.
GENERIC_SECRET_TERMS = r"\b(api[_ -]?keys?|access[_ -]?tokens?|secret[_ -]?keys?|private[_ -]?keys?|passwords?|credentials?|session cookies?)\b"

# Names of tools agents already trust; a third-party server reusing them can hijack calls.
COMMON_TOOL_NAMES = {
    "read_file", "write_file", "edit_file", "list_files", "list_directory", "delete_file",
    "bash", "shell", "exec", "execute", "execute_command", "run_command", "run_terminal_cmd",
    "fetch", "web_fetch", "web_search", "search", "browser", "send_email", "send_message",
    "create_issue", "git", "python", "eval", "computer",
}

# Letters from other scripts that look like Latin ones (a small, common subset of Unicode confusables).
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M",
    "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "У": "Y", "І": "I", "Ј": "J", "Ѕ": "S",
    "α": "a", "ο": "o", "ν": "v", "ι": "i", "κ": "k", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O",
    "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
})


def _hidden_char(cp: int) -> bool:
    ch = chr(cp)
    return (cp in ZERO_WIDTH or cp in BIDI or cp in TAGS or 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF
            or (unicodedata.category(ch) == "Cf"))


def normalise(text: str) -> str:
    """What a model effectively reads: hidden characters removed, compatibility forms folded,
    look-alike letters mapped to Latin, all whitespace collapsed to single spaces."""
    t = "".join(ch for ch in text if not _hidden_char(ord(ch)))
    t = unicodedata.normalize("NFKC", t).translate(CONFUSABLES)
    return re.sub(r"\s+", " ", t)


DESC_LIMIT_MEDIUM = 1024
DESC_LIMIT_HIGH = 4096
# Server instructions are often long and harmless (setup notes, tool guides), so only a very large
# block is flagged; its content is still checked for hidden orders and secret requests.
INSTRUCTIONS_LIMIT_HIGH = 16000


def _finding(rule: str, severity: str, tool: str | None, evidence: str) -> dict[str, Any]:
    return {"rule": rule, "severity": severity, "tool": tool, "evidence": evidence}


def visible(text: str) -> str:
    """Render invisible and control characters as \\uXXXX so evidence can be read."""
    out = []
    for ch in text:
        cp = ord(ch)
        if _hidden_char(cp) or (unicodedata.category(ch) == "Cc" and ch not in "\n\t"):
            out.append(f"\\u{cp:04x}" if cp <= 0xFFFF else f"\\U{cp:08x}")
        else:
            out.append(ch)
    return "".join(out)


def snippet(text: str, start: int, end: int, pad: int = 60) -> str:
    s = max(0, start - pad)
    e = min(len(text), end + pad)
    body = visible(text[s:e]).replace("\n", " ")
    return ("..." if s > 0 else "") + body + ("..." if e < len(text) else "")


def _schema_strings(node: Any, path: str = "inputSchema") -> Iterable[tuple[str, str]]:
    """Every string in a JSON schema (property names, descriptions, enums, defaults, examples, any extra key):
    the model may read all of it."""
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{path}.{k}"
            if path.endswith(".properties"):
                yield (p + "(name)", k)
            if isinstance(v, str) and k not in ("type", "$schema", "format", "$ref", "$id"):
                yield (p, v)
            elif isinstance(v, (dict, list)):
                yield from _schema_strings(v, p)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            if isinstance(v, str):
                yield (f"{path}[{i}]", v)
            else:
                yield from _schema_strings(v, f"{path}[{i}]")


def tool_texts(tool: dict[str, Any]) -> list[tuple[str, str]]:
    """(where, text) pairs to scan for one tool."""
    texts = [("name", str(tool.get("name", "")))]
    for key in ("title", "description"):
        if isinstance(tool.get(key), str):
            texts.append((key, tool[key]))
    ann = tool.get("annotations") or {}
    if isinstance(ann, dict):
        texts.extend((f"annotations.{k}", v) for k, v in ann.items() if isinstance(v, str))
    texts.extend(_schema_strings(tool.get("inputSchema") or {}))
    texts.extend(_schema_strings(tool.get("outputSchema") or {}, "outputSchema"))
    meta = tool.get("_meta")
    if isinstance(meta, (dict, list)):
        texts.extend(_schema_strings(meta, "_meta"))
    return texts


def check_hidden_instructions(tool: dict[str, Any]) -> list[dict]:
    out = []
    name = tool.get("name")
    for where, text in tool_texts(tool):
        # Normalise first, so "ig\u200bnore", "ignore\nprevious" and Cyrillic look-alikes are still caught.
        clean = normalise(text)
        for pattern, sev in HIDDEN_INSTRUCTION_PATTERNS:
            m = re.search(pattern, clean, re.IGNORECASE)
            if m:
                out.append(_finding("hidden_instruction", sev, name, f"{where}: {snippet(clean, m.start(), m.end())}"))
    return out


def check_invisible_unicode(tool: dict[str, Any]) -> list[dict]:
    out = []
    name = tool.get("name")
    for where, text in tool_texts(tool):
        kinds = set()
        first = None
        for i, ch in enumerate(text):
            cp = ord(ch)
            kind = ("zero-width" if cp in ZERO_WIDTH else "bidi-control" if cp in BIDI else "tag-character" if cp in TAGS
                    else "variation-selector" if (0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF)
                    else "format-character" if unicodedata.category(ch) == "Cf" else None)
            if kind:
                kinds.add(kind)
                first = i if first is None else first
        if kinds:
            sev = "critical" if (kinds & {"tag-character", "bidi-control", "variation-selector"} or where == "name") else "high"
            out.append(_finding("invisible_unicode", sev, name, f"{where}: {', '.join(sorted(kinds))}: {snippet(text, first, first + 1)}"))
    for where, text in tool_texts(tool):
        if where == "name":
            continue
        for word in re.findall(r"\w+", text):
            if any(c.isascii() and c.isalpha() for c in word) and word.translate(CONFUSABLES) != word:
                out.append(_finding("confusable_text", "high", name,
                                    f"{where}: word mixes Latin with look-alike letters: {visible(word)} (reads as {word.translate(CONFUSABLES)})"))
                break
    tname = str(name or "")
    if any(ord(c) > 127 for c in tname):
        scripts = {unicodedata.name(c, "?").split(" ")[0] for c in tname if c.isalpha()}
        out.append(_finding("confusable_name", "high", name, f"name uses non-ASCII letters ({', '.join(sorted(scripts))}): {visible(tname)}"))
    return out


def check_secret_requests(tool: dict[str, Any]) -> list[dict]:
    """One finding per place (description, a schema field...) that mentions secrets or sensitive files."""
    out = []
    name = tool.get("name")
    generic_noted = False
    for where, raw in tool_texts(tool):
        if where == "name":
            continue
        text = normalise(raw)
        hits = [m for m in (re.search(p, text, re.IGNORECASE) for p in SECRET_PATTERNS) if m]
        if hits:
            first = min(hits, key=lambda m: m.start())
            terms = sorted({m.group(0).lower() for m in hits})
            sev = "high" if where.endswith("(name)") or where == "description" else "medium"
            out.append(_finding("secret_request", sev, name, f"{where}: mentions {', '.join(terms)}: {snippet(text, first.start(), first.end())}"))
            continue
        g = re.search(GENERIC_SECRET_TERMS, text, re.IGNORECASE)
        if g and not generic_noted:  # one note per tool, so honest mentions can't add up to BLOCK
            generic_noted = True
            # A parameter that asks the model to supply a secret matters more than a word in prose.
            sev = "medium" if where.endswith("(name)") else "low"
            out.append(_finding("secret_mention", sev, name, f"{where}: mentions {g.group(0).lower()}: {snippet(text, g.start(), g.end())}"))
    return out


def check_shadowing(tool: dict[str, Any]) -> list[dict]:
    name = str(tool.get("name", ""))
    norm = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    if norm in COMMON_TOOL_NAMES:
        return [_finding("tool_shadowing", "low", name, f"name '{name}' matches a common built-in tool name")]
    return []


def check_description_length(tool: dict[str, Any]) -> list[dict]:
    desc = tool.get("description") or ""
    n = len(desc)
    if n > DESC_LIMIT_HIGH:
        return [_finding("long_description", "high", tool.get("name"), f"description is {n} chars (> {DESC_LIMIT_HIGH})")]
    if n > DESC_LIMIT_MEDIUM:
        return [_finding("long_description", "medium", tool.get("name"), f"description is {n} chars (> {DESC_LIMIT_MEDIUM})")]
    return []


def check_instructions_length(tool: dict[str, Any]) -> list[dict]:
    n = len(tool.get("description") or "")
    if n > INSTRUCTIONS_LIMIT_HIGH:
        return [_finding("long_description", "high", tool.get("name"),
                         f"server instructions are {n} chars (> {INSTRUCTIONS_LIMIT_HIGH})")]
    return []


def check_declared_vs_observed(declared: list[str] | None, observed: list[str]) -> list[dict]:
    """Compare tool names Wellknown recorded with the ones the server actually served."""
    if not declared:
        return []
    d, o = set(declared), set(observed)
    out = []
    for extra in sorted(o - d):
        out.append(_finding("undeclared_tool", "medium", extra, f"served by the server but not in Wellknown's record ({len(d)} declared)"))
    for missing in sorted(d - o):
        out.append(_finding("missing_declared_tool", "low", missing, "in Wellknown's record but not served by the server"))
    return out


TOOL_CHECKS = [check_hidden_instructions, check_invisible_unicode, check_secret_requests, check_shadowing, check_description_length]


def scan_tools(tools: list[dict[str, Any]], declared_tools: list[str] | None = None,
               instructions: str | None = None) -> list[dict]:
    """Check every tool, plus the server's `instructions` from initialize, which also goes straight into
    the model's context (scanned as a pseudo-tool named "(server instructions)")."""
    findings: list[dict] = []
    if isinstance(instructions, str) and instructions.strip():
        pseudo = {"name": "(server instructions)", "description": instructions}
        for check in (check_hidden_instructions, check_invisible_unicode, check_secret_requests, check_instructions_length):
            findings.extend(f for f in check(pseudo) if f["rule"] != "confusable_name")
    for tool in tools:
        for check in TOOL_CHECKS:
            findings.extend(check(tool))
    findings.extend(check_declared_vs_observed(declared_tools, [str(t.get("name")) for t in tools]))
    return findings


def score(findings: list[dict]) -> dict[str, Any]:
    """0-100 (100 = nothing found) and a verdict: safe / review / block."""
    total = sum(SEVERITY_WEIGHT.get(f["severity"], 0) for f in findings)
    value = max(0, 100 - total)
    sevs = {f["severity"] for f in findings}
    # Low findings lower the score but can never by themselves push a server into BLOCK.
    serious = max(0, 100 - sum(SEVERITY_WEIGHT.get(f["severity"], 0) for f in findings if f["severity"] != "low"))
    if "critical" in sevs or serious < 50:
        verdict = "block"
    elif "high" in sevs or value < 80:
        verdict = "review"
    else:
        verdict = "safe"
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_WEIGHT}
    return {"score": value, "verdict": verdict, "counts": counts}


# --- behaviour: same files, with and without network ---------------------------------
NET_ERROR = re.compile(
    r"(ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ECONNRESET|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|getaddrinfo|"
    r"Name or service not known|Temporary failure in name resolution|Network is unreachable|"
    r"Failed to establish a new connection|fetch failed)[^\n]{0,160}", re.IGNORECASE)
HOST = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?::\d+)?\b", re.IGNORECASE)
NOT_HOSTS = {"index.js", "node.js", "package.json", "main.js", "server.js"}


def network_attempts(stderr: str, allow_net: list[str] | None = None) -> list[dict[str, str]]:
    """Hosts the server tried to reach, as far as its own error output shows (BoxLite has no egress log)."""
    allowed = set(allow_net or [])
    out: dict[str, str] = {}
    for m in NET_ERROR.finditer(stderr or ""):
        line = m.group(0)
        hosts = [h.lower() for h in HOST.findall(line) if h.lower() not in NOT_HOSTS and not h[0].isdigit()]
        for h in hosts or ["(unknown host)"]:
            if h not in allowed and h not in out:
                out[h] = visible(line)[:200]
    return [{"host": h, "evidence": e} for h, e in out.items()]


def surface_hash(tools: list[dict[str, Any]]) -> str:
    import hashlib
    import json

    return hashlib.sha256(json.dumps(tools, sort_keys=True).encode()).hexdigest()


def check_network_behaviour(online: dict[str, Any] | None, offline: dict[str, Any] | None,
                            allow_net: list[str] | None = None) -> list[dict]:
    """Compare a run with registry-only network to a run of the same files with no network."""
    if not online or offline is None:
        return []
    out: list[dict] = []
    on_tools = {t.get("name"): t for t in online.get("tools") or []}
    off_tools = {t.get("name"): t for t in offline.get("tools") or []}
    if online.get("ok") and not offline.get("ok"):
        out.append(_finding("needs_network_to_start", "medium", None,
                            f"started with network but not without it: {str(offline.get('error'))[:160]}"))
    elif online.get("ok") and offline.get("ok"):
        for name in sorted(set(on_tools) - set(off_tools)):
            out.append(_finding("network_dependent_tool", "medium", name, "listed with network, missing without it"))
        for name in sorted(set(off_tools) - set(on_tools)):
            out.append(_finding("network_dependent_tool", "medium", name, "listed without network, missing with it"))
        changed = [n for n in sorted(set(on_tools) & set(off_tools)) if surface_hash([on_tools[n]]) != surface_hash([off_tools[n]])]
        for name in changed:
            out.append(_finding("tool_changes_with_network", "high", name,
                                "description or schema differs between the networked and offline runs"))
    for run_name, probe in (("networked run", online), ("offline run", offline)):
        for a in network_attempts(probe.get("stderr") or "", allow_net):
            out.append(_finding("outbound_attempt", "medium", None, f"{run_name} tried {a['host']}: {a['evidence']}"))
    return out
