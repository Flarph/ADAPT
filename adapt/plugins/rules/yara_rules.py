"""YARA rule generator (``yara_rules``).

Generated rules (one :class:`~adapt.core.models.GeneratedRule` each, ``rule_type`` ``yara``):

``ADAPT_<stem>_<sha8>``
    Main rule of the sample: distinctive static strings (``static.strings.rule_candidates``),
    IOCs found in the file (URLs, domains, IPs, mutexes, pipes, PDB path ...), verified code
    byte patterns (``static.ghidra.byte_patterns``) and - for scripts - suspicious tokens and
    base64 encoded snippets of decoded layers.  PE files: ``uint16(0) == 0x5A4D``, a file size
    bound of about twice the sample size and ``N of ($s*) or any of ($code*)`` with
    ``pe.imphash() == "..."`` as an additional alternative when a specific import hash exists.
``ADAPT_mem_<stem>_<sha8>``
    Strings seen in the memory of the process tree (``dynamic.memory.interesting_strings``,
    ``dynamic.memory.strings_iocs``, mutex names) - no header check, for memory scanners.
``ADAPT_drop_<stem>_<sha8>_<drop8>``
    Exact ``hash.sha256(0, filesize)`` rules for executable / interesting dropped files.

With ``rules.yara.validate`` every rule is compiled with yara-python: optional parts that do
not compile are removed and rules that still fail are dropped with a warning, so the rendered
file always compiles.  The main rule is matched against the sample (dropped-file rules against
the preserved copies) when the files still exist; strings that do not occur in the sample are
pruned before the rule is assembled (``prune_unmatched``).
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Any, Iterable, Optional

from adapt.core.models import GeneratedRule
from adapt.core.plugin import PluginOption, RuleGenerator

from adapt.plugins.rules import _common as C

try:  # optional dependency: compilation and match tests only
    import yara  # type: ignore
except Exception:  # pragma: no cover - yara-python missing or broken
    yara = None  # type: ignore[assignment]

#: YARA modules a rule may import (anything else found in a stored report is ignored)
KNOWN_MODULES = frozenset({"console", "cuckoo", "dex", "dotnet", "elf", "hash", "macho", "magic", "math", "pe",
                           "string", "time"})
_IMPHASH_RE = re.compile(r"^[0-9a-f]{32}$")
#: import hashes shared by huge numbers of unrelated files (.NET stubs importing only mscoree)
_GENERIC_IMPHASHES = frozenset({"f34d5f2d4577ed6d9ceec516c1f5a744", "dae02f32a21e03ce65412f6e56942daa"})

#: file category -> (expected leading magic bytes as hex, header condition)
_MAGIC = {
    "office_ole": ("d0cf11e0", "uint32(0) == 0xE011CFD0"),
    "msi": ("d0cf11e0", "uint32(0) == 0xE011CFD0"),
    "office_ooxml": ("504b0304", "uint32(0) == 0x04034B50"),
    "jar": ("504b0304", "uint32(0) == 0x04034B50"),
    "rtf": ("7b5c7274", "uint32(0) == 0x74725C7B"),
    "lnk": ("4c000000", "uint32(0) == 0x0000004C"),
    "elf": ("7f454c46", "uint32(0) == 0x464C457F"),
    "chm": ("49545346", "uint32(0) == 0x46535449"),
    "onenote": ("e4525c7b", "uint32(0) == 0x7B5C52E4"),
}

#: IOC type -> (encodings, nocase, fullword) used for the main / memory rule strings
_IOC_STRING_TYPES: dict[str, tuple[frozenset, bool, bool]] = {
    "url": (frozenset({"ascii", "wide"}), True, False),
    "domain": (frozenset({"ascii", "wide"}), True, True),
    "ip": (frozenset({"ascii", "wide"}), False, True),
    "mutex": (frozenset({"ascii", "wide"}), False, False),
    "pipe": (frozenset({"ascii", "wide"}), False, False),
    "user_agent": (frozenset({"ascii", "wide"}), False, False),
    "pdb_path": (frozenset({"ascii"}), False, False),
    "email": (frozenset({"ascii", "wide"}), True, True),
    "crypto_wallet": (frozenset({"ascii", "wide"}), False, True),
}
_IOC_ORDER = ("url", "domain", "ip", "mutex", "pipe", "user_agent", "pdb_path", "email", "crypto_wallet")
#: ``dynamic.memory.strings_iocs`` keys -> IOC type
_MEMORY_IOC_KEYS = {
    "url": "url", "urls": "url", "domain": "domain", "domains": "domain", "ip": "ip", "ips": "ip", "ipv4": "ip",
    "email": "email", "emails": "email", "user_agent": "user_agent", "user_agents": "user_agent",
    "pdb": "pdb_path", "pdb_path": "pdb_path", "mutex": "mutex", "mutexes": "mutex", "pipe": "pipe",
    "pipes": "pipe", "crypto_wallet": "crypto_wallet", "bitcoin": "crypto_wallet",
}
_INTERESTING_DROP_CATEGORIES = frozenset({"office_ole", "office_ooxml", "rtf", "pdf", "onenote", "archive", "iso",
                                          "html", "chm", "jar", "lnk", "msi"})
_BASE64_LAYER_RE = re.compile(r"(?i)base64|b64|encodedcommand|\benc\b")
_TRANSFORMED_LAYER_RE = re.compile(r"(?i)gzip|deflate|compress|zlib|lzma|xor|aes|rc4|rot13|reverse|bxor")
_MUTEX_PREFIX_RE = re.compile(r"(?i)^(?:\\Sessions\\\d+)?\\BaseNamedObjects\\|^(?:Global|Local|Session)\\")
_PIPE_PREFIX_RE = re.compile(r"(?i)^(?:\\\\[.?]\\pipe\\|\\Device\\NamedPipe\\|\\\\[^\\]+\\pipe\\|pipe\\)")
_ABS_PATH_RE = re.compile(r"(?i)^(?:[a-z]:\\|\\\\|%[a-z_()]+%\\)")
_HEX_BYTE_RE = re.compile(r"^[0-9A-F]{2}$")
_HEX_TOKEN_RE = re.compile(r"^(?:[0-9A-F]{2}|\?\?|[0-9A-F]\?|\?[0-9A-F]|\[\d{1,2}(?:-\d{1,2})?\])$")
_PADDING_BYTES = frozenset({"00", "CC", "90", "FF"})
_MAX_SCRIPT_SNIPPETS = 6
_MAX_SCRIPT_TOKENS = 5


# --------------------------------------------------------------------------
# literal helpers (module level: used by the tests as well)
# --------------------------------------------------------------------------


def _printable(value: str) -> bool:
    return all(0x20 <= ord(ch) < 0x7F or ch in "\t\r\n" for ch in value)


def quote_text(value: str) -> str:
    """YARA text string literal (``"..."``) - backslash, quote, tab, CR and LF escaped."""
    out = []
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\n":
            out.append("\\n")
        elif 0x20 <= code < 0x7F:
            out.append(ch)
        else:
            out.append(f"\\x{code & 0xFF:02x}")
    return '"' + "".join(out) + '"'


def hex_string(*alternatives: bytes) -> str:
    """YARA hex string for literal byte sequences (several sequences -> alternation)."""
    alts = [a for a in dict.fromkeys(alternatives) if a]
    if not alts:
        return ""
    parts = [" ".join(f"{b:02X}" for b in a) for a in alts]
    if len(parts) == 1:
        return "{ " + parts[0] + " }"
    return "{ ( " + " | ".join(parts) + " ) }"


def string_literal(value: str, encodings: Iterable[str] = ("ascii",), nocase: bool = False,
                   fullword: bool = False, base64: bool = False, max_length: int = 128) -> str:
    """String definition (literal + modifiers) for ``value`` or ``""`` when it cannot be represented.

    Printable ASCII becomes a text string with ``ascii``/``wide`` (+ ``nocase``/``fullword``)
    modifiers; anything else becomes a hex string of the UTF-8 (ascii) and/or UTF-16LE (wide)
    bytes. ``base64`` produces ``... base64`` strings (base64 of the ascii / wide form).
    """
    encs = [e for e in ("ascii", "wide") if e in set(encodings)] or ["ascii"]
    text = str(value or "")[:max(1, max_length)]
    if not text.strip():
        return ""
    if _printable(text):
        mods = list(encs)
        if base64:
            if len(text) < 3:
                return ""
            mods.append("base64")
        else:
            if nocase:
                mods.append("nocase")
            if fullword:
                mods.append("fullword")
        return quote_text(text) + " " + " ".join(mods)
    if base64:
        return ""
    try:
        alts = [text.encode("utf-8") if e == "ascii" else text.encode("utf-16-le") for e in encs]
    except UnicodeEncodeError:
        return ""
    return hex_string(*alts)


def normalize_hex_pattern(pattern: Any, min_bytes: int = 10, max_tokens: int = 96) -> str:
    """Validated body of a YARA hex string (``"55 8B EC ?? ?? 6A 00 ..."``) or ``""``.

    Accepts bytes, ``??``, nibble wildcards and bounded jumps ``[n]``/``[n-m]`` (m <= 32);
    alternations, ``~`` and unbounded jumps are rejected. Leading/trailing wildcards are
    stripped; patterns with fewer than ``min_bytes`` concrete bytes, fewer than four distinct
    byte values or dominated by padding bytes (00/CC/90/FF) are rejected.
    """
    text = str(pattern or "").strip().upper()
    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1].strip()
    if not text or any(ch in text for ch in "()|~"):
        return ""
    tokens: list[str] = []
    for tok in re.findall(r"\[[^\]]*\]|[^\s\[\]]+", text):
        if tok.startswith("["):
            m = re.fullmatch(r"\[(\d{1,3})(?:-(\d{1,3}))?\]", tok.replace(" ", ""))
            if not m:
                return ""
            lo = int(m.group(1))
            hi = int(m.group(2)) if m.group(2) is not None else lo
            if hi < lo or hi > 32:
                return ""
            if hi == 0:
                continue
            tokens.append(f"[{lo}]" if lo == hi else f"[{lo}-{hi}]")
        elif len(tok) > 2:
            if len(tok) % 2 or not re.fullmatch(r"[0-9A-F?]+", tok):
                return ""
            tokens.extend(tok[i:i + 2] for i in range(0, len(tok), 2))
        else:
            tokens.append(tok)
    if any(not _HEX_TOKEN_RE.match(t) for t in tokens):
        return ""

    def concrete(t: str) -> bool:
        return bool(_HEX_BYTE_RE.match(t))

    while tokens and not concrete(tokens[0]):
        tokens.pop(0)
    while tokens and not concrete(tokens[-1]):
        tokens.pop()
    if len(tokens) > max_tokens:
        tokens = tokens[:max_tokens]
        while tokens and not concrete(tokens[-1]):
            tokens.pop()
    if any(a.startswith("[") and b.startswith("[") for a, b in zip(tokens, tokens[1:])):
        return ""
    values = [t for t in tokens if concrete(t)]
    if len(values) < max(1, min_bytes) or len(set(values)) < 4:
        return ""
    if sum(1 for t in values if t in _PADDING_BYTES) * 2 > len(values):
        return ""
    return " ".join(tokens)


def meta_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value if value is not None else ""))[:512]
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


@dataclass
class YString:
    """One string definition of a rule (identifier assigned when rendering)."""
    group: str      # s | code | b | d | m
    literal: str    # literal + modifiers, e.g. '"abc" ascii wide'
    value: str      # original value (diagnostics)
    source: str     # evidence source


def condition_lines(pre: list[str], alternatives: list[str]) -> list[str]:
    pre = [p for p in pre if p]
    alts = [a for a in alternatives if a]
    if not alts:
        return [" and ".join(pre) or "false"]
    if len(alts) == 1:
        return [" and ".join(pre + alts)]
    if not pre:
        return [a + (" or" if i < len(alts) - 1 else "") for i, a in enumerate(alts)]
    lines = [" and ".join(pre) + " and", "("]
    lines += ["    " + a + (" or" if i < len(alts) - 1 else "") for i, a in enumerate(alts)]
    lines.append(")")
    return lines


def render_rule(name: str, tags: list[str], meta: list[tuple[str, Any]], strings: list[YString],
                pre: list[str], alternatives: list[str]) -> str:
    head = f"rule {name}" + (" : " + " ".join(tags) if tags else "")
    lines = [head, "{", "    meta:"]
    lines += [f"        {key} = {meta_value(value)}" for key, value in meta]
    if strings:
        lines.append("    strings:")
        counters: dict[str, int] = {}
        for st in strings:
            counters[st.group] = counters.get(st.group, 0) + 1
            lines.append(f"        ${st.group}{counters[st.group]} = {st.literal}")
    lines.append("    condition:")
    lines += ["        " + line for line in condition_lines(pre, alternatives)]
    lines.append("}")
    return "\n".join(lines)


def group_expression(group: str, count: int, quorum: int) -> str:
    if count <= 0:
        return ""
    q = max(1, min(count, quorum))
    if q == count and count > 1:
        return f"all of (${group}*)"
    if q == 1:
        return f"any of (${group}*)"
    return f"{q} of (${group}*)"


# --------------------------------------------------------------------------
# yara-python wrappers
# --------------------------------------------------------------------------


def compile_source(source: str, imports: Iterable[str] = ()) -> tuple[Any, str]:
    """Compile ``source`` (with ``import`` lines for ``imports``) -> ``(rules | None, error)``."""
    if yara is None:
        return None, "yara-python not installed"
    mods = sorted({m for m in imports if m in KNOWN_MODULES})
    text = "".join(f'import "{m}"\n' for m in mods) + source
    try:
        return yara.compile(source=text), ""
    except Exception as exc:  # yara.SyntaxError / yara.Error
        return None, (str(exc).strip() or type(exc).__name__)


def match_file(rules: Any, path: Path, timeout: int = 60) -> tuple[Optional[list], str]:
    try:
        return list(rules.match(filepath=str(path), timeout=int(timeout))), ""
    except Exception as exc:  # yara.TimeoutError / yara.Error / OSError
        return None, (str(exc).strip() or type(exc).__name__)


def matched_identifiers(matches: Optional[Iterable[Any]]) -> set[str]:
    out: set[str] = set()
    for m in matches or []:
        for s in getattr(m, "strings", None) or []:
            ident = getattr(s, "identifier", None)
            if ident is None and isinstance(s, tuple) and len(s) >= 2:  # yara-python < 4.3
                ident = s[1]
            if ident:
                out.add(str(ident))
    return out


def _probe_source(strings: list[YString]) -> str:
    lines = ["rule adapt_probe", "{", "    strings:"]
    lines += [f"        $p{i} = {s.literal}" for i, s in enumerate(strings)]
    lines += ["    condition:", "        any of them", "}"]
    return "\n".join(lines)


def valid_strings(strings: list[YString]) -> list[YString]:
    """Strings that compile (all of them when yara-python is unavailable)."""
    if yara is None or not strings:
        return list(strings)
    if compile_source(_probe_source(strings))[0] is not None:
        return list(strings)
    return [s for s in strings if compile_source(_probe_source([s]))[0] is not None]


def matching_strings(strings: list[YString], path: Path, timeout: int = 60) -> Optional[set[int]]:
    """Indices of ``strings`` occurring in ``path`` (``None`` when the test is impossible)."""
    if yara is None or not strings:
        return None
    rules, _err = compile_source(_probe_source(strings))
    if rules is None:
        return None
    matches, _err = match_file(rules, path, timeout)
    if matches is None:
        return None
    out: set[int] = set()
    for ident in matched_identifiers(matches):
        tail = ident.lstrip("$")[1:]
        if tail.isdigit():
            out.add(int(tail))
    return out


# --------------------------------------------------------------------------
# generator
# --------------------------------------------------------------------------


@dataclass
class _Cfg:
    author: str
    reference: str
    tlp: str
    date: str
    sha256: str
    sha8: str
    stem: str
    sample_name: str
    verdict: str
    score: int
    mitre: str
    max_strings: int
    min_len: int
    max_len: int
    ratio: float
    min_count: int
    max_code: int
    min_code_bytes: int
    use_imphash: bool
    imphash_min_imports: int
    max_dropped: int
    max_memory: int
    prune: bool
    prefer: bool
    validate: bool
    timeout: int
    markers: list[str] = field(default_factory=list)
    noise: frozenset = field(default_factory=frozenset)
    sample_path: Optional[Path] = None
    names: set[str] = field(default_factory=set)

    @property
    def can_compile(self) -> bool:
        return self.validate and yara is not None

    @property
    def verifiable(self) -> bool:
        return self.prune and yara is not None and self.sample_path is not None

    @property
    def tags(self) -> list[str]:
        return ["ADAPT"] + ([self.verdict] if self.verdict in ("malicious", "suspicious", "clean") else [])


class YaraRuleGenerator(RuleGenerator):
    name = "yara_rules"
    title = "YARA rules"
    description = ("YARA rules from distinctive static strings, IOCs and code patterns of the sample, strings "
                   "seen in process memory and the hashes of dropped files (compiled and tested with "
                   "yara-python).")
    rule_type = "yara"
    file_extension = ".yar"
    per_file = True          # multi-file samples: one content rule per analysed file of the bundle
    order = 10
    version = "1.0"
    options = [
        PluginOption("prefer_attributed", "bool", True, "Prefer attributed observations",
                     "Use only observations attributed to the sample's process tree when there are any."),
        PluginOption("prune_unmatched", "bool", True, "Prune strings missing from the sample",
                     "Drop candidate strings that do not occur in the sample (when it is still available)."),
        PluginOption("min_string_ratio", "float", 0.5, "Required string ratio",
                     "Fraction of the $s strings that must match (N of ($s*)).", minimum=0.05, maximum=1.0),
        PluginOption("min_string_count", "int", 3, "Minimum required strings",
                     "Lower bound for N in N of ($s*) (capped at the number of strings).", minimum=1, maximum=50),
        PluginOption("max_string_length", "int", 128, "Maximum string length",
                     "Longer strings are truncated.", minimum=16, maximum=1024),
        PluginOption("max_code_patterns", "int", 8, "Maximum code patterns",
                     "Maximum number of Ghidra byte patterns ($code*).", minimum=0, maximum=50),
        PluginOption("min_code_bytes", "int", 10, "Minimum concrete bytes per code pattern",
                     minimum=4, maximum=64),
        PluginOption("use_imphash", "bool", True, "Import hash alternative",
                     "Add pe.imphash() == \"...\" as an alternative condition for PE samples."),
        PluginOption("imphash_min_imports", "int", 10, "Minimum imports for the imphash clause",
                     "Import hashes of files with fewer imported functions are too generic.", minimum=0,
                     maximum=1000),
        PluginOption("include_memory_rule", "bool", True, "Memory rule",
                     "Generate ADAPT_mem_* from strings seen in process memory."),
        PluginOption("max_memory_strings", "int", 25, "Maximum memory strings", minimum=2, maximum=200),
        PluginOption("include_dropped_files", "bool", True, "Dropped-file hash rules",
                     "Generate hash.sha256 rules for executable / interesting dropped files."),
        PluginOption("max_dropped_rules", "int", 20, "Maximum dropped-file rules", minimum=0, maximum=200),
        PluginOption("match_timeout", "int", 60, "Match test timeout (s)", minimum=5, maximum=600),
    ]

    # ------------------------------------------------------------------ API
    def generate(self, ctx) -> list[GeneratedRule]:
        cfg = self._config(ctx)
        rules: list[GeneratedRule] = []
        for builder in (self._main_rule, self._memory_rule, self._dropped_rules):
            if ctx.cancelled:
                break
            try:
                result = builder(ctx, cfg)
            except Exception as exc:  # never let one rule kind break the others
                self.log.debug("%s failed", builder.__name__, exc_info=True)
                C.warn(ctx, self, f"{builder.__name__.strip('_').replace('_', ' ')} failed: {exc}")
                continue
            if isinstance(result, GeneratedRule):
                rules.append(result)
            elif result:
                rules.extend(result)
        return rules

    def render_file(self, rules: list[GeneratedRule], header: str = "") -> str:
        imports: list[str] = []
        for rule in rules:
            for mod in (rule.extra or {}).get("imports") or []:
                mod = str(mod).strip().lower()
                if mod in KNOWN_MODULES and mod not in imports:
                    imports.append(mod)
        parts = [header.rstrip()] if header and header.strip() else []
        if imports:
            parts.append("\n".join(f'import "{m}"' for m in sorted(imports)))
        parts.extend(r.content.rstrip() for r in rules if r.content and r.content.strip())
        return "\n\n".join(parts) + "\n"

    # -------------------------------------------------------------- config
    def _config(self, ctx) -> _Cfg:
        report = ctx.report
        verdict, score = C.verdict_info(report)
        validate = C.as_bool(C.setting(ctx, "yara.validate"), True)
        prune = C.opt_bool(self, "prune_unmatched", True)
        cfg = _Cfg(
            author=str(C.setting(ctx, "author") or C.DEFAULTS["author"]),
            reference=str(C.setting(ctx, "reference") or ""),
            tlp=str(C.setting(ctx, "tlp") or C.DEFAULTS["tlp"]),
            date=C.today_iso(),
            sha256=C.sample_sha256(report),
            sha8=C.sha8(report),
            stem=C.rule_stem(report, 40),
            sample_name=str(report.sample.name or C.sample_stem(report)),
            verdict=verdict,
            score=score,
            mitre=", ".join(C.mitre_techniques(report)[:25]),
            max_strings=C.as_int(C.setting(ctx, "yara.max_strings"), 25, 1, 500),
            min_len=C.as_int(C.setting(ctx, "yara.min_string_length"), 6, 2, 128),
            max_len=C.opt_int(self, "max_string_length", 128, 16, 1024),
            ratio=C.opt_float(self, "min_string_ratio", 0.5, 0.05, 1.0),
            min_count=C.opt_int(self, "min_string_count", 3, 1, 50),
            max_code=C.opt_int(self, "max_code_patterns", 8, 0, 50),
            min_code_bytes=C.opt_int(self, "min_code_bytes", 10, 4, 64),
            use_imphash=C.opt_bool(self, "use_imphash", True),
            imphash_min_imports=C.opt_int(self, "imphash_min_imports", 10, 0, 1000),
            max_dropped=C.opt_int(self, "max_dropped_rules", 20, 0, 200) if C.opt_bool(
                self, "include_dropped_files", True) else 0,
            max_memory=C.opt_int(self, "max_memory_strings", 25, 2, 200) if C.opt_bool(
                self, "include_memory_rule", True) else 0,
            prune=prune,
            prefer=C.opt_bool(self, "prefer_attributed", True),
            validate=validate,
            timeout=C.opt_int(self, "match_timeout", 60, 5, 600),
            markers=C.private_markers(ctx),
            noise=C.noise_hosts(report),
        )
        if yara is not None and (validate or prune):
            cfg.sample_path = C.sample_file(report)
        return cfg

    def _unique_name(self, cfg: _Cfg, name: str) -> str:
        base, n = name[:120], 2
        while name in cfg.names:
            name = f"{base}_{n}"
            n += 1
        cfg.names.add(name)
        return name

    def _meta(self, cfg: _Cfg, description: str, file_hash: str = "",
              extra: Iterable[tuple[str, Any]] = ()) -> list[tuple[str, Any]]:
        meta: list[tuple[str, Any]] = [("author", cfg.author), ("date", cfg.date),
                                       ("description", C.truncate_text(description, 250))]
        file_hash = file_hash or cfg.sha256
        if file_hash:
            meta.append(("hash", file_hash))
        meta += [("reference", cfg.reference), ("tlp", cfg.tlp), ("verdict", cfg.verdict), ("score", cfg.score),
                 ("mitre", cfg.mitre)]
        meta += [(k, v) for k, v in extra if v not in (None, "")]
        meta.append(("generator", C.GENERATOR))
        return meta

    # -------------------------------------------------------- text filters
    def _usable_text(self, ctx, cfg: _Cfg, text: str) -> bool:
        if C.is_common_string(text):
            return False
        if C.mentions_analysis_path(ctx, text) or C.contains_private(text, cfg.markers):
            return False
        if C.mentions_host(text, cfg.noise):  # background traffic (telemetry, updates, ...)
            return False
        return not C.mentions_whitelisted_host(ctx, text)

    @staticmethod
    def _ioc_value(ctx, ioc_type: str, value: Any) -> str:
        text = str(value or "").strip()
        if not text:
            return ""
        if ioc_type == "url":
            return text if C.usable_url(ctx, text) else ""
        if ioc_type == "domain":
            return C.usable_domain(ctx, text, strict=True)
        if ioc_type == "ip":
            return C.usable_ip(ctx, text)
        if ioc_type == "mutex":
            return _MUTEX_PREFIX_RE.sub("", text).strip()
        if ioc_type == "pipe":
            return _PIPE_PREFIX_RE.sub("", text).strip()
        if ioc_type == "email":
            host = text.rsplit("@", 1)[-1]
            return text if "@" in text and C.usable_domain(ctx, host) else ""
        return text

    # ----------------------------------------------------------- main rule
    def _string_candidates(self, ctx, cfg: _Cfg, is_script: bool) -> list[YString]:
        report = ctx.report
        verifiable = cfg.verifiable
        pool_cap = cfg.max_strings * (3 if verifiable else 1)
        ioc_cap = max(1, int(round(cfg.max_strings * 0.6))) * (2 if verifiable else 1)
        out: list[YString] = []
        seen: list[str] = []

        def add(value: str, encodings: Iterable[str], nocase: bool, fullword: bool, source: str) -> bool:
            if len(out) >= pool_cap:
                return False
            text = str(value or "")[:cfg.max_len]
            if len(text.strip()) < cfg.min_len:
                return False
            low = text.lower()
            if any(low in s or s in low for s in seen):
                return False
            if not self._usable_text(ctx, cfg, text):
                return False
            literal = string_literal(text, encodings, nocase=nocase or is_script, fullword=fullword,
                                     max_length=cfg.max_len)
            if not literal:
                return False
            out.append(YString("s", literal, text, source))
            seen.append(low)
            return True

        # 1. IOCs that occur in the file (static provenance unless the sample can be checked)
        order = {"high": 0, "medium": 1, "low": 2}
        n_ioc = 0
        for ioc_type in _IOC_ORDER:
            encs, nocase, fullword = _IOC_STRING_TYPES[ioc_type]
            iocs = sorted(C.ioc_list(report, ioc_type), key=lambda i: order.get(i.confidence or "medium", 1))
            for ioc in iocs:
                if n_ioc >= ioc_cap:
                    break
                if not verifiable and not C.is_static_ioc(ioc):
                    continue
                value = self._ioc_value(ctx, ioc_type, ioc.value)
                if value and add(value, encs, nocase, fullword, f"ioc:{ioc_type}"):
                    n_ioc += 1

        # 2. distinctive strings selected by the static strings analyzer
        raw = (report.static.get("strings") or {}).get("rule_candidates") or []
        entries = []
        for item in raw:
            if isinstance(item, str):
                item = {"value": item}
            if isinstance(item, dict) and isinstance(item.get("value"), str):
                entries.append(item)
        entries.sort(key=lambda c: (-C.as_float(c.get("score"), 0.0), -len(c["value"]),
                                    C.as_int(c.get("offset"), 0)))
        for item in entries:
            if len(out) >= pool_cap:
                break
            add(item["value"], _candidate_encodings(item), False, False, "static.strings.rule_candidates")

        # 3. scripts: suspicious tokens (generic on their own, hence last and capped)
        if is_script:
            tokens = (report.static.get("script") or {}).get("suspicious_tokens") or []
            n_tok = 0
            for tok in tokens:
                if n_tok >= _MAX_SCRIPT_TOKENS:
                    break
                if isinstance(tok, dict):
                    tok = tok.get("token") or tok.get("value") or tok.get("name") or ""
                if isinstance(tok, str) and add(tok, ("ascii", "wide"), True, False,
                                                "static.script.suspicious_tokens"):
                    n_tok += 1
        return out

    def _code_candidates(self, ctx, cfg: _Cfg) -> list[YString]:
        if cfg.max_code <= 0:
            return []
        patterns = (ctx.report.static.get("ghidra") or {}).get("byte_patterns") or []
        cap = cfg.max_code * (2 if cfg.verifiable else 1)
        out: list[YString] = []
        seen: set[str] = set()
        for item in patterns:
            if len(out) >= cap:
                break
            if isinstance(item, str):
                item = {"pattern": item}
            if not isinstance(item, dict):
                continue
            if "verified" in item and not C.as_bool(item.get("verified"), True):
                continue
            body = normalize_hex_pattern(item.get("pattern"), cfg.min_code_bytes)
            if not body or body in seen:
                continue
            seen.add(body)
            label = str(item.get("function") or item.get("address") or "")
            out.append(YString("code", "{ " + body + " }", body,
                               "static.ghidra.byte_patterns" + (f":{label}" if label else "")))
        return out

    def _script_candidates(self, ctx, cfg: _Cfg) -> tuple[list[YString], list[YString]]:
        """``$b*`` (base64 forms of decoded snippets) and ``$d*`` (plain snippets, verified only)."""
        layers = (ctx.report.static.get("script") or {}).get("decoded_layers") or []
        b_out: list[YString] = []
        d_out: list[YString] = []
        seen: set[str] = set()
        for layer in layers:
            if not isinstance(layer, dict):
                continue
            method = str(layer.get("method") or "")
            content = str(layer.get("content") or "")
            if not content:
                continue
            is_b64 = bool(_BASE64_LAYER_RE.search(method)) and not _TRANSFORMED_LAYER_RE.search(method)
            for snippet in C.script_snippets(ctx, content, max_snippets=_MAX_SCRIPT_SNIPPETS):
                text = snippet[:cfg.max_len]
                key = text.lower()
                if key in seen or len(text) < max(cfg.min_len, 8) or not self._usable_text(ctx, cfg, text):
                    continue
                seen.add(key)
                source = "static.script.decoded_layers" + (f":{method}" if method else "")
                if is_b64 and len(b_out) < _MAX_SCRIPT_SNIPPETS:
                    literal = string_literal(text, ("ascii", "wide"), base64=True, max_length=cfg.max_len)
                    if literal:
                        b_out.append(YString("b", literal, text, source))
                if cfg.verifiable and len(d_out) < _MAX_SCRIPT_SNIPPETS:
                    literal = string_literal(text, ("ascii", "wide"), nocase=True, max_length=cfg.max_len)
                    if literal:
                        d_out.append(YString("d", literal, text, source))
        return b_out, d_out

    def _imphash(self, ctx, cfg: _Cfg) -> str:
        if not cfg.use_imphash:
            return ""
        pe = ctx.report.static.get("pe") or {}
        if not isinstance(pe, dict):
            return ""
        value = str(pe.get("imphash") or (ctx.report.static.get("hashes") or {}).get("imphash") or "")
        value = value.strip().lower()
        if not _IMPHASH_RE.match(value) or value in _GENERIC_IMPHASHES:
            return ""
        if C.as_bool(pe.get("is_dotnet"), False):
            return ""
        count = C.as_int(pe.get("import_count"), -1)
        if 0 <= count < cfg.imphash_min_imports:
            return ""
        if yara is not None:
            rules, _err = compile_source(f'rule adapt_probe {{ condition: pe.imphash() == "{value}" }}', ["pe"])
            if rules is None:
                return ""  # pe module without imphash support (built without crypto)
            if cfg.sample_path is not None:
                matches, _err = match_file(rules, cfg.sample_path, cfg.timeout)
                if matches is not None and not matches:
                    return ""  # YARA computes a different import hash for this file
        return value

    @staticmethod
    def _magic_condition(report) -> str:
        entry = _MAGIC.get(str(report.sample.category or "").lower())
        if not entry:
            return ""
        expected, condition = entry
        magic = str((report.static.get("fileinfo") or {}).get("magic_hex") or "").lower().replace(" ", "")
        if magic and not magic.startswith(expected):
            return ""
        return condition

    @staticmethod
    def _sample_size(report) -> int:
        size = C.as_int(report.sample.size, 0, 0)
        if not size:
            size = C.as_int((report.static.get("fileinfo") or {}).get("size"), 0, 0)
        return size

    def _main_rule(self, ctx, cfg: _Cfg) -> Optional[GeneratedRule]:
        report = ctx.report
        is_pe = C.is_pe_sample(report)
        is_script = not is_pe and C.is_script_sample(report)

        pool = self._string_candidates(ctx, cfg, is_script) + self._code_candidates(ctx, cfg)
        if is_script:
            b_cands, d_cands = self._script_candidates(ctx, cfg)
            pool += b_cands + d_cands
        if ctx.cancelled:
            return None
        if yara is not None:
            pool = valid_strings(pool)
        verified = False
        if cfg.verifiable and pool:
            hits = matching_strings(pool, cfg.sample_path, cfg.timeout)
            if hits is not None:
                pool = [s for i, s in enumerate(pool) if i in hits]
                verified = True
        if not verified:
            pool = [s for s in pool if s.group != "d"]  # plain decoded snippets need a match test

        groups: dict[str, list[YString]] = {g: [s for s in pool if s.group == g] for g in ("s", "code", "b", "d")}
        groups["s"] = groups["s"][:cfg.max_strings]
        groups["code"] = groups["code"][:cfg.max_code]
        groups["b"] = groups["b"][:_MAX_SCRIPT_SNIPPETS]
        groups["d"] = groups["d"][:_MAX_SCRIPT_SNIPPETS]
        imphash = self._imphash(ctx, cfg) if is_pe else ""

        size = self._sample_size(report)
        pre: list[str] = []
        if is_pe:
            pre.append("uint16(0) == 0x5A4D")
        elif not is_script:
            magic = self._magic_condition(report)
            if magic:
                pre.append(magic)

        name = self._unique_name(cfg, f"ADAPT_{cfg.stem}_{cfg.sha8}")
        kind_label = "PE file" if is_pe else ("script" if is_script else "file")

        def assemble(use_code: bool, use_script: bool, use_imphash: bool) -> tuple[str, list[str], list[str], list]:
            strings = list(groups["s"])
            alts: list[str] = []
            if groups["s"]:
                n = len(groups["s"])
                alts.append(group_expression("s", n, C.ceil_ratio(n, cfg.ratio, cfg.min_count)))
            if use_code and groups["code"]:
                strings += groups["code"]
                alts.append("any of ($code*)")
            if use_script:
                for g, minimum in (("b", 1), ("d", 2)):
                    if groups[g]:
                        strings += groups[g]
                        n = len(groups[g])
                        alts.append(group_expression(g, n, C.ceil_ratio(n, 0.5, minimum)))
            imports: list[str] = []
            if use_imphash and imphash:
                alts.append(f'pe.imphash() == "{imphash}"')
                imports.append("pe")
            conds = list(pre)
            if alts:
                if size > 0:
                    conds.append(f"filesize < {int(math.ceil(max(2 * size, size + 65536) / 1024))}KB")
            elif cfg.sha256:
                # nothing distinctive survived: exact hash of the sample
                imports = ["hash"]
                if size > 0:
                    conds.append(f"filesize == {size}")
                alts = [f'hash.sha256(0, filesize) == "{cfg.sha256}"']
            else:
                return "", [], [], []
            sources = list(dict.fromkeys(s.source.split(":")[0] if s.source.startswith("static.") else s.source
                                         for s in strings))
            if use_imphash and imphash:
                sources.append("static.pe.imphash")
            if not strings and not (use_imphash and imphash):
                sources.append("sample.sha256")
            described = ", ".join(_describe_groups(groups, use_code, use_script, use_imphash and imphash))
            meta = self._meta(cfg, f"ADAPT: {kind_label} {cfg.sample_name} ({cfg.verdict}, score {cfg.score}) - "
                                   f"{described or 'exact hash'}")
            content = render_rule(name, cfg.tags, meta, strings, conds, alts)
            return content, imports, sources, strings

        attempts = [(True, True, True), (True, True, False), (False, True, False), (False, False, False)]
        content, imports, sources, strings = "", [], [], []
        error = ""
        compiled_rules = None
        for use_code, use_script, use_imp in attempts:
            content, imports, sources, strings = assemble(use_code, use_script, use_imp)
            if not content:
                return None
            if not cfg.can_compile:
                break
            compiled_rules, error = compile_source(content, imports)
            if compiled_rules is not None:
                break
            self.log.debug("YARA rule %s does not compile (%s), simplifying", name, error)
        if cfg.can_compile and compiled_rules is None:
            C.warn(ctx, self, f"dropping YARA rule {name}: does not compile ({error})")
            return None

        validated, message = self._validate_against(compiled_rules, cfg, cfg.sample_path, "the sample")
        return GeneratedRule(
            rule_type=self.rule_type, name=name, content=content,
            description=f"YARA rule for {cfg.sample_name}: {len(strings)} string(s)"
                        + (", import hash" if "static.pe.imphash" in sources else ""),
            based_on=sources, validated=validated, validation_message=message,
            extra={"imports": imports, "kind": "main", "sha256": cfg.sha256, "strings": len(strings),
                   "verified_strings": verified})

    def _validate_against(self, rules: Any, cfg: _Cfg, path: Optional[Path], label: str) -> tuple[Optional[bool], str]:
        if not cfg.validate:
            return None, "validation disabled (rules.yara.validate)"
        if yara is None:
            return None, "not validated: yara-python not installed"
        if rules is None:
            return False, "does not compile"
        if path is None:
            return True, f"compiles ({label} not available for a match test)"
        matches, error = match_file(rules, path, cfg.timeout)
        if matches is None:
            return True, f"compiles; match test against {label} failed: {error}"
        if matches:
            return True, f"compiles and matches {label}"
        return False, f"compiles but does not match {label}"

    # --------------------------------------------------------- memory rule
    def _memory_rule(self, ctx, cfg: _Cfg) -> Optional[GeneratedRule]:
        if cfg.max_memory <= 0:
            return None
        report = ctx.report
        mem = report.dynamic.get("memory") or {}
        mem = mem if isinstance(mem, dict) else {}
        values: list[tuple[str, str, str]] = []  # (value, ioc type or "", source)
        siocs = mem.get("strings_iocs") or {}
        if isinstance(siocs, dict):
            for key in sorted(siocs, key=lambda k: _IOC_ORDER.index(_MEMORY_IOC_KEYS[str(k).lower()])
                              if str(k).lower() in _MEMORY_IOC_KEYS else 99):
                ioc_type = _MEMORY_IOC_KEYS.get(str(key).lower())
                items = siocs.get(key)
                if not ioc_type or not isinstance(items, list):
                    continue
                for item in items:
                    value = self._ioc_value(ctx, ioc_type, item)
                    if value:
                        values.append((value, ioc_type, f"dynamic.memory.strings_iocs.{key}"))
        handles = report.dynamic.get("handles") or {}
        for item in (handles.get("mutexes") or []) if isinstance(handles, dict) else []:
            if isinstance(item, dict) and (item.get("noise") or item.get("whitelisted")):
                continue
            raw = item.get("name") if isinstance(item, dict) else item
            value = self._ioc_value(ctx, "mutex", raw)
            if value:
                values.append((value, "mutex", "dynamic.handles.mutexes"))
        for item in mem.get("interesting_strings") or []:
            if isinstance(item, dict):
                item = item.get("value") or item.get("string") or ""
            if not isinstance(item, str):
                continue
            value = item.strip()
            if _ABS_PATH_RE.match(value):
                agnostic = C.agnostic_path(value)
                if agnostic and agnostic.lower() in value.lower():
                    value = agnostic
            values.append((value, "", "dynamic.memory.interesting_strings"))
        if not values:
            return None

        strings: list[YString] = []
        seen: list[str] = []
        for value, ioc_type, source in values:
            if len(strings) >= cfg.max_memory:
                break
            text = value[:cfg.max_len]
            if len(text.strip()) < cfg.min_len:
                continue
            low = text.lower()
            if any(low in s or s in low for s in seen) or not self._usable_text(ctx, cfg, text):
                continue
            # process memory holds both encodings: always ascii + wide, only nocase / fullword per IOC type
            _encs, nocase, fullword = _IOC_STRING_TYPES.get(ioc_type, (frozenset({"ascii", "wide"}), False, False))
            literal = string_literal(text, ("ascii", "wide"), nocase=nocase, fullword=fullword,
                                     max_length=cfg.max_len)
            if literal:
                strings.append(YString("m", literal, text, source))
                seen.append(low)
        if yara is not None:
            strings = valid_strings(strings)
        if len(strings) < 2:
            return None

        name = self._unique_name(cfg, f"ADAPT_mem_{cfg.stem}_{cfg.sha8}")
        quorum = C.ceil_ratio(len(strings), cfg.ratio, 2)
        meta = self._meta(cfg, f"ADAPT: strings observed in the memory of {cfg.sample_name} and its process tree",
                          extra=[("scope", "memory")])
        content = render_rule(name, cfg.tags + ["memory"], meta, strings, [],
                              [group_expression("m", len(strings), quorum)])
        compiled = None
        if cfg.can_compile:
            compiled, error = compile_source(content)
            if compiled is None:
                C.warn(ctx, self, f"dropping YARA rule {name}: does not compile ({error})")
                return None
        validated, message = self._validate_against(compiled, cfg, None, "memory")
        if compiled is not None:
            message = "compiles" + self._dump_matches(ctx, cfg, compiled, mem)
        return GeneratedRule(
            rule_type=self.rule_type, name=name, content=content,
            description=f"YARA memory rule for {cfg.sample_name}: {len(strings)} string(s)",
            based_on=list(dict.fromkeys(s.source for s in strings)), validated=validated,
            validation_message=message,
            extra={"imports": [], "kind": "memory", "sha256": cfg.sha256, "strings": len(strings)})

    @staticmethod
    def _dump_matches(ctx, cfg: _Cfg, compiled: Any, mem: dict) -> str:
        dumps = [d for d in (mem.get("dumps") or []) if isinstance(d, dict) and d.get("path")][:20]
        paths = [p for p in (C.resolve_artifact(ctx, d.get("path")) for d in dumps) if p is not None]
        if not paths:
            return ""
        hits = 0
        for p in paths:
            matches, _err = match_file(compiled, p, cfg.timeout)
            hits += 1 if matches else 0
        return f"; matches {hits} of {len(paths)} memory dump(s)"

    # ------------------------------------------------------ dropped files
    def _dropped_rules(self, ctx, cfg: _Cfg) -> list[GeneratedRule]:
        if cfg.max_dropped <= 0:
            return []
        out: list[GeneratedRule] = []
        for entry in C.dropped_files(ctx, prefer=cfg.prefer):
            if len(out) >= cfg.max_dropped or ctx.cancelled:
                break
            category = str(entry.get("category") or "").lower()
            if not (entry.get("runnable") or category in _INTERESTING_DROP_CATEGORIES):
                continue
            dsha = entry["sha256"]
            path = str(entry.get("path") or "")
            file_name = PureWindowsPath(path).name if path else dsha[:12]
            agnostic = C.agnostic_path(path) if path else ""
            if agnostic and (C.contains_private(agnostic, cfg.markers) or C.mentions_analysis_path(ctx, agnostic)):
                agnostic = file_name
            size = C.as_int(entry.get("size"), 0, 0)
            name = self._unique_name(cfg, f"ADAPT_drop_{cfg.stem}_{cfg.sha8}_{dsha[:8]}")
            conds = ([f"filesize == {size}"] if size > 0 else []) + [f'hash.sha256(0, filesize) == "{dsha}"']
            meta = self._meta(cfg, f"ADAPT: file {file_name} dropped by {cfg.sample_name}", file_hash=dsha,
                              extra=[("sample", cfg.sha256), ("path", agnostic)])
            content = render_rule(name, cfg.tags + ["dropped"], meta, [], conds, [])
            compiled = None
            if cfg.can_compile:
                compiled, error = compile_source(content, ["hash"])
                if compiled is None:
                    C.warn(ctx, self, f"dropping YARA rule {name}: does not compile ({error})")
                    continue
            copy = C.resolve_artifact(ctx, entry.get("copy")) if entry.get("copy") else None
            if copy is not None and C.file_sha256(copy) not in ("", dsha):
                copy = None
            validated, message = self._validate_against(compiled, cfg, copy, "the dropped copy")
            out.append(GeneratedRule(
                rule_type=self.rule_type, name=name, content=content,
                description=f"Hash rule for {file_name} dropped by {cfg.sample_name}",
                based_on=["dynamic.dropped_files"], validated=validated, validation_message=message,
                extra={"imports": ["hash"], "kind": "dropped", "sha256": cfg.sha256, "dropped_sha256": dsha,
                       "path": agnostic}))
        return out


def _candidate_encodings(item: dict) -> set[str]:
    enc = str(item.get("encoding") or "").strip().lower().replace("_", "-")
    out: set[str] = set()
    if enc in ("wide", "utf-16", "utf-16le", "utf16", "utf16le", "unicode", "utf-16-le"):
        out.add("wide")
    elif enc in ("both", "ascii+wide", "ascii wide", "ascii,wide"):
        out.update(("ascii", "wide"))
    elif enc:
        out.add("ascii")
    else:
        out.update(("ascii", "wide"))
    if C.as_bool(item.get("also_wide"), False):
        out.update(("ascii", "wide"))
    return out


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" + ("" if count == 1 else "s")


def _describe_groups(groups: dict[str, list], use_code: bool, use_script: bool, imphash: Any) -> list[str]:
    parts = []
    if groups["s"]:
        parts.append(_plural(len(groups["s"]), "string"))
    if use_code and groups["code"]:
        parts.append(_plural(len(groups["code"]), "code pattern"))
    if use_script and (groups["b"] or groups["d"]):
        parts.append(_plural(len(groups["b"]) + len(groups["d"]), "decoded script snippet"))
    if imphash:
        parts.append("import hash")
    return parts
