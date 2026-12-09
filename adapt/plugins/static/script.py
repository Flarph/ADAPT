"""Script samples: language, obfuscation indicators, recursive de-obfuscation and suspicious tokens.

Nothing is ever executed - every layer is recovered with pure text processing
(see ``_script_decode``).
"""

from __future__ import annotations

import difflib
import hashlib
import re
from typing import Any, Optional

from adapt.core.filetypes import SCRIPT_CATEGORIES
from adapt.core.models import CommandEvent
from adapt.core.plugin import PluginOption, StaticAnalyzer
from adapt.plugins.static import _script_decode as D
from adapt.plugins.static._static_common import (DECODED_CONFIDENCE, add_iocs, as_bool, as_int, as_list, entropy,
                                                 extract_all)

LANGUAGES = {"script_ps1": "powershell", "script_vbs": "vbscript", "script_js": "jscript", "script_bat": "batch",
             "script_hta": "hta", "script_wsf": "wsf", "script_py": "python", "script_sct": "scriptlet"}
STYLES = {"script_ps1": ("ps",), "script_vbs": ("vbs",), "script_js": ("js",), "script_bat": ("bat",),
          "script_hta": ("vbs", "js"), "script_wsf": ("vbs", "js"), "script_py": ("py",), "script_sct": ("js", "vbs")}
INTERPRETERS = {"ps": "powershell.exe", "vbs": "wscript.exe", "js": "wscript.exe", "bat": "cmd.exe",
                "py": "python.exe"}
STYLE_LANGUAGE = {"ps": "powershell", "vbs": "vbscript", "js": "jscript", "bat": "batch", "py": "python"}

#: inline pass / payload method -> obfuscation indicator
_METHOD_INDICATORS = {
    "caret_removal": "caret_obfuscation", "batch_variables": "variable_substitution",
    "backtick_removal": "backtick_obfuscation", "char_codes": "char_code_encoding",
    "escape_sequences": "escape_sequences", "string_concat": "string_concatenation",
    "format_operator": "format_operator", "replace": "string_replace", "string_reversal": "string_reversal",
}

_HINTS = (
    ("ps", re.compile(r"(?i)\$\w+\s*=|\bIEX\b|\bInvoke-\w+|\bNew-Object\b|\bWrite-(?:Output|Host)\b|"
                      r"\bStart-Process\b|\[System\.|\[Convert\]|\s-join\b|\b(?:Get|Set|Add|Remove)-[A-Z]\w+")),
    ("vbs", re.compile(r"(?i)\bDim\s+\w|\bCreateObject\s*\(|\bEnd\s+(?:Sub|Function|If)\b|\bSet\s+\w+\s*=\s*\w|"
                       r"\bThen\b|\bMsgBox\b|\bWend\b|\bvbCrLf\b")),
    ("js", re.compile(r"\bvar\s+\w+\s*=|\blet\s+\w+\s*=|\bfunction\s*\w*\s*\(|\bActiveXObject\b|\beval\s*\(|"
                      r"\bnew\s+\w+\s*\(|\.split\(|\.join\(|;\s*$", re.MULTILINE)),
    ("bat", re.compile(r"(?im)^\s*@?echo\s+off|^\s*set\s+\w+=|%\w+%|\bcmd(?:\.exe)?\s+/[ck]\b")),
    ("py", re.compile(r"(?m)^\s*(?:import|from)\s+\w+|\bdef\s+\w+\s*\(|\bexec\s*\(")),
)

_TOKENS: list[tuple[str, re.Pattern]] = [(label, re.compile(rx, re.IGNORECASE | re.MULTILINE)) for label, rx in (
    ("Invoke-Expression", r"\bInvoke-Expression\b|\bIEX\b|\|\s*iex\b"),
    ("Invoke-Command", r"\bInvoke-Command\b"),
    ("DownloadString", r"\.DownloadString\b"),
    ("DownloadFile", r"\.DownloadFile\b"),
    ("DownloadData", r"\.DownloadData\b"),
    ("Net.WebClient", r"Net\.WebClient\b"),
    ("Invoke-WebRequest", r"\bInvoke-WebRequest\b|\biwr\s|\bwget\s|\bcurl(?:\.exe)?\s"),
    ("Invoke-RestMethod", r"\bInvoke-RestMethod\b|\birm\s"),
    ("Start-BitsTransfer", r"\bStart-BitsTransfer\b"),
    ("Start-Process", r"\bStart-Process\b|\bsaps\s"),
    ("EncodedCommand", r"(?:^|[\s\"'])[-/]e(?:c|n|nc|ncodedcommand)?\s+[\"']?[A-Za-z0-9+/]{16,}"),
    ("FromBase64String", r"FromBase64String"),
    ("IO.Compression", r"IO\.Compression|GzipStream|DeflateStream"),
    ("Reflection.Assembly.Load", r"Reflection\.Assembly|Assembly\]::Load"),
    ("Add-Type", r"\bAdd-Type\b"),
    ("VirtualAlloc", r"\bVirtualAlloc(?:Ex)?\b"),
    ("CreateThread", r"\bCreate(?:Remote)?Thread\b"),
    ("AMSI bypass", r"AmsiUtils|amsiInitFailed|AmsiScanBuffer"),
    ("Defender tampering", r"\b(?:Add|Set)-MpPreference\b|DisableRealtimeMonitoring"),
    ("ExecutionPolicy Bypass", r"-(?:ExecutionPolicy|ep|exec)\s+(?:Bypass|Unrestricted)\b"),
    ("Hidden window", r"\s-(?:WindowStyle|w|win)\s+(?:Hidden|1)\b|-WindowStyle\s+Hidden"),
    ("NoProfile", r"\s-(?:NoProfile|nop)\b"),
    ("NonInteractive", r"\s-(?:NonInteractive|noni)\b"),
    ("WScript.Shell", r"WScript\.Shell"),
    ("Shell.Application", r"Shell\.Application"),
    ("Scripting.FileSystemObject", r"Scripting\.FileSystemObject"),
    ("CreateObject", r"\bCreateObject\s*\("),
    ("GetObject", r"\bGetObject\s*\("),
    ("WMI", r"winmgmts:|\bWin32_Process\b|\bGet-WmiObject\b|\bInvoke-WmiMethod\b|\bGet-CimInstance\b"),
    ("XMLHTTP", r"(?:MSXML2|Microsoft)\.(?:Server)?XMLHTTP|WinHttp\.WinHttpRequest"),
    ("ADODB.Stream", r"ADODB\.Stream"),
    ("SaveToFile", r"\.SaveToFile\b"),
    ("Run/Exec", r"\.(?:Run|Exec|ShellExecute)\b\s*[(\"']"),
    ("Execute/ExecuteGlobal", r"(?:^|:|\bThen)\s*Execute(?:Global)?\b\s*[(\"\w]"),
    ("eval", r"(?<![.\w])eval\s*\("),
    ("ActiveXObject", r"\bActiveXObject\b"),
    ("cmd /c", r"\bcmd(?:\.exe)?\s+/[ck]\b"),
    ("powershell", r"\bpowershell(?:\.exe)?\b|\bpwsh(?:\.exe)?\b"),
    ("certutil", r"\bcertutil(?:\.exe)?\b"),
    ("bitsadmin", r"\bbitsadmin(?:\.exe)?\b"),
    ("mshta", r"\bmshta(?:\.exe)?\b"),
    ("rundll32", r"\brundll32(?:\.exe)?\b"),
    ("regsvr32", r"\bregsvr32(?:\.exe)?\b"),
    ("wmic", r"\bwmic(?:\.exe)?\b"),
    ("schtasks", r"\bschtasks(?:\.exe)?\b"),
    ("reg add", r"\breg(?:\.exe)?\s+add\b"),
    ("Run key", r"CurrentVersion\\Run"),
    ("shadow copy deletion", r"\bvssadmin\b.*\bdelete\b|\bwbadmin\b.*\bdelete\b|shadowcopy\s+delete"),
    ("bcdedit", r"\bbcdedit(?:\.exe)?\b"),
    ("netsh", r"\bnetsh(?:\.exe)?\b"),
    ("attrib +h", r"\battrib(?:\.exe)?\s+\+[hs]"),
    ("del /f", r"\bdel\s+/[fqs]"),
    ("taskkill", r"\btaskkill(?:\.exe)?\b"),
    ("net user/localgroup", r"\bnet1?(?:\.exe)?\s+(?:user|localgroup)\b"),
    ("ping delay", r"\bping(?:\.exe)?\s+(?:-n\s+\d+\s+)?127\.0\.0\.1"),
    ("exec()", r"(?<![.\w])exec\s*\("),
    ("base64.b64decode", r"\bbase64\.b64decode\b"),
    ("subprocess", r"\bsubprocess\.\w+"),
    ("os.system", r"\bos\.system\s*\("),
    ("ctypes", r"\bctypes\b"),
    ("socket", r"\bsocket\.socket\b"),
    ("urllib/requests", r"\burllib(?:\.request|2)?\b|\brequests\.(?:get|post)\b"),
    ("marshal/zlib", r"\bmarshal\.loads\b|\bzlib\.decompress\b"),
)]

_CASE_WORDS = re.compile(r"(?i)\b(?:powershell|invoke-expression|downloadstring|frombase64string|new-object|"
                         r"wscript|createobject|webclient|start-process|bypass|hidden|cmd\.exe)\b")
_LONG_LITERAL_RE = re.compile(r"\"([^\"\r\n]{1000,})\"|'([^'\r\n]{1000,})'")
_EXEC_RE = re.compile(r"(?im)\bIEX\b|\bInvoke-Expression\b|(?<![.\w])eval\s*\(|"
                      r"(?:^|:|\bThen)\s*Execute(?:Global)?\b\s*[(\"\w]|(?<![.\w])exec\s*\(")
_EP_BYPASS_RE = re.compile(r"(?i)-(?:ExecutionPolicy|ep|exec)\s+(?:Bypass|Unrestricted)\b")
_HIDDEN_RE = re.compile(r"(?i)\s-(?:WindowStyle|w|win)\s+(?:Hidden|1)\b|\.Run\s*\(?[^\r\n]{0,400},\s*0\s*(?:,|\))")


def _content_key(text: str) -> str:
    return hashlib.sha1(" ".join(text.split()).encode("utf-8", "replace")).hexdigest()


#: inline passes that are common in benign scripts too (need a higher change ratio)
_WEAK_METHODS = frozenset({"string_concat", "replace", "batch_variables", "backtick_removal"})


def changed_lines(old: str, new: str, max_lines: int = 50000) -> tuple[list[str], int]:
    """Lines of ``new`` that differ from ``old`` and the number of non-empty lines of ``old``."""
    old_lines, new_lines = old.splitlines(), new.splitlines()
    total = sum(1 for line in old_lines if line.strip()) or 1
    if len(old_lines) == len(new_lines):
        return [n for o, n in zip(old_lines, new_lines) if o != n], total
    if max(len(old_lines), len(new_lines)) > max_lines:
        return new_lines, total
    changed: list[str] = []
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    for tag, _i1, _i2, j1, j2 in matcher.get_opcodes():
        if tag in ("replace", "insert"):
            changed.extend(new_lines[j1:j2])
    return changed, total


def is_significant(old: str, new: str, methods: list[str], changed: int, total: int) -> bool:
    """Is the inline de-obfuscation worth a layer (and not just a few cosmetic changes)?"""
    if not changed:
        return False
    saved_ratio = (len(old) - len(new)) / max(1, len(old))
    if saved_ratio >= 0.02:
        return True
    if all(m in _WEAK_METHODS for m in methods):
        return False
    return changed / total >= 0.2


def guess_styles(text: str, default: tuple[str, ...]) -> tuple[str, ...]:
    """Most likely script language of a decoded payload (falls back to ``default`` on ties)."""
    hits = {style: len(rx.findall(text[:20000])) for style, rx in _HINTS}
    best = max(hits.values()) if hits else 0
    if best == 0:
        return default
    if any(hits.get(s, 0) == best for s in default):
        return default
    return (next(s for s, _rx in _HINTS if hits[s] == best),)


class ScriptAnalyzer(StaticAnalyzer):
    name = "script"
    title = "Script analysis"
    description = ("Script samples (PowerShell, VBScript, JScript, batch, HTA, WSF, Python): obfuscation indicators, "
                   "recursive de-obfuscation (Base64/-EncodedCommand, gzip/deflate, char codes, escapes, "
                   "concatenation, -f/-replace, reversal), suspicious tokens and IOCs of decoded layers.")
    order = 35
    version = "1.0"
    options = [
        PluginOption("max_layers", "int", 5, "Max decoding depth",
                     "Maximum nesting depth of encoded payloads (Base64, gzip, hex) that is followed.",
                     minimum=1, maximum=20),
        PluginOption("max_layer_chars", "int", 100000, "Max characters per layer",
                     "Content of each decoded layer is truncated to this many characters.",
                     minimum=1000, maximum=10000000),
        PluginOption("max_total_layers", "int", 40, "Max decoded layers",
                     "Upper bound for the number of decoded layers in the report.", minimum=1, maximum=1000),
        PluginOption("max_input_chars", "int", 2000000, "Max script characters",
                     "Only the first N characters of very large scripts are de-obfuscated.",
                     minimum=10000, maximum=50000000),
        PluginOption("max_command_chars", "int", 4000, "Max command characters",
                     "Length cap of the 'command' field of the command events created for decoded layers.",
                     minimum=200, maximum=1000000),
        PluginOption("max_batch_commands", "int", 200, "Max batch command lines",
                     "Command events created for the lines of batch files.", minimum=0, maximum=10000),
        PluginOption("max_tokens", "int", 100, "Max suspicious tokens", "Cap of the suspicious token list.",
                     minimum=1, maximum=1000),
        PluginOption("extract_iocs", "bool", True, "Extract IOCs",
                     "Extract URLs, domains, IPs, ... from the decoded layers."),
        PluginOption("extra_categories", "list", [], "Extra categories",
                     "Additional file categories handled as scripts (language guessed from content)."),
    ]

    def applies_to(self, ctx) -> bool:
        category = ctx.sample.category
        if category in SCRIPT_CATEGORIES:
            return True
        return category in as_list(self.opt("extra_categories", []))

    # ----------------------------------------------------------------- run
    def run(self, ctx) -> None:
        category = ctx.sample.category
        data = ctx.file_data()
        text = D.decode_text(data)
        max_input = max(10000, as_int(self.opt("max_input_chars", 2000000), 2000000))
        input_truncated = len(text) > max_input
        work = text[:max_input]
        styles = STYLES.get(category) or guess_styles(work, ("ps",))
        language = LANGUAGES.get(category) or STYLE_LANGUAGE.get(styles[0], "unknown")

        self._ctx = ctx
        self._category = category
        self._max_layers = max(1, as_int(self.opt("max_layers", 5), 5))
        self._max_chars = max(1000, as_int(self.opt("max_layer_chars", 100000), 100000))
        self._max_total = max(1, as_int(self.opt("max_total_layers", 40), 40))
        self._layers: list[dict[str, Any]] = []
        self._seen: set[str] = {_content_key(work)}
        self._methods: list[str] = []
        self._truncated = False

        self._walk(work, styles, 0, -1)

        result: dict[str, Any] = {
            "language": language,
            "line_count": self._line_count(text),
            "obfuscation_indicators": self._indicators(work),
            "decoded_layers": self._layers,
            "suspicious_tokens": self._tokens(work),
            "encoding": self._encoding(data),
            "size": len(data),
            "layers_truncated": self._truncated,
        }
        if input_truncated:
            result["input_truncated"] = True
        ctx.report.static["script"] = result

        self._commands(ctx, work, styles)
        if as_bool(self.opt("extract_iocs", True), True):
            self._iocs(ctx)
        self.log.info("Script (%s): %d decoded layer(s), %d indicator(s), %d token(s)", language,
                      len(self._layers), len(result["obfuscation_indicators"]), len(result["suspicious_tokens"]))

    # --------------------------------------------------------------- layers
    @staticmethod
    def _payloads(text: str, styles: tuple[str, ...]) -> list[tuple[str, str, str]]:
        found: list[tuple[str, str, str]] = []
        for style in styles:
            for method, payload in D.find_payloads(text, style):
                if all(payload != p for _m, p, _s in found):
                    found.append((method, payload, style))
        return found

    def _walk(self, text: str, styles: tuple[str, ...], depth: int, parent: int) -> None:
        if self._ctx.cancelled:
            return
        current, methods = text, []
        for style in styles:
            current, used = D.deobfuscate(current, style, self._max_chars)
            methods += [m for m in used if m not in methods]
        payloads = self._payloads(current, styles)
        idx = parent
        if methods and _content_key(current) != _content_key(text):
            changed, total = changed_lines(text, current)
            new_payload = False
            if payloads:
                before = {p for _m, p, _s in self._payloads(text, styles)}
                new_payload = any(p not in before for _m, p, _s in payloads)
            if new_payload or is_significant(text, current, methods, len(changed), total):
                self._note(methods)
                partial = len(changed) / total < 0.5
                content = "\n".join(changed) if partial else current
                new_idx = self._add_layer("+".join(methods), content, depth, parent, styles, partial=partial)
                if new_idx is not None:
                    idx = new_idx
        if not payloads:
            return
        if depth >= self._max_layers:
            self._truncated = True
            return
        for method, payload, found_style in payloads:
            if self._ctx.cancelled:
                return
            if len(self._layers) >= self._max_total:
                self._truncated = True
                return
            if method.startswith("base64_encodedcommand"):
                pstyles: tuple[str, ...] = ("ps",)
            elif method == "eval_string":
                pstyles = (found_style,)
            else:
                pstyles = guess_styles(payload, styles)
            self._note([method])
            pidx = self._add_layer(method, payload, depth + 1, idx, pstyles)
            if pidx is not None and not payload.startswith("[embedded PE executable"):
                self._walk(payload, pstyles, depth + 1, pidx)

    def _add_layer(self, method: str, content: str, depth: int, parent: int,
                   styles: tuple[str, ...], partial: bool = False) -> Optional[int]:
        key = _content_key(content)
        if key in self._seen or not content.strip():
            return None
        if len(self._layers) >= self._max_total:
            self._truncated = True
            return None
        self._seen.add(key)
        if self._category == "script_hta" and depth == 0:
            interpreter = "mshta.exe"
        elif self._category == "script_sct" and depth == 0:
            interpreter = "regsvr32.exe"      # scriptlets run through scrobj.dll (regsvr32 /i:<file> scrobj.dll)
        else:
            interpreter = INTERPRETERS.get(styles[0], "")
        self._layers.append({
            "method": method,
            "content": content[:self._max_chars],
            "depth": depth,
            "parent": parent,
            "language": STYLE_LANGUAGE.get(styles[0], "unknown"),
            "interpreter": interpreter,
            "length": len(content),
            "truncated": len(content) > self._max_chars,
            "partial": partial,
        })
        return len(self._layers) - 1

    def _note(self, methods: list[str]) -> None:
        for m in methods:
            if m not in self._methods:
                self._methods.append(m)

    # ------------------------------------------------------------ summaries
    @staticmethod
    def _line_count(text: str) -> int:
        if not text:
            return 0
        return text.count("\n") + (0 if text.endswith("\n") else 1)

    @staticmethod
    def _encoding(data: bytes) -> str:
        if data.startswith(b"\xef\xbb\xbf"):
            return "utf-8-bom"
        if data.startswith(b"\xff\xfe"):
            return "utf-16-le-bom"
        if data.startswith(b"\xfe\xff"):
            return "utf-16-be-bom"
        if len(data) >= 4 and data[1:8:2].count(0) >= 3 and data[0] != 0:
            return "utf-16-le"
        try:
            data.decode("ascii")
            return "ascii"
        except UnicodeDecodeError:
            pass
        try:
            data.decode("utf-8")
            return "utf-8"
        except UnicodeDecodeError:
            return "cp1252"

    def _indicators(self, text: str) -> list[str]:
        out: list[str] = []

        def add(name: str) -> None:
            if name not in out:
                out.append(name)

        for method in self._methods:
            if method in _METHOD_INDICATORS:
                add(_METHOD_INDICATORS[method])
                continue
            if method.startswith("base64_encodedcommand"):
                add("encoded_command")
            elif method.startswith("base64"):
                add("base64_payload")
            elif method.startswith("hex"):
                add("hex_payload")
            if "+gzip" in method or "+deflate" in method or "+inflate" in method:
                add("compressed_payload")
            if method.endswith("+pe"):
                add("embedded_pe")
        sample = text[:2000000]
        if any(len(line) > 1000 for line in sample.splitlines()):
            add("long_line")
        for m in _LONG_LITERAL_RE.finditer(sample):
            literal = m.group(1) or m.group(2) or ""
            add("long_string_literal")
            if entropy(literal[:20000].encode("utf-8", "replace")) >= 5.2:
                add("high_entropy_string")
                break
        if len(re.findall(r"[\"']\s*[+&]\s*[\"']", sample)) >= 30:
            add("many_concatenations")
        if sample.count("^") >= 20 and self._category == "script_bat":
            add("many_carets")
        if self._category == "script_ps1" and len(re.findall(r"[A-Za-z]`[c-dg-mo-qsuw-zC-DG-MO-QSUW-Z]", sample)) >= 10:
            add("many_backticks")
        for m in _CASE_WORDS.finditer(sample):
            word = re.sub(r"[^A-Za-z]", "", m.group(0))
            switches = sum(1 for a, b in zip(word, word[1:]) if a.isupper() != b.isupper())
            if switches >= 4 and word not in (word.lower(), word.upper(), word.capitalize()):
                add("random_case")
                break
        if "#@~^" in sample:
            add("vbe_jse_encoded")
        corpus = "\n".join([sample[:500000]] + [layer["content"] for layer in self._layers])
        if _EXEC_RE.search(corpus):
            add("dynamic_execution")
        if _EP_BYPASS_RE.search(corpus):
            add("execution_policy_bypass")
        if _HIDDEN_RE.search(corpus):
            add("hidden_window")
        return out

    def _tokens(self, text: str) -> list[str]:
        limit = max(1, as_int(self.opt("max_tokens", 100), 100))
        corpus = "\n".join([text[:2000000]] + [layer["content"] for layer in self._layers])
        found: list[str] = []
        for label, rx in _TOKENS:
            if rx.search(corpus):
                found.append(label)
                if len(found) >= limit:
                    break
        return found

    # ------------------------------------------------------------- outputs
    def _commands(self, ctx, text: str, styles: tuple[str, ...]) -> None:
        report = ctx.report
        cmd_cap = max(200, as_int(self.opt("max_command_chars", 4000), 4000))
        for idx, layer in enumerate(self._layers):
            content = layer["content"]
            if content.startswith("[embedded PE executable"):
                continue
            try:
                report.add_command(CommandEvent(
                    kind="script_static", command=content[:cmd_cap], interpreter=layer["interpreter"],
                    decoded=content, source="script",
                    tags=["decoded", layer["method"], f"depth{layer['depth']}", f"layer{idx}"]))
            except Exception as exc:  # pragma: no cover - defensive
                self.log.debug("cannot add command event for layer %d: %s", idx, exc)
        if self._category != "script_bat" and styles[0] != "bat":
            return
        limit = max(0, as_int(self.opt("max_batch_commands", 200), 200))
        resolved, _methods = D.deobfuscate(text, "bat", self._max_chars)
        raw_lines = text.splitlines()
        new_lines = resolved.splitlines()
        aligned = len(raw_lines) == len(new_lines)
        count = 0
        for i, line in enumerate(new_lines):
            if count >= limit or ctx.cancelled:
                break
            cmd = line.strip().lstrip("@").strip()
            low = cmd.lower()
            if (not cmd or low.startswith(("rem ", "::")) or low in ("rem", "echo off", "echo on", "cls")
                    or (low.startswith(":") and " " not in low)):
                continue
            raw = raw_lines[i].strip().lstrip("@").strip() if aligned else cmd
            if raw != cmd:
                command, decoded = raw[:cmd_cap], cmd[:self._max_chars]
            else:
                command, decoded = cmd[:cmd_cap], ""
            try:
                report.add_command(CommandEvent(kind="script_static", command=command, interpreter="cmd.exe",
                                                decoded=decoded, source="script", tags=["batch_line"]))
                count += 1
            except Exception as exc:  # pragma: no cover - defensive
                self.log.debug("cannot add batch command event: %s", exc)

    def _iocs(self, ctx) -> None:
        for idx, layer in enumerate(self._layers):
            if ctx.cancelled:
                return
            content = layer["content"]
            if content.startswith("[embedded PE executable"):
                continue
            try:
                found = extract_all(content)
                add_iocs(ctx, found, "static:script", context=f"decoded layer {idx} ({layer['method']})",
                         confidences=DECODED_CONFIDENCE, paths="dropped")
            except Exception as exc:  # per-layer isolation
                self.log.debug("IOC extraction failed for layer %d: %s", idx, exc)
