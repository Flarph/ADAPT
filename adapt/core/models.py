"""Normalised analysis data model.

Every analyzer writes its *raw* output into ``report.static[<plugin>]`` or
``report.dynamic[<plugin>]`` (free-form, JSON serialisable dicts) **and**
publishes normalised observations through the helper methods on
:class:`AnalysisReport` (``add_process``, ``add_registry``, ``add_file``,
``add_dns``, ``add_ioc`` ...).

Rule generators, signatures, reports and the GUI only consume the
normalised collections, which means a new data source (for example a new
monitoring backend) automatically benefits from all existing rule generators
without any changes to them.
"""

from __future__ import annotations

import dataclasses
import datetime as _dt
import json
import threading
import typing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

#: digests of zero-length input - they match every empty file and are never useful IOCs
EMPTY_FILE_HASHES = frozenset({
    "d41d8cd98f00b204e9800998ecf8427e",                                   # md5
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",                           # sha1
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",   # sha256
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
    "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",   # sha512
})
_HASH_IOC_TYPES = frozenset({"md5", "sha1", "sha256", "sha512"})


def is_empty_file_hash(value: str) -> bool:
    """True for the md5 / sha1 / sha256 / sha512 digest of zero-length input."""
    return (value or "").strip().lower() in EMPTY_FILE_HASHES


def now_iso() -> str:
    """Current local time as ISO-8601 string with milliseconds and offset."""
    return _dt.datetime.now().astimezone().isoformat(timespec="milliseconds")


def ts_to_iso(epoch: float | None) -> str:
    if not epoch:
        return ""
    try:
        return _dt.datetime.fromtimestamp(epoch).astimezone().isoformat(timespec="milliseconds")
    except (OverflowError, OSError, ValueError):
        return ""


def _merge_lists(a: list, b: list) -> list:
    out = list(a)
    for item in b:
        if item not in out:
            out.append(item)
    return out


SEVERITY_NAMES = {range(0, 3): "info", range(3, 5): "low", range(5, 7): "medium", range(7, 9): "high", range(9, 11): "critical"}


def severity_name(severity: int) -> str:
    for rng, name in SEVERITY_NAMES.items():
        if severity in rng:
            return name
    return "info"


# --------------------------------------------------------------------------
# normalised observations
# --------------------------------------------------------------------------


@dataclass
class Sample:
    path: str
    name: str
    size: int = 0
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    file_type: str = ""        # human readable description e.g. "PE32+ executable (GUI) x86-64"
    category: str = "unknown"  # see adapt.core.filetypes.CATEGORIES
    extension: str = ""
    mime: str = ""
    staged_path: str = ""      # copy used for execution during dynamic analysis


@dataclass
class BundleFile:
    """One file of a multi-file sample (see :class:`SampleBundle`)."""

    path: str                  # path relative to the bundle root, always with "/" separators
    size: int = 0
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    file_type: str = ""
    category: str = "unknown"
    extension: str = ""
    is_entry: bool = False     # the file ADAPT launches
    hidden: bool = False       # FILE_ATTRIBUTE_HIDDEN was set on the original
    analysed: bool = False     # received its own static pass
    note: str = ""


@dataclass
class SampleBundle:
    """A sample made of several files that belong together (a folder, a set of files, a ZIP).

    ``report.sample`` always describes the *entry* file (the one that is launched);
    the bundle lists every file that was copied next to it for the analysis.
    """

    name: str
    root: str                  # folder the relative paths are based on
    entry: str = ""            # relative path of the entry file
    entry_reason: str = ""     # why that file was chosen
    entry_confident: bool = True
    files: list[BundleFile] = field(default_factory=list)
    file_count: int = 0
    total_size: int = 0
    sha256: str = ""           # combined digest over (relative path, sha256) of every file
    skipped: list[dict[str, Any]] = field(default_factory=list)   # {"path", "reason"}
    source: str = "folder"     # folder | files | archive
    archive: dict[str, Any] = field(default_factory=dict)         # set when source == "archive"

    def file(self, rel: str) -> Optional[BundleFile]:
        key = (rel or "").replace("\\", "/").strip("/").lower()
        return next((f for f in self.files if f.path.lower() == key), None)

    @property
    def entry_file(self) -> Optional[BundleFile]:
        return self.file(self.entry)


@dataclass
class ProcessInfo:
    pid: int
    ppid: int = 0
    name: str = ""
    image: str = ""
    command_line: str = ""
    user: str = ""
    start_time: str = ""
    end_time: str = ""
    parent_image: str = ""
    integrity: str = ""
    sha256: str = ""
    guid: str = ""             # Sysmon ProcessGuid (when available)
    parent_guid: str = ""
    in_tree: bool = True       # belongs to the sample's process tree
    is_root: bool = False      # the process launched by ADAPT
    adopted: bool = False      # linked heuristically (e.g. launched via WMI / task scheduler)
    exit_code: Optional[int] = None
    sources: list[str] = field(default_factory=list)
    whitelisted: bool = False  # image name is in whitelist.processes (set by the correlator)
    noise: bool = False        # background process unrelated to the sample (set by the correlator)


@dataclass
class CommandEvent:
    """A script or command executed (or contained in a script sample)."""

    kind: str                  # process | powershell_scriptblock | powershell_decoded | script_static | wmi | api | other
    command: str
    interpreter: str = ""      # cmd.exe, powershell.exe, wscript.exe, ...
    decoded: str = ""          # de-obfuscated / decoded content if any
    pid: int = 0
    timestamp: str = ""
    source: str = ""
    tags: list[str] = field(default_factory=list)


@dataclass
class RegistryEvent:
    action: str                # key_created | key_deleted | value_set | value_modified | value_deleted | renamed
    key: str                   # normalised (HKLM\..., HKCU\..., HKU\..., HKCR\...)
    value_name: str = ""
    data: str = ""
    old_data: str = ""
    data_type: str = ""
    new_name: str = ""         # for renames
    pid: int = 0
    process: str = ""
    timestamp: str = ""
    source: str = ""
    sources: list[str] = field(default_factory=list)
    attributed: bool = False   # confirmed to originate from the sample's process tree
    noise: bool = False        # flagged as background noise by the correlator

    @property
    def full_path(self) -> str:
        return f"{self.key}\\{self.value_name}" if self.value_name else self.key


@dataclass
class FileEvent:
    action: str                # created | modified | deleted | renamed
    path: str
    new_path: str = ""
    size: int = 0
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    file_type: str = ""
    is_executable: bool = False
    pid: int = 0
    process: str = ""
    timestamp: str = ""
    source: str = ""
    sources: list[str] = field(default_factory=list)
    attributed: bool = False
    noise: bool = False
    dropped_copy: str = ""     # preserved copy inside the artifacts folder


@dataclass
class DnsRecord:
    query: str
    qtype: str = "A"
    answers: list[str] = field(default_factory=list)
    rcode: str = ""
    pid: int = 0
    process: str = ""
    timestamp: str = ""
    source: str = ""
    sources: list[str] = field(default_factory=list)
    attributed: bool = False
    whitelisted: bool = False
    noise: bool = False


@dataclass
class HttpRequest:
    method: str
    host: str
    uri: str
    url: str = ""
    user_agent: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body_preview: str = ""
    dst_ip: str = ""
    dst_port: int = 80
    response_status: int = 0
    response_content_type: str = ""
    pid: int = 0
    process: str = ""
    timestamp: str = ""
    source: str = ""
    sources: list[str] = field(default_factory=list)
    attributed: bool = False
    whitelisted: bool = False
    noise: bool = False


@dataclass
class TlsSession:
    sni: str = ""
    dst_ip: str = ""
    dst_port: int = 443
    tls_version: str = ""
    ja3: str = ""
    ja3_string: str = ""
    ja3s: str = ""
    cert_subject: str = ""
    cert_issuer: str = ""
    pid: int = 0
    process: str = ""
    timestamp: str = ""
    source: str = ""
    sources: list[str] = field(default_factory=list)
    attributed: bool = False
    whitelisted: bool = False
    noise: bool = False


@dataclass
class Connection:
    protocol: str              # tcp | udp | icmp
    dst_ip: str
    dst_port: int = 0
    src_ip: str = ""
    src_port: int = 0
    state: str = ""
    app_protocol: str = ""     # http | tls | dns | smb | irc | smtp | ftp | unknown
    domain: str = ""           # domain that resolved to dst_ip (if known)
    packets: int = 0
    bytes_out: int = 0
    bytes_in: int = 0
    first_seen: str = ""
    last_seen: str = ""
    payload_preview: str = ""  # hex of the first client->server payload bytes
    pid: int = 0
    process: str = ""
    source: str = ""
    sources: list[str] = field(default_factory=list)
    attributed: bool = False
    whitelisted: bool = False
    noise: bool = False


@dataclass
class NetworkActivity:
    dns: list[DnsRecord] = field(default_factory=list)
    http: list[HttpRequest] = field(default_factory=list)
    tls: list[TlsSession] = field(default_factory=list)
    connections: list[Connection] = field(default_factory=list)
    pcap_path: str = ""
    capture_backend: str = ""


@dataclass
class IOC:
    type: str                  # url | domain | ip | email | mutex | file_path | registry_key | user_agent | sha256 | md5 |
                               # pipe | service | scheduled_task | command | pdb_path | crypto_wallet | ja3
    value: str
    sources: list[str] = field(default_factory=list)   # e.g. "static:strings", "dynamic:dns", "memory"
    context: str = ""
    confidence: str = "medium" # low | medium | high
    whitelisted: bool = False


@dataclass
class Finding:
    """Behaviour/characteristic detected by a signature."""

    id: str
    name: str
    description: str = ""
    severity: int = 5          # 1 (informational) .. 10 (critical)
    category: str = ""         # persistence, execution, defense_evasion, c2, discovery, ...
    mitre: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    source: str = ""

    @property
    def severity_label(self) -> str:
        return severity_name(self.severity)


@dataclass
class GeneratedRule:
    rule_type: str             # yara | sigma | snort2 | snort3 | ...
    name: str
    content: str
    description: str = ""
    based_on: list[str] = field(default_factory=list)
    validated: Optional[bool] = None
    validation_message: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Artifact:
    kind: str                  # pcap | dropped_file | memory_dump | screenshot | ghidra | log | report | rules | other
    path: str
    description: str = ""
    size: int = 0
    sha256: str = ""


@dataclass
class PluginStatus:
    name: str
    category: str
    status: str = "pending"    # ok | skipped | unavailable | error | cancelled
    message: str = ""
    duration: float = 0.0


# --------------------------------------------------------------------------
# report container
# --------------------------------------------------------------------------


@dataclass
class AnalysisReport:
    sample: Sample
    report_version: str = "1.0"
    meta: dict[str, Any] = field(default_factory=dict)
    static: dict[str, Any] = field(default_factory=dict)
    dynamic: dict[str, Any] = field(default_factory=dict)
    processes: list[ProcessInfo] = field(default_factory=list)
    commands: list[CommandEvent] = field(default_factory=list)
    registry: list[RegistryEvent] = field(default_factory=list)
    files: list[FileEvent] = field(default_factory=list)
    network: NetworkActivity = field(default_factory=NetworkActivity)
    iocs: list[IOC] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    rules: list[GeneratedRule] = field(default_factory=list)
    artifacts: list[Artifact] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)
    score: int = 0
    verdict: str = "unknown"   # clean | suspicious | malicious | unknown
    plugin_status: dict[str, PluginStatus] = field(default_factory=dict)
    errors: list[dict[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    bundle: Optional[SampleBundle] = None   # set when the sample is made of several files

    def __post_init__(self) -> None:
        self._lock = threading.RLock()

    # -------------------------------------------------------- generic merge
    @staticmethod
    def _merge_into(existing: Any, new: Any) -> None:
        """Fill empty fields of ``existing`` with values from ``new``; union lists."""
        for f in dataclasses.fields(existing):
            old_val = getattr(existing, f.name)
            new_val = getattr(new, f.name)
            if isinstance(old_val, list) and isinstance(new_val, list):
                setattr(existing, f.name, _merge_lists(old_val, new_val))
            elif isinstance(old_val, bool):
                if f.name in ("attributed", "in_tree", "is_root", "adopted", "is_executable"):
                    setattr(existing, f.name, old_val or new_val)
                elif f.name in ("whitelisted", "noise"):
                    # keep the conservative value: something is noise only if every source says so
                    setattr(existing, f.name, old_val and new_val)
            elif isinstance(old_val, dict) and isinstance(new_val, dict):
                merged = dict(new_val)
                merged.update(old_val)
                setattr(existing, f.name, merged)
            elif old_val in (None, "", 0) and new_val not in (None, "", 0):
                setattr(existing, f.name, new_val)

    @staticmethod
    def _add_source(obj: Any) -> None:
        src = getattr(obj, "source", "")
        if src and hasattr(obj, "sources") and src not in obj.sources:
            obj.sources.append(src)

    # ------------------------------------------------------------ processes
    def find_process(self, pid: int, image: str = "", start_time: str = "") -> Optional[ProcessInfo]:
        for p in self.processes:
            if p.pid != pid:
                continue
            if image and p.image and Path(image).name.lower() != Path(p.image).name.lower():
                continue
            if start_time and p.start_time and abs(_iso_delta(start_time, p.start_time)) > 5:
                continue
            return p
        return None

    def add_process(self, proc: ProcessInfo) -> ProcessInfo:
        with self._lock:
            if not proc.name and proc.image:
                proc.name = Path(proc.image.replace("\\", "/")).name
            existing = None
            if proc.guid:
                existing = next((p for p in self.processes if p.guid and p.guid == proc.guid), None)
            if existing is None:
                existing = self.find_process(proc.pid, proc.image, proc.start_time)
            if existing:
                self._merge_into(existing, proc)
                return existing
            self.processes.append(proc)
            return proc

    # ------------------------------------------------------------- commands
    def add_command(self, cmd: CommandEvent) -> CommandEvent:
        with self._lock:
            key = cmd.command.strip().lower()
            for existing in self.commands:
                if existing.command.strip().lower() == key and existing.kind == cmd.kind:
                    if cmd.source and cmd.source not in existing.tags and existing.source != cmd.source:
                        existing.tags = _merge_lists(existing.tags, [f"also:{cmd.source}"])
                    existing.tags = _merge_lists(existing.tags, cmd.tags)
                    if not existing.decoded and cmd.decoded:
                        existing.decoded = cmd.decoded
                    if not existing.pid and cmd.pid:
                        existing.pid = cmd.pid
                    return existing
            self.commands.append(cmd)
            return cmd

    # ------------------------------------------------------------- registry
    @staticmethod
    def _reg_action_class(action: str) -> str:
        if action in ("value_set", "value_modified"):
            return "set"
        return action

    def add_registry(self, ev: RegistryEvent) -> RegistryEvent:
        with self._lock:
            self._add_source(ev)
            cls = self._reg_action_class(ev.action)
            key = (cls, ev.key.lower(), ev.value_name.lower())
            for existing in self.registry:
                if (self._reg_action_class(existing.action), existing.key.lower(), existing.value_name.lower()) == key:
                    self._merge_into(existing, ev)
                    return existing
            self.registry.append(ev)
            return ev

    # ---------------------------------------------------------------- files
    def add_file(self, ev: FileEvent) -> FileEvent:
        with self._lock:
            self._add_source(ev)
            key = ev.path.lower()
            for existing in self.files:
                if existing.path.lower() == key and _file_action_compatible(existing.action, ev.action):
                    # a later "deleted" event should win over "created" for the final state
                    if ev.action == "deleted" and existing.action != "deleted":
                        existing.action = "created+deleted" if existing.action == "created" else "deleted"
                    self._merge_into(existing, ev)
                    return existing
            self.files.append(ev)
            return ev

    # -------------------------------------------------------------- network
    def add_dns(self, rec: DnsRecord) -> DnsRecord:
        with self._lock:
            self._add_source(rec)
            rec.query = rec.query.rstrip(".").lower()
            for existing in self.network.dns:
                if existing.query == rec.query and existing.qtype == rec.qtype:
                    self._merge_into(existing, rec)
                    return existing
            self.network.dns.append(rec)
            return rec

    def add_http(self, req: HttpRequest) -> HttpRequest:
        with self._lock:
            self._add_source(req)
            if not req.url:
                scheme = "https" if req.dst_port == 443 else "http"
                port = "" if req.dst_port in (80, 443, 0) else f":{req.dst_port}"
                req.url = f"{scheme}://{req.host}{port}{req.uri}"
            for existing in self.network.http:
                if existing.method == req.method and existing.url == req.url:
                    self._merge_into(existing, req)
                    return existing
            self.network.http.append(req)
            return req

    def add_tls(self, sess: TlsSession) -> TlsSession:
        with self._lock:
            self._add_source(sess)
            for existing in self.network.tls:
                if existing.sni == sess.sni and existing.dst_ip == sess.dst_ip and existing.ja3 == sess.ja3:
                    self._merge_into(existing, sess)
                    return existing
            self.network.tls.append(sess)
            return sess

    def add_connection(self, conn: Connection) -> Connection:
        with self._lock:
            self._add_source(conn)
            key = (conn.protocol, conn.dst_ip, conn.dst_port)
            for existing in self.network.connections:
                if (existing.protocol, existing.dst_ip, existing.dst_port) == key and (
                    not conn.pid or not existing.pid or conn.pid == existing.pid
                ):
                    existing.packets += conn.packets if "pcap" in conn.source else 0
                    existing.bytes_in += conn.bytes_in if "pcap" in conn.source else 0
                    existing.bytes_out += conn.bytes_out if "pcap" in conn.source else 0
                    self._merge_into(existing, conn)
                    return existing
            self.network.connections.append(conn)
            return conn

    # ----------------------------------------------------------------- iocs
    def add_ioc(self, ioc_type: str, value: str, source: str, context: str = "",
                confidence: str = "medium", whitelisted: bool = False) -> Optional[IOC]:
        value = (value or "").strip()
        if not value:
            return None
        if ioc_type in _HASH_IOC_TYPES and is_empty_file_hash(value):
            return None  # hash of an empty file: matches every empty file, useless as an IOC
        with self._lock:
            norm = value.lower()
            for existing in self.iocs:
                if existing.type == ioc_type and existing.value.lower() == norm:
                    if source and source not in existing.sources:
                        existing.sources.append(source)
                    if context and not existing.context:
                        existing.context = context
                    order = {"low": 0, "medium": 1, "high": 2}
                    if order.get(confidence, 1) > order.get(existing.confidence, 1):
                        existing.confidence = confidence
                    existing.whitelisted = existing.whitelisted and whitelisted
                    return existing
            ioc = IOC(type=ioc_type, value=value, sources=[source] if source else [], context=context,
                      confidence=confidence, whitelisted=whitelisted)
            self.iocs.append(ioc)
            return ioc

    def iocs_of(self, ioc_type: str, include_whitelisted: bool = False) -> list[IOC]:
        return [i for i in self.iocs if i.type == ioc_type and (include_whitelisted or not i.whitelisted)]

    # ------------------------------------------------------------- findings
    def add_finding(self, finding: Finding) -> Finding:
        with self._lock:
            for existing in self.findings:
                if existing.id == finding.id:
                    existing.evidence = _merge_lists(existing.evidence, finding.evidence)
                    existing.severity = max(existing.severity, finding.severity)
                    existing.mitre = _merge_lists(existing.mitre, finding.mitre)
                    return existing
            self.findings.append(finding)
            return finding

    # ------------------------------------------------------------ artifacts
    def add_artifact(self, artifact: Artifact) -> Artifact:
        with self._lock:
            for existing in self.artifacts:
                if existing.path.lower() == artifact.path.lower():
                    self._merge_into(existing, artifact)
                    return existing
            self.artifacts.append(artifact)
            return artifact

    def add_error(self, plugin: str, message: str, details: str = "") -> None:
        with self._lock:
            self.errors.append({"plugin": plugin, "message": message, "details": details})

    def add_warning(self, message: str) -> None:
        with self._lock:
            if message not in self.warnings:
                self.warnings.append(message)

    # ------------------------------------------------------ convenience views
    def tree_processes(self) -> list[ProcessInfo]:
        return [p for p in self.processes if p.in_tree]

    def relevant_registry(self) -> list[RegistryEvent]:
        return [r for r in self.registry if not r.noise]

    def relevant_files(self) -> list[FileEvent]:
        return [f for f in self.files if not f.noise]

    def mitre_techniques(self) -> list[str]:
        out: list[str] = []
        for f in self.findings:
            out = _merge_lists(out, f.mitre)
        return sorted(out)

    # -------------------------------------------------------- serialisation
    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return _to_jsonable(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False, default=str)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AnalysisReport":
        return _from_dict(cls, data)

    @classmethod
    def load(cls, path: str | Path) -> "AnalysisReport":
        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))


# --------------------------------------------------------------------------
# (de)serialisation helpers
# --------------------------------------------------------------------------


def _file_action_compatible(a: str, b: str) -> bool:
    if a == b:
        return True
    groups = [{"created", "modified", "created+deleted", "deleted"}]
    return any(a in g and b in g for g in groups) and "renamed" not in (a, b)


def _iso_delta(a: str, b: str) -> float:
    try:
        return (_dt.datetime.fromisoformat(a) - _dt.datetime.fromisoformat(b)).total_seconds()
    except (TypeError, ValueError):
        return 0.0


def _to_jsonable(obj: Any) -> Any:
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: _to_jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, dict):
        return {str(k): _to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_to_jsonable(v) for v in obj]
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, (_dt.datetime, _dt.date)):
        return obj.isoformat()
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)


_HINT_CACHE: dict[type, dict[str, Any]] = {}


def _hints(cls: type) -> dict[str, Any]:
    if cls not in _HINT_CACHE:
        _HINT_CACHE[cls] = typing.get_type_hints(cls)
    return _HINT_CACHE[cls]


def _convert(tp: Any, value: Any) -> Any:
    if value is None:
        return None
    origin = typing.get_origin(tp)
    args = typing.get_args(tp)
    if origin is typing.Union:  # Optional[X]
        non_none = [a for a in args if a is not type(None)]
        if not non_none:
            return value
        inner = non_none[0]
        if isinstance(inner, type) and dataclasses.is_dataclass(inner) and not isinstance(value, (dict, inner)):
            return None             # a damaged optional section (e.g. "bundle": "garbage") is dropped
        return _convert(inner, value)
    if origin in (list, typing.List):
        inner = args[0] if args else Any
        return [_convert(inner, v) for v in (value or [])]
    if origin in (dict, typing.Dict):
        inner = args[1] if len(args) > 1 else Any
        return {k: _convert(inner, v) for k, v in (value or {}).items()}
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        return _from_dict(tp, value) if isinstance(value, dict) else value
    return value


def _from_dict(cls: type, data: dict[str, Any]) -> Any:
    hints = _hints(cls)
    kwargs = {}
    for f in dataclasses.fields(cls):
        if f.name in data:
            kwargs[f.name] = _convert(hints.get(f.name, Any), data[f.name])
    return cls(**kwargs)
