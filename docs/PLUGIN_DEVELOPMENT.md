# ADAPT plugin development guide

ADAPT (Automated Dynamic Analysis & Profiling Toolkit) is built so you can add
features without touching the core. Every analysis step is a **plugin**.
Detection logic can also be extended with **YAML signatures**, **YARA rule
files** and **external tool definitions**, and none of these need a rebuild.

| Extension point | Where (frozen build: next to `ADAPT.exe`) | Format |
|---|---|---|
| Plugins | `plugins\*.py` or `plugins\<package>\__init__.py` (also `%APPDATA%\ADAPT\plugins`) | Python |
| Behaviour signatures | `signatures\*.yaml` | YAML |
| YARA rules for scanning samples | `yara_rules\*.yar` / `*.yara` | YARA |
| External command-line tools | `tools.d\*.json` / `*.yaml` | JSON/YAML |
| Launch methods (how a file type is started) | `plugins\*.py` calling `adapt.core.executor.register_method()` (section 9) | Python |
| Configuration overrides | `config.yaml` | YAML |

Built-in plugins live in `adapt/plugins/<category>/`. When you run from source,
any module you drop into one of those packages is discovered automatically.
An external plugin with the same `name` as a built-in plugin **replaces** the
built-in one, so you can hot-fix shipped behaviour.

---

## 1. Plugin categories and life-cycle

```
static ──► dynamic (monitors around the sample run) ──► post (order < 500)
       ──► signatures ──► post (order >= 500) ──► rules ──► reports
```

| Base class (`adapt.core.plugin`) | Category | Method(s) you implement |
|---|---|---|
| `StaticAnalyzer` | `static` | `run(ctx)` |
| `DynamicMonitor` | `dynamic` | `start`, `wants_to_launch`/`launch`, `on_launched`, `tick`, `before_terminate`, `stop`, `collect` (all optional) |
| `PostProcessor` | `post` | `run(ctx)` |
| `Signature` | `signature` | `evaluate(ctx) -> list[Finding]` |
| `RuleGenerator` | `rules` | `generate(ctx) -> list[GeneratedRule]`, optional `render_file`, `output_files` |
| `Reporter` | `report` | `write(ctx) -> list[str]`, optional `write_batch(contexts, out_dir)` |

Inside a category, plugins run in ascending `order` (default 100).

### Dynamic monitor life-cycle (per sample)

1. `start(ctx)` runs before the sample launches. Use it to take baselines and start captures.
2. If a monitor's `wants_to_launch(ctx)` returns True, its `launch(ctx, argv, cwd)` starts the sample and must return the PID. Only the first such monitor is used (the Frida API tracer works this way). If it fails, the default executor starts the sample instead. A launcher should create the sample suspended and call `ctx.tracker.attach(pid)` before resuming it (see below).
3. `on_launched(ctx, pid)` runs right after the sample starts.
4. `tick(ctx, elapsed)` runs about once per second while the sample runs.
5. `before_terminate(ctx)` runs while the process tree is still alive. Use it for memory dumps and handle enumeration.
6. `stop(ctx)` runs after the process tree has been killed, in reverse start order.
7. `collect(ctx)` parses the captured data and publishes it to `ctx.report`.

`ctx.tracker` (`ProcessTracker`) knows which PIDs belong to the sample's
process tree. Call `ctx.tracker.is_tracked(pid)` to attribute an event to the
sample, and `ctx.tracker.add_watch_path(path)` to adopt processes started from
a file the sample dropped.

`ctx.tracker.attach(pid)` puts a process into the tracker's job object, so
that Windows reports every descendant, even one that lives for a few
milliseconds. Call it while the process is still suspended. It returns False,
and never raises, when job tracking is off (`dynamic.job_tracking`) or not
possible; polling still covers the process. The built-in launch paths already
do this: `executor.launch(plan, on_created=tracker.attach)` and
`FridaTracer.start(argv, cwd, on_spawned=tracker.attach)`. Processes started
through WMI, the task scheduler or services, and processes that break away
from the job, are only seen by polling.

### Dynamic monitors in the disposable VM

On a physical computer the dynamic phase usually runs inside a disposable VM
(Windows Sandbox, see the README). There, the guest agent (`adapt-cli guest`)
calls the same life-cycle on the same monitors, and the host imports the
result. Every monitor works in both places as long as it follows these rules:

* Publish results only through `ctx.report` (normalised collections,
  `report.dynamic[<name>]`, findings, IOCs, warnings and errors) and register
  output files with `ctx.add_artifact()` / `ctx.artifact_path()`. The host
  imports exactly that. `ctx.shared` and anything kept in memory stay in the VM.
* The import treats the guest report as hostile: values are type-checked, and
  every artifact path must point into the analysis folder. If your monitor
  stores *another* field with a path of a file that host code opens (links in
  the HTML report, scans, parsing), add it to
  `adapt.core.vm.importer.ARTIFACT_PATH_FIELDS`, otherwise the importer cannot
  translate it. Artifacts of unknown file types arrive with `.infected`
  appended (`SAFE_ARTIFACT_EXTENSIONS`).
* The VM is a clean Windows with no extra tools. Monitors that need an
  external program must raise `PluginUnavailable` when it is missing there
  (`tools.*` settings are host paths and are not sent to the VM). Sysmon is the
  exception: the host copies it into Windows Sandbox when `vm.install_sysmon`
  is on.
* Drop-in folders (`plugins\`, `signatures\`, `yara_rules\`, `tools.d\`) are
  copied into the VM, so external monitors run there too, with the same
  `plugins.<name>.*` options. Host-only settings (`tools`, `vm`,
  `general.output_dir`, `general.extra_plugin_dirs`, `dynamic.staging_dir`) are
  removed from the configuration the guest receives. So are `plugins.<name>.*`
  options holding an absolute path the VM does not have (another drive, a user
  profile, anything outside `C:\Windows`, `C:\Program Files*`,
  `C:\ProgramData`, `C:\Users\Public` and `C:\Users\Default`): the plugin gets
  its default value there, so check such paths in `setup()` instead of
  assuming they exist.
* While the VM runs, the plugin status shown on the host comes from the
  guest's heartbeat. Monitors that never report there end up as `skipped`
  ("did not run in Windows Sandbox").

### Plugin attributes

```python
from adapt.core.plugin import StaticAnalyzer, PluginOption, PluginSkipped, PluginUnavailable

class MyAnalyzer(StaticAnalyzer):
    name = "my_analyzer"            # unique; config key plugins.my_analyzer.*
    title = "My analyzer"
    description = "What it does"
    order = 100                     # lower runs first
    enabled_by_default = True       # user can toggle in Settings (plugins.<name>.enabled)
    requires_admin = False          # skipped (status 'unavailable') when not elevated
    options = [PluginOption("threshold", "float", 7.2, "Entropy threshold", minimum=0, maximum=8)]

    def check_available(self, ctx=None):
        return True, ""             # (False, "reason") -> status 'unavailable'

    def applies_to(self, ctx):
        return ctx.sample.category in ("pe_exe", "pe_dll")   # False -> 'skipped'

    def run(self, ctx):
        threshold = self.opt("threshold")
        ...
```

* `PluginOption` types are `bool`, `int`, `float`, `str`, `choice`, `path`, `dir` and `list`. The GUI builds a settings form from them automatically, and they are stored in config under `plugins.<name>.<key>`.
* Raise `PluginUnavailable("reason")` at any time to stop gracefully because the environment is missing something (tool, rights, dependency). The status becomes `unavailable`.
* Raise `PluginSkipped("reason")` from any method to skip the plugin for this sample when the decision can only be taken at run time (for example the file exceeds `max_file_mb`). The status becomes `skipped`. It is not counted as an error, and a dynamic monitor that raises it from `start()` gets no further life-cycle calls.
* Exceptions are caught by the pipeline and recorded in `report.errors` and `report.plugin_status`. One failing plugin never stops the analysis.
* Use `self.log` (a `logging.Logger`) for messages. They show up in the GUI log, the CLI and `artifacts/logs/adapt.log`.

---

## 2. The analysis context (`ctx`)

| Attribute / method | Meaning |
|---|---|
| `ctx.report` | `AnalysisReport`, the normalised result (see §3) |
| `ctx.sample` | `Sample` (path, name, size, md5/sha1/sha256, file_type, category, extension, staged_path). For a multi-file sample this is the entry file, the one that is launched |
| `ctx.report.bundle` | `SampleBundle` with every file of a multi-file sample; `None` for a single file (see §4 and §10) |
| `ctx.sample_path` | original path of the sample (never execute this one; dynamic analysis uses `ctx.sample.staged_path`) |
| `ctx.file_data()` | sample bytes (cached, capped at `general.max_static_read_mb`) |
| `ctx.config` | `Config` snapshot for this run (`get("dotted.key", default)`) |
| `ctx.options` | `AnalysisOptions` (timeout, arguments, rule_types, ...) |
| `ctx.environment` | `EnvironmentInfo` (is_admin, is_vm, sysmon_running, user_sid, ...) |
| `ctx.is_admin` | shortcut |
| `ctx.tools` | `ToolLocator`: `ctx.tools.find("tshark")`, `ctx.tools.ghidra_headless()`, `ctx.tools.configured(name)` (raw `tools.<name>` setting). An invalid `tools.<name>` setting is ignored (auto-detection is used), logged, listed in `ctx.tools.invalid` and in `report.meta.tools_invalid` |
| `ctx.whitelist` | `Whitelist`: `.domain(d)`, `.ip(ip)`, `.url(u)`, `.process(name)`, `.registry_noise(key)`, `.file_noise(path)` |
| `ctx.output_dir`, `ctx.artifacts_dir`, `ctx.rules_dir` | output folders of this sample |
| `ctx.artifact_path(*parts)` / `ctx.artifact_dir(*parts)` | path inside `artifacts/` (parents are created) |
| `ctx.add_artifact(kind, path, description, compute_hash=False)` | register an output file (kinds: `pcap`, `dropped_file`, `memory_dump`, `screenshot`, `ghidra`, `log`, `report`, `rules`, `other`) |
| `ctx.execution` | `ExecutionInfo` (method, method_reason, notes, command_line, argv, cwd, staged_path, staging_dir, entry, container, root_pid, launch_time, end_time, monitor_start/end, exit_reason) |
| `ctx.tracker` | `ProcessTracker` (dynamic phase only) |
| `ctx.in_window(epoch)` | True if a timestamp falls inside the monitored window |
| `ctx.cancelled` | True when the user pressed *Stop*; long loops must check it |
| `ctx.progress(pct, stage, msg)` | progress update for the GUI |
| `ctx.shared` | free-form dict for exchanging data between plugins (see §4) |

---

## 3. Normalised data model (`adapt.core.models`)

Every analyzer writes its **raw** output into `ctx.report.static[<name>]` or
`ctx.report.dynamic[<name>]`. These are free-form dicts and **must be JSON
serialisable**. Analyzers also publish **normalised observations** through the
helper methods below. Signatures, rule generators, reports and the GUI read
the normalised collections, so a new data source (for example a new monitor
backend) automatically feeds every existing rule generator.

The helpers de-duplicate and merge entries and are thread-safe:

| Helper | Data class | Notes |
|---|---|---|
| `report.add_process(ProcessInfo)` | pid, ppid, name, image, command_line, user, start_time, parent_image, guid, in_tree, is_root, adopted | merged by GUID or pid+image+start time |
| `report.add_command(CommandEvent)` | kind, command, interpreter, decoded, pid, timestamp, source, tags | kinds: `process`, `powershell_scriptblock`, `powershell_decoded`, `script_static`, `wmi`, `api`, `scheduled_task`, `service`, `other` |
| `report.add_registry(RegistryEvent)` | action, key, value_name, data, old_data, data_type, pid, process, timestamp, source, attributed, noise | actions: `key_created`, `key_deleted`, `value_set`, `value_modified`, `value_deleted`, `renamed`. Keys normalised with `utils.normalize_registry_key(key, ctx.environment.user_sid)` → `HKLM\...`, `HKCU\...` |
| `report.add_file(FileEvent)` | action, path, new_path, size, hashes, file_type, is_executable, pid, process, dropped_copy | actions: `created`, `modified`, `deleted`, `renamed` |
| `report.add_dns(DnsRecord)` | query, qtype, answers, rcode, pid, process | |
| `report.add_http(HttpRequest)` | method, host, uri, url, user_agent, headers, dst_ip, dst_port, response_status | |
| `report.add_tls(TlsSession)` | sni, dst_ip, dst_port, tls_version, ja3, ja3_string, ja3s, cert_subject/issuer | |
| `report.add_connection(Connection)` | protocol, dst_ip, dst_port, src_ip, src_port, app_protocol, domain, packets, bytes, payload_preview | |
| `report.add_ioc(type, value, source, context, confidence, whitelisted)` | | see IOC types below. Returns `None` (nothing added) for the md5/sha1/sha256/sha512 of empty data (`models.is_empty_file_hash`) |
| `report.add_finding(Finding)` | id, name, description, severity 1-10, category, mitre, evidence | |
| `report.add_error(plugin, msg, details)`, `report.add_warning(msg)` | | |

Common fields:

* `timestamp`, `start_time`, `first_seen`: ISO-8601 strings with the local UTC offset. Create them with `models.now_iso()` or `models.ts_to_iso(epoch)`.
* `source`: the producing plugin, for example `"sysmon"`, `"eventlog:powershell"` (`eventlog:<channel>`), `"frida"`, `"pcap"`, `"psutil"`, `"dnscache"`, `"snapshot"`, `"watchdog"`. Merging collects all sources in `sources`.
* `attributed=True` means the event provably comes from the sample's process tree (its `pid` is tracked). Snapshot-diff events have no PID and stay `False`.
* `noise=True` and `whitelisted=True` mean the observation is still reported but ignored by signatures and rule generators. The `correlate` post-processor sets these flags using `ctx.whitelist` and the baseline window. A monitor may set them early if it is certain.

**IOC types:** `url`, `domain`, `ip`, `email`, `mutex`, `file_path`,
`registry_key`, `user_agent`, `md5`, `sha1`, `sha256`, `pipe`, `service`,
`scheduled_task`, `command`, `pdb_path`, `crypto_wallet`, `ja3`.

**IOC sources** follow the pattern `"<phase>:<plugin>"`, for example
`static:strings`, `static:pe`, `dynamic:network`, `dynamic:registry`,
`dynamic:filesystem`, `dynamic:eventlogs`, `dynamic:api_trace`,
`dynamic:memory`, `dynamic:handles`, `dynamic:system_state`, `post:ioc_aggregator`.

**Findings:** YAML signatures use their own `id` (for example
`ADAPT-PERS-001`). Code signatures use `SIG-<name>`. A static analyzer may add
findings for strong static indicators, with ids `STATIC-<plugin>-<x>`; dynamic
monitors use `DYN-<plugin>-<x>` (e.g. `DYN-memory-injected-pe`,
`DYN-eventlogs-lsass-access`, `DYN-eventlogs-log-cleared`).
Severity runs from 1 (informational) to 10 (critical). MITRE ATT&CK technique
ids look like `T1547.001`.

---

## 4. Data contract between built-in plugins

Rule generators and reporters must work from `ctx.report` **alone**, so that
rules and reports can be regenerated later from a saved `report.json`. Data in
`ctx.shared` is an optional accelerator.

### `report.static[...]`

| Key (plugin) | Content |
|---|---|
| `hashes` | `md5, sha1, sha256, sha512, crc32, ssdeep` (+ `imphash` for PE). ssdeep (pure-Python) is skipped above option `ssdeep_max_mb` (32) |
| `fileinfo` | `size, entropy, file_type, category, mime, extension, extension_mismatch, extension_mismatch_reasons[], double_extension, rtlo, bidi_controls, display_name, deceptive_extension, is_64bit, is_dotnet, magic_hex, entropy_profile[], entropy_truncated, overlay{offset, size, entropy, kind, signature_excluded, after_signature}`. Files without an extension are never a mismatch. Findings `STATIC-fileinfo-rtlo`, `-bidi`, `-double_extension` |
| `pe` | `machine, is_64bit, is_dll, is_driver, is_dotnet, subsystem, subsystem_id, compile_timestamp, compile_timestamp_raw, reproducible_build, linker_version, os_version, size_of_image, dll_characteristics, entry_point, entry_point_offset, ep_bytes, entry_section, image_base, checksum{declared,actual,valid}, sections[{name, virtual_address, virtual_size, raw_address, raw_size, entropy, characteristics, flags, suspicious, reasons[]}], imports{dll:[func]}, import_count, imports_truncated, delay_imports{}, suspicious_imports{category:[func]}, exports[{name, ordinal, address}], export_count, dll_name, resources[{type, name, language, size, entropy, sha256, embedded_pe}], version_info{}, signature{present, size, offset, common_names[], verified=false}, rich_header{}, tls_callbacks[], packers[], bundlers[], compiler_hints[], dotnet{}, anomalies[], imphash, pdb_path, pdb_guid, pdb_age, parser_warnings[]`. No findings (signatures read `suspicious_imports`, `anomalies`, `packers`). Authenticode is not verified |
| `strings` | `total, unique, ascii, wide, min_length, truncated, data_truncated, ioc_text_truncated, interesting{urls, ips, domains, emails, registry, paths, pdb, user_agents, commands, crypto_wallets, suspicious_keywords, named_objects, api_strings, base64_decoded[{encoded, decoded, kind, depth}]}, rule_candidates[{value, encoding, offset, score, reason, also_wide}]` (top-ranked unique strings for YARA). Artifact `artifacts/strings.txt` |
| `script` | for script samples: `language, encoding, size, line_count, obfuscation_indicators[], decoded_layers[{method, content, depth, parent, language, interpreter, length, truncated, partial}], layers_truncated, input_truncated, suspicious_tokens[]`. Decoded layers and batch lines are added as `CommandEvent(kind="script_static", source="script")` with tags `decoded`, the method, `depthN`, `layerN` or `batch_line`. VBE/JSE encoding is not decoded |
| `ghidra` | `program{}, function_count, functions[{name, address, size, calls[], suspicious_apis[]}], suspicious_api_xrefs{api:[function]}, strings_with_xrefs[{value, address, functions[]}], decompiled[{function, address, path}], byte_patterns[{function, address, pattern, length, reason, verified, matched_at_offset}]`. `pattern` is a YARA hex string body such as `55 8B EC ?? ?? 6A 00`, already verified against the file bytes (option `keep_unverified`). Extras: `ghidra_version, java_version, analysis_seconds, status (complete/partial), phase, analysis_timed_out, deadline_reached, stopped_by_timeout, thunk_count, external_function_count, imported_symbol_count, suspicious_api_categories{category:[api]}, api_name_strings[], byte_pattern_stats{candidates, verified, rejected[]}, truncated{}, timings{}, warnings[], json_path`. Artifacts: `artifacts/ghidra/ghidra_export.json`, `artifacts/ghidra/decompiled/*.c`, headless/script logs |
| `yara_scan` | `rules_loaded, rule_dirs[], rule_files[], errors[], duration, timed_out, matches_truncated, matches[{rule, namespace, tags[], meta{}, strings[{identifier, offset, data}]}]`. Rules come from the bundled `resources/yara_rules` (33 rules), `<ADAPT folder>\yara_rules`, `%APPDATA%\ADAPT\yara_rules` and option `extra_dirs`. Each match becomes finding `STATIC-yara-<rule>` (severity/MITRE/category from the rule's `meta`, default severity 6). Helpers `scan_file(path, timeout=60, *, rule_dirs=None, max_strings=10)` and `scan_data(bytes, ...)` never raise (used by `dropped_files`) |
| `capa` | `version, capabilities[{name, namespace, attack[], mbc[], matches}], attack[] (technique ids), attack_details[], mbc[], mbc_details[], capability_count, format, arch, os, limitations[], path, returncode, duration, artifact` (`artifacts/capa.json`). ATT&CK techniques become findings `STATIC-capa-<Txxxx>` (severity 5). Unsupported samples (non-zero exit) are *skipped* |
| `floss` | `decoded_strings[], stack_strings[], tight_strings[], static_strings[], language_strings[], counts{decoded, stack, tight, static, language}, language, truncated, path, returncode, duration, artifact` (`artifacts/floss.json`) |
| `external_tools` | per tool (see section 6) plus `missing[], skipped[], invalid[], tool_dirs[]` |
| `bundle` | written by the pipeline for a multi-file sample: `files, analysed, plugins[], signatures` (bool) and `members{<relative path>: {file_type, category, sha256, findings[{id, name, severity}], iocs, commands, errors, plugins{name: status}, signatures{name: status}, pe{}}}` for the files other than the entry (`iocs`, `commands` and `errors` are counts). `pe` (PE files only, `bundle.pe_brief()`): `is_dll, dll_name, imports[]` (DLL names), `exports, forwarded_exports, forward_targets[], signed, signers[]`. The complete static results of each file are in `artifacts/bundle_members.json` |

### `report.dynamic[...]`

| Key | Content |
|---|---|
| `execution`, `process_tracker` | written by the pipeline. `execution`: `ExecutionInfo.to_dict()` (method, method_reason, notes[], command_line, argv, cwd, staged_path, staging_dir, entry, container, root_pid, launcher, exit_reason, error, and the timestamps with `_iso` copies); when the file could not be started it is `{skipped: true, reason}`, plus `method, method_reason, notes, entry, container` if a launch plan was made. `process_tracker`: `tree_size`, `job_tracking{enabled, active, attached, seen, missed, missed_by_polling, error, notifications{new, exit, abnormal_exit, empty}}`, `other_processes_started[]`, `adapt_helper_processes[]` (programs ADAPT started itself, such as Frida's `idund.exe`). Each process lists the `sources` that saw it (`job`, `psutil`, `sysmon`, `frida`, ...) |
| `network` | `backend, interface, pcap, packets, flows, errors[], psutil_connections[]` (capped), `dns_cache_new[]`; extras `attribution, published, dns_cache, stats, capture{attempts, stop_method, exit_code, drops}, poller`. Normalised records carry `source` `pcap`, `psutil` or `dnscache` (DNS-cache entries are never attributed). `report.network.pcap_path` / `capture_backend` (`dumpcap`, `tshark`, `pktmon`, `none`); artifact kind `pcap` = `artifacts/network/capture.pcap`. Options: `backend` (auto/dumpcap/tshark/pktmon/none), `interface`, `capture_filter`, `max_pcap_mb` 200, `snaplen`, `max_packets` 200000, `poll_interval` 0.25, `max_connections_log` 2000, `max_flows` 3000, `include_virtual` false, `dns_cache` true |
| `registry` | before/after snapshot diff (plus an incremental snapshot in `before_terminate` while the tree is alive): `roots[], configured_roots[], keys_before, keys_after, seconds_before, seconds_after, events` (kept), `events_found, noise_events, truncated, truncated_reasons[], snapshots[]` (per-snapshot stats), `diff_counts{}, access_denied, missing_roots[], invalid_roots[], settings{max_depth, max_keys, max_seconds, trust_lastwrite, skip_noise, exclude[]}, errors[]`. Events are `RegistryEvent`s with `source="snapshot"` and `attributed=False` (attributed later by `correlate`, Sysmon or API tracing). Net change only: a value created and deleted during the run is not seen by the diff |
| `filesystem` | watchdog (`ReadDirectoryChangesW`) watches; raw events are collapsed per path. `events` is an **int** (non-noise events kept), `dropped[{path, copy, size, md5, sha1, sha256, file_type, category, is_executable, superseded}]` (copies in `artifacts/dropped/<name>_<sha8>.infected`, `superseded` = an earlier version of a file that changed again), plus `watched_dirs[], backend, skipped_dirs[], covered_dirs[], ignored_dirs[], allowed_dirs[], raw_events, raw_counts{}, counts{}, noise_events, noise_dropped, dropped_events, ignored_events, late_events, baseline_paths, storms[{path, action, events, counts, noise}], directories[], events_lost_in, adopted_watch_paths[], truncated, seconds, settings{}, errors[]`. Created executables/scripts are registered with the process tracker so processes started from them join the tree |
| `system_state` | categories `services, drivers, scheduled_tasks, wmi_subscriptions, startup_items, named_pipes, local_users, listening_ports, hosts_file, defender_exclusions` (read-only), `shares, bits_jobs` (option `categories`). Each is `{added[], removed[], changed[{key, name, fields[], before{}, after{}}]}`; services/drivers also have `state_changes[{key, name, before, after}]`, `hosts_file` carries `sha256_before/after`. Items may carry `noise` (`pipe_noise` / `service_noise` patterns; ports outside the tree), `in_tree` (listening ports owned by the sample tree), and for the polled categories (`named_pipes`, `listening_ports`, every `poll_interval` = 1 s) `present_at_end, first_seen, last_seen`. Extras: `counts{cat: {before, after}}, polls, poll_failures, truncated{cat: dropped}, categories[], notes{}, timings{}, seconds, settings{}, errors{cat: msg}` (+ `invalid_categories`, `invalid_noise_patterns`). Objects are system-wide and unattributed. IOCs `service`, `scheduled_task`, `pipe` (source `dynamic:system_state`, low confidence; noise items produce none) |
| `handles` | `mutexes[{pid, process, name}]`, `named_objects[]` (other types from option `object_types`), `samples` (polls), `noise_filtered, truncated, method, object_types[], processes_skipped, errors[]`. Polls the tree every `interval` (2 s); only `Mutant` names are queried by default (file/pipe handles never are). IOC `mutex` (source `dynamic:handles`, high confidence). Options: `interval`, `object_types` [`Mutant`], `mutex_noise`, `method`, `max_objects` 1000, `max_processes` 64 |
| `memory` | `regions_scanned, dumps[{pid, process, base, size, protect, path, has_mz, header_at, sha256}]` (artifact kind `memory_dump` = `artifacts/memory/<pid>_0x<base>.bin`), `strings_iocs{}, interesting_strings[]` (max 200, noise-filtered: ADAPT's own paths and environment values removed; **use these for rules**), `processes[], bytes_read, strings_bytes, strings_total, errors[]`. Scans private executable regions of the tree before termination; an MZ header in private RWX memory gives finding `DYN-memory-injected-pe`. Only url/domain/ip strings become IOCs (low confidence, source `dynamic:memory`). Options: `max_processes` 10, `max_region_mb` 16, `max_total_mb` 256, `dump` (`mz_only`), `strings_max_mb` 64, `min_string_length` 6, `max_strings` 50000, `max_interesting` 200, `max_iocs` 50, `noise_domains`, `string_noise` |
| `screenshots` | `files[{path, size, description, index, time, elapsed, final, blank, width, height, thumb_hash}]` (PNG artifacts of kind `screenshot`), `taken, attempts, skipped_duplicates, failures, blank_frames, final, seconds{grab, save}, settings{interval, first_delay, max_screenshots, final_screenshot, all_screens, include_layered_windows, skip_duplicates, duplicate_tolerance}, errors[]`. Raises `PluginSkipped` when every grab fails (e.g. no visible desktop session) |
| `eventlogs` | `channels{name: {readable, events, error, enabled, attributed}}, sysmon{event_id: n}, powershell{total, attributed, skipped{}, scriptblocks[]}, extracts{channel: [records]}` (capped), `counts{channel: {event_id: n}}, added{processes, connections, dns, files, registry, commands, iocs, findings}, window{start, end}, notes[]` (hints for disabled channels), `expanded_pids, sysmon_attributed, commands_dropped, errors[]`. Reads Sysmon, Security, PowerShell (4103/4104/400/600), Windows PowerShell, System, Defender, TaskScheduler, WMI, BITS and DNS-Client channels for the run window; records have `source="sysmon"` or `"eventlog:<channel>"` (`powershell`, `windows_powershell`, `security`, `system`, `defender`, `taskscheduler`, `wmi`, `bits`, `dns_client`). Script blocks become `CommandEvent(kind="powershell_scriptblock")` tagged `auto_logged` / `scriptblock_logging` / `module_logging`; event 400/600 HostApplication becomes kind `process` tagged `powershell_engine`. Attribution uses the process tracker, falling back to the in-tree PIDs. Sysmon and Security need administrator rights (otherwise `readable: false` plus one warning). Options: `channels`, `max_events_per_channel` 5000, `include_image_loads` false, `slack` 2.0 s, `include_unattributed` false, `skip_system_modules`, `max_extract_per_channel` 50, `max_commands` 500, `max_script_chars` 50000, `max_scriptblocks` 200, `scriptblock_noise`, `module_noise`, `service_noise`, `task_noise`, `pipe_noise`, `wmi_noise` |
| `enhanced_logging` | `changed[], restored[], errors[], already_enabled[], backup_file, stale_backup_restored`. **Admin only** (order 1): temporarily enables PowerShell script-block/module logging, process-creation command lines, audit policies and the `channels` (DNS-Client, TaskScheduler operational logs), and restores the previous settings in `stop()`; a backup file left by an interrupted run is restored at the next start. Options: `scriptblock_logging`, `module_logging`, `process_cmdline`, `audit_policies` (all true), `channels`, `backup_path` |
| `api_trace` | `engine, launched, root_pid, command_line, processes[{pid, ppid, name, command_line, is_root, instrumented, arch, hooks, origin, detach_reason, crash, exit_hang}], calls_total, calls_stored, calls[{t, pid, tid, api, cat, caller, caller_sys, args, ret}]` (capped by `max_stored_calls`), `summary{api: count}`, `categories{category: count}`, `sleep_requested_ms, sleep_skipped, dropped_per_api{}, dropped_messages, event_counts{}, children[], hook_failures[], stats{pid: {...}}, output{pid: stdout/stderr}, options{}, errors[]`. Categories (option `categories`, empty = all): `process`, `injection`, `file`, `registry`, `network`, `sync`, `service`, `crypto`, `anti_analysis`, `discovery`, `privilege` (AdjustTokenPrivileges / RtlAdjustPrivilege with privilege names), `loading`, `input`, `sleep`. Traces PE samples, and scripts only with `trace_scripts`. Events are also published as normalised records with `source="frida"` (failed DNS lookups carry DNS-style rcodes such as `NXDOMAIN`, `NODATA` or `SERVFAIL`; unknown error codes stay numeric) and IOCs (`mutex`, `service`, `user_agent`, `pipe`) with source `dynamic:api_trace`. If the Frida launch fails: `{launched: false, errors: [...]}` and the default executor starts the sample |
| `dropped_files` | written by the `dropped_files` post-processor: `[{path, original_path, copy, size, md5, sha1, sha256, file_type, category, is_executable, executed, attributed, yara[]}]`. Only the preserved copy is opened, never the original path |
| `disk_image` | written by the pipeline when the sample is a disk image (`.iso`, `.img`, `.vhd`, `.vhdx`) that was mounted for the run: `drive, image, entry, entry_reason, files[{path, size, sha256, file_type, category, hidden}], skipped[{path, reason}]`. The entry inside the image is chosen like the entry of a multi-file sample and launched by its own file type; the image is dismounted after the run |
| `vm` | written by the pipeline when the dynamic phase ran (or should have run) in a disposable VM: `provider, title, mode, networking, memory_mb, guest_dirs[]` plus provider details (Windows Sandbox: `launcher, wsb_cli`), `state` (`done`, `cancelled`, `error`, `refused`, `boot_timeout`, `run_timeout`, `output_limit`, `closed`, `failed`, `unavailable`), `ok, message, hint` (`unavailable` only), `boot_seconds, run_seconds, stopped` (VM closed automatically), `sysmon{installed, message, ...}, defender{requested, disabled, message}, guest{environment{}, summary{}, exit_reason, duration_seconds}, guest_tools{}`, `imported` = `{files_copied, bytes_copied, files_renamed, files_neutralised, paths_cleared, items_dropped, skipped[{path, reason}]}` or `null` when nothing could be imported. `report.meta.host` then describes the VM and `report.meta.analysis_host` the computer that started it. Display helpers: `adapt.core.vm.display.vm_rows()` |

### `report.bundle` (multi-file samples)

`report.bundle` is a `SampleBundle` (`adapt.core.models`) when a folder, a set
of files or a ZIP archive is analysed as one sample, and `None` otherwise.
`report.sample` always describes the entry file. `report.json` stores it
under `bundle`.

| Field | Content |
|---|---|
| `name`, `source` | display name; how the files were given: `folder`, `files` or `archive` (`bundle.SOURCE_TITLES`) |
| `root` | folder the relative paths are based on (for a ZIP archive, where it was unpacked) |
| `entry`, `entry_reason`, `entry_confident` | relative path of the launched file, why it was chosen, and `false` when the choice is uncertain (the reports then ask the reader to check it) |
| `files[]` | `BundleFile`: `path` (relative, `/` separators), `size, md5, sha1, sha256, file_type, category, extension, is_entry, hidden` (the original had the hidden attribute), `analysed` (got a static pass of its own), `note` |
| `file_count`, `total_size`, `sha256` | number of files, their total size, and a digest over the relative path and SHA-256 of every file (the output folder name uses it, or the archive's SHA-256 for a ZIP archive) |
| `skipped[]` | `{path, reason}` of the files that were left out |
| `archive` | ZIP archives only: `name, path, size, md5, sha1, sha256, password_used, files` |

`bundle.file(rel)` finds a file by its relative path (case-insensitive) and
`bundle.entry_file` returns the entry. `report.meta["bundle"]` repeats `name`,
`file_count`, `entry` and `source`.

### `report.meta[...]` and `report.timeline` (post-processors)

| Key | Producer | Content |
|---|---|---|
| `meta.correlation` | `correlate` (10) | `tree_pids[], processes{total, attributed, noise, whitelisted, whitelisted_names[]}, registry{}, files{}, dns{}, http{}, tls{}, connections{}` (each `{total, attributed, noise, whitelisted}`), `linked_domains, tracker_available` |
| `meta.command_tags` | `commands` (15) | `{tag: number of commands}`. Tags are also stored on each `CommandEvent.tags` |
| `meta.ioc_aggregator` | `ioc_aggregator` (30) | `{added, total, whitelisted, trimmed, by_type{type: count}, foreign_network_skipped, injected_pids[]}`. Network events of PIDs outside the tree are skipped (counted in `foreign_network_skipped`); processes the sample injected into (`post/_common.injected_pids`: successful remote write/thread/APC/context calls in the API trace) count as related, at medium confidence |
| `meta.timeline` | `timeline` (40) | `{events, available, truncated, untimed, include_noise}` |
| `meta.score_breakdown` | `scoring` (900) | `[{id, name, severity, points, base, category}]` |
| `meta.verdict_reason` | `scoring` | one-line explanation of the verdict |
| `meta.scoring` | `scoring` | `score, raw, max_severity, findings, thresholds{malicious, suspicious}, decay, critical_floor, severity_points, evidence{}, clean_blockers{}` |
| `meta.tools`, `meta.tools_invalid` | pipeline | detected tool paths; ignored invalid `tools.<name>` settings |
| `report.timeline` | `timeline` | time-sorted `[{timestamp, category, action, description, pid, process, attributed}]`, category is `process`, `command`, `registry`, `file`, `network`, `dns`, `http` or `tls`. Noise, whitelisted and out-of-tree events are excluded unless `plugins.timeline.include_noise` |

**Command tags** (`CommandEvent.tags`, set by `commands`): `download`, `encoded`,
`hidden_window`, `execution_policy_bypass`, `amsi_bypass`, `defender_tamper`,
`shadow_copy_delete`, `recovery_disable`, `persistence_task`,
`persistence_run_key`, `service_install`, `discovery`, `lolbin`,
`credential_access`, `lateral_movement`, `log_clear`, `firewall_change`,
`user_creation`, `archive_exfil`, `invoke_expression`, `reflective_load`,
`registry_modify`, `uac_bypass`, `process_kill`, `hide_artifacts`, `delay`,
`self_delete`, `obfuscated`.

> Decoded PowerShell (`-EncodedCommand`) is added as a `CommandEvent` with
> kind `powershell_decoded`: `command` holds the original command line and
> `decoded` holds the clear-text payload. Signatures and rule generators
> should test **both** fields.

**Verdict:** `scoring` turns findings into `report.score` (0-100) and
`report.verdict` (`malicious`, `suspicious`, `clean`, `unknown`). With
`strict_clean` (default) a sample is only called `clean` when there was
enough evidence (dynamic activity or substantial static analysis) and no
high-risk command tags or dropped-file YARA hits; otherwise it is `unknown`.

### Rule generators (`report.rules`)

Rule generators read **only** `ctx.report` (never `ctx.shared`), so
`adapt-cli rules <report.json>` regenerates exactly the same files. Each
generator returns `GeneratedRule(rule_type, name, content, description,
based_on, validated, validation_message, extra)` objects; the pipeline stores
them in `report.rules` and writes them to `rules\`. A generator runs when its
`rule_type` is selected in `analysis.rule_types` / `--rules`; the optional
`produces` list names the `GeneratedRule.rule_type` values it emits (used to
group rules into the combined batch files). Rules that fail validation are dropped and
reported as a `"<plugin>: ..."` warning. Noise and whitelisted observations are
never used.

| Plugin (order) | Files (batch folder) | Rules | Validation |
|---|---|---|---|
| `yara_rules` (10) | `<name>.yar` (`combined.yar`) | `ADAPT_<stem>_<sha8>`: distinctive strings (`static.strings.rule_candidates`, script snippets, IOCs, mutexes) as `N of ($s*)`, verified Ghidra byte patterns (`$code*`), and `pe.imphash()` only when it matches the sample (falls back to an exact-hash rule when no string survives filtering). `ADAPT_mem_<stem>_<sha8>`: strings from `dynamic.memory.interesting_strings` / `strings_iocs` (no MZ check). `ADAPT_drop_<stem>_<sha8>_<dsha8>`: `hash.sha256` rules for executable or interesting dropped files. Verdict and score are written to `meta`, the verdict to the tags | compiled and test-matched with yara-python |
| `sigma_rules` (20) | `<name>.yml` (`combined.yml`) | one rule per category: `process_creation`, `process_hashes`, `registry_set`, `file_event`, `dns_query`, `network_connection`, `ps_script` (script blocks / decoded PowerShell), `pipe_created`. Title `ADAPT_<stem>_<sha8>_<category>`, `id` = UUID5 of the sha256 and category (stable across re-runs), ATT&CK tags from the findings (`_mitre.py`) | pySigma parser and validators; no Sigma rules (and no crash) when pySigma is missing |
| `snort_rules` (30) | `<name>_snort2.rules`, `<name>_snort3.rules` (`combined_snort2.rules`, `combined_snort3.rules`) | kinds `dns`, `http_host`, `http_uri`, `http_user_agent`, `tls_sni`, `ip`, `payload`; rule name `<kind>:<indicator>`; SID = `rules.snort.sid_base` + CRC32 % 899999 with collision probing; JA3 hashes only as comments | built-in Snort 2.9 / 3 syntax checker, plus `snort -T` when a Snort binary (`tools.snort`, `PATH`, `C:\Snort\bin`) and a configuration are found |

| Plugin | Options (`plugins.<name>.*`) and defaults |
|---|---|
| `yara_rules` | `prefer_attributed` true, `prune_unmatched` true (drop strings that do not occur in the sample), `min_string_ratio` 0.5, `min_string_count` 3, `max_string_length` 128, `max_code_patterns` 8, `min_code_bytes` 10, `use_imphash` true, `imphash_min_imports` 10, `include_memory_rule` true, `max_memory_strings` 25, `include_dropped_files` true, `max_dropped_rules` 20, `match_timeout` 60 |
| `sigma_rules` | `prefer_attributed` true, `categories` (all eight), `max_items_per_rule` 20, `max_fragments` 3, `max_value_length` 120, `include_hash_rule` true, `ioc_fallback` true, `include_system_state_pipes` false, `level_by_verdict` true |
| `snort_rules` | `prefer_attributed` true, `rule_kinds` (all seven), `max_rules_per_kind` 25, `include_payload_rules` true, `payload_min_length` 8, `ioc_fallback` true, `snort_test` true, `snort_config` "" (default: the configuration next to the Snort binary), `priority_by_verdict` true |

Shared settings in the `rules:` section of the configuration: `author`,
`reference`, `tlp`, `yara.max_strings` (25), `yara.min_string_length` (6),
`yara.validate`, `sigma.status` (experimental), `sigma.level` (high),
`sigma.validate`, `snort.version` (`2`, `3` or `both`), `snort.sid_base`
(1000000), `snort.classtype` (trojan-activity), `snort.include_ip_rules`.

* **Attribution:** with `prefer_attributed`, only observations attributed to
  the sample's process tree are used whenever there are any. Otherwise
  (no Sysmon or API trace, so file and registry events have no PID):
  * events of other known processes (PID outside the tree, not injected
    into) are dropped;
  * with `names=C.event_mention_tokens`, Sigma file and registry rules keep
    only the events the sample *mentions*: `C.mentioned_by_sample(ctx,
    tokens)` looks for the file name or registry value/key name in the sample
    file (ASCII and UTF-16LE) and in the text it carries or ran (command
    lines of its tree, decoded commands, script layers, static, FLOSS and
    memory strings). `C.dropped_files()` applies the same test.
* **Network view:** `C.network_view(ctx, prefer)` returns the non-noise,
  non-whitelisted DNS, HTTP, TLS and connection records that rules may use.
  Traffic of other known processes is dropped. A record counts as *linked*
  when it is the sample's own, shares a host or IP with one of the sample's
  own records of another kind, or names a host found by static analysis.
  DNS answers resolved by the DNS client service on the sample's behalf are
  kept only when linked. `ioc_aggregator` uses the same rule
  (`meta.ioc_aggregator.dns_linked`).
* **IOC fallback:** when no traffic was observed (for example a static-only
  analysis), the DNS/network Sigma rules and the Snort rules are built from
  medium/high-confidence domain, URL, user-agent and IP IOCs. Their
  descriptions say "referenced by the sample" instead of "contacted".
* **Verdict scaling:** Sigma `level` is `rules.sigma.level` for malicious
  samples, one step lower for suspicious ones, `low` for unknown and
  `informational` for clean samples. Snort rules of malicious samples keep the
  classtype priority; suspicious, unknown and clean samples get priority 2, 3
  and 4.
* **Boilerplate filter:** `resources\whitelists\common_strings.txt` (one entry
  per line, `#` comments, case-insensitive match of the whole trimmed line)
  lists compiler, runtime and OS strings that are never used in YARA rules.
  The `strings` analyzer uses the same file to rank `rule_candidates`.

To add a format, subclass `RuleGenerator`, set `rule_type` and
`file_extension` and implement `generate(ctx)`. Override `output_files()` to
split rules into several files (the Snort generator returns
`{"_snort2.rules": [...], "_snort3.rules": [...]}` and declares
`produces = ["snort2", "snort3"]`) and `render_file()` to add a header such as
YARA `import` lines.

**Multi-file samples:** a generator runs once on the whole sample (the entry's
static results plus everything the run observed), so the Sigma and Snort rules
describe the whole run. A generator that sets the class attribute
`per_file = True` (the YARA generator does) also runs for each file that got
a static pass of its own, with that file's context (`report.sample` is the
file, `report.static` its own results) and the whole sample's verdict and
score. Those rules get `extra["bundle_file"]` (the relative path) and
`"bundle file <path>"` in `based_on`, and go into the same files. The files
are gone when a saved report is processed again (`adapt-cli rules`), so the
rules generated for them are kept as they were
(`ctx.shared["bundle_member_rules"]`).

### Report outputs (per sample folder)

| File | Plugin | Options (`plugins.<name>.*`) |
|---|---|---|
| `report.json` | `json_report` (always written) | |
| `report.html` | `html_report` (100) | `max_rows` 2000, `max_evidence` 100, `raw_json` true, `max_json_chars` 200000 |
| `iocs.csv`, `iocs.stix.json` (STIX 2.1 bundle) | `csv_iocs` (200) | `include_whitelisted` false, `stix` true, `escape_formulas` true |
| `rules/` | rule generators | see *Rule generators* above |
| `artifacts/` | monitors | pcap, dropped copies, memory dumps, Ghidra output, logs |

A batch run also writes `summary.html` and combined `iocs.csv` /
`iocs.stix.json` (plus combined rule files) in the batch folder. STIX
indicators are not produced for `pipe`, `service`, `scheduled_task`,
`command`, `pdb_path`, `crypto_wallet` and `ja3` IOCs.

> [!NOTE]
> Report strings can contain a lone UTF-16 surrogate, for example from a file,
> registry or mutex name with an unpaired surrogate. Python cannot encode such
> a string as strict UTF-8. Reporters and rule generators should write files
> with `errors="backslashreplace"` (or `_common.atomic_write_text`), which
> keeps JSON valid as a `\udXXX` escape. Do not pass report strings to strict
> encoders such as `str.encode()` or `uuid.uuid5()` without handling
> `UnicodeEncodeError`; `_stix._uuid5` shows one way to do it. Results imported
> from the disposable VM already have such characters replaced with U+FFFD.

### `ctx.shared[...]` (same process only, not persisted)

| Key | Producer | Content |
|---|---|---|
| `file_head` | pipeline | first 64 KB of the sample |
| `filetype` | pipeline | `FileTypeInfo` |
| `file_data` | `ctx.file_data()` | sample bytes |
| `pe` | `pe` | `pefile.PE` object (parsed from bytes, so the sample file is not locked) |
| `pe_exports` | `pe` | list of export names (used to pick a DLL entry point) |
| `pe_imports` | `pe` | `{dll: [function]}` |
| `strings` | `strings` | list of `(offset, string, "ascii"/"wide")` |
| `memory_strings` | `memory` | raw, unfiltered strings recovered from process memory (capped at 50000). Rule generators should prefer the persisted, noise-filtered `report.dynamic["memory"]["interesting_strings"]` |
| `api_trace` | `api_trace` | `{root_pid, instrumented_pids, detached}`. Frida detaches in `before_terminate`, before the memory/handle monitors run |
| `launch_plan` | pipeline | `executor.LaunchPlan` (method, argv, cwd, new_console, use_shell_execute, reason, warnings, unavailable) of the current dynamic run (see §9) |
| `staging_dir` | pipeline | folder holding this run's staged copy (a multi-file sample keeps its folder layout there) |
| `mounted_image`, `watch_paths` | pipeline | disk images: the mounted image file, and the files on its drive that the process tracker also watches |
| `bundle_members` | pipeline | multi-file samples: `[(relative path, member context)]` of the files that got their own static pass (kept until the rules are generated) |
| `bundle_member` | pipeline | only in a member context: relative path of the file it analyses |
| `vm_decision` | pipeline | `adapt.core.vm.VMDecision` (`use, mode, provider, reason, hint`): whether this sample's dynamic phase runs in a disposable VM and why |
| `html_report` | `html_report` | path of the HTML report |

---

## 5. YAML behaviour signatures

Put files in `signatures\` next to the executable (or in
`adapt/resources/signatures/` for built-in packs):

```yaml
signatures:
  - id: ADAPT-PERS-001
    name: Registry Run key persistence
    description: The sample created an autostart entry under a Run/RunOnce key.
    severity: 7                  # 1..10
    category: persistence
    mitre: [T1547.001]
    match: any                   # any | all  - how conditions combine
    conditions:
      - field: registry.key
        regex: '\\Software\\Microsoft\\Windows\\CurrentVersion\\Run(Once)?(Ex)?$'
        action: [value_set, value_modified]
      - field: file.path
        contains: '\Start Menu\Programs\Startup\'
        exclude:
          endswith: '\desktop.ini'
```

**Operators** (case-insensitive; the value can be a string or a list of strings,
a list meaning "any of"): `equals`, `contains`, `startswith`, `endswith`,
`regex`. Several operators in one condition must all match. In single-quoted
YAML backslashes are literal: plain operators use `'\Run'`, a regex needs
`'\\Run'`.

**Condition keys:**

| Key | Meaning |
|---|---|
| `field` | what to test (table below) |
| `exclude` | mapping (or list of mappings) with the same operators; matching values are dropped. `field:` inside an exclude tests *another attribute of the same event*, e.g. `registry.data` for a `registry.key` match, or `process.parent_image` for a `process.image` match |
| `action` | filters registry events (`key_created`, `key_deleted`, `value_set`, `value_modified`, `value_deleted`, `renamed`) and file events (`created`, `modified`, `deleted`, `renamed`) |
| `min_count` | N distinct matching values are required for this condition |
| `include_noise` | also test observations flagged as noise / whitelisted |

**Signature keys:** `id`, `name`, `description`, `severity` (1-10), `category`,
`mitre`, `match` (`any` = default, or `all`), `min_count` (N distinct
matching values across all satisfied conditions), `include_noise`, and
`enabled`. An entry with only `id` and `enabled: false` in a file loaded
later switches a bundled signature off; a full entry with the same `id`
replaces it.

**Files:** a file may contain a `signatures:` list, a bare list, or a single
mapping. Folders are scanned recursively for `*.yaml` / `*.yml`, in this
order: bundled `adapt/resources/signatures` → `signatures\` next to the
executable → `%APPDATA%\ADAPT\signatures` → `plugins.yaml_signatures.extra_dirs`.
An invalid signature is logged, added to the report warnings and skipped.

**Options** (`plugins.yaml_signatures.*`): `extra_dirs` (folders or files),
`disabled_ids` (wildcards allowed, e.g. `ADAPT-DISC-*`), `min_severity` (1),
`max_evidence` (10 items per finding), `max_values_per_field` (100000).
Parsed files are cached by modification time.

**Fields:**

| Field | Values tested |
|---|---|
| `process.image`, `process.name`, `process.command_line`, `process.parent_image` | processes in the sample tree |
| `command` | executed commands and decoded scripts |
| `registry.key`, `registry.value_name`, `registry.data`, `registry.path` | registry events (`path` = key\value) |
| `file.path` | file events |
| `network.domain`, `network.ip`, `network.port`, `network.url`, `network.user_agent`, `network.ja3` | DNS, HTTP, TLS, connections |
| `ioc.<type>` / `mutex` / `pipe` | IOCs of that type (`mutex` and `pipe` are aliases of `ioc.mutex` / `ioc.pipe`) |
| `string` | static and memory strings (when re-processing a saved report only the interesting strings, YARA rule candidates, FLOSS and memory strings are available) |
| `import` | PE imports (`func` or `dll!func`) |
| `api` | API names seen by the API tracer |
| `yara` | names of matching YARA rules |

Observations flagged as noise or whitelisted are ignored unless the signature
sets `include_noise: true`.

YAML ids follow `ADAPT-<PACK>-NNN` (finding `source` = `yaml:<file>`). The
bundled packs hold 79 signatures (persistence, execution, defense_evasion,
discovery, credential_access, collection, c2_exfil, impact). Logic that YAML
cannot express lives in `adapt/plugins/signatures/builtin_signatures.py` as
code signatures (`SIG-<name>`): injection sequence, process hollowing,
self-deletion, dropped file executed, packed, masquerading, mass file
modification, beaconing, DGA, anti-analysis, suspicious parent/child and
dropped file registered for autostart.

---

## 6. External tools (`tools.d`)

Wrap any command-line tool without writing Python:

```json
{
  "name": "die",
  "title": "Detect It Easy",
  "executable": "diec.exe",
  "search": ["C:\\Tools\\die\\diec.exe", "%ProgramFiles%\\DIE\\diec.exe"],
  "args": ["-j", "{sample}"],
  "timeout": 120,
  "applies_to": ["pe_exe", "pe_dll"],
  "output": "json",
  "enabled": true
}
```

Placeholders (in `args` and `env`): `{sample}` (sample path), `{out_dir}`
(per-tool artifact folder, also the working directory), `{name}` (sample file
name), `{sha256}`, `{md5}`, `{sha1}`, `{category}` (e.g. `pe_exe`) and
`{tool}` (definition name).

| Field | Meaning |
|---|---|
| `name` (required) | id: report key and `tools.<name>` setting (`[A-Za-z0-9][A-Za-z0-9_.-]*`) |
| `executable` (required) | file name looked up on the PATH, or a path (relative = definition folder). `.py`/`.pyw`, `.ps1` and `.jar` tools are started through Python, PowerShell or Java |
| `search` | extra locations (globs and `%ENV%` variables; the newest version wins) |
| `args` | argument list (default `["{sample}"]`) |
| `timeout` | seconds (default: option `default_timeout`, 120) |
| `applies_to` | sample categories (`pe_exe`, `pe_dll`, `powershell`, ...), globs (`pe_*`), families (`pe`, `script`, `office`), extensions (`.docm`) or `all`/`any`/`*`; empty = every sample |
| `output` | `json` (tolerates banner lines and JSON lines), `text` or `lines` |
| `enabled` | `false` disables the definition |
| `title`, `description` | shown in reports and the GUI |
| `encoding` | code page of the tool's output (default `utf-8`) |
| `env` | extra environment variables |

A file may hold one definition, a list, or `{"tools": [...]}`; YAML files
(`*.yaml`, `*.yml`) work too. Definitions are read from the bundled
`resources/tools.d` (DIE, Sigcheck, ExifTool, TrID, Manalyze), then
`<ADAPT folder>\tools.d`, `%APPDATA%\ADAPT\tools.d` and the `extra_dirs`
option; a later definition with the same `name` replaces an earlier one.

The executable is located through the `tools.<name>` setting, the `search`
patterns, the PATH and finally ADAPT's tool locator. Tools that are not
installed are listed under `missing`; that is not an error, and the plugin is
*skipped* when no tool is available. The output goes to
`report.static["external_tools"][<name>]` (`output`, `output_format`,
`returncode`, `duration`, `timed_out`, `parse_error`, `output_truncated`,
`stderr`, `files`, ...). Top-level keys `missing`, `skipped`, `invalid` and
`tool_dirs` describe the run. Raw output is saved as
`artifacts/tools/<name>.txt`; files the tool writes into `{out_dir}`
(`artifacts/tools/<name>/`) are registered as artifacts. Plugin options: `extra_dirs`,
`enabled_tools`, `disabled_tools`, `default_timeout` (120),
`max_output_chars` (200000), `max_lines` (5000).

---

## 7. Testing a plugin

```powershell
.\.venv\Scripts\python.exe -m adapt plugins            # is it discovered? any load errors?
.\.venv\Scripts\python.exe -m adapt methods            # launch methods, including those plugins add
.\.venv\Scripts\python.exe -m adapt analyze sample.exe --no-dynamic
.\.venv\Scripts\python.exe -m adapt rules reports\...\report.json   # regenerate rules
```

> Dynamic analysis executes the sample. Only run real malware inside a
> disposable VM: Windows Sandbox (`--vm`) or an isolated, snapshotted virtual
> machine.

The VM support has its own tests that never start a real sandbox: a fake
provider (`tests/core/_vm_fixtures.py`) simulates the VM, and one test runs the
real guest agent on this computer against a copy of `whoami.exe`:

```powershell
.\.venv\Scripts\python.exe tests\run_all.py core       # includes tests/core/test_vm_*.py
```

---

## 8. Disposable VM providers

A *provider* starts a throw-away VM for one sample and makes the guest agent
run in it. Windows Sandbox (`adapt/core/vm/windows_sandbox.py`) is built in.
Everything else is shared by all providers: preparing the exchange folder,
waiting for the guest, cancelling, size limits and the safe import
(`adapt/core/vm/runner.py`, `importer.py`). A provider can live in a drop-in
plugin file. `@register_provider` runs when ADAPT imports the file, and the
provider then appears in *Settings → Virtual machine → Provider*
(`vm.provider`).

```python
# plugins\hyperv_checkpoint.py - sketch of a provider for an existing Hyper-V VM
import time

from adapt.core.vm import register_provider
from adapt.core.vm.base import VMAvailability, VMError, VMProvider


@register_provider
class HyperVCheckpointProvider(VMProvider):
    name = "hyperv_checkpoint"            # value of vm.provider
    title = "Hyper-V (clean checkpoint)"  # shown in the GUI, CLI and reports
    guest_in = r"C:\ADAPT_In"             # where job.in_dir appears in the guest (read-only)
    guest_out = r"C:\ADAPT_Out"           # where job.out_dir appears in the guest (writable)
    guest_adapt = r"C:\ADAPT"             # where adapt-cli.exe + _internal run in the guest

    def availability(self) -> VMAvailability:
        # quick and never raises; cache slow checks (see invalidate_cache)
        vm = self.config.get("vm.hyperv_name", "")
        if not vm:
            return VMAvailability(False, reason="no VM configured", hint="Set vm.hyperv_name.")
        return VMAvailability(True, details={"vm": vm})

    def prepare(self, job) -> None:
        ...  # write provider files into job.exchange_dir (job.in_dir already holds job.json + sample)

    def start(self, job) -> None:
        ...  # revert to the clean checkpoint, start the VM, share job.in_dir and job.out_dir,
        #      and make it run:  <guest_adapt>\adapt-cli.exe guest <guest_in>\job.json --out <guest_out>
        job.started_at = time.time()          # raise VMError("...") if it cannot start

    def is_running(self, job):
        return None                           # True / False when known, None when unknown

    def stop(self, job, timeout: float = 60.0) -> bool:
        ...  # turn the VM off and revert it; True when it is gone
        return True
```

| Method / attribute | Contract |
|---|---|
| `availability()` | **Required.** Returns `VMAvailability(available, reason, hint, details)`. Must be fast and never raise. `reason` and `hint` are shown to the user (GUI status, `adapt-cli env`, the physical-host prompt) |
| `invalidate_cache()` | class method, forget cached availability (*Check again* button) |
| `prepare(job)` | optional: write configuration or scripts. Raise `VMError` to abort before anything starts |
| `start(job)` | **Required.** Start the VM, set `job.started_at`, raise `VMError` on failure. The runner then calls `stop()`, and the sample is **never** run on the host instead |
| `is_running(job)` | `True`/`False`/`None`. `False` after `True` for more than a few seconds without `done.json` ends the run as `closed` |
| `stop(job, timeout)` | make sure the VM is gone (revert or discard it). Called after every run, also after failures. Return `False` if it may still be running; the user is then asked to close it |
| `cleanup(job)` | optional: remove leftovers after the import |
| `guest_paths(job)` | folders as the guest sees them; used to translate guest paths in the imported report |
| `info()` | extra details for `report.dynamic.vm` |
| `untrusted_output` | keep `True` for real VMs: the importer then treats the output as hostile |

`VMJob` gives the provider `run_id`, `exchange_dir`, `in_dir` (read-only for the
guest: `job.json`, `sample\` (every file of a multi-file sample, in its folder
layout), `adapt\` with `adapt-cli.exe` and the drop-in
folders, optional `tools\` with Sysmon), `out_dir` (writable: `status.json`,
`result\`, `done.json`), `adapt_dir` (the host build with `_internal`, which
the guest needs next to `adapt-cli.exe`), `networking`, `memory_mb`,
`protected_client`, and `state`, a dict for the provider's own handles.
The settings in the `vm:` section reach the provider through `self.config`.
That section is never sent to the guest.

Guest side: `adapt-cli.exe guest <job.json> --out <folder>` refuses to run
unless `environment.detect_environment()` reports a VM. It installs Sysmon,
turns off Defender and powers the machine off only inside Windows Sandbox. With
any other provider, `stop()` has to turn off and revert the VM. The exchange
format (`adapt/core/vm/exchange.py`) is versioned (`JOB_VERSION`), and both
sides replace files atomically and enforce size limits when reading.

---

## 9. Launch methods

`adapt/core/executor.py` decides how a sample is started. Making the plan
never starts anything.

* `METHODS` maps each launch method to a description (`--method` and the GUI
  *Method* list).
* `AUTO_METHODS` maps a file category (`adapt.core.filetypes.CATEGORIES`) to
  the method that `auto`, the default, uses.
* `Planner.auto()` handles the cases that need more than the category.
  `dll_auto()` chooses from a DLL's exports: rundll32 with an entry export,
  regsvr32 (`DllRegisterServer` / `DllInstall`), `control` for Control Panel
  items, or the .NET loader. `document()` refuses a document when no program
  in the analysis environment can open it. Screensavers, PowerShell modules
  and MSI patches are decided there too.
* `UNSUPPORTED_REASONS` lists the file types that never run on Windows
  (kernel drivers, ELF, Mach-O). `unsupported_reason()` explains why a file
  type is not started.
* `build_launch_plan(staged_path, category, method="auto", arguments="",
  dll_export="", ...)` returns the `LaunchPlan`. The pipeline calls it for the
  staged entry file in the environment that runs the sample, which is inside
  the disposable VM when one is used.

`adapt-cli methods` prints every method and how `auto` launches each file
type (`--json` for scripts). The HTML report and the GUI show the chosen
method and the reason on the Overview, under *Execution*.

### Adding a method in a plugin file

`executor.register_method(name, description, builder, categories=())` adds a
method. The builder receives a `Planner` for the staged file and returns a
`LaunchPlan`:

```python
# plugins\autohotkey_launch.py - adds the launch method "autohotkey"
import os

from adapt.core import executor

AUTOHOTKEY = r"C:\Program Files\AutoHotkey\v2\AutoHotkey64.exe"


def _autohotkey(planner: executor.Planner) -> executor.LaunchPlan:
    if not os.path.isfile(AUTOHOTKEY):
        return planner.unavailable("autohotkey", "AutoHotkey is not installed in the analysis environment")
    return planner.plan("autohotkey", argv=[AUTOHOTKEY, planner.path, *planner.args],
                        reason="AutoHotkey script, run by AutoHotkey64.exe")


executor.register_method("autohotkey", "AutoHotkey script (AutoHotkey64.exe)", _autohotkey)
```

```powershell
adapt-cli.exe methods                                    # now lists "autohotkey"
adapt-cli.exe analyze script.ahk --method autohotkey
```

* The file needs no plugin class. `register_method()` runs when ADAPT imports
  the file during plugin discovery, so the method appears in
  `adapt-cli methods`, in the GUI *Method* list and in the `--method` check.
* `categories=("text",)` would also make it the `auto` choice for that file
  category. It replaces the built-in choice, and a category that is not
  started by default becomes launchable. A category covers every file of its
  type (`text` is every text file), so use `--method` for narrow cases.
* The builder runs where the sample runs. The drop-in folders are copied into
  the disposable VM, so the method exists there, but the program it starts
  must exist there too, and Windows Sandbox starts as a clean Windows. When
  the program is missing, return `planner.unavailable(method, reason)`: the
  dynamic phase is then skipped, the report gives the reason, and the sample
  is not started in any other way.
* When the user picks the method, the reason in the report starts with
  `execution method '<name>' chosen by the user:`.

| `Planner` attribute | Meaning |
|---|---|
| `path` | staged file to start (never the original sample) |
| `cwd` | its folder, the default working directory of `plan()` (for a multi-file sample, the entry's folder in the staged copy) |
| `ext` | extension of the staged file, in lower case |
| `category`, `label` | file category and its display name |
| `arguments`, `args` | the user's arguments (`--args`) as text and as a list |
| `dll_export` | export chosen by the user (`--export`; the section for INF files) |
| `exports` | export names of a DLL, read on first use |
| `subsystem`, `is_64bit`, `is_dotnet` | PE facts, read from the header when the pipeline did not pass them |
| `plan(method, **fields)` | a `LaunchPlan` with `cwd` filled in |
| `unavailable(method, reason)` | a plan saying that the file cannot be started here, and why |
| `build(method)`, `auto()` | the plan of another method or of `auto`, for builders that wrap one |

| `LaunchPlan` field | Meaning |
|---|---|
| `method` | method name shown in the report |
| `argv` | program and arguments (CreateProcess) |
| `raw_command` | exact command line when `argv` cannot express it (rundll32 parses its own) |
| `use_shell_execute`, `shell_target`, `shell_params` | open the target with ShellExecuteEx instead (documents, shortcuts) |
| `cwd` | working directory |
| `new_console` | give a console program a console of its own |
| `reason` | why this method was chosen (*Why this method*) |
| `warnings` | caveats, shown as notes under *Execution* |
| `unavailable` | when set, the file cannot be started this way here, and the dynamic phase is skipped with this reason |

The pipeline stores the plan in `ctx.shared["launch_plan"]` and copies it to
`ctx.execution` (`method`, `method_reason`, `notes`, `command_line`). A
launcher monitor (`wants_to_launch`) receives its `argv` and `cwd`.

A built-in method is a `m_<name>` method of `Planner` (a `-` in the name
becomes `_`) that is listed in `METHODS`. Map file categories to it in
`AUTO_METHODS`, and add a line to `_AUTO_NOTES` when `adapt-cli methods`
should describe it in more detail. `build_launch_plan()` only reads the file,
so a unit test can check a plan without starting anything.

---

## 10. Multi-file samples

A folder, several selected files or a ZIP archive can be analysed as one
sample (`adapt/core/bundle.py`). What plugins see:

* `ctx.sample` and `report.sample` describe the **entry**, the file that is
  launched. `report.bundle` (§4) lists every file. It is `None` for a single
  file, so check it first.
* Static plugins and signatures run on the entry as usual. The other files,
  up to `bundle.max_static_members`, each get a static pass in a context of
  their own. Only the static plugins named in `bundle.member_static_plugins`
  run there (an empty list means all of them), plus the signatures when
  `bundle.member_signatures` is on. Add your plugin's name to that list if it
  should look at every file.
* In such a member context, `ctx.shared["bundle_member"]` and
  `report.meta["bundle_member"]` hold the file's relative path,
  `report.bundle` is `None`, `ctx.artifacts_dir` is
  `artifacts\members\<file>_<sha8>`, and no GUI events are sent. The context
  has no dynamic data.
* The pipeline merges each file's IOCs (context `bundle file <path>: ...`),
  commands (tag `bundle:<path>`), artifacts, errors and warnings into the
  main report. Its findings are merged after the signatures ran on the entry,
  with the file named in the evidence (`[version.dll] ...`).
* Dynamic monitors see one run. The whole sample is copied, with its folder
  layout, below `ctx.execution.staging_dir`, and the entry
  (`ctx.execution.entry`) is started from there, so it finds the files next
  to it. The process tracker watches the whole staging folder.
* Rule generators: see *Multi-file samples* under *Rule generators* (§4).
* Signatures that look at how the files fit together read
  `report.bundle.files` and `report.static["bundle"]["members"][<path>]["pe"]`,
  which a saved `report.json` keeps. `DllSideLoading` (`sig_dll_sideloading`
  in `builtin_signatures.py`) is an example.

Report sections:

* `html_report.SECTIONS` lists the HTML sections in display order.
  `SECTION_CONDITIONS` maps a section's anchor id to `predicate(view)` and
  leaves the section out of reports it does not apply to. *Sample files* uses
  `view.bundle() is not None`.
* `report.static` and `report.dynamic` keys listed in
  `_html_view.KNOWN_STATIC` / `KNOWN_DYNAMIC` get a dedicated renderer. Other
  keys are shown as JSON under *Static analysis* / *Dynamic data*.
* `bundle.SOURCE_TITLES` names the input kinds: `folder`, `files`, `archive`,
  and `image` for the files of a mounted disk image.
