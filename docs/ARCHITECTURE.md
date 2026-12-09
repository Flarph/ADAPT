# ADAPT architecture

This document explains how ADAPT is put together. It is meant for anyone who
maintains the core or adds larger features. Plugin authors only need
[PLUGIN_DEVELOPMENT.md](PLUGIN_DEVELOPMENT.md).

## 1. Design goals

| Goal | How it is achieved |
|---|---|
| Easy to extend | Every analysis step is a plugin, discovered automatically. Signatures, YARA rules, tool wrappers and configuration are data files in drop-in folders next to the exe. |
| Robust | One failing plugin never aborts an analysis. Errors go to `report.errors` and `report.plugin_status`. Missing tools or missing admin rights make plugins *unavailable*; they do not crash anything. |
| Reproducible output | `report.json` holds everything. Rules and reports can be regenerated from it later (`adapt-cli rules`, `adapt-cli report`) without running the sample again. |
| Safe by default | On a physical computer the dynamic phase runs in a fresh Windows Sandbox VM that is discarded after every sample (`vm.mode`, no network by default). A failed VM run never falls back to the host. Without a disposable VM, dynamic analysis is refused on a physical host unless the analyst explicitly confirms. Samples always run from a staging copy, and the whole process tree is killed at the end. |
| Two front-ends, one engine | The GUI (`ADAPT.exe`) and the CLI (`adapt-cli.exe`) both drive the same `AnalysisPipeline`. |

## 2. Package layout

```
adapt/
├── core/                   engine (no plugin-specific knowledge)
│   ├── pipeline.py         AnalysisPipeline: phases, dynamic run loop, rules, reports
│   ├── plugin.py           plugin base classes + PluginOption
│   ├── registry.py         PluginManager: discovery of built-in + drop-in plugins
│   ├── context.py          AnalysisContext / AnalysisOptions / ExecutionInfo
│   ├── models.py           AnalysisReport and normalised data classes
│   ├── executor.py         launch plans per file type (exe, dll, scripts, installers, ...), register_method()
│   ├── bundle.py           multi-file samples: collect the files, choose the entry, stage, unpack ZIP
│   ├── diskimage.py        mount / dismount ISO, IMG, VHD and VHDX images
│   ├── process_tracker.py  follows the sample's process tree (job object + polling + adoption)
│   ├── _jobobject.py       Windows job object / process handle helpers (ctypes)
│   ├── environment.py      admin / VM / Sysmon / OS detection
│   ├── tools.py            ToolLocator (Ghidra, Java, tshark, Sysmon, capa, ...)
│   ├── filetypes.py        magic-based file type identification
│   ├── iocs.py             IOC extraction helpers (URLs, IPs, domains, paths, keys)
│   ├── whitelist.py        noise / benign-infrastructure filtering
│   ├── config.py           layered YAML configuration
│   ├── paths.py            source vs frozen paths, extension folders
│   ├── events.py           EventBus (progress/log), CancelToken
│   ├── logsetup.py, utils.py
│   └── vm/                 disposable VM for the dynamic phase (section 3)
│       ├── __init__.py     provider registry, decide(): vm.mode auto / always / never
│       ├── base.py         VMProvider base class, VMJob, VMAvailability, VMRunResult
│       ├── windows_sandbox.py  built-in provider: .wsb file, bootstrap.cmd, start / stop
│       ├── runner.py       VMRunner: exchange folder, start, follow heartbeats, stop, import
│       ├── guest.py        guest agent (adapt-cli guest), runs the dynamic phase in the VM
│       ├── importer.py     hardened import of the guest's report.json and artifacts
│       ├── exchange.py     job / status / done files, atomic JSON writes, size limits
│       └── display.py      VM summary rows for the HTML report, GUI and CLI
├── plugins/
│   ├── static/             hashes, fileinfo, pe, strings, script, ghidra, yara_scan, capa, floss, external_tools
│   ├── dynamic/            api_trace, network, filesystem, registry, system_state, eventlogs,
│   │                       enhanced_logging, handles, memory, screenshots
│   ├── post/               correlate, commands, dropped_files, ioc_aggregator, timeline, scoring
│   ├── signatures/         yaml_signatures (engine), builtin_signatures (code signatures)
│   ├── rules/              yara_rules, sigma_rules, snort_rules
│   └── reports/            json_report, html_report, csv_iocs (+ STIX 2.1)
├── gui/                    PySide6 front-end (main window, worker thread, settings, report view)
├── resources/              default_config.yaml, signatures, yara_rules, tools.d, templates,
│                           ghidra_scripts, frida agent, sysmon config, icons
├── cli.py                  command line interface (incl. the internal 'guest' command)
├── main_gui.py / main_cli.py   PyInstaller entry points
```

## 3. Analysis flow

```mermaid
flowchart TD
    A["Sample(s) selected in GUI / CLI"] --> B["AnalysisPipeline.analyze_batch"]
    B --> C["identify file type, hash, create output folder (folder / ZIP: collect the files, choose the entry)"]
    C --> S["STATIC plugins (ordered)"]
    S --> SM["multi-file samples: static pass over the other files"]
    SM --> D{"dynamic enabled and file type launchable?"}
    D -- "no" --> P
    D -- "yes" --> W{"where? (vm.decide)"}
    W -- "disposable VM" --> X["VMRunner: the same monitors run in Windows Sandbox, results imported"]
    X --> P
    W -- "physical host, not confirmed" --> P
    W -- "this machine (VM or confirmed host)" --> E["stage copy in %TEMP%\\ADAPT_Staging, build the launch plan"]
    E --> F["monitors start()"]
    F --> G["launch: api_trace (Frida) or executor"]
    G --> H["tick() loop until timeout / tree exited / cancel"]
    H --> I["before_terminate() - memory, handles"]
    I --> J["kill process tree, settle"]
    J --> K["stop() then collect()"]
    K --> P["POST plugins (order < 500)"]
    P --> Q["SIGNATURES (YAML + code)"]
    Q --> R["POST plugins (order >= 500) - scoring"]
    R --> T["RULE generators - YARA, Sigma, Snort 2/3"]
    T --> U["REPORT plugins - JSON, HTML, CSV, STIX"]
    U --> V["batch: combined rules + batch summary"]
```

### Dynamic phase in detail

```mermaid
sequenceDiagram
    participant P as Pipeline
    participant M as Monitors
    participant L as Launcher (api_trace / executor)
    participant T as ProcessTracker
    P->>M: start(ctx) in order (network, filesystem, registry, ...)
    P->>P: optional baseline window (noise learning)
    P->>L: launch(argv, cwd) - created suspended
    L->>T: attach(pid) - job object, then resume
    L-->>P: root PID
    P->>T: track(root PID)
    P->>M: on_launched(pid)
    loop every second until timeout / all exited / cancelled
        P->>T: poll children (job notifications arrive continuously)
        P->>M: tick(elapsed)
    end
    P->>M: before_terminate()
    P->>T: kill tree
    P->>M: stop() in reverse order
    P->>M: collect() - publish to ctx.report
```

Key points:

* **Process attribution.** `ProcessTracker` combines two sources:
  * **Job object** (`dynamic.job_tracking`, on by default). The executor
    creates the sample suspended, `executor.launch(plan, on_created=...)`
    calls `ProcessTracker.attach(pid)`, which puts it into a private Windows
    job object (`core/_jobobject.py`), and only then resumes it. The Frida
    launcher does the same through `FridaTracer.start(..., on_spawned=...)`.
    Windows adds every descendant to the job and reports each creation and
    exit through an I/O completion port, so processes that live for a few
    milliseconds (`whoami.exe`, `curl.exe` started by a script) are recorded,
    normally with their command line and exit code. The tracker keeps a
    handle to each running member, so its PID cannot be reused and its exit
    code stays readable. `kill_all()` uses `TerminateJobObject` first. The job
    sets no limits, allows breakaway and does not kill on close.
    The command line is the one detail that disappears with the process (a
    script's children often live for 20-50 ms). The job's reader thread
    therefore runs at raised priority, drains the completion port in batches,
    and only opens each new member and reads its command line (ctypes calls
    that keep the GIL, well under a millisecond) before it queues the
    notification; a worker thread inspects the queued members in order. While
    the job is active the tracker also lowers the interpreter's switch
    interval below 1 ms (`dynamic.job_fast_switching`, on by default; restored
    by `stop()`), so the reader gets the GIL at once instead of waiting for
    the next 15.6 ms timer tick while monitor threads are busy. This costs CPU
    time only while several ADAPT threads compete for the GIL.
  * **Polling** of the process list (every `dynamic.process_poll_interval`
    seconds) records every new process, links children to tracked parents,
    and adopts processes started from files the sample dropped
    (`add_watch_path`) or spawned by `wmiprvse.exe` while the sample runs.
    It covers what the job cannot see: processes that broke away (UAC
    elevation, `CREATE_BREAKAWAY_FROM_JOB`) and processes started through WMI,
    the task scheduler, services or a spoofed parent.

  Each `ProcessInfo` lists the `sources` that saw it (`job`, `psutil`).
  `report.dynamic.process_tracker.job_tracking` holds `enabled, active,
  attached, seen, missed, missed_by_polling, error, notifications{}`;
  `missed_by_polling` counts the processes only the job saw. A sample can
  detect the job (`IsProcessInJob`); set `dynamic.job_tracking: false` to
  rely on polling only. Monitors use `ctx.tracker.is_tracked(pid)` to mark
  events as `attributed`. When Sysmon is available, its ProcessGuid events
  refine the tree.
* **Noise handling.** Monitors record everything they observe. The `correlate`
  post-processor then flags noise and whitelisted items using the `whitelist`
  config section and, when one was recorded, the baseline window. Flagged
  items stay in the report but are ignored by signatures and rule generators.
* **IOC attribution.** `ioc_aggregator` turns attributed events into
  high-confidence IOCs. Processes the sample wrote into or started threads in
  (`post/_common.injected_pids`, from the API trace) count as related at
  medium confidence. Network events of PIDs outside the tree are skipped and
  counted in `meta.ioc_aggregator.foreign_network_skipped`. Events without a
  PID stay as unattributed medium-confidence IOCs (network ones only while
  `include_unattributed_network` is on). `AnalysisReport.add_ioc()` never
  accepts the hash of an empty file.
* **Execution window.** `ctx.execution` records the monitor start, the launch,
  the end of the run window and the monitor end. `ctx.in_window(epoch)` lets
  log-based monitors (event logs, Sysmon) keep only relevant records.
* **Failures.** `_invoke()` isolates every plugin call. An unexpected
  exception in the dynamic phase itself is caught in `analyze()` and handled
  by `_dynamic_failed()`: it is recorded as a `dynamic` error,
  `report.dynamic["execution"]` says whether the sample had been started,
  monitors left pending or running are marked as failed, and the
  post-processors, rule generators and reporters still run on the results
  collected so far.

### Multi-file samples and launch plans

A sample is either a single file or a **bundle** (`core/bundle.py`): a
folder, a set of files the user selected, or a ZIP archive.

* **Input.** `AnalysisPipeline.analyze()` accepts a path or a `BundleSpec`
  (`root`, relative `files`, optional `entry`, `name`, `source`). A folder
  becomes `BundleSpec(source="folder")`. A ZIP archive becomes a bundle when
  `bundle.expand_archives` is on: `_unpack_zip()` extracts it into
  `<staging root>\<analysis id>_src` (removed afterwards) with zip-slip,
  duplicate-name and size checks, and tries `bundle.archive_passwords` on
  ZipCrypto archives. An archive that cannot be extracted stays a single file
  and is never executed. What becomes a bundle is decided by the CLI
  (`plan_samples()`, `--bundle` / `--separate` / `--entry`) and the GUI queue,
  with `bundle.folder_mode` as the default.
* **Collection.** `bundle.collect()` walks the root (no links or junctions;
  limits `bundle.max_files`, `max_total_mb`, `max_depth`), hashes and
  identifies every file and returns a `SampleBundle` of `BundleFile` records.
  Its `sha256` is a combined digest over the sorted `relative path\0sha256`
  lines. `choose_entry()` keeps the user's entry or ranks the launchable files
  (`ENTRY_BASE_SCORES` per category plus top-level, name, hidden,
  `autorun.inf` and cross-reference modifiers) and records the reason and
  whether the margin was clear (`entry_confident`).
* **Report.** `report.sample` describes the entry file, so existing plugins
  work unchanged. `report.bundle` holds the `SampleBundle` and
  `report.meta["bundle"]` a short summary. The output folder is named after
  the bundle; its `<sha8>` comes from the archive's SHA-256 or the combined
  hash.
* **Member pass.** After the static phase, `_run_member_pass()` gives up to
  `bundle.max_static_members` other files a static pass of their own: one
  member context per file (`ctx.shared["bundle_member"]` = relative path, no
  GUI events), the plugins in `bundle.member_static_plugins`, and the
  signatures when `bundle.member_signatures` is on. `_merge_member()` copies
  IOCs (context `bundle file <path>: ...`), commands (tag `bundle:<path>`),
  artifacts (under `artifacts\members\`), errors and warnings into the main
  report. Member findings are merged after the main signature pass
  (`_merge_member_findings()`): the same signature id stays one finding, with
  the evidence prefixed by `[path]`. The results are kept in `static.bundle`
  and `artifacts\bundle_members.json`.
* **Staging.** `_stage_sample()` copies the whole bundle with
  `stage_bundle()` (folder structure and hidden attribute kept, unsafe paths
  rejected), so the entry finds its DLLs and data files where it expects
  them. `ctx.execution.entry` and `staging_dir` record where it ran.
* **Launch plan.** `_plan_launch()` calls `executor.build_launch_plan()`,
  which turns the staged entry, its category and the `--method` / `--args` /
  `--export` options into a `LaunchPlan` (`method`, `argv` or a ShellExecute
  target, `cwd`, console, `reason`, `warnings`). `Planner.auto()` uses
  `AUTO_METHODS` per category and decides DLLs from their exports (rundll32,
  regsvr32, DllInstall, Control Panel items, .NET harness; `SysWOW64` tools
  for 32-bit files). `executor.staged_name()` gives the staged copy the
  extension Windows needs. A plan with `unavailable` set (no handler, no
  Python, ...) skips the dynamic phase with that reason;
  `unsupported_reason()` rules out drivers, ELF/Mach-O files, archives and
  unknown files before anything is staged. Method, reason, notes and entry
  are written to `report.dynamic["execution"]`.
* **Disk images.** For the `mount` method, `_plan_container()` mounts the
  staged ISO/IMG/VHD/VHDX (`core/diskimage.py`: `Mount-DiskImage`, else the
  shell's *mount* verb), collects the drive as a bundle (`source="image"`),
  chooses the entry inside it and plans that file; the method becomes
  `mount+<method>`. `report.dynamic["disk_image"]` lists the drive, the
  entry, the reason and the files. Images inside the image are not mounted,
  and the image is dismounted after the run.
* **Rules.** Rule generators that set `per_file = True` (only `yara_rules`)
  also run once per member (`_member_rules()`), with that member's static
  results and the whole sample's verdict and score. Those rules carry
  `extra["bundle_file"]`. `reprocess()` keeps them unchanged because the
  member contexts no longer exist.

### Dynamic phase in a disposable VM

On a physical computer the dynamic phase can run in a throw-away virtual
machine instead (`core/vm/`). Static analysis, correlation, signatures, rule
generation and reports stay on the host. Only the dynamic monitors run in the
VM, with the same `adapt-cli.exe` and the same plugins.

```mermaid
sequenceDiagram
    participant P as Pipeline (host)
    participant R as VMRunner
    participant V as Provider (Windows Sandbox)
    participant G as Guest agent (in the VM)
    participant I as GuestImporter
    P->>P: vm.decide() - mode, provider availability, packaged build
    P->>R: run()
    R->>R: exchange folder - in (job.json, sample, adapt-cli.exe, drop-ins, Sysmon) and out
    R->>V: prepare(job) - adapt.wsb and bootstrap.cmd
    R->>V: start(job) - opens adapt.wsb
    V->>G: logon command starts adapt-cli guest C:\ADAPT_In\job.json
    G->>G: install Sysmon, then run_dynamic_phase() - monitors, launch, tick, kill tree
    loop until done.json, timeout, cancel or window closed
        G-->>R: status.json heartbeat (percent, message, plugin states)
        R-->>P: progress and plugin status
    end
    G-->>R: result\report.json and artifacts, then done.json
    G->>V: shutdown - Windows discards the VM
    R->>V: stop(job) - waits, then wsb stop, then closes the window it opened
    R->>I: run(report.json)
    I-->>P: dynamic results, processes, commands, registry, files, network, artifacts
    P->>P: POST, SIGNATURES, RULES and REPORTS on the host
```

* **Decision.** `vm.decide()` runs before anything is staged. It reads
  `vm.mode`, which `--vm` / `--no-vm` and the GUI's *Run samples in* box
  override:

  | `vm.mode` | Behaviour |
  |---|---|
  | `auto` (default) | If ADAPT already runs inside a VM, the sample runs locally as before. On a physical host the disposable VM is used when the provider is available and the packaged build exists. Otherwise the usual physical-host confirmation appears, and it now includes the reason and the fix (`decision.reason`, `decision.hint`). |
  | `always` | Disposable VM or nothing. When it cannot be used, an error is recorded, `report.dynamic["vm"]["state"]` is `unavailable` and the dynamic phase is skipped. |
  | `never` | The old behaviour: run on this machine (the physical-host confirmation still applies). |

  The decision is kept in `ctx.shared["vm_decision"]` and never serialised.
  Once the VM has been chosen, nothing that goes wrong (start failure, boot
  timeout, crash, import error) makes ADAPT execute the sample on the host
  instead. The dynamic phase is reported as failed.
* **Exchange folder.** `VMRunner` prepares `%TEMP%\ADAPT_VM\<run id>\` with
  two subfolders. `in\` is mapped read-only to `C:\ADAPT_In` and holds
  `job.json`, the sample, `adapt-cli.exe`, the drop-in folders and, when
  Sysmon is installed on the host, Sysmon. A multi-file sample is copied with
  `stage_bundle()` into `in\sample\<name>\`, and `exchange.bundle_job()`
  adds a `bundle` block to `job.json`: relative paths, sizes, hashes and
  types of every file, the entry and the reason, but no host paths (at most
  `MAX_BUNDLE_FILES` files). `out\` is mapped writable to
  `C:\ADAPT_Out` and receives `status.json`, `result\` and `done.json`. The
  build's `_internal` folder is mapped read-only to `C:\ADAPT\_internal`.
  `job.json` (`exchange.build_job`) holds the analysis options (dynamic only,
  `vm_mode: never`) and the configuration without the host-only keys
  (`exchange.HOST_ONLY_CONFIG_KEYS`: tool paths, output and staging folders,
  extra plugin folders and the `vm` section). `exchange.guest_config` also
  drops plugin options that hold an absolute path the VM does not have (so the
  plugin uses its default there; standard folders such as `C:\Windows` or
  `C:\ProgramData` are kept), and any path-like value anywhere in the
  configuration that contains your home folder, a user profile folder, your
  user name or the computer name. That way no host path or user name reaches
  the guest. Both sides replace files atomically
  (`write_json_atomic`), and every reader enforces a size limit. The host
  stops a run early by writing `in\cancel.flag`.
* **Guest agent.** The provider's logon command (`bootstrap.cmd` for Windows
  Sandbox) copies `adapt-cli.exe` next to the mapped runtime and starts
  `adapt-cli guest C:\ADAPT_In\job.json --out C:\ADAPT_Out`
  (`core/vm/guest.py`). The agent refuses to run unless
  `detect_environment()` reports a VM and the SHA-256 of the sample (of
  every file, for a multi-file sample) matches `job.json`. Inside Windows
  Sandbox only, it
  installs Sysmon and, when `vm.disable_guest_defender` is set, turns off
  Defender's real-time protection. It then calls
  `AnalysisPipeline.run_dynamic_phase()`, which uses the same monitors,
  executor and process tracker as a local run. It writes `status.json`
  heartbeats (progress and plugin states), saves `result\report.json` and
  `result\artifacts\`, writes `done.json` last and powers the sandbox off.
  Windows then discards the VM.
* **Waiting.** The host maps the guest's progress (31-75 %) onto its own
  progress bar (33-74 %) and mirrors plugin states into `report.plugin_status`.
  The limits are `vm.boot_timeout` until the first heartbeat, then a run
  budget (timeout + baseline + settle + `vm.extra_seconds`), plus
  `vm.max_output_mb` for the output folder. A sandbox window that is closed
  also ends the run. After a stop request (cancel, run budget or output limit)
  the guest has 30 s to finish. The end state is one of `done`, `cancelled`,
  `error`, `refused`, `boot_timeout`, `run_timeout`, `output_limit` or
  `closed`. The pipeline adds `failed` and `unavailable`.
* **Import.** `GuestImporter` treats `out\` as hostile (see section 7). It
  merges only dynamic results: `report.dynamic[...]`, processes, commands,
  registry, files, network, IOCs, findings, artifacts, the timeline,
  `ctx.execution` and the status of each dynamic plugin. The guest's static
  results, rules, score and verdict are ignored, because the host computes
  them. Guest paths (`C:\ADAPT_Out\result\...`) are translated to the host
  analysis folder. `report.dynamic["vm"]` records the run (provider, mode,
  networking, timings, Sysmon and Defender state, import statistics).
  Afterwards `meta.host` describes the VM where the sample ran and
  `meta.analysis_host` the computer that started it. The guest console and
  bootstrap logs are copied to `artifacts\logs\vm_guest_console.log` and
  `vm_bootstrap.log`. `core/vm/display.py` turns `report.dynamic["vm"]` into
  the rows shown in the HTML report, the GUI and the CLI.
* **Providers.** Windows Sandbox is the built-in provider. Another hypervisor
  (a Hyper-V checkpoint, a VirtualBox snapshot, ...) only needs a
  `VMProvider` subclass registered with `@register_provider`. See
  [PLUGIN_DEVELOPMENT.md](PLUGIN_DEVELOPMENT.md#8-disposable-vm-providers).
  Only one Windows Sandbox can run at a time, so a batch analyses its samples
  one after another, each in a new sandbox.

### Frida API tracer

`api_trace` spawns the sample under Frida, loads `resources\frida\agent.js`
into it and follows child processes through child gating. The agent follows a
few rules so that traced processes, .NET ones such as powershell.exe in
particular, do not deadlock or hang:

* **No loader calls inside hooks.** Hook callbacks and the module observer
  hold Frida's JS lock. They never enumerate modules, look modules up or call
  `GetProcAddress` / `Module.findExportByName`. Otherwise a thread that holds
  the loader lock and enters a hook would wait for the JS lock forever. Module
  ranges live in a JS-side table that the module observer maintains. Exports
  are resolved by parsing the PE export directory in memory.
* **No hot hooks by default.** The CLR calls process-local `VirtualAlloc` /
  `VirtualProtect` thousands of times. Intercepting them made .NET processes
  slow or hang, even with empty callbacks, so they are hooked only when
  `plugins.api_trace.hook_self_vmem` is set. The remote variants used for
  injection are always hooked, and the memory monitor still reports
  executable memory.
* **Exit path.** Nothing that runs after `NtTerminateProcess` is hooked. On
  the entry of `RtlExitUserProcess` the agent sends its last batch and removes
  all of its hooks. If Frida's agent still keeps a process from finishing its
  exit (one thread left while the session is attached), `api_trace.tick()`
  kills the process after `plugins.api_trace.exit_hang_seconds` (3 s by
  default) and marks it with `exit_hang` in the report.
* **Frida helper process.** Frida runs a helper (`idund.exe` in
  `%TEMP%\frida-<version>-<hash>\`) as a child of ADAPT. Left alone, it lingers
  for about 30 s after ADAPT exits and holds the inherited console pipe open.
  `register_daemon_reaper()` in `_frida_tracer.py` registers an `atexit` hook
  that calls `frida.shutdown()` and then terminates only ADAPT's own `idund`
  children (`plugins.api_trace.stop_frida_daemon`). Python 3.12 and later do
  not allow new threads during interpreter shutdown, so the thread that runs
  `frida.shutdown()` with a timeout is started when the hook is registered.
  In the report, `idund.exe` and ADAPT's other helpers (packet capture,
  `auditpol`, ...) are listed under `process_tracker.adapt_helper_processes`,
  not among the other processes started during the run. A process counts as a
  helper only if ADAPT is its parent and its image is a known helper
  (`pipeline.is_adapt_helper`).

## 4. Data model

`AnalysisReport` (`core/models.py`) is the single source of truth:

* **Raw plugin output** goes in `report.static[<plugin>]` and
  `report.dynamic[<plugin>]`. These are free-form, JSON-serialisable dicts.
* **Normalised collections** are `processes`, `commands`, `registry`,
  `files`, `network` (dns/http/tls/connections), `iocs`, `findings`,
  `rules`, `artifacts` and `timeline`. Always fill them through
  `report.add_*()`, which de-duplicates, merges sources and is thread-safe.
* **Outcome fields** are `score` (0–100), `verdict`
  (clean/suspicious/malicious/unknown), `plugin_status`, `errors` and
  `warnings`.
* **The sample.** `report.sample` always describes the file that is launched.
  For a multi-file sample, `report.bundle` (`SampleBundle`: `name`, `root`,
  `entry`, `entry_reason`, `entry_confident`, `files` as `BundleFile`
  records, `file_count`, `total_size`, combined `sha256`, `skipped`,
  `source`, `archive`) lists every file, and `report.static["bundle"]`
  holds the results of the member pass. Both are absent for single files.

Because rule generators and reporters depend only on the normalised
collections, a new data source (for example an ETW-based monitor) feeds every
existing signature, rule generator and report automatically.

`report.json` carries `report_version` (`adapt.REPORT_FORMAT_VERSION`).
`AnalysisReport.load()` tolerates unknown or missing fields, so older reports
can still be re-processed.

## 5. Extension points and discovery order

| Extension | Locations, in load order (later entries override earlier ones by name/id) |
|---|---|
| Plugins | `adapt.plugins.*` (built-in) → `<exe dir>\plugins` → `%APPDATA%\ADAPT\plugins` → `general.extra_plugin_dirs` |
| YAML signatures | `resources\signatures` → `<exe dir>\signatures` → `%APPDATA%\ADAPT\signatures` |
| YARA scan rules | `resources\yara_rules` → `<exe dir>\yara_rules` → `%APPDATA%\ADAPT\yara_rules` |
| Tool definitions | `resources\tools.d` → `<exe dir>\tools.d` → `%APPDATA%\ADAPT\tools.d` |
| Configuration | `resources\default_config.yaml` ← `config.yaml` (next to the exe if that folder is writable, else `%APPDATA%\ADAPT`, or `ADAPT_CONFIG`) ← `--config` / `--set` / GUI |
| Disposable VM providers | `windows_sandbox` (built-in) → any plugin module that registers a `VMProvider` with `@register_provider`. `vm.provider` selects one. |
| Launch methods | `executor.METHODS` / `AUTO_METHODS` (built-in) → any plugin module that calls `executor.register_method()`; a registered method can take over file categories for `auto` ([PLUGIN_DEVELOPMENT.md §9](PLUGIN_DEVELOPMENT.md#9-launch-methods)) |
| HTML report sections | `html_report.SECTIONS`; a section is shown when its predicate in `SECTION_CONDITIONS` is true (for example *Sample files* only for multi-file samples, see [PLUGIN_DEVELOPMENT.md §10](PLUGIN_DEVELOPMENT.md#10-multi-file-samples)) |

Plugin discovery (`core/registry.py`) imports every module under
`adapt.plugins` and registers concrete subclasses of the plugin base classes.
In the frozen build, `pkgutil` results are merged with
`adapt/plugins/_index.py`, which `adapt.spec` generates at build time. An
external plugin with the same `name` replaces the built-in one, which allows
hot-fixes without rebuilding. Import errors are collected in
`PluginManager.load_errors`. They appear in `adapt-cli plugins` (exit code 1)
and in the GUI.

## 6. Threading model

* The CLI runs the pipeline on the main thread. Ctrl+C sets the `CancelToken`.
* The GUI runs the pipeline in a `QThread` worker. The pipeline's `EventBus`
  callbacks are re-emitted as Qt signals, so widgets are only touched on the
  GUI thread. *Stop* calls `CancelToken.cancel()`. Every long loop in the
  pipeline and the plugins checks `ctx.cancelled`.
* Inside an analysis, monitors may run their own background threads (capture
  readers, watchdog observers, Frida message handlers). They must stop them in
  `stop()`.
* During a disposable-VM run the pipeline thread polls the exchange folder
  (every 0.5 s by default). *Stop* writes `cancel.flag` and gives the guest
  30 s to finish before the sandbox is closed.

## 7. Safety model

1. `environment.detect_environment()` looks for virtual-machine artefacts:
   BIOS and system strings, VM tools and guest-driver registry keys, and NIC
   MAC prefixes. Windows Sandbox is recognised by its `WDAGUtilityAccount`
   user.
2. On a physical host with `vm.mode` set to `auto` (the default) or `always`,
   the dynamic phase runs in a fresh Windows Sandbox that is discarded after
   the sample (section 3). The VM has no network access unless `vm.networking`
   is on. Clipboard, printer, audio, video and GPU sharing are always off. If
   the VM was chosen but fails at any point, the dynamic phase is reported as
   failed: ADAPT never falls back to executing the sample on the host.
3. Without a disposable VM, the pipeline refuses dynamic analysis on a
   physical host unless `dynamic.allow_physical_host` is set, `--allow-host`
   is passed, or the GUI or CLI confirmation callback returns True. With
   `vm.mode: always` it does not ask; it skips the dynamic phase.
4. The sample is copied to `%TEMP%\ADAPT_Staging\<analysis id>\` (in the VM:
   the guest's own `%TEMP%`) and executed from there. The original file is
   never executed. A multi-file sample is staged as a whole, and relative
   paths that would leave the staging folder are rejected. ZIP archives are
   extracted into the staging root with zip-slip, file-count, size and depth
   limits, and are never executed themselves. Disk images are mounted only in
   the environment that runs the sample.
5. After the timeout, the complete tracked process tree is terminated
   (`dynamic.kill_after`). Staging folders are removed afterwards
   (`dynamic.cleanup_staging`).
6. Everything the VM writes is untrusted, because the sample ran there,
   possibly with administrator rights:
   * Only `out\` is writable in the guest. The job folder and ADAPT's runtime
     are mapped read-only, and `job.json` contains no host paths.
   * Exchange files, the output folder and the imported files have size
     limits (`vm.max_output_mb`, `vm.max_import_mb`).
   * The importer copies only regular files (no symlinks, junctions or other
     reparse points), cleans file names and appends `.infected` to anything
     that is not a known data format.
   * Every report object is rebuilt with strict type coercion. Artifact path
     fields that would point outside the host analysis folder are cleared
     (`importer.ARTIFACT_PATH_FIELDS`), because host code opens them.
   * Nothing from the output folder is executed or loaded, and the guest's
     verdict, score and rules are ignored.
7. ADAPT never disables Defender, the firewall, AMSI or UAC on the computer it
   runs on, and never elevates silently. The one exception is the disposable
   Windows Sandbox: with `vm.disable_guest_defender` the guest agent turns off
   Defender's real-time protection inside that VM, and the change disappears
   with it. Features that need administrator rights (Sysmon and Security log
   access, pktmon, enhanced PowerShell/audit logging, full memory access)
   report themselves as *unavailable* when not elevated. `enhanced_logging`
   restores every setting it changed.

> ADAPT executes the samples you give it. Windows Sandbox gives each sample a
> separate, hypervisor-isolated VM that is thrown away afterwards, but it is
> not a hardened malware lab: with networking on, the sample can reach the
> internet, and a VM-escape exploit would reach the host. For high-risk
> samples use a dedicated analysis machine or VM (host-only or simulated
> network, snapshot before every run).

## 8. Build and distribution

`build.ps1` runs PyInstaller with `adapt.spec`. It builds in `%TEMP%` to avoid
OneDrive locks and produces:

```
dist\ADAPT\
├── ADAPT.exe            windowed GUI
├── adapt-cli.exe        console interface
├── _internal\           Python runtime, libraries, adapt\resources (bundled defaults)
├── plugins\             drop-in plugins (+ example_plugin.py)
├── signatures\          drop-in YAML signatures
├── yara_rules\          drop-in YARA scan rules
├── tools.d\             drop-in tool definitions
├── docs\                documentation
├── tools\               make_test_samples.py (benign test samples)
├── config.example.yaml  every configuration key with its default
└── reports\             created on first run (default output folder)
```

Both executables share `_internal`. Bundled resources are located through
`paths.resource()`, which resolves to `sys._MEIPASS\adapt\resources` when
frozen and to `adapt\resources` when running from source.

The disposable VM runs the same build. `VMRunner` copies `adapt-cli.exe` and
the drop-in folders into the exchange folder and maps `_internal` read-only
into the sandbox, so nothing has to be installed in the VM.
`runner.find_adapt_build()` looks for the build in `vm.adapt_dir`, next to the
running executable, and in `dist\ADAPT`. A packaged ADAPT therefore works as
is. A source checkout must run `build.ps1` once before it can use the VM.
