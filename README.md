# ADAPT – Automated Dynamic Analysis & Profiling Toolkit

ADAPT is a Windows desktop application (GUI and command line) for automated
malware analysis. You select one or more files. ADAPT analyses each one
statically (hashes, PE structure, strings, YARA, optionally Ghidra, capa and
FLOSS), runs it under a set of monitors, correlates what happened, and then
**generates detection content automatically: YARA, Sigma and Snort (2.9 and 3)
rules**. Every part of it is a plugin, so new features can be dropped in
without rebuilding the executable.

> [!CAUTION]
> Dynamic analysis **executes the sample**. On a physical computer ADAPT runs
> it in a **disposable Windows Sandbox VM** that is created for the sample and
> thrown away afterwards (see [Disposable VM](#disposable-vm-windows-sandbox)).
> Without Windows Sandbox, analyse real malware only inside your own isolated
> virtual machine (snapshot first, host-only or simulated network). ADAPT never
> executes a sample on a physical computer unless you explicitly confirm.

---

## What ADAPT reports

| Area | Details |
|---|---|
| **Hashes** | MD5, SHA-1, SHA-256, SHA-512, CRC32, ssdeep, imphash; hashes of dropped files and memory dumps |
| **File / PE** | file type and magic, entropy, sections, imports and suspicious API groups, exports, resources, version info, signature, Rich header, TLS callbacks, packer and anomaly hints, overlay |
| **Strings** | ASCII/UTF-16 strings, URLs, IPs, domains, e-mails, registry paths, file paths, commands, base64 blobs, crypto wallets |
| **Scripts / commands** | every process command line in the sample tree, decoded `-EncodedCommand` payloads, PowerShell script blocks (event 4104), WMI and scheduled-task commands, de-obfuscated script layers |
| **Processes** | full process tree with command lines, parents, users, integrity and exit codes; the sample starts suspended inside a job object, so even child processes that live only a few milliseconds (`whoami`, `curl`, ...) are recorded |
| **Registry** | keys and values created, modified or deleted (snapshot diff, plus Sysmon when available), autostart locations highlighted |
| **Files** | files created, modified, deleted or renamed; dropped files preserved and hashed |
| **Network** | DNS, HTTP (method, host, URI, user agent), TLS (SNI, JA3/JA3S), TCP/UDP connections, full PCAP |
| **System state** | new services and drivers, scheduled tasks, WMI subscriptions, startup items, named pipes, users, listening ports, shares, BITS jobs, hosts file, Defender exclusions |
| **Runtime** | mutexes and handles, API calls (Frida), memory regions and strings, screenshots, Windows event logs |
| **Findings** | 90+ behaviour signatures (79 YAML + 12 code-based) mapped to MITRE ATT&CK, a 0–100 score and a verdict |
| **IOCs** | de-duplicated IOC list (CSV, JSON, STIX 2.1) with whitelisting of benign infrastructure |
| **Rules** | YARA (sample strings, verified Ghidra code patterns and imphash; process-memory strings; dropped-file hashes), Sigma (process creation, process hashes, registry, file, DNS, network, PowerShell script blocks, named pipes), Snort 2.9 and Snort 3 (DNS, HTTP host/URI/user agent, TLS SNI, IP, payload content). Every rule is validated before it is written (yara-python, pySigma, Snort syntax check) |

Output for each sample (`reports\<timestamp>_<name>_<sha8>\`):

```
report.html        self-contained interactive report (open in any browser, no external resources)
report.json        complete machine-readable result (rules/reports can be regenerated from it)
summary.json       short summary (verdict, score, findings, IOCs)
iocs.csv           IOC list (spreadsheet-safe)
iocs.stix.json     STIX 2.1 bundle (indicators, malware, relationships)
rules\             <name>.yar, <name>.yml, <name>_snort2.rules, <name>_snort3.rules
artifacts\         network\capture.pcap, dropped\, memory\, screenshots\, ghidra\, strings.txt, logs\adapt.log, ...
```

When you analyse several files at once, ADAPT also writes a batch folder with
`summary.html`, combined IOC files (`iocs.csv`, `iocs.stix.json`) and
combined rule files (`combined.yar`, `combined.yml`, `combined_snort2.rules`,
`combined_snort3.rules`).

---

## Quick start (pre-built executable)

1. Copy the `dist\ADAPT` folder to the analysis computer. On a physical PC,
   turn on Windows Sandbox once (see
   [Disposable VM](#disposable-vm-windows-sandbox)) and every sample runs in a
   fresh, throw-away VM. Otherwise copy the folder into your own analysis VM.
2. Optional tools are picked up automatically when installed (see
   [Optional tools](#optional-tools)).
3. Start **`ADAPT.exe`**. Add files with **Add files…** / **Add folder…** or
   drag & drop, choose the options, and press **Start analysis** (F5).
4. Results open in the built-in report view (tabs: Overview, Findings,
   Processes, Commands, Registry, Files, Network, IOCs, Rules, Static, Dynamic,
   Timeline, Artifacts, Plugins, Errors / Warnings).
   Right-click a queue entry for *Open HTML report* / *Open output folder*.
   *File → Open report.json…* shows an earlier analysis and
   *Tools → Regenerate rules/reports from report.json…* rebuilds its rules.

Command line (`adapt-cli.exe`):

```powershell
adapt-cli.exe analyze C:\samples\evil.exe                 # full static + dynamic analysis
adapt-cli.exe analyze C:\samples\*.exe -t 120 -o D:\out   # several files, 2 minute run each
adapt-cli.exe analyze sample.dll --export DllRegisterServer
adapt-cli.exe analyze doc.ps1 --no-dynamic                # static only (never executes)
adapt-cli.exe analyze sample.exe --vm                     # run it only in a disposable Windows Sandbox
adapt-cli.exe analyze sample.exe --no-vm                  # run it on this machine (your own analysis VM)
adapt-cli.exe analyze sample.exe --rules yara,sigma       # only some rule types
adapt-cli.exe rules  reports\20261207_120000_evil.exe_1a2b3c4d   # regenerate rules
adapt-cli.exe rules  reports\...\report.json --set rules.sigma.level=critical
adapt-cli.exe report reports\...\report.json --signatures       # re-run signatures + reports
adapt-cli.exe plugins                                     # list plugins (and load errors)
adapt-cli.exe tools                                       # detected external tools
adapt-cli.exe env                                         # admin / VM / Sysmon / Windows Sandbox status
adapt-cli.exe config --set dynamic.timeout=90             # change configuration
```

Run `adapt-cli.exe analyze -h` for every option (`--args`, `--method`,
`--baseline`, `--settle`, `--no-kill`, `--enable/--disable/--only`,
`--set KEY=VALUE`, `--json`, `--vm/--no-vm`, `--allow-host`).

### Administrator rights

ADAPT works without elevation. Running it **as administrator** enables:

* the Sysmon and Security event logs (process, registry, file, DNS and
  network events with exact PID attribution),
* `pktmon` capture when Npcap/tshark are not installed,
* *enhanced logging*: temporarily turns on PowerShell script-block/module
  logging and process-creation auditing with command lines, and restores the
  previous settings afterwards,
* memory and handle inspection of elevated or protected sample processes.

Plugins that need elevation show as *unavailable* when ADAPT is not elevated.
The GUI offers *Help → Relaunch as administrator* (UAC prompt).

---

## Disposable VM (Windows Sandbox)

On a physical computer ADAPT does not run samples on your system. It starts a
fresh **Windows Sandbox** VM for every sample, runs the dynamic phase inside
it, imports the results and lets Windows discard the VM. Whatever the sample
changed is gone afterwards, and every sample of a batch starts from a clean
system.

```
host: static analysis ─► Windows Sandbox (new VM for this sample) ─► import ─► correlation, signatures, rules, reports
VM:   adapt-cli guest: optional Sysmon, dynamic monitors, run the sample, write results ─► VM shuts down and is discarded
```

Static analysis, correlation, signatures, rule generation and the reports
still run on the host. Only the dynamic monitors run inside the VM.

### One-time setup

Windows Sandbox is part of Windows 10/11 **Pro, Enterprise and Education**
(x64, hardware virtualization enabled in the firmware). Turn it on **once** in
an elevated PowerShell (*Run as administrator*), then **restart Windows**:

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All
```

ADAPT never enables the feature or elevates itself. `adapt-cli.exe env` and
*Settings → Virtual machine* show whether Windows Sandbox can be used, and why
not. That tab has a *Copy enable command* button for the command above and a
*Check again* button.

### Where samples run

| `vm.mode` (GUI: *Run samples in*) | CLI | Behaviour |
|---|---|---|
| `auto` (default): *Disposable VM when available* | | Physical computer with Windows Sandbox: every sample runs in a new sandbox. ADAPT already inside a VM: samples run directly. No Windows Sandbox: ADAPT asks before anything runs on this computer and tells you why the VM could not be used |
| `always`: *Disposable VM only* | `--vm` | Always use the sandbox. If it cannot be used, the dynamic phase is skipped with an error |
| `never`: *This machine* | `--no-vm` | Run samples directly, only inside your own analysis VM |

A sandbox run that fails (start error, timeout, window closed) **never** falls
back to executing the sample on the host. The report says what happened.

### Network access (off by default)

The sandbox has **no network access** (`vm.networking: false`). Samples
cannot reach the internet or your local network. DNS lookups and connection
attempts that the API tracer sees are still reported, but there is little or
no traffic to capture, so fewer network IOCs and Snort rules are produced. To
let samples go online, turn on *Settings → Virtual machine → Internet access in
the VM* (it asks you to confirm) or run
`adapt-cli.exe config --set vm.networking=true`.

> [!WARNING]
> With networking on, the sample talks to the real internet and can reach
> other devices on your network. Use it only when you need live network
> behaviour, and preferably behind an isolated connection.

### What happens during a run

1. ADAPT creates an exchange folder `%TEMP%\ADAPT_VM\<id>\`. Its `in\` part
   holds the sample, the job description, `adapt-cli.exe` with your drop-in
   folders (`plugins\`, `signatures\`, `yara_rules\`, `tools.d\`) and, when
   Sysmon is installed on this computer, `Sysmon64.exe` with ADAPT's Sysmon
   configuration. Host paths, your user name and host-only settings are not
   passed on: plugin options that point to folders the VM doesn't have fall
   back to their defaults inside the VM.
2. A `.wsb` configuration starts the sandbox. `in\` and ADAPT's `_internal`
   runtime folder are mapped **read-only**, and only `out\` is writable.
   Clipboard, printer, audio, video and GPU sharing are off, and the sandbox
   window runs as a protected client (`vm.protected_client`).
3. After the automatic sign-in, the guest agent installs Sysmon
   (`vm.install_sysmon`), runs the dynamic monitors on the sample and writes
   progress and results to `out\`. The GUI and CLI show its progress.
4. The agent shuts the sandbox down, and Windows discards it. If it does not
   finish in time (`dynamic.timeout` + baseline + settle +
   `vm.extra_seconds`), or the output grows beyond `vm.max_output_mb`, ADAPT
   asks it to stop and closes the sandbox window it opened.
5. ADAPT imports the results. Everything the VM wrote is treated as hostile:
   size limits (`vm.max_import_mb`), only regular files are copied (no links
   or junctions), files of unknown types get `.infected` appended, every
   report field is type-checked and rebuilt, and guest paths are translated.
   Nothing from the VM is executed. Then post-processing, signatures, rules
   and reports run on the host as usual.

The report's *Overview* has a **Disposable VM** section (provider, result,
network access, time in the VM, imported files). `report.json → dynamic.vm`
has the details, `meta.host` describes the sandbox and `meta.analysis_host`
this computer. The agent's logs are kept as
`artifacts\logs\vm_guest_console.log` and `vm_bootstrap.log`.

Microsoft Defender stays on inside the sandbox. If it removes known malware
before it can run, set `vm.disable_guest_defender: true`. This turns off
real-time protection **inside the sandbox only**, never on this computer.

### Settings (`vm:` section, *Settings → Virtual machine*)

| Key | Default | Meaning |
|---|---|---|
| `mode` | `auto` | `auto`, `always` or `never` (see above) |
| `provider` | `windows_sandbox` | VM technology. Plugins can add providers (see [docs/PLUGIN_DEVELOPMENT.md](docs/PLUGIN_DEVELOPMENT.md)) |
| `networking` | `false` | internet access inside the VM |
| `memory_mb` | `4096` | RAM of the VM |
| `boot_timeout` | `240` | seconds to wait for the VM to start and the agent to report |
| `extra_seconds` | `180` | time on top of timeout + baseline + settle before a run is stopped |
| `install_sysmon` | `true` | copy this computer's Sysmon into the VM and install it there |
| `disable_guest_defender` | `false` | turn off Defender real-time protection inside the VM |
| `protected_client` | `true` | run the sandbox window in an AppContainer |
| `max_import_mb` | `1024` | cap for the files copied back from the VM |
| `max_output_mb` | `2048` | stop the run when the VM writes more than this |
| `keep_files` | `false` | keep the exchange folder `%TEMP%\ADAPT_VM\<id>` for troubleshooting |
| `adapt_dir` | `""` | folder with `adapt-cli.exe` + `_internal` for the VM (empty: this installation; from source: `dist\ADAPT`) |

When you run ADAPT from source, the VM still needs the packaged build: run
`build.ps1` once (ADAPT then uses `dist\ADAPT`) or set `vm.adapt_dir`.

### Limitations

* Windows runs only **one sandbox at a time**. Batches run one sample after
  another, each in a new sandbox, and every sample adds the time the sandbox
  needs to start. Close other Windows Sandbox windows before you start.
* The guest agent starts after the sandbox signs in, which needs your
  interactive desktop session. Leave the sandbox window open: ADAPT closes it
  when the run is over. Closing it early ends the run.
* The sandbox is a clean copy of your Windows version without extra software
  (no Office, Java or other runtimes). Samples that need them may not run
  completely.
* Samples can detect Windows Sandbox (Hyper-V, user `WDAGUtilityAccount`) and
  hide their behaviour.

---

## Optional tools

| Tool | Used for | Detection |
|---|---|---|
| [Ghidra](https://ghidra-sre.org/) + JDK (21+ for Ghidra 11.2 and later) | headless disassembly/decompilation: functions, suspicious API cross-references, byte patterns for YARA | `GHIDRA_INSTALL_DIR`, `%LOCALAPPDATA%\Programs\Ghidra*`, `C:\Tools`, or `tools.ghidra`. ADAPT reads the required Java version from the Ghidra install and picks a matching JDK (`JAVA_HOME`, `C:\Program Files\Java`, Adoptium, Microsoft, or `tools.java`) |
| Wireshark (tshark/dumpcap) + Npcap | packet capture (no admin needed with Npcap) | standard install paths, or `tools.tshark`/`tools.dumpcap` |
| Sysmon | high-fidelity process/registry/file/DNS/network events (reading its log needs administrator rights) | running service. ADAPT never installs or reconfigures Sysmon; a starting config (schema 4.90) ships in `_internal\adapt\resources\sysmon\adapt_sysmon_config.xml`. Apply it in the VM from an elevated prompt with `Sysmon64.exe -accepteula -i adapt_sysmon_config.xml` (or `-c` to update an existing install) |
| Frida (bundled) | API tracing of the sample process tree | always available |
| capa, FLOSS | capability detection, obfuscated string recovery | `PATH`, `C:\Tools`, or `tools.capa`/`tools.floss` |
| Snort 2.9 / 3 | optional `snort -T` test of the generated Snort rules (a built-in syntax check always runs) | `PATH`, `C:\Snort\bin`, or `tools.snort`; configuration next to the binary or option `plugins.snort_rules.snort_config` |
| Detect It Easy, others | any CLI tool through a JSON definition in `tools.d\` | `tools.d\*.json` |

`adapt-cli.exe tools` shows what was found.

---

## Extending ADAPT (no rebuild needed)

| Add… | Drop into (next to `ADAPT.exe`) | Docs |
|---|---|---|
| a new analyzer, monitor, signature, rule generator or report format | `plugins\*.py` | [plugins/README.md](plugins/README.md), [docs/PLUGIN_DEVELOPMENT.md](docs/PLUGIN_DEVELOPMENT.md) |
| behaviour signatures | `signatures\*.yaml` | [signatures/README.md](signatures/README.md) |
| YARA rules to scan samples, dropped files and memory | `yara_rules\*.yar` | [yara_rules/README.md](yara_rules/README.md) |
| a wrapper for an external command-line tool | `tools.d\*.json` | [tools.d/README.md](tools.d/README.md) |
| support for another disposable VM (Hyper-V, VirtualBox, ...) | `plugins\*.py` that registers a `VMProvider`, then set `vm.provider` | [docs/PLUGIN_DEVELOPMENT.md](docs/PLUGIN_DEVELOPMENT.md#8-disposable-vm-providers) |
| configuration changes | `config.yaml` (or the Settings dialog) | `config.example.yaml` |

A drop-in plugin with the same `name` as a built-in plugin replaces it. The
architecture is described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Building from source

Requirements: Windows 10/11 x64 and Python 3.11+ (built with 3.13).

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# run from source
.\.venv\Scripts\python.exe -m adapt gui
.\.venv\Scripts\python.exe -m adapt analyze C:\samples\test.exe

# unit tests (each area runs in its own interpreter)
.\.venv\Scripts\python.exe tests\run_all.py

# build dist\ADAPT\ADAPT.exe + adapt-cli.exe
powershell -ExecutionPolicy Bypass -File .\build.ps1          # add -Setup -Test -Zip as needed
```

### macOS and Linux

Static analysis, correlation, behaviour signatures, rule generation
(YARA/Sigma/Snort), reporting and the GUI can also be built and run on macOS
and Linux (Python 3.11–3.13). Windows-only dynamic monitors (Windows Sandbox,
Registry, Sysmon/Event Logs, Job Objects) are automatically skipped.

```bash
python3 build.py --setup --archive
```

This builds `dist/ADAPT-<os>-<arch>/` (`ADAPT` + `adapt-cli`) and a
`.tar.gz` archive. On Linux, `Dockerfile.linux` can also be used to build the
Linux bundle inside Docker.

### Benign test samples

`tests\make_test_samples.py` creates harmless samples that trigger typical
detections: an HKCU Run value pointing to notepad.exe, files in `%TEMP%`, a
mutex, an encoded PowerShell command, `whoami`, DNS/HTTP/HTTPS to example.com.
The samples come as a .NET exe (compiled with the `csc.exe` that ships with
Windows), a .ps1 and a .bat. A cleanup command removes everything they create:

```powershell
.\.venv\Scripts\python.exe tests\make_test_samples.py            # -> %TEMP%\adapt_test_samples
adapt-cli.exe analyze %TEMP%\adapt_test_samples\ADAPTTestSample.exe
.\.venv\Scripts\python.exe tests\make_test_samples.py --cleanup
```

---

## Project layout

```
adapt\core\        engine: pipeline, plugin system, models, executor, process tracker, config
adapt\core\vm\     disposable VM: providers (Windows Sandbox), guest agent, safe result import
adapt\plugins\     built-in plugins (static, dynamic, post, signatures, rules, reports)
adapt\gui\         PySide6 user interface
adapt\resources\   default config, signatures, YARA rules, tool definitions, templates,
                   Ghidra scripts, Frida agent, Sysmon config, icons
plugins\ signatures\ yara_rules\ tools.d\    drop-in extension folders
tests\             unit tests per area + benign sample generator
docs\              plugin development guide, architecture
adapt.spec, build.ps1, requirements.txt
```

## Troubleshooting

* **"Dynamic analysis blocked: physical host"**: turn on Windows Sandbox (see
  [Disposable VM](#disposable-vm-windows-sandbox)), run ADAPT inside a VM, or
  confirm the prompt (CLI: `--allow-host`) if you understand the risk.
* **"Windows Sandbox is not enabled on this computer"** / **"... has not been
  restarted yet"**: run the enable command from
  [One-time setup](#one-time-setup) in an elevated PowerShell and restart
  Windows. *Settings → Virtual machine → Check again* re-checks without
  restarting ADAPT. Windows Home has no Windows Sandbox: use `vm.mode: never`
  inside your own analysis VM.
* **"the guest agent did not start within 240s"**: the sandbox window must
  open and sign in while your desktop session is unlocked. Slow computers may
  need a higher `vm.boot_timeout`. Look at `artifacts\logs\vm_bootstrap.log`
  and `vm_guest_console.log` of the analysis, or set `vm.keep_files: true` to
  keep the whole exchange folder `%TEMP%\ADAPT_VM\<id>\`.
* **The guest agent fails right after the sandbox opens** (`vm_bootstrap.log`
  shows copy errors or the agent exits at once): the sandbox reads ADAPT's
  `_internal` folder straight from the ADAPT folder on this computer. If that
  folder is in OneDrive with online-only files, right-click it → *Always keep
  on this device*, or move ADAPT out of OneDrive (or point `vm.adapt_dir`
  elsewhere). If the sandbox cannot see the mapped folders at all, try
  `vm.protected_client: false`.
* **"Windows Sandbox is already running"**: only one sandbox can run at a
  time. Close the other sandbox window and start again.
* **"the disposable VM needs the packaged ADAPT"**: you run ADAPT from source
  without a build. Run `build.ps1`, or set `vm.adapt_dir` to a folder with
  `adapt-cli.exe` and `_internal`.
* **"could not copy the sample for the VM (blocked by antivirus?)"**: the
  antivirus on this computer removed the sample before it reached the VM.
  Analysing known malware on a host with real-time protection needs an
  exclusion for the sample folder and `%TEMP%\ADAPT_VM`, which is your
  decision to make.
* **The sandbox window stays open after a run**: ADAPT closes only windows it
  opened itself and warns when it could not. Close the window by hand; Windows
  discards the sandbox either way.
* **No network traffic**: install Npcap and Wireshark, or run ADAPT as
  administrator (pktmon). `adapt-cli.exe tools` shows which capture backend
  was found.
* **Ghidra step skipped**: set `tools.ghidra` to the Ghidra folder and make sure
  a JDK supported by your Ghidra version is installed (21+ for Ghidra 11.2 and
  later; `tools.java`). Files larger than `plugins.ghidra.max_file_mb` (25 MB)
  are skipped; large binaries may also need a higher `plugins.ghidra.timeout`.
  The plugin status message in the report says which of these applied.
* **A tool setting is ignored**: `adapt-cli.exe tools` lists `tools.<name>`
  settings that do not point to a valid tool. ADAPT falls back to
  auto-detection for those and records a warning in the report.
* **A plugin is missing or broken**: `adapt-cli.exe plugins` lists load errors.
  Per-sample errors are in `report.json → errors` and in
  `artifacts\logs\adapt.log`.
* **"hung in its exit path ... killed" in the API trace errors**: Frida's agent
  occasionally keeps a traced process from finishing its exit. ADAPT kills
  such a process after `plugins.api_trace.exit_hang_seconds` (3 s). Nothing is
  lost because the agent sends its data when the exit starts.
* **A traced .NET sample runs very slowly**: leave
  `plugins.api_trace.hook_self_vmem` off (the default), or narrow
  `plugins.api_trace.categories`. To run without Frida, use
  `--disable api_trace`.
* **`adapt-cli.exe` returns about 30 s after the analysis finished, or an
  `idund.exe` process stays behind**: Frida starts a helper process
  (`%TEMP%\frida-<version>-<hash>\idund.exe`) that would otherwise linger and
  keep the console's output pipe open. ADAPT shuts Frida down and stops its own
  helper when it exits. Keep `plugins.api_trace.stop_frida_daemon` on (the
  default). The report lists this helper under
  `process_tracker.adapt_helper_processes`, apart from the other processes
  started during the run.
* **IOCs from programs other than the sample**: see the attribution notes under
  [Known limitations](#known-limitations).

## Known limitations

* Dynamic analysis is meant for a disposable VM: Windows Sandbox (started
  automatically, see [Disposable VM](#disposable-vm-windows-sandbox)) or your
  own analysis VM. On a physical host without either it runs only after
  explicit confirmation.
* Without administrator rights, the Sysmon and Security logs, pktmon,
  enhanced logging and memory access to elevated processes are unavailable.
* IOC attribution: events from the sample's process tree (exact PID from
  Frida, Sysmon or the packet capture) are high-confidence IOCs. Processes the
  sample injected code into count as related (medium confidence). Network
  activity of any other process is left out. Events without a PID, such as
  packets that could not be matched to a process, file-system watcher events
  and registry snapshot differences, are kept as unattributed
  medium-confidence IOCs. On a busy physical host these can include background
  activity of other programs, and files written by other programs can show up
  among the dropped files. Setting
  `plugins.ioc_aggregator.include_unattributed_network` to `false` drops the
  network ones. Rule generators prefer attributed data either way. When nothing
  is attributed, they prefer the files, registry values and hosts that the
  sample mentions (in the file itself, its command lines or its strings) or
  that are linked to its own traffic. Hashes of empty files and Frida's own
  temporary files are never reported as IOCs.
* Process tracking: the sample is created suspended and placed in a job object
  before it runs, so every descendant is recorded, however short-lived, with
  its command line. To capture the command lines reliably while other monitors
  are busy, ADAPT gives the job's reader thread priority during the run
  (`dynamic.job_fast_switching`), which uses some extra CPU. A
  sample can detect the job (`IsProcessInJob`). Processes started on its behalf
  through WMI, the task scheduler or services, processes that break away from
  the job (UAC elevation, `CREATE_BREAKAWAY_FROM_JOB`) and processes with a
  spoofed parent are only found by the 100 ms process-list poll, which can miss
  very short-lived ones. Set `dynamic.job_tracking` to `false` to turn the job
  object off.
* Console samples (batch files, scripts, console programs) run in their own
  console window. A script that waits for input (`pause`, `set /p`,
  `Read-Host`) waits until someone answers in that window or the analysis
  timeout ends the run.
* Without the disposable VM, batch analysis runs the samples one after
  another on the same system and does not undo what an earlier sample
  changed. For independent results, revert the VM to a clean snapshot before
  each sample. With Windows Sandbox every sample gets a new VM.
* Registry results are the net change between two snapshots, plus what the
  API tracer and Sysmon saw. Without Sysmon, values that exist only briefly
  can be missed.
* Named pipes and scheduled tasks created on the sample's behalf by other
  processes (for example by services) are not always attributed to it.
* Static analysis does not decode VBE/JSE-encoded scripts and does not verify
  Authenticode signatures. ssdeep is skipped for files over 32 MB. Registry
  paths found as strings in a file are reported as static IOCs and can be
  noisy.
* Memory strings that also occur in the Frida agent are filtered out so that
  ADAPT does not report itself. Identical strings in the sample are dropped
  too.
* The API tracer does not hook process-local `VirtualAlloc` /
  `VirtualProtect` by default (`hook_self_vmem`), and it never hooks
  `NtTerminateProcess`.
* Screenshots need an interactive desktop session.
* Generated rules are starting points. Review and test them before you deploy
  them. `snort -T` validation runs only when Snort is installed.
* Sigma tactic tags follow ATT&CK v19 and later, where Defense Evasion is split
  into `attack.stealth` and `attack.defense-impairment`. Older rule sets and
  tools still use `attack.defense-evasion`.
