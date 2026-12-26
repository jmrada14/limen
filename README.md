# Limen

A fast, Apple Silicon-optimized **defensive system & network security suite**, **Wireshark-class packet analyzer**, and **active containment toolkit** for **macOS** (native SwiftUI desktop app + menu bar companion + CLI) and **Linux** (native CLI), powered by a shared `LimenCore` engine.

Built for both humans and AI agents: every capability is accessible through the minimalist macOS desktop app (`⌘1`–`⌘0`), interactive terminal TUIs, deterministic compact `--json` CLI commands, and a ready-to-use Agent Skill (`.agents/skills/limen/`).

![Limen Overview Dashboard](docs/screenshots/overview.png)

---

## Feature Tour & Screenshots

### Native Apple Container Agent Sandboxes & Per-Sandbox PF Firewall (`⌘0`)
Manage isolated Linux microVMs (`apple/container`) with security presets, `limen-sandbox.json` specs, `--ttl` auto-expiring leases, per-sandbox kernel PF allowlists & dynamic CDN PF tables, Glass-Box live packet capture, and a 50 GB/s ARM64 NEON stage-out malware gate.

![Limen Agent Sandboxes Workbench](docs/screenshots/agent-sandboxes.png)

### Wireshark-Class 3-Pane Packet Analyzer + Docked Packet AI Copilot (`⌘6`)
Apple Silicon P-core parallel L2–L7 dissection (DNS, TLS SNI + JA3, HTTP, QUIC, SSH, WebSocket, ARP), compiled `-Y` display filters, per-packet process attribution, stream reassembly, synchronized `ByteSpan` hex/ASCII inspection, and an embedded **On-Device Packet AI Copilot** (`Ask AI`, `Explain #N`, `Explain Stream #S`) with 6 Wireshark-native tools and 1-click filter/frame/stream/PF containment chips.

![Limen Packet Analyzer](docs/screenshots/packet-analyzer.png)

### Active Defense Center & PF Anchor Containment (`⌘9`)
Enforce isolated kernel firewall rules inside `com.apple/limen.defense` (`/etc/pf.conf` untouched), toggle Emergency Host Lockdown, freeze suspicious processes in memory with `SIGSTOP`, and correlate NIDS, offline Threat Intel IOCs, `kqueue` FIM, and Hardware Privacy alerts.

![Limen Active Defense Center](docs/screenshots/active-defense.png)

### On-Device Apple Foundation Models Security Assistant (`⌘7`)
100% local on-device inference with **9 live read-only diagnostic tools** and human-confirmed host & sandbox containment playbooks — zero telemetry ever leaves your Mac.

![Limen On-Device AI Assistant](docs/screenshots/ai-assistant.png)

### Attack Surface (`⌘4`), Live Network Sockets (`⌘3`) & Host Persistence + Docked Host AI (`⌘8`)

| Ports & Process Ancestry (`⌘4`) | Live Connections & Beaconing (`⌘3`) |
| :---: | :---: |
| ![Ports and Processes](docs/screenshots/ports-and-processes.png) | ![Live Network Security](docs/screenshots/network-security.png) |

![macOS Host Hardening, Persistence Auditor, and Docked Host AI Copilot](docs/screenshots/host-security.png)

### macOS Menu Bar Security & Sandbox Command HUD
Instant access to your defensive posture score, `CAM` / `MIC` / `VPN` privacy indicators, live RX/TX throughput, 1-click PF Emergency Lockdown (with inline `sudo` authentication), and running Agent Sandbox Quarantine / Start / Stop controls.

<p align="center">
  <img src="docs/screenshots/menubar-hud.png" alt="Limen Menu Bar Security & Sandbox Command HUD" width="364" />
</p>

---

## Architecture Overview

```mermaid
flowchart TD
    Core["LimenCore (macOS + Linux Swift library)<br/>libproc • NEON SIMD • Accelerate/vDSP • libpcap • SecCode • PF • kqueue"]
    Core --> App["Limen Desktop (macOS SwiftUI + Menu Bar HUD)<br/>10 Security Tabs • Live Capture • Agent Sandboxes • 9-Tool Apple FM Assistant"]
    Core --> CLI["limen CLI v1.5.0 (macOS + Linux)<br/>TUIs • JSON / Compact Mode • Exit Codes"]
    CLI --> Skill[".agents/skills/limen<br/>Agent Skill & Reference Playbooks"]
```

---

## Key Capabilities

### 1. Native macOS Desktop Workbench (`⌘1`–`⌘0`) & Menu Bar Command HUD
A responsive SwiftUI desktop app paired with a live menu bar security & sandbox HUD (defensive score, Mic/Camera/VPN privacy badges, RX/TX rates, 1-click PF Emergency Lockdown / Port Shield / IP Block with inline sudo auth, and running Agent Sandbox Start/Stop/Quarantine/TTL controls):

| Shortcut | Section | Purpose |
| :---: | :--- | :--- |
| `⌘1` | **Overview** | Defensive posture score, live throughput sparkline, active alerts, and quick surface audit. |
| `⌘2` | **Anomalies** | Deduplicated real-time & historical anomalies (`×N` occurrences), inspector, deep links, and persistent **Mute Rule** controls. |
| `⌘3` | **Network** | Live TCP/UDP connections with concurrent reverse DNS, interface counters/rates, `INTEL HIT`/`BEACONING` pills, **`Block Remote IP (PF)`**, Network Doctor, and ICMP/TCP latency prober. |
| `⌘4` | **Ports & Processes** | Attack surface table (`LAN` vs `LOCAL`), clickable **Process Ancestry** lineage, `SecCode` trust, Mach-O entitlements, SHA-256 hash, **`Shield on LAN (PF)`**, **`Suspend (SIGSTOP)` / `Resume`**, and inline **NEON IOC Scan**. |
| `⌘5` | **Wi-Fi Security** | Non-blocking CoreWLAN link telemetry (RSSI, noise, SNR, MCS, channel width), nearby AP scan, and RF channel congestion analysis. |
| `⌘6` | **Packet Analyzer** | Wireshark-class 3-pane inspector with synchronized `ByteSpan` hex/ASCII highlighting, docked **On-Device Packet AI Copilot** (`Ask AI`, `Explain #N`, `Explain Stream #S` + 6 packet tools & 1-click filter/frame/stream/PF chips), live `libpcap` or in-app `sudo` capture (10k-packet continuous ring buffer, **Tail** mode, per-packet **Process** column, optional session `/dev/bpf*` direct mode), Expert Info, Stream Reassembly, and `vDSP` statistics. |
| `⌘7` | **AI Assistant** | 100% on-device **Apple Foundation Models** (`FoundationModels`) assistant with **9 live read-only tools**, tool-call pills, and human-confirmed host + sandbox containment playbooks — zero telemetry leaves your Mac. |
| `⌘8` | **Host Security** | Hardening posture (SIP, FileVault, Gatekeeper, Firewall, Stealth Mode, SSH, VNC, XProtect), extended persistence auditor (LaunchAgents/Daemons, shell profiles, SSH keys, `/etc/hosts`, cron, sudoers), docked **On-Device Host AI Copilot** (`Ask AI`, `Explain Entry`, `Explain Drift` + 6 persistence/NEON/hardening/runtime-correlation tools), and Known-Good Baseline drift detection with opt-in macOS notifications. |
| `⌘9` | **Active Defense** | PF anchor containment (`com.apple/limen.defense`), **Emergency Lockdown**, suspended PIDs, live NIDS & offline Threat Intel hits, custom IOC manager, ARM64 NEON binary scanner, real-time `kqueue` FIM, Mic/Camera privacy cards, correlated incident timeline, Unified Log viewer, and **Forensic Bundle** JSON export. |
| `⌘0` | **Agent Sandboxes** | Native **Apple Container** (`apple/container`) VM workbench with security presets, **Saved Profiles & `limen-sandbox.json` Project Specs**, **`--ttl` Auto-Expiring Leases**, multi-port/socket publishing, `vmnet` & **OCI Image Manager**, **Glass-Box Live Traffic Capture & 1-Click Rule Learning**, **Zero-Mount Task Runner & NEON-Gated `cp` Staging**, **Container Diff & Live Tailing Logs**, and per-sandbox **PF Firewall Rules**. |

### 2. Active Network & Process Containment
- **Isolated PF Anchor (`com.apple/limen.defense`):** Enforces kernel firewall rules via `/sbin/pfctl -E` without ever modifying `/etc/pf.conf` or Apple's system anchors.
- **Time-Boxed Rules & Lockdown:** *Block IP/CIDR* (strictly rejects loopback, wildcard, and malformed/injected input), *Shield Port on LAN* (allows `lo0`, drops `! lo0`), in-app auto-expiring durations (`15m`, `1h`, `Until Reboot`; CLI rules persist until `limen defense flush-pf` or reboot), and **Emergency Host Lockdown** (drops all non-loopback traffic except DHCP).
- **Process Freeze (`SIGSTOP` / `SIGCONT`):** Suspend suspicious non-critical processes in memory for forensic inspection before deciding to resume or terminate.
- **TOCTOU-Protected Process Termination:** Validates `(pid, startTime)` before signaling, deduplicates port closes by PID, verifies exit, and supports automatic `SIGTERM → SIGKILL` escalation (`-e` / `--escalate`).

### 3. Zeek-Class Passive NIDS & Wireshark-Class Packet Engine
- **Dissectors (L2–L7):** Ethernet, VLAN, Loopback, SLL/SLL2, RAW, macOS `DLT_PKTAP` (native XNU PID metadata), ARP, IPv4, IPv6, TCP (+options), UDP, ICMP/ICMPv6, DNS/mDNS, TLS ClientHello/ServerHello (SNI, ALPN, version, cipher, **JA3 fingerprint** with GREASE stripping), HTTP/1.x, QUIC (v1/v2/draft), DHCP, NTP, SSH, and WebSocket (RFC 6455).
- **Passive Threat Detection (`NetworkThreatAnalyzer`):**
  - Shannon entropy **DNS DGA** and **DNS Tunneling** detection (including `TXT`/`NULL` heuristics).
  - `Accelerate`/`vDSP`-accelerated **C2 Beaconing** detection (low-jitter callback intervals, `CV < 0.12`).
  - **Inbound TCP SYN Port-Scan** sweeps, **ARP Spoofing** MAC conflicts, **Cleartext HTTP Authorization**, and **Wi-Fi Evil-Twin / Security Downgrade** pinning.
- **Analysis Tools:** Wireshark-style display filter DSL (`-Y`), repeatable `tshark`-style field extraction (`-e`, `--header`, `--separator`), stateful TCP/UDP/HTTP stream reassembly with automatic secret header redaction (`follow`), Expert Info (`expert`), and Protocol Hierarchy / Conversations / Endpoints / I/O Graphs (`stats`).

### 4. Host Hardening, Persistence, Threat Intel, `kqueue` FIM & Privacy Guard
- **Host Hardening:** Evaluates SIP, FileVault, Gatekeeper, Application Firewall, Stealth Mode, Remote Login (SSH), Screen Sharing (VNC), and XProtect on macOS (plus `ptrace_scope`, `kptr_restrict`, SSH, and VNC on Linux).
- **Extended Persistence Auditor:** Scans `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`, shell startup profiles (`~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.bashrc`, `~/.bash_profile`, `/etc/zshrc`, `/etc/zprofile`), `~/.ssh/authorized_keys`, `/etc/hosts`, `/etc/crontab`, and `/etc/sudoers.d`.
- **Code Signature & Mach-O Entitlements:** Cached `SecCode` / `SecStaticCode` inspection (by PID or on-disk path) flagging unsigned/invalid/ad-hoc binaries and risky entitlements (`disable-library-validation`, `allow-dyld-environment-variables`, `allow-unsigned-executable-memory`, `get-task-allow`, `no-sandbox`).
- **Offline Threat Intel & NEON Binary Scanner:** Zero-cloud matcher for exact IP, IPv4 CIDR, domain suffixes, SHA-256 hashes (including EICAR), and heuristic JA3 signatures, persisted at `~/Library/Application Support/Limen/custom-iocs.json`. Combines SHA-256 hashing (`CryptoKit` + pure-Swift FIPS 180-4 fallback for Linux) with 50 GB/s ARM64 NEON byte-pattern scanning.
- **Real-Time `kqueue` FIM:** Watches persistence directories, `~/.ssh`, shell profiles, `/etc/hosts`, and `/etc/sudoers.d` via `DispatchSource.makeFileSystemObjectSource` with 250 ms coalesced SHA-256 diffing (`Created` / `Modified` / `Deleted`) and atomic-rename re-arming.
- **Hardware Privacy & Unified Log Security:** Native `CoreAudio` microphone, `CoreMediaIO` camera, and external NIC / `utun*` VPN adapter transition alerts; non-blocking `/usr/bin/log show --style ndjson` triage for `sudo`, `sshd`, `authorizationhost`, `amfid`, `syspolicyd`, and `XProtectService` with automatic **Brute Force** burst aggregation (`≥ 3` auth failures).

### 5. On-Device Apple Foundation Models Assistant (`⌘7`)
Powered locally by Apple's `FoundationModels` framework (`@Generable` `Tool` calling — zero cloud traffic):
- **`inspect_process`** — PID/name lookup returning ancestry, `SecCode` trust, SHA-256, ports, and external sockets.
- **`inspect_port`** — Port bindings, `LAN` vs `LOCAL` scope, safety tier, and owning binary trust.
- **`query_connections`** — Active sockets filtered by process, IP, hostname, or port.
- **`query_packets`** — Runs live Wireshark `-Y` display filters or Expert Info summaries on the loaded PCAP.
- **`inspect_host_security`** — Hardening checks, flagged persistence items, and baseline drift.
- **`inspect_active_defense`** — PF rules, lockdown status, NIDS findings, IOC hits, FIM mutations, mic/camera state, and Unified Log alerts.
- **`scan_process_iocs`** — Runs the ARM64 NEON IOC scanner and risky-entitlement check on demand.
- **`inspect_sandboxes`** — Reports Apple Container runtime status, active agent sandboxes, TTL leases, per-sandbox PF policies, kernel PF verification state, NEON stage-out gate status, and recent trace events.
- **`inspect_sandbox_traffic`** — Analyzes Glass-Box captured packets for running sandbox VMs (DNS, TLS SNI, JA3, HTTP hosts, NIDS/IOC threat triggers) and proposes PF allow/block rules.
- Surfaces human-confirmed **Recommended Actions** (`Block IP`, `Shield Port`, `Suspend`, `Scan IOCs`, `Quarantine Sandbox`, `Stop Sandbox`, `Allow/Block VM Endpoint`) right below the reply.

### 6. Native Apple Container Agent Sandboxes (`⌘0` & `limen sandbox`)
Built on Apple's open-source [`apple/container`](https://github.com/apple/container) lightweight Linux VM runtime for Apple Silicon, with strict policy guardrails and end-to-end traceability:
- **Controllable Presets:** `airgapped` (internal `vmnet` `limen-internal` + `--no-dns` + read-only rootfs + `--cap-drop ALL` + no mounts), `workspace-ro` (read-only `/workspace` bind + internal `vmnet`), `workspace-rw` (writable scoped `/workspace` + default `vmnet` + risky caps dropped), and `custom`.
- **Hard-Blocked Sensitive Host Mounts:** Resolves symlinks and blocks mounting `/`, `/etc`, `~`, `~/.ssh`, `~/Library/Keychains`, `~/.aws`, `~/.gnupg`, `~/.config/gcloud`, `~/.kube`, and Limen app data; rejects commas in bind paths and redacts sensitive `-e KEY=...` values in previews and trace logs.
- **Provenance & Trace Ledger:** Stamps every VM with OCI labels (`com.limen.managed`, `com.limen.preset`, `com.limen.agent`, `com.limen.session`, `com.limen.config_sha256`) and logs all lifecycle actions, `exec` commands (exit code, duration, output preview), and PF quarantines to `~/Library/Application Support/Limen/sandbox-traces.jsonl`.
- **Per-Sandbox PF Firewall Rules, Dynamic PF Tables & Kernel Verification:** Enforce fine-grained kernel rules per VM IP inside `com.apple/limen.defense` — switch between `unrestricted`, `https-only`, `allowlist`, and `quarantined`, toggle **Block Private LAN** (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`), compile hostname rules into hot-reloadable **PF tables (`<limen_r_...>`)** for rotating CDN IPs (`refresh-dns`), verify live loaded kernel rules (`pfctl -sr`), and enable **Auto-Quarantine on NIDS / IOC Hit**.
- **Glass-Box Live Traffic Capture & 1-Click Rule Learning:** Auto-detects the `bridge*`/`vmenet*` interface for any running sandbox, captures `host <vmIP>` traffic live, extracts DNS, TLS SNI + JA3, and HTTP destinations, and lets you click **`+ Allow` / `+ Block`** straight from observed traffic.
- **Zero-Mount Ephemeral Task Runner, NEON-Gated `cp` Staging, Directory Diff, Live Logs & Snapshots:** Run untrusted jobs with zero host bind mounts (`limen sandbox task`) using guarded `container copy` stage-in/out; every stage-out first extracts into a quarantine staging directory and runs Limen's **50 GB/s ARM64 NEON IOC & symlink gate** (with optional `--block-executables`) before touching the host filesystem, emitting a tamper-evident `receiptSHA256`. Inspect container files/hashes or diff against a host baseline (`limen sandbox diff`), stream live tailing stdio/VM boot logs (`limen sandbox logs`), commit/export snapshots, manage local OCI images (`container image`), and save reusable profiles (`sandbox-profiles.json`).
- **Declarative Project Specs (`limen-sandbox.json`) & Auto-TTL Lease Reaper:** Version-control reproducible project sandboxes (`limen sandbox init`, `validate`, `up`, `down`, plus UI Import/Export/Launch Spec) with relative mount path resolution validated against Limen's mount guardrails, and attach `--ttl <duration>` leases (`limen sandbox reap` + automatic background desktop reaper) so forgotten agent VMs auto-expire and release their PF rules.
- **Virtual Networks (`vmnet`) & Multi-Port Controls:** List, create (`--internal`, custom `--subnet`), and delete Apple `vmnet` networks; publish multiple `127.0.0.1` or LAN ports with quick dev presets (`8080→80`, `3000→3000`, `8000→8000`, `5173→5173`), Unix sockets (`--publish-socket`), and multi-DNS / search-domain controls.

---

## Apple Silicon Performance (M3 Pro Benchmarks)

Measured locally in Release mode (`-O`) on an **Apple M3 Pro** (`arm64`, 6P+6E cores, 128B cache line) via `LIMEN_BENCH=1 swift test -c release --filter AppleSiliconBenchmarkTests`:

| Operation | Latency / Throughput | Key Optimization |
| :--- | :---: | :--- |
| Exact byte search (16 MiB) | **0.28–0.32 ms (50–57 GB/s)** | 4× unrolled `SIMD16<UInt8>` unaligned ARM64 NEON loop |
| Parallel L2–L7 dissection (20k pkts) | **37–43 ms (~460k–537k pkt/s)** | Zero-copy `PacketBytes`, LUT formatters, P-core coarse `concurrentPerform` |
| Compiled display filter `-Y` (20k pkts) | **17.6 ms (~1.14M pkt/s)** | Pre-compiled AST + pre-lowercased field extraction |
| Classic PCAP read (20k pkts) | **1.76–2.07 ms (~9.6M–11.4M pkt/s)** | `.alwaysMapped` + `POSIX_MADV_SEQUENTIAL` + unaligned header loads |
| Buffered PCAP write (20k pkts) | **3.37–3.40 ms** | 64 KiB write buffering |
| Hex/ASCII dump (64 KiB) | **0.57–0.60 ms** | Single-buffer LUT formatter |
| Process snapshot (~630 procs, warm) | **~1.06 ms** | Combined `PROC_PIDTASKALLINFO` syscall + static metadata cache |
| Socket snapshot (Darwin `libproc`) | **~0.97–1.26 ms** | Single-flight `SocketSnapshotService` with TTL coalescing |
| Interface counters (26 ifaces) | **~0.56 ms** (zero subprocesses) | Direct `getifaddrs` `if_data` (macOS) / `/proc/net/dev` (Linux) |

---

## Building and Installing

### Requirements
- **CLI & `LimenCore`:** Swift 5.10+ on macOS 13+ or Linux (Ubuntu 24.04+).
- **macOS Desktop App:** Xcode 26+ on macOS 26.2+ (required for `FoundationModels`).

### Build & Install the CLI
```bash
git clone https://github.com/jmrada14/limen.git
cd limen

# Build release binary
swift build -c release

# Symlink onto PATH (recommended)
mkdir -p ~/.local/bin
ln -sf "$(pwd)/.build/release/limen" ~/.local/bin/limen

# Verify
limen --version   # 1.5.0
```

### Build the macOS Desktop App
Open `limen.xcodeproj` in Xcode and run the `limen` scheme, or build in Release from the terminal:

```bash
xcodebuild -project limen.xcodeproj -scheme limen -configuration Release -destination 'platform=macOS' build
```

### Tests & Benchmarks
```bash
# Run full suite (85 unit & integration tests)
swift test

# Run Apple Silicon benchmarks (must run in Release mode)
LIMEN_BENCH=1 swift test -c release --filter AppleSiliconBenchmarkTests
```

### Shell Completions
```bash
# zsh
limen completions zsh > ~/.zsh/completions/_limen

# bash
limen completions bash | sudo tee /etc/bash_completion.d/limen > /dev/null

# fish
limen completions fish > ~/.config/fish/completions/limen.fish
```

---

## CLI Command Reference

`limen --help` organizes commands into 6 groups:

| Group | Commands |
| :--- | :--- |
| **Overview & Agent Discovery** | `status` *(default)*, `anomalies`, `capabilities` *(aliases: `agent-guide`, `schema`)* |
| **Host & Active Defense** | `security` *(aliases: `sec`, `host`)*, `defense` *(aliases: `def`, `shield`)* |
| **Agent Sandboxes (Apple Container)** | `sandbox` *(aliases: `sbx`, `container`)* |
| **Network, Wi-Fi & Packet Analysis** | `net`, `wifi`, `pkt` *(aliases: `shark`, `packet`)*, `nm` *(alias: `netmon`)* |
| **Ports & Process Control** | `ports`, `ps`, `kp` *(alias: `kill-port`)*, `pk` *(alias: `kill-process`)* |
| **Shell Integration** | `completions <zsh\|bash\|fish>` |

### Common Examples
```bash
# Compact posture snapshot (token-efficient JSON)
LIMEN_JSON_COMPACT=1 limen status --json --top 10

# Self-describing capability manifest for AI agents
limen capabilities --json --compact

# Find LAN-exposed listening ports & inspect binary trust
limen ports list --lan-only --json
limen ports info 5000 --json

# Inspect a process (ancestry, SecCode trust, risky entitlements, SHA-256)
limen ps info <pid> --json

# Consolidated host security audit (hardening, persistence, privacy, drift, logs)
limen security audit --json
limen security hardening --json
limen security persistence --flagged-only --json
limen security scan --pid <pid> --json
limen security privacy --json
limen security fim --duration 10 --json
limen security logs --last-minutes 15 --json

# Baseline save & CI/scheduled drift check (exits 2 on drift)
limen security baseline save
limen security baseline check --fail-on-drift --json

# NIDS threat hunting, offline IOCs & safe PF dry-runs
limen defense nids --json
limen defense nids --pcap capture.pcap --json
limen defense block-ip 198.51.100.42 --dry-run
limen defense shield-port 8080 --proto tcp --dry-run
limen defense lockdown dry-run
limen defense ioc add --type ip --value 198.51.100.9 --label "C2" --severity critical
limen defense ioc match 198.51.100.9 --json
limen defense freeze <pid> -y --json && limen defense resume <pid> --json

# Native Apple Container agent sandboxes (controllable presets, traced exec & PF quarantine)
limen sandbox system status --json
limen sandbox presets --json
limen sandbox init --preset workspace-ro --image python:3.12-slim --ttl 30m --egress allowlist --block-lan --allow pypi.org:443 --json
limen sandbox validate --json
limen sandbox up --dry-run --json
limen sandbox reap --dry-run --json
limen sandbox run --preset airgapped --ttl 30m --name agent-sbx-demo --dry-run --json
limen sandbox run --preset workspace-ro --workspace . --block-lan --egress https-only --agent coder --session s1
limen sandbox network list --json
limen sandbox network create agent-isolated --internal --subnet 10.88.0.0/24 --json
limen sandbox net-policy set agent-sbx-demo --mode allowlist --block-lan --auto-quarantine --allow api.github.com:443 --dry-run --json
limen sandbox net-policy verify --json
limen sandbox task --preset airgapped --stage-in ./job.py:/tmp/work/job.py --dry-run --json -- python3 /tmp/work/job.py
limen sandbox profile save python-reviewer --image python:3.12-slim --preset workspace-ro --egress allowlist --block-lan --allow pypi.org:443 --json
limen sandbox run --profile python-reviewer --workspace . --dry-run --json
limen sandbox image list --json
limen sandbox exec agent-sbx-demo --agent coder -- uname -a
limen sandbox quarantine agent-sbx-demo --dry-run --json
limen sandbox trace --limit 20 --json

# Wireshark-class packet capture, JA3 extraction, expert info & stream reassembly
limen pkt interfaces --json
sudo limen pkt capture -i en0 -c 200 -f "tcp port 443" -w out.pcap
limen pkt read out.pcap -Y "tls.handshake.ja3" -e ip.dst -e tls.handshake.extensions_server_name -e tls.handshake.ja3 --header
limen pkt expert out.pcap --json
limen pkt follow out.pcap --stream 0 --format ascii

# Network, Wi-Fi & interactive TUIs (non-TTY alternatives included)
limen net analyze --json
limen net connections --state ESTABLISHED --resolve --json
limen net interfaces --up-only --rates --json
limen net ping 1.1.1.1 --port 443 --count 5 --json
limen wifi scan --band 5 --json
limen wifi analyze --json
limen nm --once --json
limen kp 3000 8080 -e -y --json
limen pk <pid> -e -y --json
```

---

## AI Agent Skill & Automation Ergonomics

Limen ships with a harness-agnostic **Agent Skill** at [`.agents/skills/limen/SKILL.md`](.agents/skills/limen/SKILL.md) plus progressive-disclosure reference guides (`commands-and-json.md`, `packets-and-filters.md`, and `defensive-playbooks.md`), compatible with any agent harness that discovers `.agents/skills/` or `SKILL.md` packages.

- **Workspace discovery:** Automatically loaded when working inside this repository.
- **Global install across all projects:**
  ```bash
  ln -sfn "$(pwd)/.agents/skills/limen" ~/.agents/skills/limen
  ```

### Agent-Friendly CLI Contract
- **Deterministic JSON:** `--json` emits sorted-key ISO-8601 JSON on every subcommand; set `LIMEN_JSON_COMPACT=1` (or `--compact` where supported) for single-line output.
- **Non-TTY Safety:** Mutating commands fail fast with exit code `1` instead of hanging on stdin when `-y` / `--yes` is omitted in non-interactive sessions.
- **Bounded Streaming:** Always pass `-c <N>` or `--duration <sec>` to `pkt capture`, `--duration <sec>` to `security fim`, and `--once` to `nm`.
- **Exit Codes:** `0` success • `1` runtime error / missing target / `sudo` required / safety-blocked • `2` baseline drift (`--fail-on-drift`) or validation error • `64` CLI usage error.

### Privileges
- **Unprivileged:** `status`, `anomalies`, `capabilities`, `security` (all subcommands), `defense nids`/`ioc`/`--dry-run`, `sandbox` (all subcommands except live PF `quarantine` apply), `net`, `wifi`, `ports`/`ps` inspection, and offline `pkt read`/`expert`/`stats`/`follow`.
- **Requires `sudo` (or direct `/dev/bpf*` read):** Live `pkt capture` (in-app desktop prompt includes optional session `admin`-group `/dev/bpf*` read access until reboot), applying live PF rules, and terminating/freezing foreign-owned PIDs.

---

## Project Structure

```text
limen/
├── .agents/skills/limen/          # Harness-agnostic Agent Skill & progressive-disclosure docs
│   ├── SKILL.md
│   └── references/
│       ├── commands-and-json.md
│       ├── defensive-playbooks.md
│       └── packets-and-filters.md
├── docs/screenshots/              # Retina (@2x) macOS desktop & Menu Bar HUD feature screenshots
├── Package.swift                  # Shared SwiftPM manifest (LimenCore + limen CLI + tests)
├── limen.xcodeproj                # Native macOS desktop & menu bar app (Xcode folder sync)
├── limen/
│   ├── Core/                      # Cross-platform monitoring & defense library (LimenCore)
│   │   ├── LimenCore.swift
│   │   ├── ProcessSafety.swift
│   │   ├── PortSafety.swift
│   │   ├── Models/                # Anomaly, DetailedPort, NetworkAnalysis, Packet, WiFi
│   │   ├── Protocols/             # Provider abstractions
│   │   ├── Providers/             # libproc (macOS) / /proc (Linux), CoreWLAN, getifaddrs
│   │   └── Services/
│   │       ├── AnomalyDetectionService.swift
│   │       ├── AppleContainerService.swift     # Native Apple Container VM sandboxes & trace ledger
│   │       ├── SandboxNetworkPolicyService.swift # Per-sandbox PF tables, rules & vmnet models
│   │       ├── SandboxProfileStore.swift       # Saved reusable custom sandbox + PF profiles
│   │       ├── SandboxProjectSpecService.swift # Declarative limen-sandbox.json specs & TTL reaper
│   │       ├── SandboxStageAuditService.swift  # NEON stage-out malware/symlink gate & directory diff
│   │       ├── SandboxTaskAndImageService.swift # Zero-mount ephemeral tasks, cp, commit & OCI images
│   │       ├── SandboxTrafficInspector.swift   # Glass-Box traffic attribution, rule learner & auto-quarantine
│   │       ├── CodeSignatureInspector.swift    # SecCode trust, path check, Mach-O entitlements
│   │       ├── DisplayFilterEngine.swift       # Compiled Wireshark-style -Y engine
│   │       ├── ExtendedProtocolDissectors.swift # QUIC, DHCP, NTP, SSH, WebSocket
│   │       ├── FileIntegrityMonitor.swift      # Real-time kqueue FIM + SHA-256 diffing
│   │       ├── FirewallContainmentService.swift # PF anchor com.apple/limen.defense + SIGSTOP
│   │       ├── HardwarePrivacyGuard.swift      # CoreAudio mic + CoreMediaIO camera + NICs
│   │       ├── HostSecurityAuditor.swift       # Hardening, persistence, ancestry, baseline
│   │       ├── LatencyProber.swift
│   │       ├── LibpcapBridge.swift
│   │       ├── NetworkAnalyzer.swift
│   │       ├── NetworkThreatAnalyzer.swift     # DGA/tunneling, vDSP beaconing, SYN scan, ARP
│   │       ├── PCAPFileIO.swift                # mmap reader + buffered 64 KiB writer
│   │       ├── PacketCaptureService.swift
│   │       ├── PacketDissector.swift           # L2–L7 + JA3 ClientHello fingerprinting
│   │       ├── PacketExpertAnalyzer.swift
│   │       ├── PacketParallelEngine.swift      # 4x unrolled NEON SIMD + P-core batching
│   │       ├── PacketStatisticsEngine.swift    # Accelerate/vDSP I/O graphs & stats
│   │       ├── SocketSnapshotService.swift     # Single-flight libproc / /proc/net scanner
│   │       ├── StreamReassembler.swift
│   │       ├── SubprocessRunner.swift
│   │       ├── ThreatIntelService.swift        # Offline IOCs + NEON binary scanner
│   │       ├── UnifiedLogSecurityMonitor.swift # macOS Unified Log NDJSON + brute-force
│   │       └── WiFiAnalyzer.swift
│   ├── App/
│   │   ├── LimenDesktopStore.swift             # LimenDesktopStore + isolated PacketAnalyzerStore
│   │   ├── PacketAnalyzerStore+Capture.swift   # Live capture, /dev/bpf* session helper & 10k ring buffer
│   │   ├── LimenAIAssistant.swift              # Apple FM session + 9 live tools + host/sandbox playbooks
│   │   ├── HostSecurityAIAssistant.swift       # Docked Host Security AI Copilot + 6 persistence/NEON tools
│   │   ├── PacketAIAssistant.swift             # Docked Packet Analyzer AI Copilot + 6 Wireshark tools
│   │   └── ScreenshotShowcaseExporter.swift    # Automated Retina (@2x) documentation screenshot exporter
│   ├── Views/
│   │   ├── Desktop/                            # Overview, Anomalies, Network, Surface, Wi-Fi,
│   │   │                                       # Packet Analyzer, AI Assistant, Host Security,
│   │   │                                       # Active Defense, Agent Sandboxes (⌘1–⌘0)
│   │   ├── MenuBarHUDView.swift                # Menu bar security & sandbox command HUD
│   │   └── *.swift                             # Confirmation sheets
│   └── limenApp.swift
├── Sources/
│   ├── LimenCLICore/
│   │   ├── Commands/                           # status, anomalies, capabilities, security, defense,
│   │   │                                       # sandbox, net, wifi, pkt, nm, ports, ps, kp, pk, completions
│   │   ├── Formatting/                         # ANSI, compact/pretty JSON, sparklines, tables
│   │   └── TUI/                                # Interactive kp, pk, nm & 3-pane pkt inspector
│   └── LimenCLI/Main.swift
└── Tests/LimenTests/                           # 85 tests (Agent Sandboxes, Active Defense, CLI,
                                                # Wireshark, Security, Concurrency, Wi-Fi, Benchmarks)
```

---

## Safety Guarantees

- **Critical Process & Port Protection:** Hard-blocks terminating PID 0/1 and critical OS daemons (`kernel_task`, `launchd`, `systemd`, `WindowServer`, `loginwindow`, `securityd`, `syspolicyd`, etc.); hard-blocks closing critical ports (`:22` SSH, `:53` DNS, `:88` Kerberos, `:123` NTP, `:631` CUPS); confirmation-gates system processes (`Finder`, `Dock`) on kill while hard-blocking `SIGSTOP` freeze on itself (`getpid()`), `Finder`, `Dock`, and all critical/system processes so the desktop cannot deadlock.
- **PF Ruleset Isolation & Input Validation:** All containment rules live inside `com.apple/limen.defense`; loopback and wildcard IP targets are rejected, and non-IP/metacharacter input cannot reach `pfctl`.
- **TOCTOU PID-Reuse Guard & Verified Exit:** Confirms `(pid, startTime)` before signaling and verifies exit after `SIGTERM` with optional `SIGKILL` escalation.
- **Privacy by Default:** Offline Threat Intel, local `FoundationModels` AI inference, and automatic redaction of sensitive HTTP headers in reassembled streams.

## License

MIT License
