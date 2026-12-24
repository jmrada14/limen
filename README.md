# Limen

A fast, lightweight system monitoring suite for macOS (menu bar app + native CLI) and Linux (native CLI). Limen monitors running processes, network connections, interfaces, and open ports with safety-guarded process termination and built-in anomaly detection.

## Features

### Native `limen` CLI & Interactive Pickers (`limen kp`, `limen pk`)
- **`limen kp`** (alias `kill-port`): Interactive full-screen multi-select port killer showing port, protocol, state, address, PID, process name, user, CPU%, memory, active connection count, safety classification, and service name. Includes a live bottom inspector pane displaying full endpoint, PPID, uptime, thread count, executable path/command line, safety details, and sibling ports sharing the same PID.
  - Multi-select ports with `Space` (or `a` for all closable non-system ports), live filter with `/`, toggle `SIGTERM (-15)` / `SIGKILL (-9)` with `f`, toggle auto-escalation (`SIGTERM → SIGKILL`) with `e`, toggle listening/all with `l`, refresh with `r`, and press `Enter` to terminate (deduplicated by PID).
  - Critical system ports are locked and skipped automatically; system ports trigger an inline confirmation warning.
  - Flicker-free cursor-home/line-clear rendering, `SIGWINCH` live resize redraw, and async-signal-safe `SIGTERM`/`SIGHUP`/`SIGQUIT` terminal restoration.
  - Direct non-interactive mode: `limen kp 3000 8080 -y` (or `-e`/`--escalate`).
- **`limen pk`** (alias `kill-process`, also **`limen ps -i`**): Interactive multi-select process killer with live sort cycling (`s`), search filter (`/`), signal/escalation toggles (`f`/`e`), critical process locking, inline confirmation for system/important processes, and bottom process inspector pane. Also accepts direct PID arguments (`limen pk 1234 5678 -y`).
- **`limen ports`**: `list` (default), `info <port>`, `close <ports...>` (including `--all-non-critical` and `--escalate`).
- **`limen ps`**: `list` (default, with `--sample`, `--tree`, `-i`/`--interactive`), `info <pid>`, `kill <pids...>` (with `--escalate`).
- **`limen nm`** (aliases `netmon`, **`limen net monitor`**): Interactive full-screen live network monitor featuring RX/TX throughput sparklines, 4 live tabs (`1 Connections`, `2 Processes`, `3 Interfaces`, `4 Wi-Fi & Health`), live filtering (`/`), sort cycling (`s`), interface scope cycling (`i`), reverse DNS toggle (`d`), pause (`Space`), active diagnostic probing (`p`), and contextual inspector pane. Supports `--once` and `--json`.
- **`limen wifi`** (also **`limen net wifi`**): `status` (default, with `--watch`), `scan` (nearby APs with `--band` and `--sort`), and `analyze` (RF channel overlap/congestion scoring, `1/6/11` and 5/6 GHz recommendations, signal/SNR/security findings, and health score). Uses CoreWLAN + cached `system_profiler SPAirPortDataType` on macOS, and `/sys/class/net` + `/proc/net/wireless` + optional `iw`/`nmcli` on Linux.
- **`limen net`**: `connections` (default, with optional `--resolve`), `interfaces` (with `-r`/`--rates` and error/drop counters), `stats` (with sparklines, socket state counts, top talkers, and `--watch`), `monitor`, `analyze` (aliases `diag`, `doctor`: route/DNS/gateway/WAN latency, jitter, loss, socket health, and Wi-Fi diagnostics), `ping` (alias `probe`: ICMP or non-blocking TCP RTT/p95/jitter/loss), and `wifi`.
- **`limen pkt`** (aliases `shark`, `packet`): Wireshark-class native packet analysis suite:
  - `interfaces` (`devs`): Lists capture-capable interfaces via dynamic zero-header `libpcap` plus the detected hardware acceleration profile (CPU brand, arch, P/E core counts, cache line, ring buffer size).
  - `capture` (`cap`): Live packet capture with BPF filters (`-f`), Wireshark-style display filters (`-Y`), tshark-style field extraction (`-e`, `--separator`, `--header`), PID/process attribution (native `DLT_PKTAP` on macOS + `SocketSnapshotService` fallback), custom kernel ring buffer (`-B`), rotating PCAP ring-buffer export (`--ring-size-mb`, `--ring-files`), `-V`, `-x`, and NDJSON `--json`.
  - `read` (`inspect`): Auto-detecting `.pcap`/`.pcapng` reader (memory-mapped `.alwaysMapped` + `POSIX_MADV_SEQUENTIAL` + parallel P-core batch dissection) with BPF (`-f`), display filters (`-Y`), `--proto`, `-e` field extraction, `-V`, `-x`, `--tui`, filtered PCAP export (`-w`), and `--json`.
  - `tui` (`ui`): Interactive 3-pane terminal inspector (Packet List + expandable Protocol Tree + synchronized Hex/ASCII view highlighting selected `ByteSpan`), live `/` display filter editing, `s` Follow Stream overlay, and `e` Expert Info overlay with `Enter` jump-to-frame (offline or live).
  - `follow` (`stream`): Stateful TCP/UDP/HTTP stream reassembly with RFC 1982 wraparound ordering, retransmission deduplication, out-of-order reordering, chunked HTTP decoding, and automatic secret header redaction (`--list`, `--stream`, `--udp`, `--format ascii|hex|http`, `--no-redact`, `--json`).
  - `stats` (`stat`): Protocol hierarchy tree, conversations, endpoints, I/O graph sparklines (`Accelerate`/`vDSP` accelerated on macOS), and DNS (with RTT)/TLS/HTTP summaries (`--mode`, `--interval`, `--limit`, `-Y`, `--json`).
  - `expert` (`analyze`, `diag`): Stateful TCP sequence analyzer (slow handshake iRTT, dup ACK / triple dup ACK, fast/standard retransmission, zero-window, RST), DNS/HTTP/TLS/ICMP warnings, truncated frame checks, and ARP duplicate-IP conflict detection (`--min-severity`, `--grouped`, `--limit`, `-Y`, `--json`).
  - **Dissectors**: Ethernet/VLAN/Loopback/SLL/SLL2/RAW/`DLT_PKTAP` (macOS XNU process metadata), ARP, IPv4, IPv6, TCP (+options), UDP, ICMP/ICMPv6, DNS/mDNS, TLS ClientHello/ServerHello (SNI/ALPN/version/cipher), HTTP/1.x, QUIC (v1/v2/draft), DHCP, NTP, SSH, and WebSocket (RFC 6455).
  - **Apple Silicon (M-series) & Native Optimizations**: `sysctlbyname` P-core/E-core/cache-line detection, 16 MiB default `libpcap` ring buffer on M-series (or ≥8 P-cores), coarse-chunked `DispatchQueue.concurrentPerform` batch dissection, `SIMD16<UInt8>` (ARM NEON / x86 SSE) vectorized raw frame search, zero-copy `UnsafeRawBufferPointer` dissection, `.alwaysMapped` + `POSIX_MADV_SEQUENTIAL` PCAP reading, and `Accelerate`/`vDSP` I/O graph aggregation on macOS.
- **`limen status`**: Overview dashboard of processes, listening ports, network stats, and anomalies (`--watch`, `--json`).
- **`limen anomalies`**: Stateless instant checks on sample 1 plus multi-sample baseline spike detection (`--samples`, `--watch`, `--json`).
- **`limen completions <zsh|bash|fish>`**: Outputs shell completion scripts generated by `swift-argument-parser`.
- **Scripting support**: Deterministic sorted-key `--json` output on every subcommand and non-zero exit codes when targeted kills/closes fail, are denied/blocked, or find no matching target.

### macOS Menu Bar App
- View running processes sorted by CPU or memory usage
- Monitor active network connections (TCP/UDP, IPv4/IPv6) and throughput
- List listening ports and close individual or bulk non-critical ports
- Built-in safety protection for critical system processes and ports

### Performance, Concurrency & Safety Architecture
- **Single-Flight `SocketSnapshotService`**: Coalesces concurrent cold-cache async requests into a single scan with generation-guarded invalidation. Scans sockets directly in-process via Darwin `libproc` (`PROC_PIDLISTFDS` + `PROC_PIDFDSOCKETINFO`, with `lsof -i -n -P +c 0 -F pufcnPtT` fallback) on macOS and `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/[pid]/fd` on Linux.
- **Zero-Subprocess Interface Stats**: Reads `if_data` directly from `getifaddrs` (`AF_LINK`) on macOS and `/proc/net/dev` + `/sys/class/net` on Linux — eliminating `netstat -ib` entirely.
- **Thread-Safe & TOCTOU-Protected Process Control**: Uses reentrant `getpwuid_r`, caches static process metadata (`name`, `path`, `command`) by `(pid, startToken)`, verifies `(pid, startTime)` before signaling to guard against recycled PIDs, and verifies process exit after `SIGTERM` (with optional escalation to `SIGKILL` via `--escalate` / `-e`).
- **Unicode-Aware Formatting**: Locale-independent display-width calculation and truncation (CJK wide glyphs, combining marks, emoji, CSI/OSC escape stripping) for aligned tables and TUIs.
- **Deadlock-Free `SubprocessRunner`**: Drains stdout before `waitUntilExit()` to avoid >64KB pipe buffer deadlocks.

## Building and Installing the CLI

Requires Swift 5.10+ on macOS 13+ or Linux (Ubuntu 24.04+).

```bash
git clone https://github.com/jmrada14/limen.git
cd limen

# Build release binary
swift build -c release

# Optional: install onto PATH
cp .build/release/limen /usr/local/bin/limen
```

Run tests:

```bash
swift test
```

## Shell Completions

```bash
# zsh
limen completions zsh > ~/.zsh/completions/_limen

# bash
limen completions bash | sudo tee /etc/bash_completion.d/limen > /dev/null

# fish
limen completions fish > ~/.config/fish/completions/limen.fish
```

## CLI Examples

```bash
# Interactive multi-select port killer (listening ports)
limen kp

# Include established/bound ports and pre-filter
limen kp --all -q node

# Kill specific ports with SIGTERM -> SIGKILL auto-escalation (exits non-zero on failure)
limen kp 3000 8080 --escalate --yes

# Interactive multi-select process killer (alias: limen ps -i)
limen pk --sample -q python

# List listening ports sorted by memory as JSON
limen ports --sort memory --json

# Sample live CPU% across top 15 processes
limen ps --sample --limit 15

# Show process tree
limen ps --tree

# Inspect active connections or interfaces (with live RX/TX rates and error/drop counters)
limen net connections --state ESTABLISHED
limen net interfaces --up-only --rates

# Interactive live network monitor (alias: limen net monitor)
limen nm --probe

# Wi-Fi link status, nearby AP scan, and RF channel congestion analysis
limen wifi status
limen wifi scan --band 5
limen wifi analyze

# End-to-end network diagnostics (route, DNS, gateway/WAN latency, sockets, Wi-Fi)
limen net analyze --samples 4

# Measure RTT, p95, jitter, and packet loss via ICMP or TCP
limen net ping 1.1.1.1 --port 443 --count 5

# Watch live system status
limen status --watch

# Run 5-sample anomaly scan including baseline spike checks
limen anomalies --samples 5 --interval 1
```

## Building the macOS Menu Bar App

Open `limen.xcodeproj` in Xcode 15+ and run the `limen` scheme, or build from the command line:

```bash
xcodebuild -scheme limen -destination 'platform=macOS' build
```

## Project Structure

```
limen/
├── Package.swift                 # Shared Swift Package (LimenCore + limen CLI + tests)
├── limen/
│   ├── Core/                     # Shared cross-platform monitoring library (LimenCore)
│   │   ├── LimenCore.swift       # Main facade and LimenMonitor (Combine/macOS)
│   │   ├── ProcessSafety.swift   # Process safety classification
│   │   ├── PortSafety.swift      # Port safety classification
│   │   ├── Models/
│   │   │   ├── Anomaly.swift
│   │   │   └── DetailedPort.swift
│   │   ├── Protocols/
│   │   │   ├── ProcessProviding.swift
│   │   │   ├── NetworkProviding.swift
│   │   │   ├── PortProviding.swift
│   │   │   └── AnomalyProviding.swift
│   │   ├── Providers/
│   │   │   ├── ProcessProvider.swift      # libproc (macOS) / /proc (Linux), getpwuid_r, TOCTOU, escalation
│   │   │   ├── NetworkProvider.swift      # getifaddrs/if_data (macOS) / /proc/net/dev (Linux)
│   │   │   └── PortProvider.swift         # Single-flight, verified close, PID deduplication
│   │   └── Services/
│   │       ├── AnomalyDetectionService.swift
│   │       ├── SocketSnapshotService.swift # Single-flight macOS libproc + Linux /proc/net + lsof fallback
│   │       └── SubprocessRunner.swift
│   ├── Views/                    # macOS SwiftUI menu bar UI
│   └── limenApp.swift
├── Sources/
│   ├── LimenCLICore/             # Testable CLI commands, ANSI/table/JSON helpers, kp & pk TUIs
│   └── LimenCLI/Main.swift       # Executable @main entry point (`limen`)
└── Tests/LimenTests/             # Unit, concurrency, Unicode, and live integration tests
```

## Safety Features

- **Critical Process & Port Protection**: Blocks killing `kernel_task`, `launchd`, `systemd`, `WindowServer`, SSH (22), DNS (53), and other critical daemons.
- **TOCTOU PID-Reuse Guard**: Validates `(pid, startTime)` before sending termination or escalation signals.
- **Verified Exit & Escalation**: Confirms processes actually exited after `SIGTERM` rather than falsely reporting `CLOSED`; supports optional `SIGKILL` escalation (`--escalate` / `e`).
- **System Service Warnings**: Requires explicit confirmation before terminating system-level processes or ports.
- **PID Deduplication**: Closing multiple selected ports owned by the same PID sends a single termination signal and skips redundant lookups.

## License

MIT License
