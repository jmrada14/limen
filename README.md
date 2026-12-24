# Limen

A fast, lightweight system monitoring suite for macOS (menu bar app + native CLI) and Linux (native CLI). Limen monitors running processes, network connections, interfaces, and open ports with safety-guarded process termination and built-in anomaly detection.

## Features

### Native `limen` CLI & Interactive Port Killer (`limen kp`)
- **`limen kp`** (alias `kill-port`): Interactive full-screen multi-select port killer showing port, protocol, state, address, PID, process name, user, CPU%, memory, active connection count, safety classification, and service name. Includes a live bottom inspector pane displaying full endpoint, PPID, uptime, thread count, executable path/command line, safety details, and sibling ports sharing the same PID.
  - Multi-select ports with `Space` (or `a` for all closable non-system ports), live filter with `/`, toggle `SIGTERM (-15)` / `SIGKILL (-9)` with `f`, toggle listening/all with `l`, refresh with `r`, and press `Enter` to terminate (deduplicated by PID).
  - Critical system ports are locked and skipped automatically; system ports trigger an inline confirmation warning.
  - Direct non-interactive mode: `limen kp 3000 8080 -y`.
- **`limen ports`**: `list` (default), `info <port>`, `close <ports...>` (including `--all-non-critical`).
- **`limen ps`**: `list` (default, with `--sample` two-point CPU% and `--tree`), `info <pid>`, `kill <pids...>`.
- **`limen net`**: `connections` (default, with optional `--resolve`), `interfaces`, `stats` (with `--watch`).
- **`limen status`**: Overview dashboard of processes, listening ports, network stats, and anomalies (`--watch`, `--json`).
- **`limen anomalies`**: Stateless instant checks on sample 1 plus multi-sample baseline spike detection (`--samples`, `--watch`, `--json`).
- **`--json` support**: Deterministic sorted-key JSON output on every subcommand for scripting.

### macOS Menu Bar App
- View running processes sorted by CPU or memory usage
- Monitor active network connections (TCP/UDP, IPv4/IPv6) and throughput
- List listening ports and close individual or bulk non-critical ports
- Built-in safety protection for critical system processes and ports

### Performance & Accuracy Architecture
- **Unified `SocketSnapshotService`**: Single TTL-cached socket scan replaces redundant `lsof` invocations — using machine-readable `lsof -i -n -P +c 0 -F pufcnPtT` on macOS (no truncated process names, no regexes) and zero-subprocess `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/[pid]/fd` scanning on Linux.
- **Zero-Subprocess Interface Stats**: Reads `if_data` directly from `getifaddrs` (`AF_LINK`) on macOS and `/proc/net/dev` + `/sys/class/net` on Linux — eliminating `netstat -ib` entirely.
- **Cached Process Metadata & Real CPU%**: Caches static process metadata (`name`, `path`, `command`) by `(pid, startToken)` and computes true delta CPU% between samples (with lifetime average fallback on cold start).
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

## CLI Examples

```bash
# Interactive multi-select port killer (listening ports)
limen kp

# Include established/bound ports and pre-filter
limen kp --all -q node

# Kill specific ports directly with SIGKILL without prompting
limen kp 3000 8080 --force --yes

# List listening ports sorted by memory as JSON
limen ports --sort memory --json

# Sample live CPU% across top 15 processes
limen ps --sample --limit 15

# Show process tree
limen ps --tree

# Inspect active connections or interfaces
limen net connections --state ESTABLISHED
limen net interfaces --up-only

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
│   │   │   ├── ProcessProvider.swift      # libproc (macOS) / /proc (Linux)
│   │   │   ├── NetworkProvider.swift      # getifaddrs/if_data (macOS) / /proc/net/dev (Linux)
│   │   │   └── PortProvider.swift
│   │   └── Services/
│   │       ├── AnomalyDetectionService.swift
│   │       ├── SocketSnapshotService.swift
│   │       └── SubprocessRunner.swift
│   ├── Views/                    # macOS SwiftUI menu bar UI
│   └── limenApp.swift
├── Sources/
│   ├── LimenCLICore/             # Testable CLI commands, ANSI/table/JSON helpers, kp TUI
│   └── LimenCLI/Main.swift       # Executable @main entry point (`limen`)
└── Tests/LimenTests/             # Unit and live integration tests
```

## Safety Features

- **Critical Process & Port Protection**: Blocks killing `kernel_task`, `launchd`, `systemd`, `WindowServer`, SSH (22), DNS (53), and other critical daemons.
- **System Service Warnings**: Requires explicit confirmation before terminating system-level processes or ports.
- **PID Deduplication**: Closing multiple selected ports owned by the same PID sends a single termination signal.

## License

MIT License
