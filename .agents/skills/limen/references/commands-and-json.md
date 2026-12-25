# Limen CLI — Complete Command & JSON Reference

## Global Options & Environment

- `--version`: Prints CLI version (`1.5.0`).
- `-h, --help` / `limen help <subcommand>`: Shows categorized help and examples.
- `LIMEN_JSON_COMPACT=1`: Switches all `--json` output to single-line sorted
  JSON (same as `--compact` on `status`, `security audit`, and `capabilities`).
- Deterministic JSON formatting: keys are always sorted alphabetically and dates
  use ISO-8601 (`2026-12-24T16:55:00Z`).

## Persisted Local State Files (Shared with Limen Desktop)

| File | Purpose |
| :--- | :--- |
| `~/Library/Application Support/Limen/known-good-baseline.json` | Saved LAN-exposed ports and persistence SHA-256 baseline (`limen security baseline`). |
| `~/Library/Application Support/Limen/custom-iocs.json` | Custom offline Threat Intelligence indicators (`limen defense ioc`). |
| `~/Library/Application Support/Limen/sandbox-traces.jsonl` | Persistent NDJSON action & `exec` trace ledger for Apple Container agent sandboxes (`limen sandbox trace`). |
| `~/Library/Application Support/Limen/sandbox-network-policies.json` | Saved per-sandbox PF firewall rules, egress modes, and Anti-SSRF LAN policies (`limen sandbox net-policy`). |
| `~/Library/Application Support/Limen/sandbox-profiles.json` | Saved reusable custom Agent Sandbox profiles combining VM settings + PF firewall policies (`limen sandbox profile`). |
| `./limen-sandbox.json` *(or `./.limen/sandbox.json`)* | Declarative repo-level Agent Sandbox specification (`limen sandbox init`, `validate`, `up`, `down`). |

## Command Groups

### 1. Overview & Agent Discovery
- **`limen status`** *(default)*:
  - `--watch`, `--interval <sec>`, `--json`, `--top <N>` (default `15`, `0` = all), `--full`, `--compact`.
  - JSON fields: `timestamp`, `processCount`, `listeningPortCount`, `connectionCount`, `externalConnectionCount`, `processes`, `listeningPorts`, `portSummary`, `connections`, `networkStats`, `interfaces`, `anomalies`.
- **`limen anomalies`**:
  - `--samples <N>` (`1` = immediate stateless rules, `5+` = rolling baseline spikes), `--interval <sec>`, `--watch`, `--category <process|network|port>`, `--min-severity <low|medium|high|critical>`, `--json`.
- **`limen capabilities`** *(aliases: `agent-guide`, `schema`)*:
  - `--json`, `--compact`. Returns `version`, `os`, `hardware`, `isRoot`, `hasDirectBPFAccess`, `agentRules`, `exitCodes`, `commands`, `displayFilterFields`.

### 2. Host & Active Defense
- **`limen security`** *(aliases: `sec`, `host`)*:
  - `audit` *(default)*: `--json`, `--compact`. Runs hardening, persistence, privacy, baseline drift, and Unified Log check.
  - `hardening`: `--json`. Checks SIP, FileVault, Gatekeeper, Application Firewall, Stealth Mode, SSH, VNC, and XProtect (Linux sysctl checks on Linux).
  - `persistence`: `--flagged-only`, `-s/--search <q>`, `-l/--limit <N>`, `--json`. Audits LaunchAgents, LaunchDaemons, shell startup profiles, `~/.ssh/authorized_keys`, `/etc/hosts`, `/etc/crontab`, and `/etc/sudoers.d`.
  - `scan`: `--pid <pid>` or `<path>`, `--json`. Runs ARM64 NEON byte-pattern IOC scanner, SHA-256 intel lookup, `SecCode` validity, and Mach-O risky entitlement audit.
  - `privacy`: `--json`. Queries `CoreAudio` microphones, `CoreMediaIO` cameras, external NICs, and active VPN/tunnel interfaces.
  - `fim`: `--paths <p1 p2...>`, `--duration <sec>` (`0` = snapshot, max `300`), `--json`. Uses macOS `kqueue` for live change events.
  - `logs`: `--last-minutes <1-60>`, `--json`. Parses macOS Unified Log NDJSON for `sudo`, `sshd`, `authorizationhost`, `amfid`, `syspolicyd`, and `XProtectService`, synthesizing `Brute Force` bursts at `>= 3` auth failures.
  - `baseline <save|check|clear>`: `--file <path>`, `--fail-on-drift` (exit `2`), `--json`.
- **`limen defense`** *(aliases: `def`, `shield`)*:
  - `nids` *(default)*: `-p/--pcap <file>`, `--json`. Runs DNS DGA/tunneling, `JA3`, `vDSP` C2 beaconing, SYN scan, ARP spoof, cleartext HTTP Auth, Wi-Fi Evil-Twin, and offline Threat Intel matching.
  - `block-ip <ip|cidr>`: `--reason <text>`, `--dry-run`, `--json`. Targets PF anchor `com.apple/limen.defense` (leaves `/etc/pf.conf` untouched). Rejects loopback, wildcard, and malformed input.
  - `shield-port <port>`: `--proto <tcp|udp|any>`, `--dry-run`, `--json`. Allows `lo0`, drops `! lo0`.
  - `lockdown <on|off|dry-run>`: `-y/--yes`, `--json`. Drops all non-loopback traffic except DHCP.
  - `flush-pf`: `--json`. Flushes `com.apple/limen.defense`.
  - `freeze <pid>`: `-y/--yes`, `--json`. Suspends non-critical PID with `SIGSTOP`.
  - `resume <pid>`: `--json`. Resumes PID with `SIGCONT`.
  - `ioc list|add|remove|match`: `--type <ip|cidr|domain|sha256|ja3>`, `--value`, `--label`, `--severity`, `--json`.

### 3. Agent Sandboxes (Apple Container)
- **`limen sandbox`** *(aliases: `sbx`, `container`)*:
  - `system <status|start|stop>`: Starts with `--enable-kernel-install` by default (pass `--no-kernel-install` to opt out).
  - `presets`: Lists `airgapped`, `workspace-ro`, `workspace-rw`, and `custom` isolation profiles.
  - `init` *(alias: `spec-init`)*: `-o/--output <path>`, `--name`, `--summary`, `--preset`, `--image`, `--ttl <30m|2h>`, `--mount-workspace`, `--publish`, `--egress`, `--block-lan`, `--allow`, `--block`, `-f/--force`, `--json`. Generates a declarative `limen-sandbox.json`.
  - `validate`: `-f/--file`, `--workspace`, `--ttl`, `--json`. Validates `limen-sandbox.json` against mount, port, PF, and TTL guardrails without starting a VM (exits `2` on invalid spec).
  - `up`: `-f/--file`, `--name`, `--workspace`, `--ttl`, `--dry-run`, `--json`. Launches the declarative `limen-sandbox.json` sandbox, stages `stageIn` files, saves PF policy, and runs `postCreateCommand`.
  - `down`: `-f/--file`, `--name`, `-y/--yes`, `--json`. Stops and removes the spec's sandbox and clears its PF policy.
  - `reap`: `--dry-run`, `--json`. Finds and tears down Limen-managed sandboxes whose `--ttl` lease has expired.
  - `run`: `--profile`, `--save-profile`, `--preset`, `--name`, `--image`, `--agent`, `--session`, `--purpose`, `--cpus`, `--memory-mb`, `--workspace`, `--mount <host:target[:ro|rw]>`, `--read-only`/`--writable-rootfs`, `--network <internal|default|name>`, `--no-dns`, `--dns`, `--dns-domain`, `--dns-search`, `--publish`, `--publish-socket`, `--egress <unrestricted|https-only|allowlist|quarantined>`, `--block-lan`, `--allow-egress`, `--block-egress`, `--cap-drop`, `--cap-add`, `--env`, `--workdir`, `--user`, `--rosetta`, `--ssh`, `--rm`, `--ttl <30m|2h|900s>`, `--create-only`, `--dry-run`, `--json`, trailing init command.
  - `task`: `--name`, `--image`, `--preset`, `--stage-in <host:/container>`, `--stage-out </container:host>`, `--block-executables`, `--workdir`, `--cpus`, `--memory-mb`, `--timeout`, `--env`, `--agent`, `--session`, `--dry-run`, `--json`, `-- <cmd...>`. Zero-mount ephemeral task runner returning a signed `receiptSHA256` and `stageOutAudit`.
  - `cp` *(alias: `copy`)*: `<host-path> <sandbox>:/path` or `<sandbox>:/path <host-path>`, `--block-executables`, `--allow-flagged`, `--agent`, `--session`, `--json`. Stage-out runs the 50 GB/s ARM64 NEON malware & symlink quarantine gate before writing to the host.
  - `diff <name>`: `--path </container/dir>`, `--baseline <host-dir>`, `--max-entries <N>`, `--json`. Lists files/symlinks/executables + SHA-256 hashes inside a container path or diffs against a host baseline folder (`added`, `modified`, `deleted`, `unchanged`).
  - `commit <name> <image-ref>` & `export <name> -o <tar-path>`.
  - `image` *(aliases: `img`, `images`)*: `list|ls`, `pull <ref> [--platform <p>]`, `delete|rm <ref> [-f] -y`, `prune [-a]`.
  - `profile` *(aliases: `prof`, `profiles`)*: `list|ls`, `show <name>`, `save <name> [--preset ...] [--image ...] [--publish ...] [--egress ...] [--block-lan] [--allow ...] [--block ...]`, `delete|rm <name> -y`.
  - `traffic [<name>] --pcap <file> [--vm-ip <ip>] --json`: Extracts DNS/TLS-SNI/JA3/HTTP destinations, suggests allowlist rules, and evaluates auto-quarantine triggers.
  - `network` *(alias: `net`)*: `list|ls`, `create <name> [--internal] [--subnet <cidr>] [--subnet-v6 <cidr>]`, `delete|rm <name> -y`.
  - `net-policy` *(aliases: `fw`, `rules`, `firewall`)*: `show [<name>]`, `verify`, `refresh-dns [--apply]`, `set <name> [--mode <unrestricted|https-only|allowlist|quarantined>] [--block-lan|--allow-lan] [--auto-quarantine|--no-auto-quarantine] [--allow <target[:port[/proto]]>] [--block <target[:port[/proto]]>] [--dry-run|--apply]`, `add <name> --action <allow|block> --direction <egress|ingress|both> --target <target> [--port <p>] [--proto <tcp|udp|any>]`, `remove|rm <name> <rule-id>`, `clear <name>`.
  - `list` *(alias: `ls`, default)*: `-a/--all`, `--managed-only`, `--no-stats`, `--json`.
  - `inspect <name>`: `--json`.
  - `exec <name> [--workdir] [--user] [--env] [--agent] [--session] [--timeout] [--json] -- <cmd...>`.
  - `logs <name>`: `-n/--tail <N>`, `--grep <substr>`, `--follow-seconds <0-120>`, `--boot`, `--json`.
  - `stats [<name>]`: `--json`.
  - `start <name>`: `--json`.
  - `stop <name>`: `-t/--time <sec>`, `--json`.
  - `rm <name>` *(alias: `delete`)*: `-f/--force`, `-y/--yes`, `--json`.
  - `quarantine <name>`: `--dry-run`, `--json`. Resolves the VM's `vmnet` IP and applies a PF block rule inside `com.apple/limen.defense`.
  - `trace [<name>]`: `--agent`, `-l/--limit`, `--clear`, `--json`.

### 4. Network, Wi-Fi & Packet Analysis
- **`limen net`**:
  - `connections` *(default)*: `--state`, `--pid`, `--process`, `--proto <tcp|udp>`, `--resolve`, `-l/--limit`, `--json`.
  - `interfaces`: `--up-only`, `-r/--rates`, `--json`.
  - `stats`, `monitor`, `analyze`, `ping <host> [--port <p>] [--count <n>]`.
- **`limen wifi`**:
  - `status` *(default)*, `scan [--band <all|2.4|5|6>] [--sort <signal|channel|ssid>]`, `analyze`.
- **`limen pkt`** *(aliases: `shark`, `packet`)*:
  - `interfaces` *(alias: `devs`)*, `capture` *(alias: `cap`)*, `read`, `tui`, `follow`, `stats`, `expert`.
- **`limen nm`** *(alias: `netmon`)*:
  - `--once --json` for non-interactive agent snapshots.

### 5. Ports & Process Control
- **`limen ports`**:
  - `list` *(default)*: `-a/--all`, `--proto`, `--pid`, `-s/--search`, `--closable`, `--lan-only`, `--sort`, `--json`.
  - `info <port>`: `--proto`, `--json`. Includes `isLANExposed` and `binaryTrust`.
  - `close <ports...> | --all-non-critical`: `--proto`, `-f/--force`, `-e/--escalate`, `-y/--yes`, `--json`.
- **`limen ps`**:
  - `list` *(default)*: `--sort <cpu|mem|pid|name>`, `-l/--limit`, `-s/--search`, `-u/--user`, `--sample`, `--tree`, `-w/--wide`, `--json`.
  - `info <pid>`: `--json`. Includes `ancestry`, `binaryTrust` (with `riskyEntitlements`), and `sha256`.
  - `kill <pids...>`: `-f/--force`, `-e/--escalate`, `-y/--yes`, `--json`.
- **`limen kp`** *(alias: `kill-port`)* & **`limen pk`** *(alias: `kill-process`)*: Direct non-interactive termination when targets + `-y` are provided.

## Safety Classifications

| Tier | Meaning | Agent Behavior |
| :--- | :--- | :--- |
| `CRITICAL` | PID 1, `launchd`, `WindowServer`, core OS daemons, ports `22`/`53`, etc. | Hard-blocked by Limen |
| `SYSTEM` | Core system services | Requires explicit approval & `-y` |
| `IMPORTANT` | Dev servers, databases, editors, browsers | Confirm intent before stopping |
| `NORMAL` / `BACKGROUND` / `EPHEMERAL` | Standard user workloads | Safe to close/freeze when requested |
