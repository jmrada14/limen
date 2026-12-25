---
name: limen
description: >-
  Use the `limen` CLI for defensive system security, network/Wi-Fi diagnostics,
  port and process inspection/termination, Wireshark-class packet capture and
  PCAP/JA3/stream dissection, anomaly detection, macOS host hardening and
  persistence auditing, Mach-O entitlements and ARM64 NEON binary IOC scanning,
  real-time kqueue file integrity monitoring (FIM), hardware privacy checks,
  Unified Log triage, PF firewall containment, and native Apple Container agent
  sandboxes. Activate whenever the user asks to inspect ports, processes, sockets,
  Wi-Fi, packets/PCAPs, anomalies, host security, IOCs, firewall containment, or
  isolated agent sandboxes using `limen`.
---

# Limen CLI Skill

`limen` is an Apple Silicon-optimized defensive security, network diagnostics,
and Wireshark-class packet analysis CLI installed on `PATH` at
`~/.local/bin/limen` (also available as a native macOS desktop app).

Start unfamiliar sessions by running:

```bash
limen capabilities --json --compact
```

This reports the host OS, Apple Silicon core profile, root / `/dev/bpf` status,
every command family, exit codes, and all supported `-Y` / `-e` packet filter
fields.

## Mandatory Agent Rules

1. **Structured, token-efficient output:** Pass `--json` and set
   `LIMEN_JSON_COMPACT=1` (or `--compact` where supported) to emit single-line
   sorted ISO-8601 JSON. On `limen status --json`, use `--top 10` (default `15`);
   only pass `--full` when you explicitly need every process and socket.
2. **Never launch interactive TUIs in non-TTY sessions:**
   - Instead of `limen nm` → run `limen nm --once --json`
   - Instead of `limen kp` → run `limen kp <port> -y --json`
   - Instead of `limen pk` → run `limen pk <pid> -y --json`
   - Instead of `limen pkt tui` → run `limen pkt read` / `expert` / `stats` / `follow`
3. **Always bound streaming commands:**
   - `limen pkt capture`: ALWAYS pass `-c <N>` or `--duration <sec>`.
   - `limen security fim`: omit `--duration` for an instant snapshot, or pass
     `--duration <sec>` (max `300`) to stream `kqueue` mutations.
   - `limen sandbox logs`: omit `--follow-seconds` for an instant snapshot, or
     pass `--follow-seconds <sec>` (max `120`) for bounded tailing.
4. **Always confirm mutating commands explicitly:** Non-TTY sessions fail fast
   with exit code `1` instead of hanging on stdin when `-y` / `--yes` is
   missing. Use `--dry-run` on PF firewall commands (`block-ip`, `shield-port`,
   `lockdown dry-run`) before requesting `sudo`.
5. **Respect safety tiers:** Limen hard-blocks terminating or freezing PID 1,
   itself, and `CRITICAL` / `SYSTEM` OS daemons. Never suggest `sudo kill -9`
   to bypass safety guards without explicit user approval.

## What You Can Do With `limen`

| Domain | Common Agent Commands | `sudo`? |
| :--- | :--- | :--- |
| **Posture & Discovery** | `LIMEN_JSON_COMPACT=1 limen status --json --top 10`<br>`limen anomalies --samples 5 --interval 0.5 --json`<br>`limen capabilities --json --compact` | No |
| **Ports & Processes** | `limen ports list --lan-only --json`<br>`limen ports info <port> --json`<br>`limen ps list --sample --limit 15 --json`<br>`limen ps info <pid> --json` *(ancestry, SecCode, entitlements, SHA-256)*<br>`limen ports close <port> -e -y --json` | Only for foreign PIDs |
| **Network & Wi-Fi** | `limen net connections --state ESTABLISHED --resolve --json`<br>`limen net interfaces --up-only --rates --json`<br>`limen net analyze --json`<br>`limen net ping 1.1.1.1 --port 443 --count 4 --json`<br>`limen wifi status --json` / `scan --band 5 --json` / `analyze --json` | No |
| **Packet Analysis (Wireshark-class)** | `limen pkt interfaces --json`<br>`sudo limen pkt capture -i en0 -c 200 -f "tcp port 443" -w out.pcap`<br>`limen pkt read out.pcap -Y "dns \|\| tls" --json`<br>`limen pkt read out.pcap -e ip.dst -e tls.handshake.ja3 --header`<br>`limen pkt expert out.pcap --json`<br>`limen pkt follow out.pcap --stream 0 --format ascii` | Live capture only |
| **Host Security** | `limen security audit --json`<br>`limen security hardening --json`<br>`limen security persistence --flagged-only --json`<br>`limen security scan --pid <pid> --json`<br>`limen security privacy --json`<br>`limen security fim --duration 10 --json`<br>`limen security logs --last-minutes 15 --json`<br>`limen security baseline save`<br>`limen security baseline check --fail-on-drift --json` | No |
| **NIDS & Threat Intel** | `limen defense nids --json`<br>`limen defense nids --pcap out.pcap --json`<br>`limen defense ioc list --json`<br>`limen defense ioc match <ip\|domain\|sha256\|ja3> --json`<br>`limen defense ioc add --type ip --value <ip> --label "<note>" --severity high` | No |
| **Active Containment** | `limen defense block-ip <ip-or-cidr> --dry-run`<br>`limen defense shield-port <port> --proto tcp --dry-run`<br>`limen defense lockdown dry-run`<br>`limen defense freeze <pid> -y --json` / `resume <pid> --json` | PF apply only |
| **Agent Sandboxes (Apple Container)** | `limen sandbox system status --json` / `start`<br>`limen sandbox init --preset workspace-ro --ttl 30m --json` / `validate --json` / `up --dry-run --json` / `down -y --json`<br>`limen sandbox presets --json` / `profile list --json`<br>`limen sandbox run --preset airgapped --ttl 30m --name sbx --dry-run --json`<br>`limen sandbox run --profile <prof> --workspace . --agent a1`<br>`limen sandbox reap --dry-run --json`<br>`limen sandbox task --preset airgapped --block-executables --stage-in ./in.py:/tmp/work/in.py --json -- python3 /tmp/work/in.py`<br>`limen sandbox cp <name>:/tmp/out.json ./out.json --block-executables --json` / `diff <name> --path /workspace --baseline . --json`<br>`limen sandbox logs <name> -n 100 --grep error --json` / `commit <name> <img:tag>`<br>`limen sandbox image list --json` / `pull <ref>`<br>`limen sandbox network list --json` / `create <name> --internal`<br>`limen sandbox net-policy set <name> --mode https-only --block-lan --auto-quarantine --dry-run --json`<br>`limen sandbox net-policy verify --json` / `refresh-dns --json`<br>`limen sandbox traffic <name> --pcap out.pcap --json`<br>`limen sandbox trace --limit 20 --json` | PF apply only |

## Exit Codes & Verification

- **`0`**: Success.
- **`1`**: Runtime error, missing target, `sudo` required, missing `-y` in non-TTY
  mode, or safety-blocked critical/system target.
- **`2`**: Baseline drift detected (`security baseline check --fail-on-drift`)
  or validation error.
- **`64`**: CLI usage / invalid flag syntax.

After any containment or cleanup action, verify state immediately:
- After closing a port: `limen ports info <port> --json` (expect `[]`).
- After freezing/resuming a PID: `limen ps info <pid> --json` (check `status`).
- After PF containment: verify rules with `--dry-run` before applying and
  confirm live state with the user if `sudo` is needed.

## Reference Guides (Load On Demand)

- [Complete Command & JSON Reference](./references/commands-and-json.md) — every
  subcommand, alias, flag, safety tier, and persisted file path.
- [Packets, Filters & NIDS Manual](./references/packets-and-filters.md) — BPF
  vs `-Y` display-filter grammar, all protocol fields (including
  `tls.handshake.ja3`), `-e` extraction recipes, and stream reassembly.
- [Defensive Investigation Playbooks](./references/defensive-playbooks.md) —
  multi-step agent workflows for LAN exposure audits, suspicious process triage,
  PCAP threat hunting, persistence drift checks, and network troubleshooting.
