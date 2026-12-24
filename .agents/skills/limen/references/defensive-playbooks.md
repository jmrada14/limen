# Limen Defensive Investigation Playbooks

## 1. Quick Host & Exposure Audit (Unprivileged)
1. Posture snapshot:
   `LIMEN_JSON_COMPACT=1 limen status --json --top 10`
2. Find LAN-exposed listening ports (not bound to loopback):
   `limen ports list --lan-only --json`
3. Run consolidated host security audit (hardening, persistence, privacy, drift, logs):
   `LIMEN_JSON_COMPACT=1 limen security audit --json --compact`
4. Flag any non-Apple-signed processes exposed on LAN with `limen ports info <port> --json`.

## 2. Investigate a Suspicious Process or PID
1. Get ancestry chain, code-signature trust, risky entitlements, SHA-256, and open ports:
   `limen ps info <pid> --json`
2. Run the ARM64 NEON binary IOC scanner:
   `limen security scan --pid <pid> --json`
3. Inspect its active outbound sockets with reverse DNS:
   `limen net connections --pid <pid> --resolve --json`
4. If containment is approved by the user:
   - Freeze for inspection: `limen defense freeze <pid> -y --json`
   - Preview blocking remote IP: `limen defense block-ip <ip> --dry-run`
   - Resume (`limen defense resume <pid> --json`) or terminate (`limen ps kill <pid> -e -y --json`).

## 3. Threat-Hunt a PCAP Capture
1. Check Expert Info anomalies (retransmissions, RSTs, zero windows, ARP conflicts, SYN scans, DNS DGA):
   `limen pkt expert capture.pcap --json`
2. Run NIDS + offline Threat Intel matching (JA3, DGA, tunneling, C2 beaconing, cleartext auth):
   `limen defense nids --pcap capture.pcap --json`
3. Extract JA3 & SNI pairs for unexpected TLS clients:
   `limen pkt read capture.pcap -Y "tls.handshake.ja3" -e ip.dst -e tls.handshake.extensions_server_name -e tls.handshake.ja3 --header`
4. Reassemble suspicious TCP streams:
   `limen pkt follow capture.pcap --stream 0 --format ascii`

## 4. Baseline & Drift Monitoring (CI / Scheduled Check)
1. Establish a known-good baseline once the host is clean:
   `limen security baseline save`
2. Later (or on a schedule), check for new LAN ports, modified LaunchAgent/Daemon hashes, or unsigned external sockets:
   `limen security baseline check --fail-on-drift --json`
   *(Exit code `2` indicates drift; `0` indicates clean.)*
3. Check for live persistence writes over a 30-second window:
   `limen security fim --duration 30 --json`

## 5. Diagnose Slow Network or Wi-Fi
1. Full diagnostic report (gateway, DNS, internet latency, Wi-Fi):
   `limen net analyze --json`
2. Interface error/drop counters and live rates:
   `limen net interfaces --up-only --rates --json`
3. Probe a specific host/port:
   `limen net ping 1.1.1.1 --port 443 --count 5 --json`
4. Check Wi-Fi SNR/channel congestion:
   `limen wifi analyze --json`
