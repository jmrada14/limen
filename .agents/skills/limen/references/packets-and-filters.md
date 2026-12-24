# Limen Packet Analysis, Display Filters & NIDS Manual

## BPF Capture Filters (`-f`) vs Display Filters (`-Y`)

- **`-f <expr>` (libpcap kernel BPF):** Drops non-matching frames in the kernel
  before userspace dissection. Fast for high-rate captures.
  - Examples: `"tcp port 443"`, `"udp port 53"`, `"host 1.1.1.1"`,
    `"net 192.168.1.0/24 and not port 22"`.
- **`-Y <expr>` (Wireshark-style post-dissection display filter):** Matches on
  L2–L7 parsed fields, protocol presence, comparisons, `contains`, `&&`, `||`,
  `!`, and parentheses.
  - Examples:
    - `dns || tls`
    - `tcp.flags.rst == 1 || tcp.window_size == 0`
    - `http.response.code >= 400`
    - `tls.handshake.extensions_server_name contains "example"`
    - `frame contains "Authorization"`

## Common Protocol Field Keys (`-Y` and `-e`)

| Layer | Keys |
| :--- | :--- |
| Frame / L2 | `frame.len`, `eth.src`, `eth.dst`, `arp.src.proto_ipv4`, `arp.src.hw_mac` |
| IP / IPv6 | `ip.src`, `ip.dst`, `ip.ttl`, `ipv6.src`, `ipv6.dst` |
| TCP / UDP | `tcp.srcport`, `tcp.dstport`, `tcp.seq`, `tcp.ack`, `tcp.window_size`, `tcp.flags.syn`, `tcp.flags.ack`, `tcp.flags.rst`, `tcp.flags.fin`, `udp.srcport`, `udp.dstport` |
| DNS | `dns.id`, `dns.qry.name`, `dns.qry.type`, `dns.flags.rcode` |
| TLS (incl. JA3) | `tls.record.version`, `tls.handshake.extensions_server_name`, `tls.handshake.ja3`, `tls.handshake.ja3_full` |
| HTTP | `http.request.method`, `http.host`, `http.request.uri`, `http.response.code` |
| Extended L7 | `quic.version`, `ssh.protocol` |

## High-Value Recipes

### Live Capture (Always Bounded)
```bash
sudo limen pkt capture -i en0 -c 500 -f "tcp or udp" -w /tmp/capture.pcap
sudo limen pkt capture -i en0 --duration 15 --ring-size-mb 10 --ring-files 3 -w /tmp/ring.pcap
```

### Offline Field Extraction (`tshark`-style `-e`)
```bash
# Extract unique TLS SNI + JA3 fingerprints
limen pkt read /tmp/capture.pcap -Y "tls.handshake.ja3" \
  -e ip.dst -e tls.handshake.extensions_server_name -e tls.handshake.ja3 --header

# Extract DNS queries and response codes
limen pkt read /tmp/capture.pcap -Y "dns" \
  -e ip.src -e dns.qry.name -e dns.qry.type -e dns.flags.rcode --header
```

### Expert Info, Statistics, Streams & NIDS
```bash
limen pkt expert /tmp/capture.pcap --json
limen pkt stats /tmp/capture.pcap --json
limen pkt follow /tmp/capture.pcap --stream 0 --format ascii
limen defense nids --pcap /tmp/capture.pcap --json
```

Note: `limen pkt follow` redacts sensitive HTTP headers (such as
`Authorization`, `Cookie`, and tokens) by default.
