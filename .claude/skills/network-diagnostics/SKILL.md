---
name: network-diagnostics
description: Implements all 13 deterministic network diagnostic modules, internet speed testing, in-wall two-laptop cable testing, printer checks, route/interception inspection, port security auditing, and per-device bandwidth tracking across Linux, Windows 10/11, and macOS.
---

# Network Diagnostics Engine Specification

Implement every module in `internal/probes/` with clean Go interfaces (`ProbeResult`, `Metric`, `Issue`) so `internal/engine/` can score results deterministically.

## Module 1: Internet Speed Test & Bufferbloat (Loaded Latency)
- **Download Test:** Open 4 concurrent HTTP/HTTPS range streams against fast public speed-test endpoints (e.g., Cloudflare `speed.cloudflare.com/__down?bytes=...` with fallback mirrors) for 10 seconds. Calculate sustained throughput (`Mbps`) after discarding the first 1.5s TCP slow-start ramp-up.
- **Upload Test:** Stream pseudo-random chunks from a reusable 64 KB buffer via HTTP POST (`__up`) across 4 concurrent connections for 10 seconds to measure upload `Mbps`.
- **Bufferbloat Grade (`A+` to `F`):** Measure idle ping (`1.1.1.1`) before the test, then measure ping simultaneously during full download and upload saturation. Grade based on added latency (`< 5 ms = A+`, `< 30 ms = A`, `< 60 ms = B`, `< 150 ms = C`, `< 300 ms = D`, `>= 300 ms = F`).

## Module 2: Multi-Hop Fault Isolation & 24-Hour Watchdog
- Probe 4 checkpoints concurrently every second during a scan:
  1. **Hop 1 (Home Router / Default Gateway)**
  2. **Hop 2 (Modem / ONT Bridge)**
  3. **Hop 3 (ISP First Routed Hop)**
  4. **Hop 4 (Public Internet `1.1.1.1` & `8.8.8.8`)**
- Pinpoint exact failure layer (e.g., loss starts at Hop 1 = Wi-Fi/LAN issue; loss starts at Hop 3 = ISP last-mile line issue).
- **Watchdog Mode:** Optional background ticker (every 30s) logging outages and hop failures to SQLite so families catch evening/intermittent dropouts.

## Module 3: WAN Medium Detector (Fiber, Coax, DSL/Landline, 5G/Satellite)
- Fingerprint connection medium using Hop 1-to-3 baseline RTT, jitter variance, offline ASN lookup (`data/asn.bin`), and local modem HTTP probes (`192.168.100.1`, `192.168.1.254`, `192.168.0.1`):
  - **Coax (DOCSIS):** Scrape/parse downstream/upstream power (`dBmV`), SNR (`dB`), and uncorrectable codewords.
  - **Fiber (FTTH/ONT):** Detect `< 5 ms` ISP-hop RTT, PPPoE/VLAN MTU overhead, and exposed ONT optical RX power (`dBm`).
  - **Landline / DSL (VDSL2):** Detect interleaving latency floor (`12–35 ms`) and line attenuation/SNR drops.
  - **Fixed Wireless / 5G / Satellite:** Detect CGNAT (`100.64.0.0/10`) and high jitter spikes.

## Module 4: Wi-Fi, Airtime & Room-by-Room Mapper
- Parse native OS wireless telemetry in `internal/platform/`:
  - **Windows 10/11:** `netsh wlan show interfaces` and `netsh wlan show networks mode=bssid`
  - **macOS:** `wdutil info` / `system_profiler SPAirPortDataType`
  - **Linux:** `nmcli -t` / `iw dev <iface> link` and `iw dev <iface> scan`
- Detect: weak RSSI (`< -67 dBm`), overlapping 2.4 GHz channels (flag anything other than `1, 6, 11`), narrow `20 MHz` width on 5/6 GHz, legacy `WPA2-TKIP` speed caps, and sticky clients.
- **Room-by-Room Mode:** Mobile-friendly endpoint (`POST /api/room-test`) recording room name, RSSI, link rate, ping, and packet loss into a visual room comparison table.

## Module 5: In-Wall LAN Two-Laptop Point-to-Point Tester
- Built-in Peer-to-Peer mode (`Listen as Wall Receiver` vs. `Test Wall Port`):
  - Auto-discover peers on the LAN via UDP broadcast (`port 49152`) so users never type IP addresses.
  - Read negotiated PHY link speed (`1000 Mbps` vs. downgraded `100 Mbps` or `10 Mbps`—proving a broken wire pair inside the wall) and NIC hardware error counters (`rx_crc_errors`, `tx_dropped`).
  - Run a 10-second bidirectional TCP/UDP throughput and packet-loss test between the two laptops.
  - If both laptops have internet access but fail peer discovery/ping, diagnose **AP/Client Isolation**, **VLAN separation**, or unbridged utility-closet switches.

## Module 6: Physical LAN, Router Health & Layer-2 Storms
- Check Ethernet negotiated link speed, NIC error counters, **Double NAT** (multiple private RFC1918 hops before public IP), **CGNAT** (`100.64.0.0/10`), **Duplicate DHCP Servers** (send DHCPDISCOVER and count distinct Server-IDs), **UPnP IGD / TR-064** router uptime (`> 30 days` warning), and passive ARP/mDNS/SSDP broadcast storm rate (`packets/sec`).

## Module 7: Printer & Smart-Device Connectivity Auditor
- Listen for mDNS (`_ipp._tcp.local`, `_printer._tcp.local`), probe TCP ports `631` (IPP/AirPrint), `9100` (RAW JetDirect), `515` (LPD), and `445` (SMB).
- Diagnose: AP/Client isolation blocking Bonjour discovery, printer stranded on a separate `2.4 GHz` Guest subnet, or DHCP IP drift after router reboot.

## Module 8: Call Quality (MOS), QUIC & DNS Audit
- **Call Quality (MOS 1.0–5.0):** Send 60-byte UDP echo probes every `20 ms` for 10 seconds to calculate jitter buffer underruns and ITU-T G.107 E-model MOS score.
- **HTTP/3 (QUIC) Check:** Verify UDP port `443` is not blocked/throttled by the router or ISP.
- **DNS Benchmark:** Compare local gateway DNS latency and NXDOMAIN accuracy against `1.1.1.1`, `8.8.8.8`, and `9.9.9.9`.

## Module 9: ISP vs. Global Transit, Route Hop Counter & Interception Detector
- Map every traceroute hop with `data/asn.bin` to count total hops and separate **Home -> ISP -> Global Tier-1 Transit**.
- Check IPv4 vs. IPv6 dual-stack latency and Path MTU black holes (`DF` bit binary search).
- **Monitoring & Interception Checks:**
  - Inspect live TLS certificate chains for `cloudflare.com`, `google.com`, and `github.com`—alert if signed by an unexpected local/proxy root CA (MITM inspection).
  - Compare standard UDP `53` DNS answers against DNS-over-HTTPS (`DoH`) to detect DNS hijacking/spoofing.
  - Check HTTP `Via` / `X-Cache` proxy headers and watch ARP for gateway MAC address spoofing.

## Module 10: Connection & Port Security Auditor
- Scan gateway and discovered LAN hosts across common ports (`21` FTP, `22` SSH, `23` Telnet, `53` DNS, `80` HTTP, `443` HTTPS, `445` SMB, `631` IPP, `1900` UPnP, `3389` RDP, `5900` VNC, `8080` Web Admin).
- Grade protocol safety: **Safe** (`SSH-2.0` with modern ciphers, `HTTPS TLS 1.2/1.3`, encrypted `SMBv3`) vs. **Unsafe** (`Telnet`, `FTP`, unencrypted `HTTP` admin login, `VNC` without TLS, `TLS 1.0/1.1`).
- Query UPnP IGD to list all internal LAN ports currently exposed to the external WAN.

## Module 11: Connected Devices & Per-Device Upload / Download Speeds
- Discover all LAN devices via ARP table, active subnet ping sweep, mDNS, and SSDP; map MAC prefixes via `data/oui.bin`.
- Provide a **3-Tier Per-Device Speed Engine**:
  1. **Router Telemetry:** Poll TR-064 / UPnP IGD / SNMP per-host byte deltas every 2 seconds when supported by the router.
  2. **Mobile/Laptop Device Speed Link (`/speed`):** Any family member can scan the dashboard QR code on their phone/laptop to run a direct LAN + Internet upload/download test that reports that device's real speed onto the main dashboard table.
  3. **Opt-In Bandwidth Hog Finder:** Explicit toggle button to identify which local IP is saturating upload or download capacity.

## Module 12: Laptop Host Security, Open Ports & Per-App Traffic Monitor
- **Cross-Platform Process & Socket Mapper (`internal/platform/`):**
  - **Linux:** Parse `ss -tulpn` / `ss -tupn` combined with `/proc/<pid>/exe` and `/proc/<pid>/io` / socket byte stats.
  - **Windows 10/11:** Parse PowerShell `Get-NetTCPConnection` / `Get-NetUDPEndpoint` joined with `Get-Process` (`Name`, `Id`, `Path`) and process network I/O counters.
  - **macOS:** Parse `lsof -i -n -P` for listening/established sockets and `nettop -P -L 1 -J bytes_in,bytes_out` for per-process download/upload throughput.
- **Deterministic Spyware & Malware Heuristics (`internal/engine/`):**
  - Flag processes listening on `0.0.0.0` or `::` (exposed to LAN/WAN) vs safe `127.0.0.1`/`::1`.
  - Flag processes executing from temporary or user-download directories (`Downloads`, `/tmp`, `/var/tmp`, `AppData\Local\Temp`).
  - Flag outbound connections to raw public IPs with no matching DNS query, connections on known C2/backdoor ports (`4444`, `1337`, `5555`, `6667`, `31337`), and sustained background upload traffic (`> 500 KB/s`) from non-browser/non-sync processes.
  - Map every remote IP to its organization via `data/asn.bin` so users see who owns the server their laptop is talking to (e.g., *Microsoft*, *Apple*, *Cloudflare*, or an unknown hosting provider).
- **Interactive Search & PDF Export (`web/` & `internal/report/pdf.go`):**
  - Render a sortable **Laptop Apps & Open Ports** table in the UI with live search/filter input, per-app Download/Upload speeds, one-click Copy buttons, and safe external lookup links (`Search Process`, `Check IP`, `Lookup Port`).
  - Add `host_security` as a selectable section in `GET /api/report/pdf` (with IP/username redaction support when `redact=true`).
