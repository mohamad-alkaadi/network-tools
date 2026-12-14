---
name: pdf-reporting
description: Builds pure-Go, low-memory PDF diagnostic reports supporting full-scan exports, single-section exports, custom multi-section bundles, and privacy redaction for remote troubleshooting.
---

# Pure-Go PDF Report & Remote Diagnosis Specification

Implement `internal/report/pdf.go` using **`codeberg.org/go-pdf/fpdf`** so PDF generation requires zero external binaries, works offline on Windows/macOS/Linux, and consumes less than **3 MB of transient memory**.

## 1. HTTP Endpoint & Section Filtering
Expose `GET /api/report/pdf` accepting query parameters:
- `scan_id`: ID of the saved SQLite scan (defaults to the latest scan).
- `sections`: Comma-separated list of section keys or `all` (e.g., `sections=all`, `sections=wifi`, `sections=cable,isp,speed`).
  - Valid section keys: `speed`, `multihop`, `wan`, `wifi`, `cable`, `devices`, `printers`, `call_dns`, `transit_interception`, `security`, `watchdog`.
- `redact`: Boolean (`true` / `false`). When `true`, masks the public IP address (`203.0.113.xxx`), local Wi-Fi SSID names, and device MAC addresses (retaining only the 3-byte OUI vendor prefix) so users can safely share PDFs over chat or email.

Set proper download headers:
- `Content-Type: application/pdf`
- `Content-Disposition: attachment; filename="netpulse-report-<scope>-<YYYY-MM-DD>.pdf"`

## 2. UI Export Controls (Simple & Touch-Friendly)
1. **Top Summary Bar:** Primary button **`Download Full PDF Report`** + secondary **`Custom PDF...`** button (opens a simple checkbox modal to pick specific sections + toggle *"Hide Public IP & Wi-Fi Name"*).
2. **Per-Section Card Header:** Every diagnostic module card includes a compact **`PDF`** download icon button right next to the `?` help button. Clicking it immediately downloads a focused 1–2 page PDF for that section alone (e.g., `netpulse-report-wifi-2026-12-14.pdf`).

## 3. PDF Document Structure (Designed for Remote Diagnosis)
Structure every generated PDF so both a non-technical family member and a remote network engineer get everything they need in one document:

1. **Report Header & Environment Block:**
   - Title (`NetPulse Network Assessment Report`), Scope badge (`Full Scan` or `Focused Section: <Name>`), Scan Timestamp, Host OS & Architecture, Local Interface Type (`Wi-Fi` / `Ethernet`), Detected WAN Medium (`Fiber`, `Coax`, `DSL`, `5G/Satellite`), Gateway IP, and ISP ASN/Name.
2. **Executive Verdict & Top Priority Fixes:**
   - Color-coded overall status banner (`HEALTHY`, `NEEDS ATTENTION`, or `PROBLEM FOUND`).
   - Numbered list of plain-English **Actionable Fixes** for the selected section(s).
3. **Section-by-Section Metric Tables:**
   - Clean, auto-paginated tables showing: **Metric Name**, **Measured Value**, **Healthy Normal Range** (adjusted for WAN type), and **Status (`GOOD` / `FAIR` / `BAD`)**.
4. **Remote Engineer Technical Appendix (Per Selected Section):**
   - Include raw diagnostic evidence relevant to the exported section(s) so a remote troubleshooter does not need to ask follow-up questions:
     - `multihop` / `transit_interception`: Full hop-by-hop MTR table (Hop #, IP, ASN, Loss %, Avg/Worst/Jitter ms), TLS root CA issuers, DoH vs. UDP-53 comparison.
     - `wifi`: Nearby BSSID channel congestion table, negotiated channel width, encryption type, and Room-by-Room walk-through measurements.
     - `cable`: Both laptops' negotiated PHY speeds (`1000 Mbps` vs `100 Mbps`), NIC CRC/drop counters, and bidirectional throughput/loss results.
     - `devices`: Discovered LAN hosts table (IP, Vendor, Connection Type, Measured Upload/Download Mbps).
     - `security`: Open ports, protocol safety grades (`SSH-2.0`/`TLS 1.3` vs `Telnet`/`HTTP`), and UPnP WAN port forwards.
5. **Footer:** Page numbers (`Page X of Y`) and NetPulse version + deterministic rule engine version.
