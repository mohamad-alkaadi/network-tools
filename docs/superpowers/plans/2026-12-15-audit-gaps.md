# Audit Gap Closure Implementation Plan

> Executed natively in one session, test-first, one commit per task.

**Goal:** Close the remaining audit gaps without new dependencies and with peak RSS under 35 MB.

**Spec:** the task list in the request of 2026-12-15 (six numbered areas).

**Global Constraints:** no AI/LLM calls; pure Go (CGO off); OS code only in `internal/platform`;
`os/exec` with argument slices; validate every HTTP input; every new dynamic string is
redacted in PDFs and added to the DOM as text.

## Decisions

| Area | Decision |
|---|---|
| RDP | Grade `Review / Exposed`; new metric `security.review` (never worse than fair) |
| SSH | Read the server's KEXINIT; flag `diffie-hellman-group1-sha1`, `3des-cbc`, `arcfour*` |
| SMB | Offer 3.1.1 with preauth + encryption contexts; report dialect and encryption |
| Router HTTP | Visible password form stays `UNSAFE`; any other plain HTTP page on the gateway is `Review / Unencrypted Admin` |
| Persistence | `settings(key,value)` table: `watchdog`, `medium`, `peer`, `printer_target` |
| TCP fallback | A refused connection counts as a round trip; ports 443 then 80 |
| Upload | Ordered list of endpoints, verified by hand before use |
| Cable | Protocol `NPLT3`; UDP stream is requested over PIN-checked TCP and only sent to that TCP peer's address |
| Isolation | Optional peer IP; unresolved ARP with a reachable gateway confirms isolation |
| Call | STUN Binding (60-byte payload) → DNS → TCP connect |
| Root CAs | `x509.SystemCertPool` as explicit roots; locally trusted non-public root = interception |
| Windows Wi-Fi | `wlanapi.dll` structures parsed by pure functions (testable on Linux) |
| Click-to-inspect | `engine` grades table cells; the UI only renders |

## Not possible, to be reported

- Per-host byte counts over SNMP: no standard MIB has them. Only the TR-064/UPnP Hosts extension is polled.
- IPv6 path MTU on Windows: `ping` cannot forbid fragmentation for IPv6.
- CoreWLAN, `wlanapi` and `QueryFullProcessImageNameW` paths cannot be run on this Linux machine.

## Tasks

1. Security: `probes/security.go`, `probes/sshsmb.go`, engine benchmarks, PDF/UI colours.
2. Persistence, TCP fallback, upload fallback: `store`, `server`, `probes/multihop.go`, `watchdog.go`, `speed.go`.
3. Cable, call/QUIC, printer, IPv6, root CAs: `probes/lantest.go`, `voip.go`, `printers.go`, `transit.go`.
4. Collectors: `platform` (wlan, processes, CoreWLAN, iw scan), sustained upload, per-host rates.
5. UI: `engine/cells.go`, `web/`.
6. Verify: `go test -race`, vet ×3, RSS of full scan + PDF, five binaries, checksums, review.

## Review Focus

- A device that answers a protocol with truncated or hostile bytes (SSH, SMB, STUN, WLAN structures) must not panic.
- A peer running the previous release must be reported as such, not as isolation.
- A hop that drops both ICMP and TCP must stay ungraded, never 100% loss.
- A saved setting that is corrupt or out of range must be ignored at startup.
- Redacted reports must not leak through new tables or notes.
