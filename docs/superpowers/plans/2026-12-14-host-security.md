# host_security Module Plan

**Goal:** Laptop security, open ports and per-app traffic as a twelfth section (scan, live view, rules, PDF, UI).
**Spec:** `.claude/skills/network-diagnostics/SKILL.md` Module 12, plus the request of 2026-12-14.
**Execution:** inline, test first. No commits unless asked.

## Constraints
Peak RSS < 35 MB; standard library only; argument slices only; every external command limited to 3 s;
no command lines are collected (they can hold secrets); runs unprivileged.

## Data flow
`platform.Sockets` + `platform.TrafficCounters` (two samples) -> `probes.CollectHost` (adds ASN and reverse DNS)
-> `engine.ScoreHost` (rules from benchmarks.json) -> `model.HostReport` -> section metrics and tables, `GET /api/host`, PDF, UI.

## Tasks
1. **Parsers** (`internal/platform/parse_sockets.go`, tests first): `ss -tuanpi`, `/proc/net/*`, PowerShell JSON,
   `netstat -ano` + `tasklist`, `lsof -F`, `netstat -an`, `nettop` CSV.
2. **Collectors** (`sockets_{linux,windows,darwin}.go`, `estats_windows.go`).
3. **Rules** (`internal/engine/hostsec.go`, tests first) and dictionary entries (`cmd/genassets/benchmarks.go`).
4. **Probe** (`internal/probes/host_security.go`), section key, `GET /api/host`, redaction.
5. **UI** (`web/host.js`): card, search, sort, live refresh, inspector, copy, external lookups, PDF, `?`.
6. **Verify:** race tests, peak RSS, live UI, security and code review, release build.

## Platform limits to state in the report
- Linux: speeds are TCP only (no per-socket UDP/QUIC counters); other users' processes need root.
- Windows: no per-process network counter exists unprivileged; speeds use TCP ESTATS and need Administrator.
- macOS: `lsof` hides other users' sockets; `netstat` supplies their ports without an owner.

## Review focus
- A busy browser must not be Suspicious (CDN addresses without reverse DNS).
- NetPulse itself must not be flagged (it listens on all addresses).
- Ephemeral UDP client sockets are not "open ports".
- Offline: no reverse-DNS rule, everything else works.
- Usernames with spaces in Windows paths are fully redacted.
