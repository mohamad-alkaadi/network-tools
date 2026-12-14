# CLAUDE.md — NetPulse Home Network Assessment Tool

## Project Mission
Build **NetPulse**, a cross-platform (**Linux**, **Windows 10/11**, **macOS**) home network assessment, speed-testing, and remote-diagnosis PDF reporting tool compiled into a **single standalone executable** with an embedded local web dashboard (`http://localhost:8080`, accessible from phones/tablets on the same LAN).

## Hard Non-Negotiable Constraints
1. **Zero AI APIs & 100% Local Execution:** Every diagnosis, verdict, and plain-English fix must come from deterministic rules and `data/benchmarks.json`. Never call external LLM APIs. Offline LAN/Wi-Fi/cable/printer diagnostics and PDF exports must work even when the internet is completely disconnected.
2. **Ultra-Low Memory Footprint (< 35 MB RSS):** Use **Go 1.23+** with `//go:embed` for `web/` and `data/`, pure-Go SQLite (`modernc.org/sqlite`), and pure-Go PDF generation (`codeberg.org/go-pdf/fpdf`)—never bundle headless browsers or C dependencies. Follow `.claude/skills/memory-efficiency/SKILL.md` strictly.
3. **Cross-Platform Parity (Windows 10/11, macOS, Linux):** Isolate all OS-specific shell/syscall logic inside `internal/platform/` using Go build tags (`_windows.go`, `_darwin.go`, `_linux.go`).
4. **Simple, Beautiful, Uncluttered UI:** Follow `.claude/skills/simple-responsive-ui/SKILL.md`. Keep the interface calm, minimal, and touch-friendly across phones, tablets, and desktops. Every metric must be clickable for a `Good / Fair / Bad` verdict, every feature card must have a `?` help popover, and users must be able to export PDF reports for the full scan or any individual section.
5. **Remote-Ready PDF Reports:** Follow `.claude/skills/pdf-reporting/SKILL.md` so users can generate clean, structured PDF reports (for all sections or selected sections) to send to a remote troubleshooter or ISP technician.

## Build & Verification Commands
- Run locally: `go run ./cmd/netpulse`
- Run tests with race detector: `go test -race ./...`
- Check memory profile during scan + PDF export: `go test -memprofile=mem.out ./internal/probes ./internal/report && go tool pprof -top mem.out`
- Cross-compile release binaries:
  - Linux: `GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o dist/netpulse-linux-amd64 ./cmd/netpulse`
  - Windows 10/11: `GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o dist/netpulse-windows-amd64.exe ./cmd/netpulse`
  - macOS (Apple Silicon & Intel): `GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o dist/netpulse-macos-arm64 ./cmd/netpulse` and `GOOS=darwin GOARCH=amd64 go build -ldflags="-s -w" -o dist/netpulse-macos-amd64 ./cmd/netpulse`

## Architectural Rules
- Keep `cmd/netpulse/main.go` thin: parse CLI flags (`--port`, `--headless`, `--watchdog`), initialize SQLite, start the HTTP/SSE server, and open the default browser.
- Stream real-time scan progress to the UI over Server-Sent Events (`/api/events`).
- Graceful permission fallback: if run without root/Administrator privileges, fall back from raw ICMP sockets to unprivileged UDP/TCP probes and note skipped low-level checks clearly in both the UI and PDF reports.

## Installed Plugins & Workflow Rules
Use the active Claude Code plugins across every phase while respecting the zero-bloat constraints above:
1. **Planning & TDD (`Superpowers`):** Before writing implementation code for any phase, create a clear modular plan and write unit/table-driven tests first (especially for `internal/engine/`, binary OUI/ASN lookups, and OS output parsers).
2. **UI Craft (`design-superpowers` & `Website Design`):** Apply clean typography, calm daylight/dark color palettes, generous whitespace, and touch-friendly mobile/desktop layouts to `web/`—**strictly using vanilla HTML, CSS, and JS** (no React, Tailwind CLI, or npm toolchain).
3. **Security Hardening (`Claude Security plugin`):** Audit all `os/exec` calls (strictly using argument slices, never shell strings), validate all HTTP query/form inputs (`scan_id`, `sections`, room names), protect local HTTP endpoints against DNS rebinding/CSRF, and escape all dynamic strings rendered in the web UI and PDF reports.
4. **Phase-Gate Audits (`code-review` & `AI Skills`):** Run a thorough code and QA review at the end of each phase before moving to the next phase.
