---
name: memory-efficiency
description: Enforces strict low-RAM (< 35 MB RSS) engineering patterns in Go, zero-buffer streaming speed tests, compact binary lookup tables, and bounded concurrency.
---

# Memory Efficiency & Low-RAM Architecture Rules

NetPulse must stay lightweight enough to run continuously on low-end laptops or Raspberry Pi home servers without slowing down the user's machine. **Target ceiling: under 35 MB Resident Set Size (RSS) during a full scan and under 18 MB idle.**

## 1. Zero-Buffer Streaming Speed Tests
- **Never** allocate large byte slices (`[]byte`) for multi-megabyte downloads or uploads.
- For download tests, pipe `resp.Body` directly into `io.Copy(io.Discard, resp.Body)` while counting bytes atomically (`atomic.AddInt64`).
- For upload tests, reuse a single pre-allocated 64 KB `sync.Pool` buffer wrapped in a custom `io.Reader` that streams until the 10-second timer expires.

## 2. Compact Binary Data Tables (No Huge JSON/Maps in RAM)
- Never load large text/JSON files for IEEE MAC OUI vendors or IP-to-ASN mappings into Go `map[string]string` structures (which consume 80–150 MB of heap overhead).
- Pre-pack `data/oui.bin` (sorted 3-byte MAC prefixes + fixed/offset vendor names) and `data/asn.bin` (sorted `uint32` IP start/end ranges + ASN labels) and perform **O(log n) binary search** directly over the embedded `[]byte` slice (`//go:embed`) with **zero heap allocations**.

## 3. Bounded Goroutines & Ring Buffers
- Cap all network scanners (ARP/port/mDNS probes) with a semaphore channel (`maxConcurrency = 32`).
- Store live chart points (ping, speed samples, broadcast rates) in fixed-size circular ring buffers (`[120]float64`) rather than unbounded slices (`append`).
- Configure SQLite (`modernc.org/sqlite`) with `PRAGMA cache_size = -2000;` (2 MB max cache), `PRAGMA journal_mode = WAL;`, and `PRAGMA synchronous = NORMAL;`.

## 4. Runtime Memory Guardrails
- Call `debug.SetMemoryLimit(40 * 1024 * 1024)` (40 MiB soft limit) at startup in `main.go` so the Go garbage collector keeps heap growth tightly bounded.
- Build binaries with `-ldflags="-s -w"` to strip symbol tables and minimize disk/memory footprint.
