---
name: simple-responsive-ui
description: Defines the clean, minimalist, multi-screen UI design system, interactive click-to-inspect value drawer, universal "?" help popovers, QR code mobile pairing, and benchmarks.json schema.
---

# Simple, Beautiful & Multi-Screen UI Specification

Design the frontend (`web/index.html`, `web/styles.css`, `web/app.js`) using **vanilla HTML5, modern CSS (Grid/Flexbox + CSS custom properties), and modular ES6 JavaScript**—zero Node/npm build step required, under 60 KB total gzipped.

## 1. Visual Design System (Calm, Simple & Uncluttered)
- **Aesthetic:** Clean daylight-first card layout with an automatic dark-mode toggle (`prefers-color-scheme`), generous spacing (`16px–24px` gaps), rounded `12px` cards, subtle `1px` borders, and system UI typography (`Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif`).
- **Progressive Disclosure (No Wall of Jargon):**
  - **Top Hero Card:** Single overall network health score (`Healthy`, `Needs Attention`, or `Problem Found`), detected connection type badge (e.g., `Fiber`, `Coax Cable`, `DSL/Landline`, `5G`), **Download / Upload / Ping** big numbers, and one primary button: **`Run Full Check`**.
  - **Top 3 Actionable Fixes:** Plain-English cards telling the family exactly what to fix first (e.g., *"Your office wall port is running at 100 Mbps instead of 1000 Mbps — check the cable"*).
  - **Clean Module Grid:** Collapsible/scannable cards for *Speed & Bufferbloat*, *Path & ISP Transit*, *Wi-Fi & Room Test*, *In-Wall Cable Test*, *Connected Devices & Speeds*, *Printers*, and *Security & Monitoring*.

## 2. Multi-Screen Responsiveness
- **Desktop (`>= 1024px`):** 2-to-3 column responsive grid, right-hand slide-over inspector drawer (`380px` wide), and header QR code for instant phone pairing.
- **Tablet (`768px – 1023px`):** 2-column grid with touch-friendly `44px` tap targets.
- **Phone (`< 768px`):** Single-column layout, bottom-sheet inspector modal, horizontally scrollable device table, and a sticky bottom action bar with **`Run Full Check`** and **`Test This Room`** buttons so family members can walk room-to-room testing Wi-Fi on their phone.

## 3. Click-Any-Value Inspector (`Good / Fair / Bad`)
- Every metric, latency, speed, channel, and status badge in the UI must have `data-metric-id="<id>"` and subtle hover/tap affordance.
- Clicking any value opens the **Value Inspector Drawer / Bottom Sheet** populated from `data/benchmarks.json`:
  1. **Status Pill:** `GOOD` (emerald), `FAIR` (amber), or `BAD` (coral red).
  2. **Your Value vs. Normal Value:** Shows the measured number alongside the healthy target range *tailored to the detected WAN medium* (Fiber vs. Coax vs. DSL vs. 5G).
  3. **What It Means & How to Improve It:** Clear 2-sentence explanation plus numbered fix steps.

## 4. Universal `?` Help Popover on Every Feature
- Every card header and technical section includes a clean circular `?` button (`aria-label="Explain this feature"`).
- Clicking `?` opens a lightweight popover with three consistent sections:
  - **What this checks**
  - **Why it matters**
  - **How to improve it**

## 5. Dual Report Export & Before/After Fix Verification
- **Family Summary:** Simple printable/shareable summary of problems and fixes.
- **ISP Proof Report:** Technical timestamped report with hop-by-hop packet loss, modem signal levels, and speed logs to show an ISP technician.
- **Verify Fix Button:** Compares the latest SQLite scan against the previous baseline scan with green/red metric deltas (`94 Mbps -> 940 Mbps`).
