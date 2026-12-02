---
version: 1
slug: "web-console-html"
primary_target: "web/console.html"
related_targets: ["web/index.html"]
---

# Surface Brief — API Console (live gateway workbench)

- **Scope:** `web/console.html` (+ `console.js`, `console.css`); replaces the 34-button live runner on `web/index.html`, which becomes a short teaser linking here.
- **Visitor mode:** Operate. The visitor picks a live call, adjusts the request, reads the response, and follows faults into the Trace Oracle.
- **Audience & job:** backend/platform engineers poking the real Netlify Function (the Rust proxy compiled to WebAssembly): gateway, Sudoku, Trace Oracle, EsotericBridge protocols, legacy middleware sandboxes. Frequent re-sends with small changes; binary responses (WAV, pcap, tape records) must be inspectable and downloadable.
- **Constraints:** zero build step, site nav and design system unchanged, no secret Variaattori endpoint in the catalog, works without login, keyboard-operable, mobile stacks to one column.

## Direction contract

- **THESIS:** A calibrated bench instrument, not a button wall: one selected call, one editable request, one honest response, in three fixed bays. Refuses the grid of numbered buttons and the dump-everything output pre.
- **OWN-WORLD:** the site's world unchanged: cool steel page ground (#F1F4F9, DESIGN.md Page Ground) and a ruled spec-sheet catalog, matte anthracite bays for request/response instruments, hairline ink rules, Signal Vermilion only for Send and faults, Prussian Cobalt for selection and PQ-TLS, emerald for 2xx telemetry; JetBrains Mono for wire data, Source Sans 3 for labels.
- **STORY:** The visitor finds a call by group or search, sees exactly what will be sent (method, URL, query params as editable fields, body), sends it, reads status/timing/headers and the body in the right lens (text, hex, listing, audio), follows an opaque Trace ID into the Oracle in one click, and re-runs anything from history.
- **FIRST VIEWPORT:** Page title strip with endpoint base and a one-line status; below, a three-column bench: grouped catalog (left, ~22%), request bay (middle, ~34%) with Send as the only vermilion control, response bay (right, ~44%) already showing a real response from a first auto-run call so the screen is never empty; history rail under the bench.
- **FORM:** Three-pane workbench, chosen by the user from two structures (option 1 of 2); seed:8bdf6b4fa8b4aa6d (inherited site world, from web-index-html.md) — "Three-pane workbench (Recommended)".
- **FINISH:** unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
