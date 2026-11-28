# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Senior backend engineers, API architects, platform engineers, and technical leaders who appreciate deadpan satirical enterprise-architecture humor backed by real, runnable zero-dependency Rust protocol engineering and live serverless endpoints. Visitors evaluate API Mystifier for entertainment, technical curiosity, local demo exploration, live API testing, browsing satirical enterprise hardware appliances, and reading 22 thought-leadership/walkthrough articles.

## Product Purpose

API Mystifier is a zero-dependency pure-Rust reverse proxy (and accompanying live Netlify serverless gateway + static marketing site) that transforms clean modern REST/JSON APIs into ruthlessly over-engineered 1999 enterprise mainframe rituals—while returning enough diagnostic truth through its separate Trace Oracle that a determined engineer can actually fix their HTTP client to succeed.

Success for the web presence means visitors immediately grasp both the deadpan comedic premise ("enterprise SOA/mainframe hostility as a feature") and the genuine engineering depth behind it, interact with the live playgrounds and Netlify API, browse and submit Form 88-B hardware appliance orders to `kyosti.herrala@gmail.com`, and explore all 22 engineering blog articles effortlessly across desktop and mobile.

## Positioning

Unlike ordinary satirical landing pages that are pure mockups, every protocol nightmare API Mystifier advertises is genuinely implemented and deterministically verifiable: inverted HTTP/1.0 `GET`-with-body writes, 12 reverse-alphabetical SOAP namespaces, stacked multi-BOM EBCDIC-037 / UTF-7 / UTF-16 encodings, `JSN-99` (rejecting valid RFC 8259 JSON), authentic 1989 MD2 / 1990 MD4 digests, 4-phase randomly expiring sessions, a 9×9 Sudoku Proof-of-Humanity gate, a native pure-Rust Ring-LWE post-quantum lattice TLS tunnel (`q=3329`), an APL request middleware interpreter with clickable IBM 2741 glyph keyboard, and an opaque Trace Oracle with 9-track tape archival.

## Operating Context

- Three dedicated static web pages deployed on Netlify from `web/`:
  - `/` ([web/index.html](web/index.html)): Landing page with interactive Cruelty Level ROI calculator, JSON→JSN-99/SOAP/Hex Mystification Studio, 9×9 Sudoku Gate demo, Opaque Trace Oracle simulator & searchable Error Catalog, Live Netlify Serverless API runner, APL Middleware Studio & custom APL glyph keyboard, Hardware & Blog previews, Professional Services & MYSTICON '26 CFP form, Local Reference Demo commands, and satirical licensing tiers.
  - `/marketplace` ([web/marketplace.html](web/marketplace.html)): Dedicated Hardware Appliance Marketplace showcasing 5 certified esoteric hardware appliances with real studio product photography, interactive requisition cart, and Form 88-B order dispatch emailing `kyosti.herrala@gmail.com` via Netlify Forms + `/submit-order`.
  - `/blog` ([web/blog.html](web/blog.html)): Dedicated 22-article Engineering Blog with category filtering, live search, hash deep-linking, and article reader modal with runnable code snippets.
- Zero external frontend build pipeline or npm dependencies: plain HTML, CSS, and vanilla JS served directly from `web/` alongside Netlify Functions v2 (`netlify/functions/mystifier.mjs`, `netlify/functions/order.mjs`).

## Capabilities and Constraints

- Preserve all working interactive controls, element IDs, live Netlify API calls (`/api/v1/items`, `/cgi-bin/GatewayServlet.asmx`, `/cgi-bin/SudokuGate.asmx`, `/cgi-bin/TraceOracle.asmx`), Form 88-B submission (`POST /` Netlify Forms + `POST /submit-order` → `kyosti.herrala@gmail.com`), and all 22 articles in `web/blog-data.js`.
- Keep the secret Variaattori proxy endpoints (`/salainen/variaattori/*`, `/cgi-bin/SalainenVariaattori.asmx`) out of the public marketing homepage.
- Keep `netlify/functions/` strictly free of test files or dots in filenames.
- Maintain zero external npm build steps (`publish = "web"`, `command = ""` in `netlify.toml`).

## Brand Commitments

- Name: **API MYSTIFIER™** (`v1.999.0`, badge `ESB/99`).
- Voice: Deadpan 1999 enterprise mainframe / SOA executive authority colliding with genuine systems-programming rigor.
- Visual assets on hand: 5 web-optimized studio hardware photos (`960×536` JPEG, 92–132 KB each) in `web/images/`:
  - `web/images/hw-quantum-tape.jpg` (Q-TAPE-3329™ Cryo Ring-LWE & 9-Track Archiver)
  - `web/images/hw-rack-esb99.jpg` (MYSTIFIER-9000™ 4U Rackmount XML Appliance)
  - `web/images/hw-sudoku-hsm.jpg` (SUDOKU-HSM-81™ Proof-of-Humanity Accelerator)
  - `web/images/hw-apl-keyboard.jpg` (TYPE-APL-1979™ Mechanical Middleware Keyboard)
  - `web/images/hw-ebcdic-dongle.jpg` (EBCDIC-037-PRO™ Parallel-Port BOM Injector)

## Evidence on Hand

- Working pure-Rust proxy, reference server, and reference client in `src/`.
- Live deployed Netlify serverless sample API (`netlify/functions/mystifier.mjs`) and hardware order dispatch function (`netlify/functions/order.mjs`), verified with 6 passing automated tests in `tests/netlify_mystifier.test.mjs`.
- 5 real rendered studio hardware appliance images in `web/images/*.jpg`.
- 22 full blog articles with runnable wire code snippets in `web/blog-data.js`.
- Note: Customer testimonials, hardware pricing, conference dates, and licensing tiers are explicitly satirical product copy (preserved as-is).

## Product Principles

1. **Deadpan Institutional Authority**: Present absurd mainframe hostility with the straight-faced graphic rigor of a flagship technical standards body or precision hardware catalog—never cartoon novelty or generic neon hacker clichés.
2. **Real Proof Over Claims**: Every interactive console, live Netlify endpoint, hex dump, Sudoku grid, APL evaluator, and order receipt works for real right in the browser.
3. **Every Page Earns Its Mode**: Home persuades and demonstrates; Marketplace showcases physical hardware and converts cleanly into Form 88-B; Blog optimizes editorial discovery and long-form reading across 22 articles.
4. **Zero-Dependency Portability**: Pure HTML/CSS/JS + self-hosted or clean web typography with fast load times and crisp responsiveness from 375px phones to 1440px+ monitors.

## Accessibility & Inclusion

- WCAG AA contrast (`>= 4.5:1` body text, `>= 3:1` large text and UI controls) across all surfaces and interactive states.
- Full keyboard navigation, visible focus rings, associated form labels, `aria-live` feedback, and `prefers-reduced-motion` compliance.
