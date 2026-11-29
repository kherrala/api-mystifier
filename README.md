# API Mystifier (`v1.999.0`)

> *"The next best thing since SOA architecture and Enterprise API Management."*

**API Mystifier** is a high-performance, zero-dependency Rust reverse proxy built directly on raw TCP sockets (`std`) with a bounded multithreaded worker pool. It sits in front of any innocent HTTP/1.1 REST/JSON upstream API and transforms it into a 1999 enterprise mainframe gauntlet—while remaining **100% deterministic, cryptographically verifiable, and debuggable** via its separate Trace Oracle API.

This repository also ships with:
- A **Local Reference Implementation** of both the clean REST/JSON upstream server (`reference-server`) and a narrated 5-act client (`reference-client`) plus a one-command demo script (`scripts/run-local-demo.sh`).
- A **High-Energy Netlify Marketing & Interactive Playground Website** (`web/` + `netlify.toml`) ready to deploy directly from Git on Netlify with zero build dependencies.

---

## Architecture & Torture Stack

| Layer | Module | What It Inflicts |
|---|---|---|
| **Inverted HTTP & Hostile Caching** | [src/protocol.rs](src/protocol.rs) | Writes (`POST/PUT/PATCH/DELETE`) MUST travel via wire **`GET` with body** and demand `Cache-Control: public, max-age=31536000, immutable` + `If-None-Match: "ALWAYS-MUTATE-1999"`. Trivial reads MUST use wire **`POST`** and receive negative **`Age: -42`**. Rejects modern `User-Agent`s (`curl`, `Postman`, `reqwest`). |
| **Chunked HTTP Request Encoding** | [src/protocol.rs](src/protocol.rs) | Full streaming chunked request parser. In `mandatory-cics` mode, forbids `Content-Length` and requires `Transfer-Encoding: chunked` (even over `HTTP/1.0`!) with `<=64B` chunks, `;cics=ok` extensions, and `X-Chunk-Trailer-MD4` trailer. |
| **Transport HTTP HMAC Headers** | [src/protocol.rs](src/protocol.rs) | `legacy-double-mac` (epoch-derived HMAC-SHA1 over reversed method & value-length-sorted headers), `split-header-mac` (Base32 `X-Auth-Mac-Left` + reversed-hex `X-Auth-Mac-Right`), and `custom-header-hmac` (`hmac-md2`, `hmac-md4`, `hmac-md5`, `hmac-sha1`, `hmac-sha256`). |
| **Antique MD2 & MD4 Crypto** | [src/crypto.rs](src/crypto.rs) | Pure-Rust RFC 1319 **MD2** (256-byte Pi S-box + checksum), **HMAC-MD2**, RFC 1320 **MD4**, **HMAC-MD4**, MD5, SHA-1, SHA-256, and unpadded Base32. **Holy Trinity** digest mode requires MD5 (decoded XML) + MD4 (wire bytes) + MD2 (JSN-99 payload). |
| **12-Namespace SOAP + XML-DSig** | [src/soap_xmldsig.rs](src/soap_xmldsig.rs) | 12 mandatory custom namespaces sorted strictly **Z-to-A** on `<soapenv:Envelope>`, internal DTD entity ritual (XXE-safe), WS-Addressing, ebXML 2.0, ESB RoutingSlip, Governance, COBOL Copybook, Microfiche Audit, Department of Redundancy Department, WS-Security 1.0, and Exc-C14N XML-DSig (`sha1`, `md4`, or `md2`) with 16-col CRLF Base64 wrapping. |
| **Stacked BOM Multi-Encodings** | [src/encoding.rs](src/encoding.rs) | Bans plain UTF-8. Supports `stacked-utf16` (UTF-16LE requests / UTF-16BE responses), `utf7` (RFC 2152 `+/v8-`), `ebcdic-037` (IBM CP037 + `0x0E 0x0F`), `utf32be`, `mixed-line` (alternating UTF-16LE / ISO-2022 Latin-1 per line), and `temporal`. |
| **Broken JSON (`JSN-99`)** | [src/broken_json.rs](src/broken_json.rs) | Explicitly rejects valid RFC 8259 JSON; bidirectionally transcodes `/* SCHEMA-REV: 1999.4 */ {'k' => \`v\`,};` to/from clean upstream JSON. |
| **4-Phase Random-Expiry Sessions** | [src/session.rs](src/session.rs) | `HELLO_INIT` → `CHALLENGE_SOLVE` → `BIND_CONTEXT` (`I-ACCEPT-ARBITRARY-EXPIRATION`) → `ACTIVATE_LEASE`, rolling `X-Session-Step-Token`, hidden random TTL, and spontaneous mid-session eviction. |
| **9×9 Sudoku Aptitude Gate** | [src/sudoku.rs](src/sudoku.rs) | `POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle` issues randomized one-time 9×9 Sudoku grids; requests must submit `X-Sudoku-Challenge-Id` + pipe-delimited `X-Sudoku-Solution`. |
| **Quantum-Resistant Enterprise TLS** | [src/pqtls.rs](src/pqtls.rs) | `--pq-tls-mode disabled \| edge-policy \| native-lattice \| hybrid-dual`. Includes a **native pure-Rust Ring-LWE KEM (mod 3329, n=256)** + SHA-256-CTR + HMAC-SHA256 TLS-1.3-style encrypted transport (`PqTlsStream`), plus Edge PQC policy rejecting classical `X25519` (`E-2501`) and demanding `X25519MLKEM768` + `X-Quantum-Readiness-Pledge: HARVEST-NOW-DECRYPT-NEVER-1999` (while still tunneling 1989 MD2 inside!). |
| **Opaque Trace Oracle & Catalog** | [src/catalog.rs](src/catalog.rs) | Failures return `HTTP/1.0 200 OK` with ONLY `X-Trace-Id`. Query `POST /cgi-bin/TraceOracle.asmx?op=LookupTrace` to get the catalog code, confusing explanation, and exact debug clue (expected signature prefixes, formulas, and headers) before archival to 9-track magnetic tape. |

---

## Local Reference Implementation Demo

Run the entire self-contained 5-act reference demonstration (clean REST/JSON upstream + `api-mystifier` + narrated `reference-client`) in one command:

```bash
chmod +x scripts/run-local-demo.sh
./scripts/run-local-demo.sh
# Or directly:
cargo run --release --bin reference-client -- --self-contained
```

Or run all three components in separate terminals to inspect logs live:

```bash
# Terminal 1: Clean REST/JSON Reference Upstream Server
cargo run --release --bin reference-server -- --listen 127.0.0.1:9000

# Terminal 2: API Mystifier Proxy (try --cruelty 1..5 or individual flags)
cargo run --release --bin api-mystifier -- \
  --listen 127.0.0.1:8080 \
  --upstream 127.0.0.1:9000 \
  --encoding ebcdic-037 \
  --chunked-mode mandatory-cics \
  --digest-mode holy-trinity \
  --xmldsig-alg md4

# Terminal 3: Narrated Reference Client OR Interactive Penitent Client
cargo run --release --bin reference-client -- --proxy 127.0.0.1:8080
cargo run --release --bin mystifier-client -- catalog --proxy 127.0.0.1:8080
```

Run the complete unit & end-to-end integration test suite:
```bash
cargo test
```

---

## Netlify Website & Live Serverless Sample API (`netlify.toml` + `web/` + `netlify/functions/`)

The repository deploys BOTH the high-energy marketing/playground site (`web/`) AND the **Rust proxy itself, compiled to WebAssembly**, as a Netlify Function via [`netlify.toml`](netlify.toml). There is one implementation: `netlify/functions/mystifier.mjs` is only a shim that turns the Netlify `Request` into raw HTTP bytes, runs them through `InMemoryGateway` in `netlify/wasm/api_mystifier.wasm`, and turns the raw response back into a `Response`. It also gives Rust a clock, entropy and synchronous HTTP for upstream calls (a worker thread runs `fetch` while the function waits on `Atomics.wait`).
- **Build command**: `make wasm` (`cargo build --lib --release --target wasm32-unknown-unknown`, zero crates, no wasm-bindgen)
- **Publish directory**: `web`
- **Functions directory**: `netlify/functions` (zero `npm install` required!)
- **Proxy flags on Netlify**: `WASM_PROXY_ARGS` in the shim, the same flags as the native binary (`--upstream embedded` serves the reference inventory API in-process)
- **Live Netlify Sample API Endpoints**:
  - `GET  /cgi-bin/GatewayServlet.asmx?WSDL` — Live WSDL 1.1 contract
  - `POST /cgi-bin/GatewayServlet.asmx` — 4-phase stateful handshake & inverted read calls
  - `GET  /cgi-bin/GatewayServlet.asmx` — Inverted write calls (smuggle wire bytes in `X-Get-Write-Body-Base64` to work around Netlify Edge stripping raw `GET` bodies!)
  - `POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle` — Live randomized 9×9 Sudoku Proof-of-Humanity generator
  - `POST /cgi-bin/TraceOracle.asmx?op=LookupTrace` & `?op=ListCatalog` — Live opaque Trace-ID lookup & catalog
  - `ANY  /api/*` — Rejects direct REST access with an opaque Trace ID (`E-1003`)

Run the automated Netlify sample API test suite locally:
```bash
make web-check
make netlify-test
```
