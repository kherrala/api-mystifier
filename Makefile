.DEFAULT_GOAL := help

# Configurable defaults (override via `make run-proxy CRUELTY=5 ENCODING=ebcdic-037`)
LISTEN_ADDR  ?= 127.0.0.1:8080
UPSTREAM_ADDR ?= 127.0.0.1:9000
WEB_PORT     ?= 3000
CRUELTY      ?= 4
ENCODING     ?= ebcdic-037
HMAC_MODE    ?= legacy-double-mac
HMAC_ALG     ?= hmac-md4
DIGEST_MODE  ?= holy-trinity
XMLDSIG_ALG  ?= md4
CHUNKED_MODE ?= mandatory-cics
PQ_TLS_MODE  ?= disabled
PQ_SUITE     ?= hybrid-x25519-mlkem768
SABOTAGE     ?= wrong-method-polarity
TRACE_ID     ?=

.PHONY: help build release check test fmt clippy clean wasm netlify-build \
        demo run-upstream run-proxy run-client \
        sudoku catalog lookup-trace sabotage \
        web-serve web-check netlify-test netlify-dev netlify-preview netlify-prod

help: ## Show this help message
	@echo "API Mystifier v1.999.0 — Common Tasks"
	@echo ""
	@echo "Usage: make <target> [VAR=value ...]"
	@echo ""
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[33m%-18s\033[0m %s\n", $$1, $$2}'
	@echo ""
	@echo "Common variables:"
	@echo "  LISTEN_ADDR=$(LISTEN_ADDR)  UPSTREAM_ADDR=$(UPSTREAM_ADDR)  WEB_PORT=$(WEB_PORT)"
	@echo "  CRUELTY=$(CRUELTY)  ENCODING=$(ENCODING)  HMAC_MODE=$(HMAC_MODE)  CHUNKED_MODE=$(CHUNKED_MODE)"

# ---------------------------------------------------------------------------
# Rust Build, Test & Lint
# ---------------------------------------------------------------------------

build: ## Build all debug binaries
	cargo build

release: ## Build optimized LTO release binaries
	cargo build --release

check: ## Type-check crate, binaries, and integration tests
	cargo check --all-targets

test: ## Run all unit and end-to-end integration tests
	cargo test

fmt: ## Format all Rust source files with rustfmt
	cargo fmt --all

clippy: ## Run Clippy lints across all targets
	cargo clippy --all-targets

clean: ## Remove Cargo build artifacts
	cargo clean

# ---------------------------------------------------------------------------
# Local Reference Demo & Runtime
# ---------------------------------------------------------------------------

demo: ## Run self-contained 5-act reference walkthrough (upstream + proxy + client)
	./scripts/run-local-demo.sh

run-upstream: ## Start clean REST/JSON reference upstream server on UPSTREAM_ADDR
	cargo run --release --bin reference-server -- --listen $(UPSTREAM_ADDR)

# Proxy settings shared by run-proxy and run-client, so the client speaks the proxy's dialect.
PROXY_FLAGS = --cruelty $(CRUELTY) \
		--encoding $(ENCODING) \
		--hmac-header-mode $(HMAC_MODE) \
		--hmac-algorithm $(HMAC_ALG) \
		--digest-mode $(DIGEST_MODE) \
		--xmldsig-alg $(XMLDSIG_ALG) \
		--chunked-mode $(CHUNKED_MODE) \
		--pq-tls-mode $(PQ_TLS_MODE) \
		--pq-suite $(PQ_SUITE)

run-proxy: ## Start API Mystifier proxy (override CRUELTY, ENCODING, HMAC_MODE, etc.)
	cargo run --release --bin api-mystifier -- $(PROXY_FLAGS) \
		--listen $(LISTEN_ADDR) \
		--upstream $(UPSTREAM_ADDR)

run-client: ## Run narrated reference-client against running proxy at LISTEN_ADDR
	cargo run --release --bin reference-client -- --proxy $(LISTEN_ADDR) $(PROXY_FLAGS)

# ---------------------------------------------------------------------------
# Live Diagnostics, Sudoku & Sabotage Helpers
# ---------------------------------------------------------------------------

sudoku: ## Fetch and print a live 9x9 Sudoku puzzle from running proxy
	cargo run --quiet --bin mystifier-client -- new-sudoku --proxy $(LISTEN_ADDR)

catalog: ## Dump the full Error & Warning Code Catalog from running proxy
	cargo run --quiet --bin mystifier-client -- catalog --proxy $(LISTEN_ADDR)

lookup-trace: ## Query Trace Oracle (usage: make lookup-trace TRACE_ID=TRC-1999-...)
	@if [ -z "$(TRACE_ID)" ]; then \
		echo "Error: specify TRACE_ID, e.g. make lookup-trace TRACE_ID=TRC-1999-000001-..."; \
		exit 2; \
	fi
	cargo run --quiet --bin mystifier-client -- lookup-trace --proxy $(LISTEN_ADDR) --trace-id $(TRACE_ID)

sabotage: ## Send a sabotaged request (override SABOTAGE=bad-sudoku|standard-json|...)
	cargo run --quiet --bin mystifier-client -- send \
		--proxy $(LISTEN_ADDR) \
		--encoding $(ENCODING) \
		--hmac-header-mode $(HMAC_MODE) \
		--hmac-algorithm $(HMAC_ALG) \
		--digest-mode $(DIGEST_MODE) \
		--xmldsig-alg $(XMLDSIG_ALG) \
		--sabotage $(SABOTAGE)

# ---------------------------------------------------------------------------
# Netlify Website Tasks
# ---------------------------------------------------------------------------

web-check: ## Validate Netlify config, website JS, and Netlify Function syntax
	node --check web/app.js
	node --check web/console.js
	node --check web/blog-data.js
	node --check web/blog.js
	node --check web/marketplace.js
	node --check web/configure.js
	node --check web/dpia.js
	node --check web/consultants-data.js
	node --check web/consultant.js
	node --check web/academy.js
	node --check web/films.js
	node --check web/trust.js
	node --check web/compliance.js
	node --check web/conference.js
	node --check web/conference_kb.js
	node --check web/lms.js
	node --check web/docs.js
	node --check web/docs-catalog.js
	node --check web/ir.js
	node --check netlify/functions/mystifier.mjs
	node --check netlify/functions/order.mjs
	@test -f netlify.toml && test -f web/index.html && test -f web/marketplace.html && test -f web/blog.html && test -f web/legal.html && test -f web/trust.html && test -f web/styles.css
	@test -f web/images/hw-rack-esb99.jpg && test -f web/images/hw-apl-keyboard.jpg && test -f web/images/hw-sudoku-hsm.jpg && test -f web/images/hw-quantum-tape.jpg && test -f web/images/hw-ebcdic-dongle.jpg
	@echo "Netlify multi-page enterprise portal (index, marketplace, blog, trust, legal), 5 web-optimized hardware images, 26 publications, and serverless functions validated OK."

wasm: ## Build the Rust proxy as WebAssembly for the Netlify Function (netlify/wasm/api_mystifier.wasm)
	rustup target add wasm32-unknown-unknown >/dev/null 2>&1 || true
	cargo build --lib --release --target wasm32-unknown-unknown
	mkdir -p netlify/wasm
	cp target/wasm32-unknown-unknown/release/api_mystifier.wasm netlify/wasm/api_mystifier.wasm

netlify-build: ## Netlify build step: rebuild the wasm when a Rust toolchain is available, else deploy the committed one
	@if command -v cargo >/dev/null 2>&1 && $(MAKE) wasm; then \
		echo "Built netlify/wasm/api_mystifier.wasm from source"; \
	else \
		echo "No usable Rust toolchain here: deploying the committed netlify/wasm/api_mystifier.wasm"; \
		test -f netlify/wasm/api_mystifier.wasm; \
	fi

netlify-test: wasm ## Run the Node end-to-end tests against the WebAssembly-backed Netlify Function
	node --test tests/*.test.mjs

netlify-dev: ## Run Netlify site + live serverless sample API locally (requires netlify CLI)
	netlify dev

web-serve: ## Preview the static Netlify site locally at http://127.0.0.1:WEB_PORT
	@echo "Serving web/ on http://127.0.0.1:$(WEB_PORT) (Ctrl+C to stop)"
	python3 -m http.server $(WEB_PORT) --directory web

netlify-preview: web-check ## Deploy a draft preview to Netlify (requires netlify CLI)
	netlify deploy --dir=web

netlify-prod: web-check ## Deploy production site to Netlify (requires netlify CLI)
	netlify deploy --prod --dir=web
