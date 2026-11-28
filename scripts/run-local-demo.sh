#!/usr/bin/env bash
set -euo pipefail

echo "========================================================================="
echo "  API MYSTIFIER — LOCAL REFERENCE IMPLEMENTATION DEMO"
echo "========================================================================="
echo "Building release binaries (zero external crates)..."
cargo build --release --bin reference-client --bin reference-server --bin api-mystifier

echo ""
echo "Running self-contained 5-act reference walkthrough (Clean Upstream + API Mystifier + Reference Client)..."
./target/release/reference-client --self-contained
