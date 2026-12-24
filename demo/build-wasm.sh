#!/bin/sh
# Builds the bindings of crates/assaytrum-wasm into src/wasm/. The wasm-bindgen tool has to have
# the version that the crate names (ADR 0127).
set -eu
cd "$(dirname "$0")/.."
cargo build --release -p assaytrum-wasm --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir demo/src/wasm \
  "${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/assaytrum_wasm.wasm"
