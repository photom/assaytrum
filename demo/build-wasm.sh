#!/bin/sh
# Builds the bindings of crates/assaytrum-wasm into src/wasm/, together with the licenses of the
# code in the module (DEM-015). The wasm-bindgen tool has to have the version that the crate names
# (ADR 0127).
set -eu
cd "$(dirname "$0")/.."
target=wasm32-unknown-unknown
cargo build --release -p assaytrum-wasm --target "$target"
wasm-bindgen --target web --out-dir demo/src/wasm \
  "${CARGO_TARGET_DIR:-target}/$target/release/assaytrum_wasm.wasm"
cargo metadata --format-version 1 --locked --filter-platform "$target" \
  | node demo/notices.ts > demo/src/wasm/rust-crates.txt
cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" demo/src/wasm/rust-library.html
