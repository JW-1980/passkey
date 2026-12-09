#!/usr/bin/env bash
#
# Builds the WASM example into ./pkg (not committed):
#
#   examples/wasm/build.sh
#
# Needs the Rust target (`rustup target add wasm32-unknown-unknown`) and the wasm-bindgen command
# in exactly the version of the wasm-bindgen crate in Cargo.lock; the script prints the install
# command when it is missing or differs.

set -euo pipefail
cd "$(dirname "$0")"

wanted="$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/[^0-9.]/, "", $3); print $3; exit }' Cargo.lock)"
found="$(wasm-bindgen --version 2>/dev/null | awk '{ print $2 }' || true)"
if [[ "${found}" != "${wanted}" ]]; then
    echo "wasm-bindgen ${wanted} is needed (found: ${found:-none}). Install it with:" >&2
    echo "  cargo install --locked wasm-bindgen-cli --version ${wanted}" >&2
    exit 1
fi

cargo build --locked --target wasm32-unknown-unknown --release
rm -rf pkg
wasm-bindgen --target web --no-typescript --out-dir pkg \
    target/wasm32-unknown-unknown/release/passkey_wasm_example.wasm
echo "Built: $(ls pkg | tr '\n' ' ')"
