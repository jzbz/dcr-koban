#!/usr/bin/env bash
# Build the Decred Koban WebAssembly bundle (`koban-wasm`) and copy the
# production static WASM + JS glue into `web/koban.dcr.pw/w/pkg/`.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WASM_MANIFEST="${REPO_ROOT}/wasm/Cargo.toml"
OUT_WEB_PKG="${1:-${REPO_ROOT}/../web/koban.dcr.pw/w/pkg}"

TARGET_DIR="$(
    cargo metadata \
        --manifest-path "${WASM_MANIFEST}" \
        --format-version 1 \
        --no-deps \
    | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])'
)"
STAGE_DIR="${KOBAN_WASM_STAGE_DIR:-${TARGET_DIR}/koban-wasm-stage}"

mkdir -p "${STAGE_DIR}/pkg" "${OUT_WEB_PKG}"

echo "==> Building koban-wasm (wasm32-unknown-unknown, release)..."
RUSTFLAGS='--cfg getrandom_backend="wasm_js"' \
    cargo build \
        --manifest-path "${WASM_MANIFEST}" \
        --target wasm32-unknown-unknown \
        --release \
        --locked

WASM_BIN="${TARGET_DIR}/wasm32-unknown-unknown/release/koban_wasm.wasm"
if [[ ! -f "${WASM_BIN}" ]]; then
    echo "error: expected compiled wasm at ${WASM_BIN}" >&2
    exit 1
fi

echo "==> Running wasm-bindgen into ${STAGE_DIR}/pkg..."
wasm-bindgen \
    --target web \
    --no-typescript \
    --out-dir "${STAGE_DIR}/pkg" \
    "${WASM_BIN}"

if command -v wasm-opt >/dev/null 2>&1; then
    echo "==> Optimizing WASM with wasm-opt -Oz..."
    wasm-opt -Oz \
        -o "${STAGE_DIR}/pkg/koban_wasm_bg.opt.wasm" \
        "${STAGE_DIR}/pkg/koban_wasm_bg.wasm"
    mv "${STAGE_DIR}/pkg/koban_wasm_bg.opt.wasm" "${STAGE_DIR}/pkg/koban_wasm_bg.wasm"
fi

echo "==> Copying static WASM bundle into ${OUT_WEB_PKG}..."
cp -f "${STAGE_DIR}/pkg/koban_wasm.js" "${OUT_WEB_PKG}/koban_wasm.js"
cp -f "${STAGE_DIR}/pkg/koban_wasm_bg.wasm" "${OUT_WEB_PKG}/koban_wasm_bg.wasm"

ls -lh "${OUT_WEB_PKG}/koban_wasm.js" "${OUT_WEB_PKG}/koban_wasm_bg.wasm"
