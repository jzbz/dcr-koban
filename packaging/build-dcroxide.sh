#!/usr/bin/env bash
# Build the pinned `dcroxide` full-node binary and place it right beside
# `dcr-koban` in Cargo's target directory so `cargo run -p koban-app` has
# one-click Managed dcroxide Full Node support out of the box.
#
# Usage:
#   ./packaging/build-dcroxide.sh            # debug build (default)
#   ./packaging/build-dcroxide.sh --release  # release build
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=dcroxide.env
source "$root/packaging/dcroxide.env"

profile="debug"
cargo_flags=()
if [ "${1:-}" = "--release" ]; then
    profile="release"
    cargo_flags+=(--release)
fi

target_dir="$(cargo metadata --manifest-path "$root/Cargo.toml" --no-deps --format-version 1 \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"

# Reuse a local sibling ../dcroxide checkout if it is already at DCROXIDE_REV,
# otherwise fetch the pinned commit into a cached checkout under target_dir.
src_dir=""
if [ -d "$root/../dcroxide/.git" ] \
    && [ "$(git -C "$root/../dcroxide" rev-parse HEAD 2>/dev/null || true)" = "$DCROXIDE_REV" ]; then
    src_dir="$root/../dcroxide"
else
    src_dir="$target_dir/dcroxide-src-$DCROXIDE_REV"
    if [ ! -f "$src_dir/Cargo.toml" ]; then
        rm -rf "$src_dir"
        mkdir -p "$src_dir"
        git init -q "$src_dir"
        git -C "$src_dir" remote add origin "$DCROXIDE_REPO"
        git -C "$src_dir" fetch --depth 1 origin "$DCROXIDE_REV"
        git -C "$src_dir" checkout -q FETCH_HEAD
    fi
fi

echo "Building dcroxide ($DCROXIDE_REV, $profile) into $target_dir/$profile/..."
CARGO_TARGET_DIR="$target_dir" cargo build --locked "${cargo_flags[@]}" \
    --manifest-path "$src_dir/Cargo.toml" \
    -p dcroxide-node --bin dcroxide

echo "Ready: $target_dir/$profile/dcroxide"
