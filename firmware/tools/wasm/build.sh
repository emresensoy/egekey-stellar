#!/usr/bin/env bash
# Build the device's auth preimage decoder (firmware/src/auth_preimage.c) as
# WebAssembly for the web page: host/web/public/auth_preimage.wasm.
# Needs clang and a wasm-ld (LLVM's, or the one that ships with Rust).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
fw="$here/../.."
out="$(cd "$fw/.." && pwd)/host/web/public/auth_preimage.wasm"
ld_dir=""
if ! command -v wasm-ld >/dev/null; then
  ld_dir="$(dirname "$(ls ~/.rustup/toolchains/*/lib/rustlib/*/bin/gcc-ld/wasm-ld 2>/dev/null | head -1)")"
  [ -x "$ld_dir/wasm-ld" ] || { echo "need wasm-ld (llvm or rustup)" >&2; exit 1; }
fi
mkdir -p "$(dirname "$out")"
clang --target=wasm32 -O2 -nostdlib -ffreestanding -fno-builtin -Wall -Wextra \
  -isystem "$here/include" -I"$fw/src" ${ld_dir:+-B"$ld_dir"} -fuse-ld=lld \
  -Wl,--no-entry -Wl,--strip-all -Wl,--export-memory \
  -o "$out" "$here/decoder_wasm.c" "$fw/src/auth_preimage.c"
echo "wrote $out ($(stat -c %s "$out") bytes)"
