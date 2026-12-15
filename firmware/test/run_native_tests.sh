#!/usr/bin/env bash
# Build and run the firmware's portable code on the host, then cross-check
# the ML-DSA-44 output with @noble/post-quantum. Needs gcc, OpenSSL headers
# and `npm install` in host/.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
fw="$here/.."
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

gcc -O2 -Wall -Wextra -Wno-deprecated-declarations \
  -DMLD_CONFIG_PARAMETER_SET=44 -DMLD_CONFIG_NAMESPACE_PREFIX=mldsa \
  -DMLD_CONFIG_NO_RANDOMIZED_API -DMLD_CONFIG_REDUCE_RAM \
  -I"$fw/src" -I"$fw/lib/mldsa_native" \
  "$here/native_test.c" "$fw/src/ecdsa_util.c" "$fw/src/pq_sign.c" "$fw/lib/mldsa_native/mldsa_native.c" \
  -lcrypto -o "$out/native_test"
"$out/native_test" "$out/kat.txt"
node "$here/crosscheck.mjs" "$out/kat.txt" "$fw/../host"
node "$fw/tools/ecdh_points.mjs" --check

gcc -g -O1 -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all \
  -I"$fw/src" "$here/auth_test.c" "$fw/src/auth_preimage.c" -lcrypto -o "$out/auth_test"
node "$here/auth_check.mjs" "$out/auth_test" "$fw/../host" "$fw/../host/web/public/auth_preimage.wasm"
