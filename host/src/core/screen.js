// What the device's display would show for an auth preimage, computed by the
// firmware's own decoder (firmware/src/auth_preimage.c) compiled to
// WebAssembly by firmware/tools/wasm/build.sh.
import { Asset, Networks, StrKey } from '@stellar/stellar-sdk';
import { sha256 } from '@noble/hashes/sha2.js';

export const AUTH_KIND = ['undecoded', 'contract call', 'transfer', 'create contract'];

/** auth_networks_t: testnet id, pubnet id, testnet XLM contract, pubnet XLM contract. */
function networkFacts() {
  const out = new Uint8Array(128);
  out.set(sha256(new TextEncoder().encode(Networks.TESTNET)), 0);
  out.set(sha256(new TextEncoder().encode(Networks.PUBLIC)), 32);
  out.set(StrKey.decodeContract(Asset.native().contractId(Networks.TESTNET)), 64);
  out.set(StrKey.decodeContract(Asset.native().contractId(Networks.PUBLIC)), 96);
  return out;
}

/**
 * Instantiate the decoder from the wasm bytes. Returns screen(preimage) ->
 * { kind, lines: [{ text, warn }] }; warn lines are the ones the device shows in red.
 */
export async function loadScreen(wasmBytes) {
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const x = instance.exports;
  const mem = () => new Uint8Array(x.memory.buffer);
  mem().set(networkFacts(), x.networks_buf());
  const stride = x.line_stride();
  const max = x.max_preimage();

  return function screen(preimage) {
    if (preimage.length > max) {
      return { kind: 'undecoded', lines: [{ text: `request too large (${preimage.length} B)`, warn: true }] };
    }
    mem().set(preimage, x.preimage_buf());
    mem().set(sha256(preimage), x.payload_buf());
    const n = x.screen(preimage.length);
    const base = x.lines_buf();
    const lines = [];
    for (let i = 0; i < n; i++) {
      const row = mem().subarray(base + i * stride, base + (i + 1) * stride);
      const raw = new TextDecoder().decode(row.subarray(0, row.indexOf(0)));
      lines.push(raw.startsWith('!') ? { text: raw.slice(1), warn: true } : { text: raw, warn: false });
    }
    return { kind: AUTH_KIND[x.kind()] ?? 'undecoded', lines };
  };
}
