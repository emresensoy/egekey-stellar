// Cross-check the firmware's ML-DSA-44 output against @noble/post-quantum,
// an independent implementation (the same one the host simulator uses).
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';

const require = createRequire(join(process.argv[3], 'package.json'));
const { ml_dsa44 } = await import(require.resolve('@noble/post-quantum/ml-dsa.js'));

const [pkHex, sigHex] = readFileSync(process.argv[2], 'utf8').trim().split('\n');
const pk = Buffer.from(pkHex, 'hex');
const sig = Buffer.from(sigHex, 'hex');
const seed = new Uint8Array(32).fill(0x07);
const msg = new Uint8Array(32).fill(0x42);
const context = new TextEncoder().encode('egekey/stellar/v1');

const ref = ml_dsa44.keygen(seed);
const checks = {
  'public key matches FIPS 204 KeyGen(seed)': Buffer.compare(Buffer.from(ref.publicKey), pk) === 0,
  'signature verifies with context': ml_dsa44.verify(sig, msg, pk, { context }),
  'deterministic signature is identical': Buffer.compare(
    Buffer.from(ml_dsa44.sign(msg, ref.secretKey, { context, extraEntropy: false })),
    sig,
  ) === 0,
  'signature without context is rejected': !ml_dsa44.verify(sig, msg, pk),
};
let ok = true;
for (const [name, pass] of Object.entries(checks)) {
  console.log(`${pass ? 'ok  ' : 'FAIL'} ${name}`);
  ok &&= pass;
}
process.exit(ok ? 0 : 1);
