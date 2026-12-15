// Derive the fixed ECDH peer points the firmware uses to derive the ML-DSA seed.
// A point is the first x = SHA-256(label || counter) that lies on the curve,
// taken with even y, so nobody knows its discrete log (nothing up my sleeve).
//
//   node firmware/tools/ecdh_points.mjs           print the points
//   node firmware/tools/ecdh_points.mjs --check   verify the copies in se050_wallet.c
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, '../../host/package.json'));
const { p256 } = await import(require.resolve('@noble/curves/nist.js'));
const { secp256k1 } = await import(require.resolve('@noble/curves/secp256k1.js'));

function derive(curve, name) {
  const label = `egekey/stellar/ecdh-point/${name}`;
  for (let i = 0; i < 256; i++) {
    const x = createHash('sha256').update(label).update(Buffer.from([i])).digest('hex');
    try {
      return { label, counter: i, hex: curve.Point.fromHex('02' + x).toHex(false) };
    } catch {
      // not on the curve (or x >= p): next counter
    }
  }
  throw new Error(`no point for ${name}`);
}

const points = { P256: derive(p256, 'p256'), SECP256K1: derive(secp256k1, 'secp256k1') };

if (process.argv.includes('--check')) {
  const src = readFileSync(join(here, '../src/se050_wallet.c'), 'utf8');
  for (const [name, p] of Object.entries(points)) {
    const m = src.match(new RegExp(`ECDH_POINT_${name}\\[65\\] = \\{([^}]*)\\}`));
    const bytes = m && Buffer.from(m[1].match(/0x[0-9a-fA-F]{2}/g).map((b) => parseInt(b, 16))).toString('hex');
    if (bytes !== p.hex) throw new Error(`ECDH_POINT_${name} does not match ${p.label}`);
    console.log(`ok   ECDH_POINT_${name} = ${p.label} #${p.counter}`);
  }
} else {
  for (const [name, p] of Object.entries(points)) {
    const bytes = Buffer.from(p.hex, 'hex');
    const rows = [];
    for (let i = 0; i < 65; i += 16) rows.push('    ' + [...bytes.subarray(i, i + 16)].map((b) => `0x${b.toString(16).padStart(2, '0').toUpperCase()}`).join(', '));
    console.log(`/* ${p.label}, counter ${p.counter} */\nstatic const uint8_t ECDH_POINT_${name}[65] = {\n${rows.join(',\n')}};`);
  }
}
