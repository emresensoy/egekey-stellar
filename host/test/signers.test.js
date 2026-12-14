import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.EGEKEY_HOME = mkdtempSync(join(tmpdir(), 'egekey-test-'));

const { ml_dsa44 } = await import('@noble/post-quantum/ml-dsa.js');
const { p256 } = await import('@noble/curves/nist.js');
const { scValToNative } = await import('@stellar/stellar-sdk');
const { ML_DSA_CONTEXT } = await import('../src/config.js');
const { SimSigner, SerialSigner } = await import('../src/signers.js');
const { signersScVal, toStroops } = await import('../src/account.js');

const P256_HALF_N = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8n;

test('simulator signs the payload as the contract expects', async () => {
  const signer = SimSigner.load();
  const keys = await signer.publicKeys();
  assert.equal(keys.mlDsa44.length, 1312);
  assert.equal(keys.p256.length, 65);
  assert.equal(keys.p256[0], 0x04);

  const payload = new Uint8Array(32).fill(0x42);
  for (let i = 0; i < 20; i++) {
    payload[0] = i;
    const sig = await signer.sign(payload);
    assert.equal(sig.mlDsa44.length, 2420);
    assert.ok(ml_dsa44.verify(sig.mlDsa44, payload, keys.mlDsa44, { context: ML_DSA_CONTEXT }));
    assert.ok(!ml_dsa44.verify(sig.mlDsa44, payload, keys.mlDsa44), 'context must be bound');
    assert.equal(sig.p256.length, 64);
    assert.ok(p256.verify(sig.p256, payload, keys.p256, { prehash: false }));
    const s = BigInt('0x' + Buffer.from(sig.p256.slice(32)).toString('hex'));
    assert.ok(s <= P256_HALF_N, 'Soroban only accepts low-S');
  }
});

test('simulator keys persist between loads', async () => {
  const a = await SimSigner.load().publicKeys();
  const b = await SimSigner.load().publicKeys();
  assert.deepEqual(a, b);
});

test('Signers ScVal is a map with the contract field names in sorted order', () => {
  const val = signersScVal({ mlDsa44: new Uint8Array(1312).fill(1), p256: new Uint8Array(65).fill(4) });
  const native = scValToNative(val);
  assert.deepEqual(Object.keys(native), ['ml_dsa_44', 'p256']);
  assert.equal(native.ml_dsa_44.length, 1312);
  assert.equal(native.p256.length, 65);
});

test('amounts convert to stroops exactly', () => {
  assert.equal(toStroops('1'), 10_000_000n);
  assert.equal(toStroops('1.5'), 15_000_000n);
  assert.equal(toStroops('0.0000001'), 1n);
  assert.throws(() => toStroops('0.00000001'));
  assert.throws(() => toStroops('-1'));
  assert.throws(() => toStroops('1e3'));
});

/** A fake EgeKey: answers each written line through `script`. */
function fakeDevice(script) {
  const parser = new EventEmitter();
  const written = [];
  const port = {
    write(line) {
      written.push(line);
      for (const reply of script(line.trim())) setImmediate(() => parser.emit('data', reply));
    },
    close(cb) {
      cb();
    },
  };
  return { signer: new SerialSigner(port, parser), written };
}

test('serial protocol: notes are reported, OK carries the signatures', async () => {
  const ml = 'ab'.repeat(2420);
  const p = 'cd'.repeat(64);
  const { signer, written } = fakeDevice((line) =>
    line.startsWith('SIGN') ? ['# touch to approve, hold to reject', 'garbage from a log line', `OK ${ml} ${p}\r`] : [],
  );
  const notes = [];
  const sig = await signer.sign(new Uint8Array(32).fill(0x11), { onNote: (n) => notes.push(n) });
  assert.equal(written[0], `SIGN ${'11'.repeat(32)}\n`);
  assert.deepEqual(notes, ['touch to approve, hold to reject']);
  assert.equal(sig.mlDsa44.length, 2420);
  assert.equal(sig.p256.length, 64);
});

test('serial protocol: ERR becomes an exception', async () => {
  const { signer } = fakeDevice(() => ['ERR rejected on device']);
  await assert.rejects(signer.sign(new Uint8Array(32)), /rejected on device/);
});

test('serial protocol: wrong signature length is refused', async () => {
  const { signer } = fakeDevice(() => [`OK ${'ab'.repeat(10)} ${'cd'.repeat(64)}`]);
  await assert.rejects(signer.sign(new Uint8Array(32)), /expected 2420 bytes/);
});

test('serial protocol: commands are serialized', async () => {
  const { signer, written } = fakeDevice((line) =>
    line === 'INFO' ? ['OK {"fw":"0.1.0","alg":"ml-dsa-44+p256","provisioned":true}'] : [`OK ${'00'.repeat(1312)} 04${'00'.repeat(64)}`],
  );
  const [info, keys] = await Promise.all([signer.info(), signer.publicKeys()]);
  assert.equal(info.fw, '0.1.0');
  assert.equal(keys.p256[0], 0x04);
  assert.deepEqual(written, ['INFO\n', 'PUBKEY\n']);
});
