import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import net from 'node:net';

process.env.EGEKEY_HOME = mkdtempSync(join(tmpdir(), 'egekey-test-'));

const { ml_dsa44 } = await import('@noble/post-quantum/ml-dsa.js');
const { p256 } = await import('@noble/curves/nist.js');
const { secp256k1 } = await import('@noble/curves/secp256k1.js');
const { scValToNative } = await import('@stellar/stellar-sdk');
const { ML_DSA_CONTEXT } = await import('../src/core/signers.js');
const { SimSigner, DeviceSigner, LineSplitter, openSigner, CURVES, curveFromAlg, authPayload } = await import('../src/signers.js');

// Any bytes stand in for the auth preimage; signers sign SHA-256 of them.
const preimageOf = (fill, len = 64) => new Uint8Array(len).fill(fill);
const { signersScVal, toStroops } = await import('../src/account.js');

const P256_HALF_N = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8n;

const HALF_N = {
  secp256r1: P256_HALF_N,
  secp256k1: 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n,
};

for (const curve of ['secp256r1', 'secp256k1']) {
  test(`simulator (${curve}) signs the payload as the contract expects`, async () => {
    const signer = new SimSigner({
      curve,
      mlDsaSeed: '07'.repeat(32),
      ecdsaSecret: Buffer.from(CURVES[curve].utils.randomSecretKey()).toString('hex'),
    });
    const keys = await signer.publicKeys();
    assert.equal(keys.curve, curve);
    assert.equal(keys.mlDsa44.length, 1312);
    assert.equal(keys.ecdsa.length, 65);
    assert.equal(keys.ecdsa[0], 0x04);

    const preimage = preimageOf(0x42);
    for (let i = 0; i < 20; i++) {
      preimage[0] = i;
      const payload = authPayload(preimage);
      const sig = await signer.sign(preimage);
      assert.equal(sig.curve, curve);
      assert.equal(sig.mlDsa44.length, 2420);
      assert.ok(ml_dsa44.verify(sig.mlDsa44, payload, keys.mlDsa44, { context: ML_DSA_CONTEXT }));
      assert.ok(!ml_dsa44.verify(sig.mlDsa44, payload, keys.mlDsa44), 'context must be bound');
      const rs = sig.ecdsa.slice(0, 64);
      assert.equal(sig.ecdsa.length, curve === 'secp256k1' ? 65 : 64);
      assert.ok(CURVES[curve].verify(rs, payload, keys.ecdsa, { prehash: false }));
      const s = BigInt('0x' + Buffer.from(rs.slice(32)).toString('hex'));
      assert.ok(s <= HALF_N[curve], 'Soroban only accepts low-S');
      if (curve === 'secp256k1') {
        // What the contract does: recover the key from (r, s, recovery id).
        const recovered = secp256k1.Signature.fromBytes(rs, 'compact').addRecoveryBit(sig.ecdsa[64]).recoverPublicKey(payload);
        assert.deepEqual(recovered.toBytes(false), keys.ecdsa);
      }
    }
  });
}

test('simulator keys persist between loads', async () => {
  const a = await SimSigner.load().publicKeys();
  const b = await SimSigner.load().publicKeys();
  assert.deepEqual(a, b);
  assert.equal(a.curve, 'secp256r1');
});

test('device algorithm names map to contract curves', () => {
  assert.equal(curveFromAlg('ml-dsa-44+p256'), 'secp256r1');
  assert.equal(curveFromAlg('ml-dsa-44+secp256k1'), 'secp256k1');
  assert.throws(() => curveFromAlg('ml-dsa-44+ed25519'));
});

test('Signers ScVal: sorted struct keys, classic key as an enum', () => {
  for (const [curve, variant] of [['secp256r1', 'Secp256r1'], ['secp256k1', 'Secp256k1']]) {
    const val = signersScVal({ mlDsa44: new Uint8Array(1312).fill(1), curve, ecdsa: new Uint8Array(65).fill(4) });
    const native = scValToNative(val);
    assert.deepEqual(Object.keys(native), ['classic', 'ml_dsa_44']);
    assert.equal(native.classic[0], variant);
    assert.equal(native.classic[1].length, 65);
    assert.equal(native.ml_dsa_44.length, 1312);
  }
  assert.throws(() => signersScVal({ mlDsa44: new Uint8Array(1312), curve: 'ed25519', ecdsa: new Uint8Array(32) }));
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
  const lines = new LineSplitter();
  const written = [];
  const transport = {
    write(line) {
      written.push(line);
      for (const reply of script(line.trim())) setImmediate(() => lines.push(reply + '\n'));
    },
    onLine: (fn) => lines.onLine(fn),
    close: async () => {},
  };
  return { signer: new DeviceSigner(transport), written };
}

const INFO_P256 = 'OK {"fw":"0.3.0","alg":"ml-dsa-44+p256","provisioned":true}';
const PUBKEY_P256 = `OK ${'00'.repeat(1312)} 04${'00'.repeat(64)}`;

test('serial protocol: notes are reported, OK carries the signatures', async () => {
  const ml = 'ab'.repeat(2420);
  const p = 'cd'.repeat(64);
  const { signer, written } = fakeDevice((line) =>
    line === 'INFO'
      ? [INFO_P256]
      : line === 'PUBKEY'
        ? [PUBKEY_P256]
        : ['# touch to approve, hold to reject', 'garbage from a log line', `OK ${ml} ${p}\r`],
  );
  const notes = [];
  const sig = await signer.sign(preimageOf(0x11), { onNote: (n) => notes.push(n) });
  assert.equal(written[2], `SIGN ${'11'.repeat(64)}\n`);
  assert.deepEqual(notes, ['touch to approve, hold to reject']);
  assert.equal(sig.mlDsa44.length, 2420);
  assert.equal(sig.curve, 'secp256r1');
  assert.equal(sig.ecdsa.length, 64);
});

test('serial protocol: secp256k1 device signatures get the recovery id', async () => {
  const sk = secp256k1.utils.randomSecretKey();
  const pub = secp256k1.getPublicKey(sk, false);
  const { signer } = fakeDevice((line) => {
    if (line === 'INFO') return ['OK {"fw":"0.3.0","board":"eserlink","alg":"ml-dsa-44+secp256k1","provisioned":true}'];
    if (line === 'PUBKEY') return [`OK ${'00'.repeat(1312)} ${Buffer.from(pub).toString('hex')}`];
    const payload = authPayload(Buffer.from(line.split(' ')[1], 'hex'));
    const rs = secp256k1.sign(payload, sk, { prehash: false, lowS: true, format: 'compact' });
    return [`OK ${'ab'.repeat(2420)} ${Buffer.from(rs).toString('hex')}`];
  });
  const keys = await signer.publicKeys();
  assert.equal(keys.curve, 'secp256k1');
  for (let i = 0; i < 8; i++) {
    const payload = authPayload(preimageOf(i + 1));
    const sig = await signer.sign(preimageOf(i + 1));
    assert.equal(sig.ecdsa.length, 65);
    const recovered = secp256k1.Signature.fromBytes(sig.ecdsa.slice(0, 64), 'compact')
      .addRecoveryBit(sig.ecdsa[64])
      .recoverPublicKey(payload);
    assert.deepEqual(recovered.toBytes(false), pub);
  }
});

test('serial protocol: a secp256k1 signature from another key is refused', async () => {
  const pub = secp256k1.getPublicKey(secp256k1.utils.randomSecretKey(), false);
  const other = secp256k1.utils.randomSecretKey();
  const { signer } = fakeDevice((line) => {
    if (line === 'INFO') return ['OK {"fw":"0.3.0","alg":"ml-dsa-44+secp256k1","provisioned":true}'];
    if (line === 'PUBKEY') return [`OK ${'00'.repeat(1312)} ${Buffer.from(pub).toString('hex')}`];
    const payload = authPayload(Buffer.from(line.split(' ')[1], 'hex'));
    const rs = secp256k1.sign(payload, other, { prehash: false, lowS: true, format: 'compact' });
    return [`OK ${'ab'.repeat(2420)} ${Buffer.from(rs).toString('hex')}`];
  });
  await assert.rejects(signer.sign(preimageOf(9)), /does not match the device public key/);
});

test('serial protocol: ERR becomes an exception', async () => {
  const { signer } = fakeDevice((line) => (line === 'INFO' ? [INFO_P256] : line === 'PUBKEY' ? [PUBKEY_P256] : ['ERR rejected on device']));
  await assert.rejects(signer.sign(preimageOf(0)), /rejected on device/);
});

test('serial protocol: wrong signature length is refused', async () => {
  const { signer } = fakeDevice((line) =>
    line === 'INFO' ? [INFO_P256] : line === 'PUBKEY' ? [PUBKEY_P256] : [`OK ${'ab'.repeat(10)} ${'cd'.repeat(64)}`],
  );
  await assert.rejects(signer.sign(preimageOf(0)), /expected 2420 bytes/);
});

test('serial protocol: commands are serialized', async () => {
  const { signer, written } = fakeDevice((line) => (line === 'INFO' ? [INFO_P256] : [PUBKEY_P256]));
  const [info, keys] = await Promise.all([signer.info(), signer.publicKeys()]);
  assert.equal(info.fw, '0.3.0');
  assert.equal(keys.ecdsa[0], 0x04);
  assert.deepEqual(written, ['INFO\n', 'INFO\n', 'PUBKEY\n']);
});
test('tcp transport: line protocol over a raw socket bridge', async () => {
  const server = net.createServer((sock) => {
    sock.on('data', (d) => {
      if (d.toString() === 'INFO\n') sock.write('# hello\r\nOK {"fw":"0.1.0","provisioned":false}\r\n');
    });
  });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  const signer = await openSigner(`tcp://127.0.0.1:${server.address().port}`);
  try {
    assert.deepEqual(await signer.info(), { fw: '0.1.0', provisioned: false });
  } finally {
    await signer.close();
    server.close();
  }
});

test('signers take the auth preimage, never a bare 32-byte payload', async () => {
  const signer = new SimSigner({ curve: 'secp256r1', mlDsaSeed: '07'.repeat(32), ecdsaSecret: '01'.repeat(32) });
  await assert.rejects(signer.sign(new Uint8Array(32)), /auth preimage XDR/);
  const { signer: device, written } = fakeDevice((line) => (line === 'INFO' ? [INFO_P256] : [PUBKEY_P256]));
  await assert.rejects(device.sign(new Uint8Array(32)), /auth preimage XDR/);
  await assert.rejects(device.sign(preimageOf(1, 4097)), /the device takes 4096/);
  assert.ok(!written.some((l) => l.startsWith('SIGN')));
});
