// Hybrid signers that run in Node and in the browser.
//
// Signers produce the hybrid signature for a Soroban auth payload, given its
// preimage (HashIdPreimage XDR; the payload is its SHA-256). The device gets
// the preimage, not the hash, so it can show what it is asked to authorize:
// ML-DSA-44 plus ECDSA on the curve of the device's secure-element key
// (secp256r1 by default; secp256k1 with a -DWALLET_SECP256K1 build).
//
// Keys:       { mlDsa44, curve, ecdsa: 65-byte SEC-1 point }
// Signatures: { mlDsa44, curve, ecdsa: r||s (secp256r1) or r||s||recovery id (secp256k1) }
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { p256 } from '@noble/curves/nist.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, randomBytes } from '@noble/hashes/utils.js';

/** Must match ML_DSA_CONTEXT in contracts/egekey-account/src/lib.rs and the firmware. */
export const ML_DSA_CONTEXT = new TextEncoder().encode('egekey/stellar/v1');

export const ML_DSA_44_PK_LEN = 1312;
export const ML_DSA_44_SIG_LEN = 2420;
export const EC_PK_LEN = 65;
export const EC_SIG_LEN = 64;
export const CURVES = { secp256r1: p256, secp256k1 };

/** Largest preimage the firmware accepts (MAX_PREIMAGE in firmware/src/main.cpp). */
export const MAX_PREIMAGE = 4096;

export const hex = bytesToHex;
export const unhex = hexToBytes;

const equalBytes = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

/** Device INFO "alg" ("ml-dsa-44+p256" / "ml-dsa-44+secp256k1") to the contract's curve name. */
export function curveFromAlg(alg) {
  const name = String(alg).split('+')[1];
  if (name === 'p256') return 'secp256r1';
  if (name === 'secp256k1') return 'secp256k1';
  throw new Error(`unsupported device algorithm ${alg}`);
}

/** The Soroban auth payload: SHA-256 of the HashIdPreimage XDR. */
export function authPayload(preimage) {
  if (!(preimage instanceof Uint8Array) || preimage.length <= 32) {
    throw new Error('sign() takes the auth preimage XDR, not the 32-byte payload');
  }
  return sha256(preimage);
}

/**
 * Soroban's secp256k1 check recovers the public key, so it needs the recovery id,
 * which the SE050 does not return. Try both and keep the one that gives `pub`.
 * Returns r || s || recovery id.
 */
export function withRecoveryId(rs, payload, pub) {
  for (const bit of [0, 1]) {
    const point = secp256k1.Signature.fromBytes(rs, 'compact').addRecoveryBit(bit).recoverPublicKey(payload);
    if (equalBytes(point.toBytes(false), pub)) return new Uint8Array([...rs, bit]);
  }
  throw new Error('secp256k1 signature does not match the device public key');
}

function expectLen(name, bytes, len) {
  if (bytes.length !== len) throw new Error(`${name}: expected ${len} bytes, got ${bytes.length}`);
  return bytes;
}

/** Software stand-in for the device; `state` is what newSimState() returns. */
export class SimSigner {
  constructor(state) {
    this.kind = 'simulator';
    this.curve = state.curve ?? 'secp256r1';
    this.mlDsa = ml_dsa44.keygen(unhex(state.mlDsaSeed));
    this.ecdsaSecret = unhex(state.ecdsaSecret ?? state.p256Secret);
  }

  /** Fresh simulator keys, as a plain object that can be stored. */
  static newState(curve = 'secp256r1') {
    return { curve, mlDsaSeed: hex(randomBytes(32)), ecdsaSecret: hex(CURVES[curve].utils.randomSecretKey()) };
  }

  async info() {
    const alg = this.curve === 'secp256k1' ? 'secp256k1' : 'p256';
    return { fw: 'simulator', board: 'simulator', alg: `ml-dsa-44+${alg}`, provisioned: true };
  }

  async publicKeys() {
    return {
      mlDsa44: this.mlDsa.publicKey,
      curve: this.curve,
      ecdsa: CURVES[this.curve].getPublicKey(this.ecdsaSecret, false),
    };
  }

  async sign(preimage) {
    const payload = authPayload(preimage);
    // The payload is already a SHA-256 hash: sign it as the digest, low-S as Soroban requires.
    const rs = CURVES[this.curve].sign(payload, this.ecdsaSecret, { prehash: false, lowS: true, format: 'compact' });
    return {
      mlDsa44: ml_dsa44.sign(payload, this.mlDsa.secretKey, { context: ML_DSA_CONTEXT }),
      curve: this.curve,
      ecdsa: this.curve === 'secp256k1' ? withRecoveryId(rs, payload, (await this.publicKeys()).ecdsa) : rs,
    };
  }

  async close() {}
}

/**
 * EgeKey device over a line transport (docs/PROTOCOL.md). `transport` has
 * write(text), onLine(fn) returning an unsubscribe function, and close().
 * Node wraps a serial port or TCP socket in it; the web page wraps WebSerial.
 */
export class DeviceSigner {
  constructor(transport) {
    this.kind = 'egekey';
    this.transport = transport;
    this.queue = Promise.resolve();
  }

  /** Send one command and wait for its OK/ERR line. Lines starting with '#' are progress notes. */
  command(line, { timeoutMs = 5000, onNote = () => {} } = {}) {
    const run = () =>
      new Promise((ok, fail) => {
        const timer = setTimeout(() => done(new Error(`EgeKey did not answer "${line.split(' ')[0]}" in ${timeoutMs} ms`)), timeoutMs);
        const off = this.transport.onLine((raw) => {
          const text = raw.replace(/\r$/, '');
          if (text.startsWith('#')) return onNote(text.slice(1).trim());
          if (text.startsWith('OK')) return done(null, text.slice(2).trim());
          if (text.startsWith('ERR')) return done(new Error(`EgeKey: ${text.slice(3).trim()}`));
        });
        const done = (err, value) => {
          clearTimeout(timer);
          off();
          err ? fail(err) : ok(value);
        };
        this.transport.write(line + '\n');
      });
    this.queue = this.queue.then(run, run);
    return this.queue;
  }

  async info() {
    return JSON.parse(await this.command('INFO'));
  }

  async publicKeys() {
    if (!this.keys) {
      const curve = curveFromAlg((await this.info()).alg);
      const [ml, ec] = (await this.command('PUBKEY', { timeoutMs: 15000 })).split(' ');
      this.keys = {
        mlDsa44: expectLen('ML-DSA-44 public key', unhex(ml), ML_DSA_44_PK_LEN),
        curve,
        ecdsa: expectLen('ECDSA public key', unhex(ec), EC_PK_LEN),
      };
    }
    return this.keys;
  }

  /** Blocks until the user presses the button on the device (or it times out). */
  async sign(preimage, { onNote } = {}) {
    const payload = authPayload(preimage);
    if (preimage.length > MAX_PREIMAGE) throw new Error(`auth preimage is ${preimage.length} bytes; the device takes ${MAX_PREIMAGE}`);
    const keys = await this.publicKeys();
    const [ml, ec] = (await this.command(`SIGN ${hex(preimage)}`, { timeoutMs: 65000, onNote })).split(' ');
    const rs = expectLen('ECDSA signature', unhex(ec), EC_SIG_LEN);
    return {
      mlDsa44: expectLen('ML-DSA-44 signature', unhex(ml), ML_DSA_44_SIG_LEN),
      curve: keys.curve,
      ecdsa: keys.curve === 'secp256k1' ? withRecoveryId(rs, payload, keys.ecdsa) : rs,
    };
  }

  /** Fixed-vector ML-DSA run on the device: returns sha256(pk) and sha256(sig) as hex. */
  async kat({ onNote } = {}) {
    const [pkHash, sigHash] = (await this.command('KAT', { timeoutMs: 30000, onNote })).split(' ');
    return { pkHash, sigHash };
  }

  async provision({ onNote } = {}) {
    return this.command('PROVISION', { timeoutMs: 65000, onNote });
  }

  async close() {
    await this.transport.close();
  }
}

/** Splits a stream of text chunks into lines for DeviceSigner. */
export class LineSplitter {
  constructor() {
    this.buf = '';
    this.listeners = new Set();
  }

  push(chunk) {
    this.buf += chunk;
    let i;
    while ((i = this.buf.indexOf('\n')) >= 0) {
      const line = this.buf.slice(0, i);
      this.buf = this.buf.slice(i + 1);
      for (const fn of [...this.listeners]) fn(line);
    }
  }

  onLine(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }
}
