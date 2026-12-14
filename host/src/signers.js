// Signers produce the hybrid signature for a 32-byte Soroban auth payload.
//
// SimSigner keeps keys in a local file so the whole flow can run without the
// board. SerialSigner talks to an EgeKey over USB-CDC using the line protocol
// in docs/PROTOCOL.md; there the ML-DSA seed is derived from an SE050 key and
// the P-256 key never leaves the SE050.
import { randomBytes } from 'node:crypto';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { p256 } from '@noble/curves/nist.js';
import { SerialPort } from 'serialport';
import { ReadlineParser } from '@serialport/parser-readline';
import { ML_DSA_CONTEXT, readState, writeState } from './config.js';

export const ML_DSA_44_PK_LEN = 1312;
export const ML_DSA_44_SIG_LEN = 2420;
export const P256_PK_LEN = 65;
export const P256_SIG_LEN = 64;

const SIM_STATE = 'sim-device.json';

const hex = (bytes) => Buffer.from(bytes).toString('hex');
const unhex = (str) => new Uint8Array(Buffer.from(str, 'hex'));

function expectLen(name, bytes, len) {
  if (bytes.length !== len) throw new Error(`${name}: expected ${len} bytes, got ${bytes.length}`);
  return bytes;
}

export class SimSigner {
  constructor(state) {
    this.kind = 'simulator';
    this.mlDsa = ml_dsa44.keygen(unhex(state.mlDsaSeed));
    this.p256Secret = unhex(state.p256Secret);
  }

  /** Load the simulator keys, creating them on first use. */
  static load() {
    let state = readState(SIM_STATE);
    if (!state) {
      state = {
        mlDsaSeed: hex(randomBytes(32)),
        p256Secret: hex(p256.utils.randomSecretKey()),
      };
      writeState(SIM_STATE, state);
    }
    return new SimSigner(state);
  }

  async info() {
    return { fw: 'simulator', alg: 'ml-dsa-44+p256', provisioned: true };
  }

  async publicKeys() {
    return {
      mlDsa44: this.mlDsa.publicKey,
      p256: p256.getPublicKey(this.p256Secret, false),
    };
  }

  async sign(payload) {
    expectLen('payload', payload, 32);
    return {
      mlDsa44: ml_dsa44.sign(payload, this.mlDsa.secretKey, { context: ML_DSA_CONTEXT }),
      // The payload is already a SHA-256 hash: sign it as the digest, low-S as Soroban requires.
      p256: p256.sign(payload, this.p256Secret, { prehash: false, lowS: true, format: 'compact' }),
    };
  }

  async close() {}
}

export class SerialSigner {
  constructor(port, parser) {
    this.kind = 'egekey';
    this.port = port;
    this.parser = parser;
    this.queue = Promise.resolve();
  }

  static async open(path) {
    const port = new SerialPort({ path, baudRate: 115200, autoOpen: false });
    await new Promise((ok, fail) => port.open((err) => (err ? fail(err) : ok())));
    port.set({ dtr: true, rts: false });
    const parser = port.pipe(new ReadlineParser({ delimiter: '\n' }));
    return new SerialSigner(port, parser);
  }

  /** Send one command and wait for its OK/ERR line. Lines starting with '#' are progress notes. */
  command(line, { timeoutMs = 5000, onNote = () => {} } = {}) {
    const run = () =>
      new Promise((ok, fail) => {
        const timer = setTimeout(() => done(new Error(`EgeKey did not answer "${line.split(' ')[0]}" in ${timeoutMs} ms`)), timeoutMs);
        const onLine = (raw) => {
          const text = raw.replace(/\r$/, '');
          if (text.startsWith('#')) return onNote(text.slice(1).trim());
          if (text.startsWith('OK')) return done(null, text.slice(2).trim());
          if (text.startsWith('ERR')) return done(new Error(`EgeKey: ${text.slice(3).trim()}`));
        };
        const done = (err, value) => {
          clearTimeout(timer);
          this.parser.off('data', onLine);
          err ? fail(err) : ok(value);
        };
        this.parser.on('data', onLine);
        this.port.write(line + '\n');
      });
    this.queue = this.queue.then(run, run);
    return this.queue;
  }

  async info() {
    return JSON.parse(await this.command('INFO'));
  }

  async publicKeys() {
    const [ml, p] = (await this.command('PUBKEY', { timeoutMs: 15000 })).split(' ');
    return {
      mlDsa44: expectLen('ML-DSA-44 public key', unhex(ml), ML_DSA_44_PK_LEN),
      p256: expectLen('P-256 public key', unhex(p), P256_PK_LEN),
    };
  }

  /** Blocks until the user presses the button on the device (or it times out). */
  async sign(payload, { onNote } = {}) {
    expectLen('payload', payload, 32);
    const [ml, p] = (await this.command(`SIGN ${hex(payload)}`, { timeoutMs: 65000, onNote })).split(' ');
    return {
      mlDsa44: expectLen('ML-DSA-44 signature', unhex(ml), ML_DSA_44_SIG_LEN),
      p256: expectLen('P-256 signature', unhex(p), P256_SIG_LEN),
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
    await new Promise((ok) => this.port.close(() => ok()));
  }
}

/** `device` is "sim" or a serial port path such as /dev/ttyACM0 or COM5. */
export async function openSigner(device) {
  if (!device || device === 'sim') return SimSigner.load();
  return SerialSigner.open(device);
}
