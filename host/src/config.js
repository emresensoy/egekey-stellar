import { mkdirSync, readFileSync, writeFileSync, existsSync, chmodSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TESTNET } from './core/stellar.js';

const here = dirname(fileURLToPath(import.meta.url));

export const REPO_ROOT = resolve(here, '..', '..');
export const WASM_PATH = join(REPO_ROOT, 'target', 'wasm32v1-none', 'release', 'egekey_account.wasm');

export const NETWORK = {
  rpcUrl: process.env.EGEKEY_RPC_URL ?? TESTNET.rpcUrl,
  passphrase: process.env.EGEKEY_NETWORK_PASSPHRASE ?? TESTNET.passphrase,
  friendbotUrl: process.env.EGEKEY_FRIENDBOT_URL ?? TESTNET.friendbotUrl,
  explorer: process.env.EGEKEY_EXPLORER_URL ?? TESTNET.explorer,
};

/** Local state (fee-payer secret, simulator keys, deployed contract id). Never committed. */
export const STATE_DIR = resolve(process.env.EGEKEY_HOME ?? join(REPO_ROOT, '.egekey'));

export function readState(name, fallback = null) {
  const file = join(STATE_DIR, name);
  return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : fallback;
}

export function writeState(name, value) {
  mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
  const file = join(STATE_DIR, name);
  writeFileSync(file, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 });
  chmodSync(file, 0o600);
}
