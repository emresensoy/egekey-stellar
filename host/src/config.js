import { mkdirSync, readFileSync, writeFileSync, existsSync, chmodSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Networks } from '@stellar/stellar-sdk';

const here = dirname(fileURLToPath(import.meta.url));

export const REPO_ROOT = resolve(here, '..', '..');
export const WASM_PATH = join(REPO_ROOT, 'target', 'wasm32v1-none', 'release', 'egekey_account.wasm');

/** Hash of the egekey-account wasm already uploaded to testnet; used when no local build exists. */
export const PUBLISHED_WASM_HASH = '98bf55f9fb0f78607271e34cee6c942447fe5e77b31585f869bd06ca7b61586c';

export const NETWORK = {
  rpcUrl: process.env.EGEKEY_RPC_URL ?? 'https://soroban-testnet.stellar.org',
  passphrase: process.env.EGEKEY_NETWORK_PASSPHRASE ?? Networks.TESTNET,
  friendbotUrl: process.env.EGEKEY_FRIENDBOT_URL ?? 'https://friendbot.stellar.org',
  explorer: process.env.EGEKEY_EXPLORER_URL ?? 'https://stellar.expert/explorer/testnet',
};

/** Must match ML_DSA_CONTEXT in contracts/egekey-account/src/lib.rs and the firmware. */
export const ML_DSA_CONTEXT = new TextEncoder().encode('egekey/stellar/v1');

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
