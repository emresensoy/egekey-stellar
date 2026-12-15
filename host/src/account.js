// CLI side of the Stellar operations: keeps the fee payer and the account in
// local state files and uploads the local contract build when there is one.
import { existsSync, readFileSync } from 'node:fs';
import { Keypair } from '@stellar/stellar-sdk';
import { NETWORK, WASM_PATH, readState, writeState } from './config.js';
import { createStellar } from './core/stellar.js';

export { signersScVal, hybridSignatureScVal, toStroops } from './core/stellar.js';

const FEE_PAYER_STATE = 'fee-payer.json';
const ACCOUNT_STATE = 'account.json';

const stellar = createStellar(NETWORK);
export const { server, nativeSac, txLink, contractLink, view, xlmBalance, fundAccount, sendXlm, rotateSigners } =
  stellar;

/** A classic G-account that pays fees. It has no power over the EgeKey account. */
export async function loadFeePayer() {
  let state = readState(FEE_PAYER_STATE);
  if (!state) {
    const kp = Keypair.random();
    state = { publicKey: kp.publicKey(), secret: kp.secret() };
    writeState(FEE_PAYER_STATE, state);
  }
  const kp = Keypair.fromSecret(state.secret);
  await stellar.ensureFunded(kp.publicKey());
  return kp;
}

export const loadAccountState = () => readState(ACCOUNT_STATE);

/** Deploy an account for `signer`, uploading the local wasm build if it is not on chain yet. */
export async function deployAccount(feePayer, signer) {
  const wasm = existsSync(WASM_PATH) ? readFileSync(WASM_PATH) : undefined;
  const state = await stellar.deployAccount(feePayer, signer, { wasm });
  writeState(ACCOUNT_STATE, state);
  return state;
}
