// Stellar side: deploy the EgeKey account contract, move funds, and sign
// Soroban authorization entries with a hybrid signer.
import { existsSync, readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import {
  Account,
  Address,
  Asset,
  BASE_FEE,
  Keypair,
  Operation,
  TransactionBuilder,
  authorizeEntry,
  hash,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';
import { NETWORK, PUBLISHED_WASM_HASH, WASM_PATH, readState, writeState } from './config.js';
import { authPayload } from './signers.js';

const FEE_PAYER_STATE = 'fee-payer.json';
const ACCOUNT_STATE = 'account.json';
/** Auth signatures stay valid for about 10 minutes. */
const AUTH_VALIDITY_LEDGERS = 120;

export const server = new rpc.Server(NETWORK.rpcUrl, { allowHttp: NETWORK.rpcUrl.startsWith('http://') });
export const nativeSac = () => Asset.native().contractId(NETWORK.passphrase);
export const txLink = (h) => `${NETWORK.explorer}/tx/${h}`;
export const contractLink = (id) => `${NETWORK.explorer}/contract/${id}`;

const CURVE_VARIANT = { secp256r1: 'Secp256r1', secp256k1: 'Secp256k1' };

/**
 * ScVal for the contract's `Signers` / `HybridSignature` structs: a map with sorted
 * symbol keys, where `classic` is the ClassicKey / ClassicSignature enum
 * (a vec of the variant symbol and its bytes).
 */
export function signersScVal({ mlDsa44, curve, ecdsa }) {
  const variant = CURVE_VARIANT[curve];
  if (!variant) throw new Error(`unsupported curve ${curve}`);
  return xdr.ScVal.scvMap([
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('classic'),
      val: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(variant), xdr.ScVal.scvBytes(Buffer.from(ecdsa))]),
    }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('ml_dsa_44'), val: xdr.ScVal.scvBytes(Buffer.from(mlDsa44)) }),
  ]);
}

export const hybridSignatureScVal = signersScVal;

/** A classic G-account that pays fees. It has no power over the EgeKey account. */
export async function loadFeePayer() {
  let state = readState(FEE_PAYER_STATE);
  if (!state) {
    const kp = Keypair.random();
    state = { publicKey: kp.publicKey(), secret: kp.secret() };
    writeState(FEE_PAYER_STATE, state);
  }
  const kp = Keypair.fromSecret(state.secret);
  try {
    await server.getAccount(kp.publicKey());
  } catch {
    const res = await fetch(`${NETWORK.friendbotUrl}?addr=${kp.publicKey()}`);
    if (!res.ok) throw new Error(`friendbot failed: ${res.status} ${await res.text()}`);
  }
  return kp;
}

export const loadAccountState = () => readState(ACCOUNT_STATE);

async function submit(tx, feePayer) {
  tx.sign(feePayer);
  const sent = await server.sendTransaction(tx);
  if (sent.status === 'ERROR') {
    throw new Error(`send failed: ${sent.errorResult?.result().switch().name ?? 'unknown'}`);
  }
  const res = await server.pollTransaction(sent.hash, { attempts: 30 });
  if (res.status !== 'SUCCESS') throw new Error(`transaction ${sent.hash} ended with ${res.status}`);
  return { hash: sent.hash, result: res.returnValue };
}

/** Simulate, assemble and submit one host-function operation. */
async function invoke(feePayer, op) {
  const source = await server.getAccount(feePayer.publicKey());
  const tx = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: NETWORK.passphrase })
    .addOperation(op)
    .setTimeout(120)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) throw new Error(`simulation failed: ${sim.error}`);
  return submit(rpc.assembleTransaction(tx, sim).build(), feePayer);
}

/**
 * Deploy a new account controlled by `signer`. Uploads the local wasm build
 * when there is one, otherwise uses the copy already published on testnet.
 */
export async function deployAccount(feePayer, signer) {
  let wasmHash = Buffer.from(PUBLISHED_WASM_HASH, 'hex');
  let uploadTx = null;
  if (existsSync(WASM_PATH)) {
    const wasm = readFileSync(WASM_PATH);
    wasmHash = Buffer.from(hash(wasm));
    uploadTx = (await invoke(feePayer, Operation.uploadContractWasm({ wasm }))).hash;
  }
  const keys = await signer.publicKeys();
  const deploy = await invoke(
    feePayer,
    Operation.createCustomContract({
      address: new Address(feePayer.publicKey()),
      wasmHash,
      salt: randomBytes(32),
      constructorArgs: [signersScVal(keys)],
    }),
  );
  const state = {
    contractId: Address.fromScVal(deploy.result).toString(),
    wasmHash: wasmHash.toString('hex'),
    device: signer.kind,
    curve: keys.curve,
    ecdsa: Buffer.from(keys.ecdsa).toString('hex'),
    uploadTx,
    deployTx: deploy.hash,
  };
  writeState(ACCOUNT_STATE, state);
  return state;
}

/** Read-only call through simulation. */
export async function view(contractId, fn, args = []) {
  // Simulation does not need the source account to exist.
  const source = new Account(Keypair.random().publicKey(), '0');
  const op = Operation.invokeContractFunction({ contract: contractId, function: fn, args });
  const tx = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: NETWORK.passphrase })
    .addOperation(op)
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) throw new Error(`${fn} failed: ${sim.error}`);
  return scValToNative(sim.result.retval);
}

export async function xlmBalance(address) {
  const stroops = await view(nativeSac(), 'balance', [new Address(address).toScVal()]);
  return Number(stroops) / 1e7;
}

const toStroops = (amount) => {
  const [whole, frac = ''] = String(amount).split('.');
  if (!/^\d+$/.test(whole) || !/^\d{0,7}$/.test(frac)) throw new Error(`bad amount: ${amount}`);
  return BigInt(whole) * 10_000_000n + BigInt(frac.padEnd(7, '0'));
};

/** Fee payer sends testnet XLM into the EgeKey account (no device signature needed). */
export async function fundAccount(feePayer, contractId, amount) {
  return invoke(
    feePayer,
    Operation.invokeContractFunction({
      contract: nativeSac(),
      function: 'transfer',
      args: [
        new Address(feePayer.publicKey()).toScVal(),
        new Address(contractId).toScVal(),
        nativeToScVal(toStroops(amount), { type: 'i128' }),
      ],
    }),
  );
}

/**
 * Invoke `fn` on `contract` with the EgeKey account as an authorizer.
 * Each auth entry for the account is signed by `signer` (button press on the device).
 */
export async function invokeAsAccount(feePayer, signer, accountId, op, { onPayload, onNote } = {}) {
  const source = await server.getAccount(feePayer.publicKey());
  const draft = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: NETWORK.passphrase })
    .addOperation(op)
    .setTimeout(300)
    .build();
  const sim = await server.simulateTransaction(draft);
  if (rpc.Api.isSimulationError(sim)) throw new Error(`simulation failed: ${sim.error}`);

  // authorizeEntry builds the payload for every credential type (including
  // the CAP-71 address-bound ones) and hands it to the device for signing.
  const { sequence } = await server.getLatestLedger();
  const auth = [];
  for (const entry of sim.result.auth) {
    if (entry.credentials.type === 'sorobanCredentialsSourceAccount') {
      auth.push(entry);
      continue;
    }
    const signed = await authorizeEntry(
      entry,
      async (preimage, payload) => {
        // The signer gets the preimage so the device can decode and show it;
        // it signs SHA-256 of these bytes, which is the payload checked here.
        const xdrBytes = preimage.toXDR();
        if (!Buffer.from(authPayload(xdrBytes)).equals(Buffer.from(payload))) throw new Error('auth preimage does not hash to the payload');
        onPayload?.(payload, entry);
        return { signatureScVal: hybridSignatureScVal(await signer.sign(xdrBytes, { onNote })) };
      },
      sequence + AUTH_VALIDITY_LEDGERS,
      NETWORK.passphrase,
      accountId,
    );
    auth.push(signed);
  }

  // Re-simulate with real signatures so the footprint and fee include __check_auth.
  const hostFn = draft.operations[0].func;
  const signedOp = Operation.invokeHostFunction({ func: hostFn, auth });
  const fresh = await server.getAccount(feePayer.publicKey());
  const tx = new TransactionBuilder(fresh, { fee: BASE_FEE, networkPassphrase: NETWORK.passphrase })
    .addOperation(signedOp)
    .setTimeout(300)
    .build();
  const sim2 = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim2)) throw new Error(`signed simulation failed: ${sim2.error}`);
  return submit(rpc.assembleTransaction(tx, sim2).build(), feePayer);
}

/** Send XLM from the EgeKey account to `to` (G... or C...). */
export function sendXlm(feePayer, signer, accountId, to, amount, hooks) {
  const op = Operation.invokeContractFunction({
    contract: nativeSac(),
    function: 'transfer',
    args: [
      new Address(accountId).toScVal(),
      new Address(to).toScVal(),
      nativeToScVal(toStroops(amount), { type: 'i128' }),
    ],
  });
  return invokeAsAccount(feePayer, signer, accountId, op, hooks);
}

/** Move the account to new device keys; authorized by the current device. */
export function rotateSigners(feePayer, currentSigner, accountId, newKeys, hooks) {
  const op = Operation.invokeContractFunction({
    contract: accountId,
    function: 'rotate',
    args: [signersScVal(newKeys)],
  });
  return invokeAsAccount(feePayer, currentSigner, accountId, op, hooks);
}

export { toStroops };
