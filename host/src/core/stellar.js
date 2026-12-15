// Stellar side, shared by the CLI and the web page: deploy the EgeKey account
// contract, move funds, and sign Soroban authorization entries with a hybrid
// signer. Storage (fee payer, account state) is the caller's business.
import {
  Account,
  Address,
  Asset,
  BASE_FEE,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  authorizeEntry,
  hash,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';
import { authPayload } from './signers.js';

export const TESTNET = {
  rpcUrl: 'https://soroban-testnet.stellar.org',
  passphrase: Networks.TESTNET,
  friendbotUrl: 'https://friendbot.stellar.org',
  explorer: 'https://stellar.expert/explorer/testnet',
};

/**
 * The hybrid signature an account's __check_auth received in a transaction
 * envelope (as read back from the ledger), or null if the account did not
 * authorize anything in it.
 */
export function hybridAuthIn(envelope, accountId) {
  for (const op of envelope.v1?.tx.operations ?? []) {
    for (const entry of op.body.invokeHostFunctionOp?.auth ?? []) {
      const cred = entry.credentials.address ?? entry.credentials.addressV2;
      if (!cred || Address.fromScAddress(cred.address).toString() !== accountId) continue;
      const sig = scValToNative(cred.signature);
      return {
        mlDsa44Bytes: sig.ml_dsa_44.length,
        classicCurve: sig.classic[0],
        classicBytes: sig.classic[1].length,
        txBytes: envelope.toXDR().length,
      };
    }
  }
  return null;
}

/** Hash of the egekey-account wasm uploaded to testnet (target/wasm32v1-none/release/egekey_account.wasm). */
export const PUBLISHED_WASM_HASH = '98bf55f9fb0f78607271e34cee6c942447fe5e77b31585f869bd06ca7b61586c';

/** Auth signatures stay valid for about 10 minutes. */
const AUTH_VALIDITY_LEDGERS = 120;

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

export function toStroops(amount) {
  const [whole, frac = ''] = String(amount).split('.');
  if (!/^\d+$/.test(whole) || !/^\d{0,7}$/.test(frac)) throw new Error(`bad amount: ${amount}`);
  return BigInt(whole) * 10_000_000n + BigInt(frac.padEnd(7, '0'));
}

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const equalBytes = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

export function createStellar(network = TESTNET) {
  const server = new rpc.Server(network.rpcUrl, { allowHttp: network.rpcUrl.startsWith('http://') });
  const nativeSac = () => Asset.native().contractId(network.passphrase);
  const txLink = (h) => `${network.explorer}/tx/${h}`;
  const contractLink = (id) => `${network.explorer}/contract/${id}`;

  /** Make sure `publicKey` exists on chain, asking friendbot for it if not. */
  async function ensureFunded(publicKey) {
    try {
      await server.getAccount(publicKey);
    } catch {
      const res = await fetch(`${network.friendbotUrl}?addr=${publicKey}`);
      if (!res.ok) throw new Error(`friendbot failed: ${res.status} ${await res.text()}`);
    }
  }

  async function submit(tx, feePayer) {
    tx.sign(feePayer);
    const sent = await server.sendTransaction(tx);
    if (sent.status === 'ERROR') {
      throw new Error(`send failed: ${sent.errorResult?.result().switch().name ?? 'unknown'}`);
    }
    const res = await server.pollTransaction(sent.hash, { attempts: 30 });
    if (res.status !== 'SUCCESS') throw new Error(`transaction ${sent.hash} ended with ${res.status}`);
    return { hash: sent.hash, result: res.returnValue, ledger: res.ledger, envelope: res.envelopeXdr };
  }

  /** Simulate, assemble and submit one host-function operation. */
  async function invoke(feePayer, op) {
    const source = await server.getAccount(feePayer.publicKey());
    const tx = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: network.passphrase })
      .addOperation(op)
      .setTimeout(120)
      .build();
    const sim = await server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) throw new Error(`simulation failed: ${sim.error}`);
    return submit(rpc.assembleTransaction(tx, sim).build(), feePayer);
  }

  async function wasmOnChain(wasmHash) {
    try {
      await server.getContractWasmByHash(Buffer.from(wasmHash));
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Deploy a new account controlled by `signer`. `wasm` (the contract build)
   * is uploaded only when that exact code is not on chain yet; without it,
   * the copy already published on testnet is used.
   */
  async function deployAccount(feePayer, signer, { wasm } = {}) {
    let wasmHash = Uint8Array.from(Buffer.from(PUBLISHED_WASM_HASH, 'hex'));
    let uploadTx = null;
    if (wasm) {
      wasmHash = Uint8Array.from(hash(Buffer.from(wasm)));
      if (!(await wasmOnChain(wasmHash))) {
        uploadTx = (await invoke(feePayer, Operation.uploadContractWasm({ wasm: Buffer.from(wasm) }))).hash;
      }
    } else if (!(await wasmOnChain(wasmHash))) {
      throw new Error(`contract code ${PUBLISHED_WASM_HASH} is not on this network: build the contract and upload it`);
    }
    const keys = await signer.publicKeys();
    const deploy = await invoke(
      feePayer,
      Operation.createCustomContract({
        address: new Address(feePayer.publicKey()),
        wasmHash: Buffer.from(wasmHash),
        salt: Buffer.from(crypto.getRandomValues(new Uint8Array(32))),
        constructorArgs: [signersScVal(keys)],
      }),
    );
    return {
      contractId: Address.fromScVal(deploy.result).toString(),
      wasmHash: toHex(wasmHash),
      device: signer.kind,
      curve: keys.curve,
      ecdsa: toHex(keys.ecdsa),
      uploadTx,
      deployTx: deploy.hash,
    };
  }

  /** Read-only call through simulation. */
  async function view(contractId, fn, args = []) {
    // Simulation does not need the source account to exist.
    const source = new Account(Keypair.random().publicKey(), '0');
    const op = Operation.invokeContractFunction({ contract: contractId, function: fn, args });
    const tx = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: network.passphrase })
      .addOperation(op)
      .setTimeout(30)
      .build();
    const sim = await server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) throw new Error(`${fn} failed: ${sim.error}`);
    return scValToNative(sim.result.retval);
  }

  async function xlmBalance(address) {
    const stroops = await view(nativeSac(), 'balance', [new Address(address).toScVal()]);
    return Number(stroops) / 1e7;
  }

  /** Fee payer sends testnet XLM into the EgeKey account (no device signature needed). */
  function fundAccount(feePayer, contractId, amount) {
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
   * Invoke an operation with the EgeKey account as an authorizer. Each auth
   * entry for the account goes to `signer` as its preimage (button press on
   * the device). `onPreimage(preimageXdr, payload)` runs before each signature.
   */
  async function invokeAsAccount(feePayer, signer, accountId, op, { onPreimage, onNote } = {}) {
    const source = await server.getAccount(feePayer.publicKey());
    const draft = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: network.passphrase })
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
          const preimageXdr = Uint8Array.from(preimage.toXDR());
          if (!equalBytes(authPayload(preimageXdr), Uint8Array.from(payload))) {
            throw new Error('auth preimage does not hash to the payload');
          }
          await onPreimage?.(preimageXdr, Uint8Array.from(payload));
          return { signatureScVal: hybridSignatureScVal(await signer.sign(preimageXdr, { onNote })) };
        },
        sequence + AUTH_VALIDITY_LEDGERS,
        network.passphrase,
        accountId,
      );
      auth.push(signed);
    }

    // Re-simulate with real signatures so the footprint and fee include __check_auth.
    const hostFn = draft.operations[0].func;
    const signedOp = Operation.invokeHostFunction({ func: hostFn, auth });
    const fresh = await server.getAccount(feePayer.publicKey());
    const tx = new TransactionBuilder(fresh, { fee: BASE_FEE, networkPassphrase: network.passphrase })
      .addOperation(signedOp)
      .setTimeout(300)
      .build();
    const sim2 = await server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim2)) throw new Error(`signed simulation failed: ${sim2.error}`);
    return submit(rpc.assembleTransaction(tx, sim2).build(), feePayer);
  }

  /** Send XLM from the EgeKey account to `to` (G... or C...). */
  function sendXlm(feePayer, signer, accountId, to, amount, hooks) {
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
  function rotateSigners(feePayer, currentSigner, accountId, newKeys, hooks) {
    const op = Operation.invokeContractFunction({
      contract: accountId,
      function: 'rotate',
      args: [signersScVal(newKeys)],
    });
    return invokeAsAccount(feePayer, currentSigner, accountId, op, hooks);
  }

  return {
    network,
    server,
    nativeSac,
    txLink,
    contractLink,
    ensureFunded,
    deployAccount,
    view,
    xlmBalance,
    fundAccount,
    invokeAsAccount,
    sendXlm,
    rotateSigners,
  };
}
