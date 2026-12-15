#!/usr/bin/env node
// egekey: command-line host for the EgeKey hybrid post-quantum Stellar account.
import { createHash } from 'node:crypto';
import { Command } from 'commander';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { NETWORK } from './config.js';
import { ML_DSA_CONTEXT } from './core/signers.js';
import { openSigner } from './signers.js';
import {
  contractLink,
  deployAccount,
  fundAccount,
  loadAccountState,
  loadFeePayer,
  rotateSigners,
  sendXlm,
  txLink,
  view,
  xlmBalance,
} from './account.js';

const program = new Command()
  .name('egekey')
  .description('Hybrid ML-DSA-44 + ECDSA hardware wallet for Stellar smart accounts')
  .option('-d, --device <port>', 'serial port of the EgeKey (e.g. /dev/ttyACM0, COM5), or "sim"', process.env.EGEKEY_DEVICE ?? 'sim');

const hex = (b) => Buffer.from(b).toString('hex');
const short = (h) => `${h.slice(0, 16)}…${h.slice(-8)}`;

async function withSigner(fn) {
  const signer = await openSigner(program.opts().device);
  try {
    return await fn(signer);
  } finally {
    await signer.close();
  }
}

function requireAccount() {
  const state = loadAccountState();
  if (!state) throw new Error('no account yet: run `egekey init` first');
  return state;
}

const hooks = (signer) => ({
  onPreimage: (_preimage, payload) => {
    console.log(`auth payload ${hex(payload)}`);
    if (signer.kind === 'egekey') console.log('Press the button on the EgeKey to sign (LED is blinking)…');
  },
  onNote: (note) => console.log(`  device: ${note}`),
});

program
  .command('device')
  .description('show device info and public keys')
  .action(() =>
    withSigner(async (signer) => {
      console.log(await signer.info());
      const keys = await signer.publicKeys();
      console.log(`ML-DSA-44 pk (${keys.mlDsa44.length} B): ${short(hex(keys.mlDsa44))}`);
      console.log(`${keys.curve} pk (${keys.ecdsa.length} B): ${hex(keys.ecdsa)}`);
    }),
  );

program
  .command('kat')
  .description("check the device's ML-DSA-44 against an independent implementation (fixed test vector)")
  .action(() =>
    withSigner(async (signer) => {
      if (signer.kind !== 'egekey') throw new Error('kat needs a real device: pass --device <port>');
      const sha = (b) => createHash('sha256').update(b).digest('hex');
      const ref = ml_dsa44.keygen(new Uint8Array(32).fill(0x07));
      const msg = new Uint8Array(32).fill(0x42);
      const sig = ml_dsa44.sign(msg, ref.secretKey, { context: ML_DSA_CONTEXT, extraEntropy: false });
      const got = await signer.kat({ onNote: (n) => console.log(`  device: ${n}`) });
      const pkOk = got.pkHash === sha(ref.publicKey);
      const sigOk = got.sigHash === sha(sig);
      console.log(`${pkOk ? 'ok  ' : 'FAIL'} public key`);
      console.log(`${sigOk ? 'ok  ' : 'FAIL'} deterministic signature`);
      if (!pkOk || !sigOk) process.exitCode = 1;
    }),
  );

program
  .command('provision')
  .description('create the device keys inside the SE050 (EgeKey only, once)')
  .action(() =>
    withSigner(async (signer) => {
      if (signer.kind !== 'egekey') throw new Error('provision needs a real device: pass --device <port>');
      console.log('Press the button on the EgeKey to confirm provisioning…');
      console.log(await signer.provision({ onNote: (n) => console.log(`  device: ${n}`) }));
    }),
  );

program
  .command('init')
  .description('create a fee payer, deploy an account for this device and fund it')
  .option('--fund <xlm>', 'testnet XLM to move into the new account', '100')
  .action((opts) =>
    withSigner(async (signer) => {
      const feePayer = await loadFeePayer();
      console.log(`fee payer ${feePayer.publicKey()}`);
      const state = await deployAccount(feePayer, signer);
      console.log(state.uploadTx ? `wasm upload ${txLink(state.uploadTx)}` : `wasm        ${state.wasmHash} (published copy)`);
      console.log(`deploy      ${txLink(state.deployTx)}`);
      console.log(`account     ${state.contractId}\n            ${contractLink(state.contractId)}`);
      const fund = await fundAccount(feePayer, state.contractId, opts.fund);
      console.log(`funded ${opts.fund} XLM ${txLink(fund.hash)}`);
    }),
  );

program
  .command('demo')
  .description('end-to-end run: deploy an account, fund it, send XLM back with a hybrid signature')
  .action(() =>
    withSigner(async (signer) => {
      const feePayer = await loadFeePayer();
      console.log(`signer    ${signer.kind}`);
      console.log(`fee payer ${feePayer.publicKey()} (pays fees only, cannot move the account's funds)`);
      const state = await deployAccount(feePayer, signer);
      console.log(`account   ${state.contractId}`);
      console.log(`  deploy  ${txLink(state.deployTx)}`);
      const fund = await fundAccount(feePayer, state.contractId, '10');
      console.log(`  funded 10 XLM ${txLink(fund.hash)}`);
      const res = await sendXlm(feePayer, signer, state.contractId, feePayer.publicKey(), '2.5', hooks(signer));
      console.log(`  sent 2.5 XLM with ML-DSA-44 + ECDSA auth ${txLink(res.hash)}`);
      console.log(`balance   ${await xlmBalance(state.contractId)} XLM`);
    }),
  );

program
  .command('status')
  .description('show the account, its keys on chain and its balance')
  .action(async () => {
    const state = requireAccount();
    const signers = await view(state.contractId, 'signers');
    console.log(`network  ${NETWORK.passphrase}`);
    console.log(`account  ${state.contractId}`);
    console.log(`device   ${state.device}`);
    const [curve, key] = signers.classic;
    console.log(`classic  ${curve.toLowerCase()} ${hex(key)}`);
    console.log(`ml-dsa   ${short(hex(signers.ml_dsa_44))}`);
    console.log(`balance  ${await xlmBalance(state.contractId)} XLM`);
  });

program
  .command('send')
  .description('send XLM from the account; the device signs the authorization')
  .requiredOption('--to <address>', 'destination G... or C... address')
  .requiredOption('--amount <xlm>', 'amount in XLM')
  .action((opts) =>
    withSigner(async (signer) => {
      const state = requireAccount();
      const feePayer = await loadFeePayer();
      console.log(`send ${opts.amount} XLM: ${state.contractId} -> ${opts.to}`);
      const res = await sendXlm(feePayer, signer, state.contractId, opts.to, opts.amount, hooks(signer));
      console.log(`done ${txLink(res.hash)}`);
    }),
  );

program
  .command('rotate')
  .description('move the account to the keys of another device (current device signs)')
  .requiredOption('--new-device <port>', 'serial port of the new EgeKey, or "sim"')
  .action((opts) =>
    withSigner(async (signer) => {
      const state = requireAccount();
      const feePayer = await loadFeePayer();
      const next = await openSigner(opts.newDevice);
      try {
        const keys = await next.publicKeys();
        const res = await rotateSigners(feePayer, signer, state.contractId, keys, hooks(signer));
        console.log(`rotated ${txLink(res.hash)}`);
      } finally {
        await next.close();
      }
    }),
  );

program.parseAsync().catch((err) => {
  console.error(`error: ${err.message}`);
  process.exit(1);
});
