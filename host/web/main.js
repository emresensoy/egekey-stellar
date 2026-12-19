// EgeKey web page: the CLI's flow (deploy, fund, send) in the browser, with
// the simulator or a real EgeKey over WebSerial as the signer.
import './polyfill.js';
import { Keypair } from '@stellar/stellar-sdk';
import { SimSigner, hex } from '../src/core/signers.js';
import { TESTNET, createStellar, hybridAuthIn } from '../src/core/stellar.js';
import { loadScreen } from '../src/core/screen.js';
import { openWebSerial, webSerialSupported } from './webserial.js';

const stellar = createStellar(TESTNET);
const $ = (id) => document.getElementById(id);
const STORE = 'egekey-web-v1';
const TOUCH_MS = 30000; // the device's TOUCH_TIMEOUT_MS
const FUND_XLM = '20';

// ---- storage: testnet-only keys, in this browser ----

const store = JSON.parse(localStorage.getItem(STORE) ?? '{}');
store.accounts ??= {};
const save = () => localStorage.setItem(STORE, JSON.stringify(store));

function feePayer() {
  if (!store.feePayer) {
    store.feePayer = Keypair.random().secret();
    save();
  }
  return Keypair.fromSecret(store.feePayer);
}

// ---- activity log ----

function log(html, cls) {
  const li = document.createElement('li');
  li.innerHTML = html;
  if (cls) li.className = cls;
  $('log').prepend(li);
}

const txA = (hash, text = `${hash.slice(0, 10)}…`) => `<a href="${stellar.txLink(hash)}" target="_blank" rel="noopener">${text}</a>`;
const contractA = (id) => `<a href="${stellar.contractLink(id)}" target="_blank" rel="noopener">${id}</a>`;
const shortHex = (bytes) => `${hex(bytes).slice(0, 16)}…${hex(bytes).slice(-8)}`;
const escapeHtml = (s) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);

function fail(err) {
  console.error(err);
  log(`error: ${escapeHtml(err.message ?? String(err))}`, 'err');
}

// Run one UI action at a time.
let busy = false;
async function action(fn) {
  if (busy) return;
  busy = true;
  document.body.classList.add('busy');
  try {
    await fn();
  } catch (err) {
    fail(err);
  } finally {
    busy = false;
    document.body.classList.remove('busy');
    updateButtons();
  }
}

// ---- device screen ----

// Files from web/public, next to index.html.
const asset = (name) => new URL(name, document.baseURI);
const WASM_MAGIC = [0x00, 0x61, 0x73, 0x6d];

/** A wasm file from web/public, or null (dev servers answer a missing file with index.html). */
async function fetchWasm(name) {
  const res = await fetch(asset(name)).catch(() => null);
  const bytes = res?.ok ? new Uint8Array(await res.arrayBuffer()) : null;
  return bytes && WASM_MAGIC.every((b, i) => bytes[i] === b) ? bytes : null;
}

const screenReady = fetchWasm('auth_preimage.wasm').then((bytes) => {
  if (!bytes) throw new Error('auth_preimage.wasm is missing: run firmware/tools/wasm/build.sh');
  return loadScreen(bytes);
});

const lcd = {
  show(title, lines, { keys = false } = {}) {
    $('lcd').querySelector('.banner')?.remove();
    $('lcd-title').textContent = title;
    $('lcd-lines').replaceChildren(
      ...lines.map(({ text, warn }) => {
        const div = document.createElement('div');
        div.textContent = text || ' ';
        if (warn) div.className = 'warn';
        return div;
      }),
    );
    $('lcd-keys').hidden = !keys;
    this.countdown(0);
  },
  idle() {
    this.show('EgeKey Stellar', [
      { text: 'ML-DSA-44 + P-256' },
      { text: 'hybrid PQ wallet' },
      { text: '' },
      { text: signer ? `${signer.kind === 'egekey' ? 'device' : 'simulator'} ready` : 'no signer' },
      { text: '' },
      { text: 'waiting for host' },
    ]);
  },
  countdown(fraction) {
    $('lcd-count').style.width = `${Math.max(0, fraction) * 100}%`;
  },
  result(text, ok) {
    const div = document.createElement('div');
    div.className = 'banner';
    div.style.background = ok ? '#0f0' : '#f00';
    div.textContent = text;
    $('lcd-keys').hidden = true;
    $('lcd').append(div);
    setTimeout(() => (busy ? null : lcd.idle()), 2500);
  },
};

// Simulator: the page plays the button. Resolves true (approve) or false.
function simTouch() {
  return new Promise((resolve) => {
    $('sim-buttons').hidden = false;
    const t0 = performance.now();
    const timer = setInterval(() => {
      const left = 1 - (performance.now() - t0) / TOUCH_MS;
      lcd.countdown(left);
      if (left <= 0) done(false);
    }, 100);
    const done = (ok) => {
      clearInterval(timer);
      $('sim-buttons').hidden = true;
      $('approve').onclick = $('reject').onclick = null;
      resolve(ok);
    };
    $('approve').onclick = () => done(true);
    $('reject').onclick = () => done(false);
  });
}

// ---- signer ----

let signer = null;
let keys = null;

async function useSigner(next) {
  if (signer) await signer.close().catch(() => {});
  signer = next;
  keys = await signer.publicKeys();
  const info = await signer.info();
  $('use-sim').classList.toggle('active', signer.kind === 'simulator');
  $('use-device').classList.toggle('active', signer.kind === 'egekey');
  const rows = [
    ['signer', signer.kind === 'egekey' ? `EgeKey ${info.board ?? ''}, firmware ${info.fw}` : 'simulator (keys in this browser)'],
    ['ML-DSA-44', `${shortHex(keys.mlDsa44)} (${keys.mlDsa44.length} B)`],
    [keys.curve, `${shortHex(keys.ecdsa)} (${keys.ecdsa.length} B)`],
  ];
  if (info.session) rows.push(['SE050 link', info.session === 'eckey' ? 'encrypted (ECKey session)' : 'plain']);
  fillDl($('signer-info'), rows);
  log(`signer: ${escapeHtml(rows[0][1])}`);
  lcd.idle();
  await showAccount();
}

function fillDl(dl, rows) {
  dl.replaceChildren(
    ...rows.flatMap(([k, v]) => {
      const dt = document.createElement('dt');
      dt.textContent = k;
      const dd = document.createElement('dd');
      dd.innerHTML = v;
      return [dt, dd];
    }),
  );
  dl.hidden = false;
}

// Wrap sign() so the page shows the device screen and, for the simulator, asks for the touch.
function signerForPage() {
  return {
    publicKeys: () => signer.publicKeys(),
    sign: async (preimage, opts) => {
      if (signer.kind === 'simulator' && !(await simTouch())) {
        lcd.result('rejected', false);
        throw new Error('rejected on the simulator');
      }
      let sig;
      try {
        sig = await signer.sign(preimage, opts);
      } catch (err) {
        // Mirror what the device shows: rejected, timed out, or another failure.
        const msg = err.message ?? '';
        lcd.result(/reject/.test(msg) ? 'rejected' : /timeout|did not answer/.test(msg) ? 'timed out' : 'failed', false);
        throw err;
      }
      lcd.result('signed', true);
      log(`signed: ML-DSA-44 ${sig.mlDsa44.length} B + ${sig.curve} ${sig.ecdsa.length} B`);
      return sig;
    },
  };
}

// ---- account ----

const accountKey = () => (keys ? hex(keys.ecdsa) : null);
const account = () => store.accounts[accountKey()];

async function showAccount() {
  $('account-empty').hidden = !!keys;
  $('account-new').hidden = !keys || !!account();
  $('account-info').hidden = $('account-actions').hidden = !account();
  if (!$('to').value) $('to').value = feePayer().publicKey();
  if (account()) {
    const a = account();
    fillDl($('account-info'), [
      ['contract', contractA(a.contractId)],
      ['deployed', txA(a.deployTx)],
      ['balance', '…'],
    ]);
    const balance = await stellar.xlmBalance(a.contractId).catch(() => null);
    fillDl($('account-info'), [
      ['contract', contractA(a.contractId)],
      ['deployed', txA(a.deployTx)],
      ['balance', balance === null ? 'unknown' : `${balance} XLM`],
    ]);
  }
  updateButtons();
}

async function createAccount() {
  const payer = feePayer();
  log(`fee payer ${payer.publicKey()} (pays fees only; it has no power over the account)`);
  await stellar.ensureFunded(payer.publicKey());
  const wasm = await fetchWasm('egekey_account.wasm');
  log('deploying the account contract…');
  const state = await stellar.deployAccount(payer, signer, { wasm: wasm ?? undefined });
  if (state.uploadTx) log(`contract code uploaded ${txA(state.uploadTx)}`);
  log(`account ${contractA(state.contractId)} deployed ${txA(state.deployTx)}`);
  store.accounts[accountKey()] = state;
  save();
  const fund = await stellar.fundAccount(payer, state.contractId, FUND_XLM);
  log(`funded ${FUND_XLM} XLM ${txA(fund.hash)}`);
  await showAccount();
}

async function send(event) {
  event.preventDefault();
  const to = $('to').value.trim();
  const amount = $('amount').value.trim();
  const screen = await screenReady;
  log(`send ${escapeHtml(amount)} XLM to ${escapeHtml(to)}: building and simulating…`);
  // The account may come from another session of this page; the fee payer may be new or reset by testnet.
  await stellar.ensureFunded(feePayer().publicKey());
  const res = await stellar.sendXlm(feePayer(), signerForPage(), account().contractId, to, amount, {
    onPreimage: (preimage, payload) => {
      lcd.show('SIGN', screen(preimage).lines, { keys: true });
      log(`auth payload ${hex(payload)}${signer.kind === 'egekey' ? ': confirm on the device' : ''}`);
    },
    onNote: (note) => log(`device: ${escapeHtml(note)}`),
  });
  log(`done: hybrid-signed transfer ${txA(res.hash)}`);
  logOnChainAuth(res);
  await showAccount();
}

// Read the signature back from the confirmed transaction: proof that the
// ledger accepted the ML-DSA-44 signature, and where to find it on the explorer.
function logOnChainAuth(res) {
  const id = account().contractId;
  const auth = hybridAuthIn(res.envelope, id);
  if (!auth) return;
  log(
    `on chain, ledger ${res.ledger}: the account contract's <code>__check_auth</code> verified ` +
      `<b>ML-DSA-44</b> (${auth.mlDsa44Bytes} B) + <b>${escapeHtml(auth.classicCurve)}</b> (${auth.classicBytes} B); ` +
      `the transaction is ${auth.txBytes.toLocaleString('en')} B. ` +
      `To see it on ${txA(res.hash, 'stellar.expert')}, open the operation (») and find ` +
      `<code>${id.slice(0, 4)}…${id.slice(-4)} __check_auth(…, {"classic": …, "ml_dsa_44": …})</code>.`,
    'proof',
  );
}

function updateButtons() {
  $('send').disabled = busy || !account();
  $('create').disabled = busy;
}

// ---- wiring ----

$('use-sim').onclick = () =>
  action(async () => {
    store.sim ??= SimSigner.newState();
    save();
    await useSigner(new SimSigner(store.sim));
  });

$('use-device').onclick = () =>
  action(async () => {
    if (!webSerialSupported()) throw new Error('this browser has no WebSerial: use Chrome or Edge');
    const device = await openWebSerial();
    const info = await device.info();
    if (!info.provisioned) {
      await device.close();
      throw new Error('the EgeKey has no wallet key yet: run `egekey provision` once from the CLI');
    }
    await useSigner(device);
  });

$('create').onclick = () => action(createAccount);
$('refresh').onclick = () => action(showAccount);
$('forget').onclick = () =>
  action(async () => {
    delete store.accounts[accountKey()];
    save();
    await showAccount();
  });
$('send-form').onsubmit = (e) => action(() => send(e));

if (!webSerialSupported()) {
  $('use-device').disabled = true;
  $('device-hint').textContent = 'This browser has no WebSerial; use Chrome or Edge for a real EgeKey.';
}
lcd.idle();
updateButtons();
