// Check firmware/src/auth_preimage.c against @stellar/stellar-sdk: build auth
// preimages with the SDK, run them through the C decoder (test/auth_test.c)
// and compare. Also feeds every truncation and random bit flips, which must
// decode cleanly or be refused, never crash (run_native_tests.sh builds the
// driver with ASan/UBSan).
// With a third argument, also checks that the WebAssembly build of the
// decoder (firmware/tools/wasm) puts the same lines on the screen.
// Usage: node auth_check.mjs <auth_test binary> <host dir> [auth_preimage.wasm]
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const [bin, hostDir, wasmPath] = process.argv.slice(2);
const require = createRequire(join(hostDir, 'package.json'));
const { xdr, Address, Asset, Networks, Keypair, StrKey, hash, nativeToScVal } = require('@stellar/stellar-sdk');

const rnd = (n) => crypto.randomBytes(n);
const G = () => Keypair.random().publicKey();
const C = () => StrKey.encodeContract(rnd(32));
const xlm = (net) => Asset.native().contractId(net);

function inv(contract, fn, args, subs = []) {
  return new xdr.SorobanAuthorizedInvocation({
    function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
      new xdr.InvokeContractArgs({ contractAddress: Address.fromString(contract).toScAddress(), functionName: fn, args })),
    subInvocations: subs,
  });
}
function createInv(subs = []) {
  return new xdr.SorobanAuthorizedInvocation({
    function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeCreateContractHostFn(
      new xdr.CreateContractArgs({
        contractIdPreimage: xdr.ContractIdPreimage.contractIdPreimageFromAddress(
          new xdr.ContractIdPreimageFromAddress({ address: Address.fromString(G()).toScAddress(), salt: rnd(32) })),
        executable: xdr.ContractExecutable.contractExecutableWasm(rnd(32)),
      })),
    subInvocations: subs,
  });
}
function preimage(net, invocation, withAddress) {
  const common = { networkId: hash(Buffer.from(net)), nonce: xdr.Int64.fromString('-12345'), signatureExpirationLedger: 4242, invocation };
  return withAddress
    ? xdr.HashIdPreimage.envelopeTypeSorobanAuthorizationWithAddress(
        new xdr.HashIdPreimageSorobanAuthorizationWithAddress({ ...common, address: Address.fromString(C()).toScAddress() }))
    : xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(new xdr.HashIdPreimageSorobanAuthorization(common));
}
function fmt(v, dec) {
  const neg = v < 0n; let s = (neg ? -v : v).toString();
  if (dec) { s = s.padStart(dec + 1, '0'); s = s.slice(0, -dec) + '.' + s.slice(-dec); }
  return (neg ? '-' : '') + s;
}
const i128 = (v) => nativeToScVal(v, { type: 'i128' });
const addr = (a) => Address.fromString(a).toScVal();
const NETS = { 1: Networks.TESTNET, 2: Networks.PUBLIC, 0: 'Standalone Network ; February 2017' };
const out = [];
const emit = (pre, exp) => out.push(pre.toXDR('hex') + '\t' + JSON.stringify(exp));

for (const [netCode, net] of Object.entries(NETS)) {
  for (const withAddress of [false, true]) {
    for (const amount of [10000000n, 1n, 0n, -5n, 170141183460469231731687303715884105727n, -170141183460469231731687303715884105728n, 123456789012345n]) {
      const native = netCode !== '0' && amount !== 1n;
      const contract = native ? xlm(net) : C();
      const from = withAddress ? C() : G();
      const to = amount === 0n ? Address.fromString(G()).toString() : (amount < 0n ? C() : G());
      emit(preimage(net, inv(contract, 'transfer', [addr(from), addr(to), i128(amount)]), withAddress),
        { rc: 0, kind: 2, network: +netCode, expiration: 4242, contract, native_xlm: native, function: 'transfer', n_args: 3, from, to, amount: fmt(amount, native ? 7 : 0), n_nested: 0 });
    }
  }
  // muxed destination
  const muxed = 'MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAACJUQ';
  const mx = xdr.ScAddress.scAddressTypeMuxedAccount(new xdr.MuxedEd25519Account({ id: xdr.Uint64.fromString('1234'), ed25519: Buffer.from(StrKey.decodeMed25519PublicKey(muxed).subarray(0, 32)) }));
  const from = G(); const c = xlm(net);
  emit(preimage(net, inv(c, 'transfer', [addr(from), xdr.ScVal.scvAddress(mx), i128(25000000n)]), false),
    { rc: 0, kind: 2, network: +netCode, expiration: 4242, contract: c, native_xlm: netCode !== '0', function: 'transfer', n_args: 3, from, to: Address.fromScAddress(mx).toString(), amount: fmt(25000000n, netCode !== '0' ? 7 : 0), n_nested: 0 });
}
// generic call with complex args and nested sub-invocations
{
  const c = C();
  const args = [nativeToScVal({ a: 1, b: [1, 2, 'x'] }), nativeToScVal(Buffer.alloc(33, 7)), nativeToScVal('hello'), nativeToScVal(true),
    xdr.ScVal.scvVoid(), nativeToScVal(5, { type: 'u32' }), nativeToScVal(5n, { type: 'u256' }), nativeToScVal(9n, { type: 'i64' }), xdr.ScVal.scvVec(null)];
  const sub = inv(xlm(Networks.TESTNET), 'transfer', [addr(G()), addr(G()), i128(1n)], [inv(C(), 'x', [])]);
  emit(preimage(Networks.TESTNET, inv(c, 'swap', args, [sub, createInv()]), true),
    { rc: 0, kind: 1, network: 1, expiration: 4242, contract: c, native_xlm: false, function: 'swap', n_args: args.length, from: '', to: '', amount: '', n_nested: 3 });
  // transfer with wrong arg types decodes as a generic call
  emit(preimage(Networks.TESTNET, inv(c, 'transfer', [addr(G()), addr(G()), nativeToScVal(5n, { type: 'u128' })]), false),
    { rc: 0, kind: 1, network: 1, expiration: 4242, contract: c, native_xlm: false, function: 'transfer', n_args: 3, from: '', to: '', amount: '', n_nested: 0 });
  emit(preimage(Networks.TESTNET, createInv([inv(c, 'init', [])]), false),
    { rc: 0, kind: 3, network: 1, expiration: 4242, contract: '', native_xlm: false, function: '', n_args: 0, from: '', to: '', amount: '', n_nested: 1 });
}
const bad = { rc: -1, kind: 0, network: 0, expiration: 0, contract: '', native_xlm: false, function: '', n_args: 0, from: '', to: '', amount: '', n_nested: 0 };
// malformed: every truncation and trailing byte of a transfer, plus random bit flips (expect rc -1 or a clean decode)
{
  const good = Buffer.from(preimage(Networks.TESTNET, inv(xlm(Networks.TESTNET), 'transfer', [addr(G()), addr(G()), i128(7n)]), false).toXDR());
  for (let n = 0; n < good.length; n++) out.push(good.subarray(0, n).toString('hex') + '\t' + JSON.stringify(bad));
  out.push(Buffer.concat([good, Buffer.alloc(4)]).toString('hex') + '\t' + JSON.stringify(bad));
  for (let i = 0; i < 3000; i++) {
    const m = Buffer.from(good); m[crypto.randomInt(m.length)] ^= 1 << crypto.randomInt(8);
    out.push(m.toString('hex') + '\t' + JSON.stringify({ fuzz: true }));
  }
}
const inputs = out.map((l) => l.split('\t')[0]).join('\n') + '\n';
if (!/^[0-9a-f\n]*$/.test(inputs)) throw new Error('a test vector is not hex');
const got = execFileSync(bin, { input: inputs, maxBuffer: 64 << 20 }).toString('latin1').trim().split('\n').map((l) => JSON.parse(l));
let checked = 0, fuzzRefused = 0, fuzzDecoded = 0;
const failures = [];
out.forEach((line, i) => {
  const want = JSON.parse(line.split('\t')[1]);
  if (want.fuzz) {
    if (got[i].rc === 0) fuzzDecoded++; else fuzzRefused++;
    return;
  }
  checked++;
  if (JSON.stringify(got[i]) !== JSON.stringify(want)) failures.push({ i, want, got: got[i] });
});
for (const f of failures.slice(0, 5)) console.log('FAIL', JSON.stringify(f));
console.log(`${failures.length ? 'FAIL' : 'ok  '} auth preimage decoder: ${checked - failures.length}/${checked} SDK vectors, `
  + `${fuzzRefused + fuzzDecoded} bit flips (${fuzzRefused} refused, ${fuzzDecoded} still valid XDR)`);
if (failures.length || got.length !== out.length) process.exit(1);

if (wasmPath) {
  const { loadScreen } = await import(pathToFileURL(join(hostDir, 'src', 'core', 'screen.js')).href);
  const screen = await loadScreen(readFileSync(wasmPath));
  const native = execFileSync(bin, { input: inputs, env: { ...process.env, LINES: '1' }, maxBuffer: 64 << 20 })
    .toString('latin1').trim().split('\n');
  let same = 0;
  out.forEach((line, i) => {
    const bytes = Buffer.from(line.split('\t')[0], 'hex');
    const got = JSON.stringify(screen(bytes).lines.map((l) => (l.warn ? '!' : '') + l.text));
    if (got === native[i]) same++;
    else if (same + 5 > i) console.log('FAIL wasm screen', i, got, native[i]);
  });
  console.log(`${same === out.length ? 'ok  ' : 'FAIL'} wasm decoder: ${same}/${out.length} screens match the native build`);
  if (same !== out.length) process.exit(1);
}
