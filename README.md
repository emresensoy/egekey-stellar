# EgeKey: a hybrid post-quantum hardware wallet for Stellar

EgeKey is a USB hardware key that controls a Soroban smart account with **two
signatures at once**:

- **ML-DSA-44** (NIST FIPS 204, post-quantum), computed on the ESP32-S3.
- **ECDSA P-256** (classical), computed inside an **NXP SE050** secure element.

The smart account's `__check_auth` verifies both signatures on chain, using the
ML-DSA verifier added in Protocol 30 and the secp256r1 verifier. A transfer is
authorized only when both signatures check out.

## Why

On Stellar, a classic account is one Ed25519 key, and its public key is on
chain for anyone to read. A large enough quantum computer could forge
signatures for every such key. Protocol 30 brought ML-DSA verification to
Soroban, so an account can now be controlled by a post-quantum key.

ML-DSA on its own is young, and so are its implementations. The NIST and
national-agency guidance for the transition is **hybrid**: keep a proven
classical signature next to the new post-quantum one, so a flaw in either one
alone does not lose the funds. EgeKey does exactly that, in hardware:

| Attack | Still protected by |
|---|---|
| Quantum computer forges P-256 | ML-DSA-44 |
| Flaw in ML-DSA, or in its implementation | P-256 key inside the SE050 |
| Stolen laptop or host malware | The keys never leave the device, and every signature needs a button press |
| Copy of the ESP32 flash | Contains no key: the ML-DSA seed is derived from a secret inside the SE050 |

**Who it is for:** people and teams who hold value on Stellar for years, such
as treasuries, RWA issuers, DAOs and long-term holders. For them,
"post-quantum later" means moving every account later. With EgeKey the
account is already hybrid, and moving to a new device is one `rotate` call.

## How it works

```
 ┌──────────── EgeKey (USB) ────────────┐        ┌────────── host (egekey CLI) ──────────┐
 │ ESP32-S3                              │  USB   │ build tx → simulate → auth payload    │
 │  ML-DSA-44 sign (mldsa-native)        │◄──────►│ SIGN <payload>                        │
 │  seed = PBKDF2(SE050 HMAC key)        │  CDC   │ attach HybridSignature, submit        │
 │ SE050E (I2C)                          │        └──────────────────┬────────────────────┘
 │  P-256 key generated on chip          │                           │ Soroban RPC
 │ button = approve / hold = reject      │                           ▼
 └───────────────────────────────────────┘        ┌───────── egekey-account (Soroban) ────┐
                                                  │ __check_auth(payload, sig):           │
                                                  │   ml_dsa_44_verify(pk, payload, ctx)  │
                                                  │   secp256r1_verify(pk, payload)       │
                                                  │ rotate(new signers)  (self-auth)      │
                                                  └───────────────────────────────────────┘
```

| Part | Path | What it is |
|---|---|---|
| Smart account | [`contracts/egekey-account`](contracts/egekey-account/src/lib.rs) | Soroban custom account: hybrid `__check_auth`, `rotate`, `signers` |
| Host CLI | [`host`](host/src) | Deploys and funds the account, signs auth entries with the device, submits. Includes a **software simulator** of the device |
| Firmware | [`firmware`](firmware/src) | ESP32-S3 + SE050 signer, PlatformIO / Arduino-ESP32 |
| Hardware | [`hardware/EGEKEY_BT.kicad_sch`](hardware/EGEKEY_BT.kicad_sch) | EgeKey schematic: ESP32-S3-MINI-1-N8, SE050E2, USB-C, one button, one LED |
| Device protocol | [`docs/PROTOCOL.md`](docs/PROTOCOL.md) | USB line protocol and key derivation |

## How to run

You need **Node.js 20+**. The demo runs on **testnet** with the software
simulator, so you do not need the hardware:

```bash
cd host
npm install
npm run demo
```

The demo:

1. creates a fee-payer account with friendbot;
2. deploys a new EgeKey account with the simulator's keys;
3. funds the account with 10 XLM;
4. sends 2.5 XLM back. This transfer is authorized by an ML-DSA-44 + P-256 signature that Soroban verifies on chain;
5. prints the stellar.expert link for each transaction.

The fee payer pays network fees only. It cannot move the account's funds.

Without a local build, the demo uses the contract wasm that is already
uploaded to testnet. To build and use your own wasm instead (needs Rust and the
[Stellar CLI](https://developers.stellar.org/docs/tools/cli)):

```bash
stellar contract build     # from the repo root
```

Other CLI commands (`node src/cli.js --help`):

```bash
node src/cli.js init --fund 100                 # new account for the current signer
node src/cli.js status                          # on-chain keys and balance
node src/cli.js send --to G... --amount 1.5     # transfer, signed by the device
node src/cli.js rotate --new-device /dev/ttyACM1
```

Pass `--device /dev/ttyACM0` (or `COM5`), or set `EGEKEY_DEVICE`, to use a real
EgeKey instead of the simulator. Local state (the fee-payer secret, the
simulator keys and the account id) is kept in `.egekey/` and is never
committed.

| Variable | Default |
|---|---|
| `EGEKEY_DEVICE` | `sim` |
| `EGEKEY_RPC_URL` | `https://soroban-testnet.stellar.org` |
| `EGEKEY_NETWORK_PASSPHRASE` | testnet |
| `EGEKEY_HOME` | `<repo>/.egekey` |

### Tests

```bash
cargo test -p egekey-account          # contract: 9 tests, including budget (~4.6M CPU per __check_auth)
cd host && npm test                   # host: simulator, ScVal encoding, serial protocol
firmware/test/run_native_tests.sh     # firmware code on the PC: DER→low-S vs OpenSSL, ML-DSA vs @noble/post-quantum
```

### Firmware (EgeKey board)

```bash
cd firmware
pio run -t upload                     # PlatformIO, board: ESP32-S3-MINI-1-N8
cd ../host
node src/cli.js -d /dev/ttyACM0 kat         # device ML-DSA matches an independent implementation
node src/cli.js -d /dev/ttyACM0 provision   # press the button; creates the keys in the SE050
node src/cli.js -d /dev/ttyACM0 init
node src/cli.js -d /dev/ttyACM0 send --to G... --amount 1
```

## Testnet evidence

| What | Link |
|---|---|
| Contract wasm (`25f3b01a…2e08`) upload | [a785ecf7…](https://stellar.expert/explorer/testnet/tx/a785ecf708a0e29344764afb5b320c693b1c03c1f16d701bd303cddf387e5c39) |
| Account `CCAOHA5P7OO6L2TZZCIZ6LUZ3DZMJTUTV65TTV3734LCAMUPHQV2PHRN` | [contract](https://stellar.expert/explorer/testnet/contract/CCAOHA5P7OO6L2TZZCIZ6LUZ3DZMJTUTV65TTV3734LCAMUPHQV2PHRN) · [deploy](https://stellar.expert/explorer/testnet/tx/99ce97b49beec52d8be04e4bf72e6612c1a25dbef5d2ed1304185626abb7f015) |
| Hybrid-signed XLM transfer from that account | [f67b4c78…](https://stellar.expert/explorer/testnet/tx/f67b4c78850375da21ee103a75a8a7f7088e65b12e8604ebfec1cdce81b65516) |
| `npm run demo` account `CCZLUKKHRJCAZVVKRVKZWTFQKEZEY6CBBXPYVNFPRJ7JFZKCM5IK3QE5` | [deploy](https://stellar.expert/explorer/testnet/tx/99bfcab194c21123a346e4e506fa7b2138cc5fea2645da7736c4bead258e0da0) · [fund](https://stellar.expert/explorer/testnet/tx/611b5bc36bb0c9eb0450de15413fdea5cba1fd2c21cd8f3d3f70b9c92c8e0174) · [hybrid transfer](https://stellar.expert/explorer/testnet/tx/f7f0c74ad9c66ac970b13d7335c0dfe35f52aa8d674fd7a5df36f2c86153db6b) |

The transactions above were signed by the **software simulator**.
Transactions signed by the EgeKey board will be added here after hardware
bring-up.

## Status: what is done and what is not

| Item | Status |
|---|---|
| Smart account contract, unit tests, testnet deploy | Done |
| Host CLI with simulator, end-to-end on testnet | Done |
| Firmware: builds; ML-DSA port and DER→low-S checked on the PC against independent implementations | Done |
| Firmware running on the EgeKey board, with board-signed testnet transactions | **Not yet**: hardware bring-up in progress |
| Web UI (WebSerial) | Not started |

## Security notes and limitations

- **No display.** EgeKey asks for a button press for each signature, like a
  FIDO key, but it cannot show what it signs. The host shows the payload, and
  you have to trust what the host shows.
- **The I2C bus between the ESP32-S3 and the SE050 is not encrypted yet.** The
  SE050 supports PlatformSCP03, but it is not enabled. Until it is, someone
  with physical access and a probe on the bus could capture the derived
  ML-DSA seed while the device signs. Enabling SCP03 is the next firmware step.
- **ESP32-S3 flash encryption and secure boot are off** in this build. The
  flash holds no keys, but someone with physical access could replace the
  firmware.
- **Hedged ML-DSA signing** uses the ESP32-S3 hardware RNG. The P-256 nonce is
  generated inside the SE050.
- **Testnet only**, and nothing here is audited.

## Third-party code

- [`mldsa-native`](https://github.com/pq-code-package/mldsa-native) v2.1.0 (Apache-2.0 / ISC / MIT), vendored in `firmware/lib/mldsa_native`.
- NXP [Plug & Trust nano package](https://github.com/NXPPlugNTrust/nano-package) (Apache-2.0), vendored in `firmware/lib/se05x_nano`. The ESP32-S3 port in `port/` is new.
- [`@stellar/stellar-sdk`](https://github.com/stellar/js-stellar-sdk), [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum), [`@noble/curves`](https://github.com/paulmillr/noble-curves).
