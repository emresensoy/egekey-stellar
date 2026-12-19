# EgeKey: a hybrid post-quantum hardware wallet for Stellar

EgeKey is a USB hardware key that controls a Soroban smart account with **two
signatures at once**:

- **ML-DSA-44** (NIST FIPS 204, post-quantum), computed on the ESP32-S3.
- **ECDSA P-256** (classical), computed inside an **NXP SE050** secure element.
  The contract also accepts secp256k1 keys.

The smart account's `__check_auth` verifies both signatures on chain, using the
ML-DSA verifier added in Protocol 30 and the secp256r1 verifier or secp256k1
key recovery. A transfer is
authorized only when both signatures check out.

**Try it in the browser (testnet, no hardware needed): <https://eserchain.org/egekey/>**

**Demo video (2 min): <https://youtu.be/N8qphnr7f3s>**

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
| Quantum computer forges ECDSA | ML-DSA-44 |
| Flaw in ML-DSA, or in its implementation | ECDSA key inside the SE050 |
| Stolen laptop or host malware | The keys never leave the device, and every signature needs a button press |
| Copy of the ESP32 flash | Contains no wallet key: the ML-DSA seed is derived with ECDH from the key inside the SE050 |

**Who it is for:** people and teams who hold value on Stellar for years, such
as treasuries, RWA issuers, DAOs and long-term holders. For them,
"post-quantum later" means moving every account later. With EgeKey the
account is already hybrid, and moving to a new device is one `rotate` call.

## How it works

```
 ┌──────────── EgeKey (USB) ────────────┐        ┌────────── host (egekey CLI) ──────────┐
 │ ESP32-S3                              │  USB   │ build tx → simulate → auth preimage   │
 │  ML-DSA-44 sign (mldsa-native)        │◄──────►│ SIGN <preimage>                       │
 │  seed = SHA-256(ECDH(SE050 key, Q))   │  CDC   │ attach HybridSignature, submit        │
 │ SE050 (I2C)                           │        └──────────────────┬────────────────────┘
 │  ECDSA key (P-256 or secp256k1)       │                           │ Soroban RPC
 │ button = approve / hold = reject      │                           ▼
 └───────────────────────────────────────┘        ┌───────── egekey-account (Soroban) ────┐
                                                  │ __check_auth(payload, sig):           │
                                                  │   ml_dsa_44_verify(pk, payload, ctx)  │
                                                  │   secp256r1_verify / secp256k1_recover│
                                                  │ rotate(new signers)  (self-auth)      │
                                                  └───────────────────────────────────────┘
```

| Part | Path | What it is |
|---|---|---|
| Smart account | [`contracts/egekey-account`](contracts/egekey-account/src/lib.rs) | Soroban custom account: hybrid `__check_auth`, `rotate`, `signers` |
| Host CLI | [`host`](host/src) | Deploys and funds the account, signs auth entries with the device, submits. Includes a **software simulator** of the device |
| Web page | [`host/web`](host/web) | The same flow in the browser: simulator or a real EgeKey over WebSerial, with the device screen rendered by the firmware's decoder compiled to WebAssembly |
| Firmware | [`firmware`](firmware/src) | ESP32-S3 + SE050 signer, PlatformIO / Arduino-ESP32 |
| Hardware | [`hardware/EGEKEY_BT.kicad_sch`](hardware/EGEKEY_BT.kicad_sch) | EgeKey schematic: ESP32-S3-MINI-1-N8, SE050E2, USB-C, one button, one LED (all rights reserved, not Apache-2.0). The firmware also runs on the EserLink board (ESP32-S3-WROOM-1, SE050C1, USER button, WS2812B, ST7735 display) |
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
4. sends 2.5 XLM back. This transfer is authorized by an ML-DSA-44 + ECDSA signature that Soroban verifies on chain;
5. prints the stellar.expert link for each transaction.

The fee payer pays network fees only. It cannot move the account's funds.

### Web page

**Try it: <https://eserchain.org/egekey/>** (testnet; the simulator needs
nothing installed). Or run it locally:

```bash
cd host
npm install
npm run web          # open http://localhost:5173
```

1. **Signer:** *Simulator* keeps its keys in the browser's local storage;
   *EgeKey over USB* talks to the board over WebSerial (Chrome or Edge).
2. **Create account:** deploys the account contract with the signer's two
   public keys and funds it with 20 testnet XLM.
3. **Send:** builds the transfer and shows the device screen for the
   authorization: network, amount, destination. With the simulator you press
   *Approve* on the page; with the board you press its button.

The device screen on the page is drawn by `firmware/src/auth_preimage.c`, the
decoder the firmware runs, compiled to WebAssembly
(`firmware/tools/wasm/build.sh`; `host/web/public/auth_preimage.wasm` is
committed, so the page builds without clang). `npm run web:build` writes a
static site to `host/web/dist`; `host/web/deploy-eserchain.sh` publishes
it to eserchain.org.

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

Pass `--device /dev/ttyACM0` (or `COM5`, or `tcp://host:4820` for a board on
another PC behind `tools/serial_bridge.py`), or set `EGEKEY_DEVICE`, to use a
real EgeKey instead of the simulator. Local state (the fee-payer secret, the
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
cargo test -p egekey-account          # contract: 12 tests on both curves, incl. budget (~4.6M / 3.9M CPU per __check_auth)
cd host && npm test                   # host: simulator on both curves, recovery id, ScVal encoding, serial and TCP protocol
firmware/test/run_native_tests.sh     # firmware code on the PC: DER→low-S vs OpenSSL (both curves), ML-DSA vs @noble/post-quantum, ECDH points
```

### Firmware

Two PlatformIO environments share the code; pins are in `firmware/src/board.h`.

| Env | Board | UI |
|---|---|---|
| `egekey` | EgeKey: ESP32-S3-MINI-1-N8, SE050E2 | button + LED |
| `eserlink` | EserLink: ESP32-S3-WROOM-1-N16R8, SE050C1 | USER button, WS2812B, ST7735 128x160 display showing the request |

On both, `provision` sets up an encrypted ECKey session to the SE050 (auth
object `0x53544C02`, host key in the ESP32's NVS) and makes the SE050
generate a P-256 wallet key at `0x53544C01`. The firmware touches no other
SE050 object.

```bash
cd firmware
pio run -e egekey -t upload
cd ../host
node src/cli.js -d /dev/ttyACM0 kat         # device ML-DSA matches an independent implementation
node src/cli.js -d /dev/ttyACM0 provision   # press the button; the SE050 generates the key
node src/cli.js -d /dev/ttyACM0 init
node src/cli.js -d /dev/ttyACM0 send --to G... --amount 1
```

For a board on another PC, run `tools/serial_bridge.py --port COM22 --listen
0.0.0.0:4820 --allow <your ip>` there, then `firmware/flash-remote.sh eserlink
<pc-ip>:4820` here (set `EXPECT_MAC` to refuse to write any other board). The script writes only the bootloader, partition table,
`boot_app0` and app images, so data partitions such as NVS (`0x9000`) are left
untouched. Never flash a merged image or erase the flash of a board that holds
other apps' data.

## Testnet evidence

| What | Link |
|---|---|
| Contract wasm (`98bf55f9…586c`) upload | [2c7922fb…](https://stellar.expert/explorer/testnet/tx/2c7922fb3fe90bcf443b82eca3688485fa0916b5848725c2d27ec0f396149540) |
| ML-DSA-44 + secp256r1 account `CDXDDEDT3YV22ARHYOCG77KM3ORE4RTSOXMUFJ3IQIEZ5LOJW76NCZW7` | [deploy](https://stellar.expert/explorer/testnet/tx/538617366a4f0f6d6ddbe4fcec415c9e258258711c356051c7a90ba279e5e2af) · [fund](https://stellar.expert/explorer/testnet/tx/0b6fb71e769df7454e04430551488f334c44e3dacf6d8dfbe57e4946d8d9330a) · [hybrid transfer](https://stellar.expert/explorer/testnet/tx/5645e8075e1acdfcf5cfa076d6c581f2509366b73778ea689d4198367ca95468) |
| ML-DSA-44 + secp256k1 account `CAA6DDHA7LMKQ55YPWT6ZH4VREETOCSNJK6RZ22P6ZCAHFPLD7XCZY32` | [deploy](https://stellar.expert/explorer/testnet/tx/cdc063fe46ecde2b279887e5ce7b79914f48754627ab0fcb556a147dc1ec4cee) · [fund](https://stellar.expert/explorer/testnet/tx/069b6232919053d9ae497bf759507ac76cefcee8275e39962aa3f8b877176779) · [hybrid transfer](https://stellar.expert/explorer/testnet/tx/ea991a19442db18295048c8cc207f9272eb9b11ff9be45ddf7264e3ce5b6420c) |

### Signed by the board

EserLink board (ESP32-S3 + SE050C1), reached over the network bridge,
button-approved on the device:

| What | Link |
|---|---|
| Account `CDLK4V7UM252BJNVGPBV3S43LZ36MFMDK2HHVSEEYIFN77GNJRNUSBFX` (ML-DSA-44 + secp256r1 keys from the board) | [contract](https://stellar.expert/explorer/testnet/contract/CDLK4V7UM252BJNVGPBV3S43LZ36MFMDK2HHVSEEYIFN77GNJRNUSBFX) · [deploy](https://stellar.expert/explorer/testnet/tx/eba276f0eb0e63c8827ca616424d66e896352e1006be7c030da8bfe83c3436e7) · [fund](https://stellar.expert/explorer/testnet/tx/c1f200beca837f4082d4560c6a285211642bebc5bf30300d8c9e632aad573a1d) |
| 1 XLM transfer, hybrid signature from the board (firmware 0.5.0, 184 ms on device) | [8b9e63fb…](https://stellar.expert/explorer/testnet/tx/8b9e63fb5f4c7a24375ed35d091b9fb99e2fc162b40f40b506001297fc74da84) |
| 1 XLM transfer; the board decoded the preimage and showed `send 1.0000000 XLM` and the destination before the press (firmware 0.6.0) | [f8cc46f6…](https://stellar.expert/explorer/testnet/tx/f8cc46f6b66bce0082efeec4d0409c81c5e5518ccdb2f37022af7e182cdb5da2) |
| 1 XLM transfer with the SE050 in an encrypted ECKey session (firmware 0.7.0, 475 ms on device) | [5e662905…](https://stellar.expert/explorer/testnet/tx/5e6629053ed49858bc2666059577636ee57154ec7498085c7baf48ee585eebb0) |
| From the web page over WebSerial: account `CCBWZVNGMGNFTL6SBJ7WJKCVPP2T656GUIPFPM4PN5HTVMF5R54YQYM2` with the board's keys, then three transfers signed on the board (1, 2 and 1 XLM) | [deploy](https://stellar.expert/explorer/testnet/tx/382918c2db6918d80535e7fb9d2f39a84b9e795fa5748684ad44cd11259fe11c) · [0a7eccb5…](https://stellar.expert/explorer/testnet/tx/0a7eccb52307b5042c336247c570bcb216161463050e4600d3dfacc03a0eec82) · [19251566…](https://stellar.expert/explorer/testnet/tx/192515663a8adeaf5f9c41e1e46c22ab1583e42a5acac7252aaf68e8f111b0c3) · [f33d775f…](https://stellar.expert/explorer/testnet/tx/f33d775fe049a361853ef4e4dd4dbca48fad714e2533408b9bdd9dbeac3f6adc) |

The transactions in the first table were signed by the **software simulator**. An earlier,
P-256-only version of the contract is also on testnet (upload
[a785ecf7…](https://stellar.expert/explorer/testnet/tx/a785ecf708a0e29344764afb5b320c693b1c03c1f16d701bd303cddf387e5c39),
transfer [f67b4c78…](https://stellar.expert/explorer/testnet/tx/f67b4c78850375da21ee103a75a8a7f7088e65b12e8604ebfec1cdce81b65516)).

### Checking it yourself

- **The code on chain is the code in this repo.** `stellar contract build` from
  a fresh clone gives a wasm with SHA-256
  `98bf55f9fb0f78607271e34cee6c942447fe5e77b31585f869bd06ca7b61586c`, the hash
  uploaded in the first row above and used by every account in these tables.
- **The board's transfers carry an ML-DSA signature.** On a transfer's
  stellar.expert page, open the operation (») and find the account's
  `__check_auth(…, {"classic": …, "ml_dsa_44": …})`. The web page logs the same
  facts after each transfer, read back from the ledger.
- **The board's keys are the account's keys.** The `signers` view of
  `CDLK4V7U…` and `CCBWZVNG…` returns the P-256 key `0499929b…` and the ML-DSA
  key `f1197337…` that the board reported (`node src/cli.js -d … device`).

## Status: what is done and what is not

| Item | Status |
|---|---|
| Smart account contract, unit tests, testnet deploy | Done |
| Host CLI with simulator, end-to-end on testnet | Done |
| Firmware: builds for both boards; ML-DSA port and DER→low-S checked on the PC against independent implementations | Done |
| Firmware on the EserLink board: SE050 key generation, ECDH seed, display, button, on-device ML-DSA KAT | Done (2026-12-15, over the network bridge) |
| On-device decoding of the auth preimage (network, amount, destination) | Done; checked against the SDK and fuzzed under ASan |
| Encrypted ESP32–SE050 link (ECKey session) | Done on EserLink |
| Board-signed testnet transactions | Done (EserLink) |
| Firmware on the EgeKey board | Builds; not yet run on that board |
| Web page at <https://eserchain.org/egekey/>: simulator end-to-end on testnet (tested in headless Chromium) | Done |
| Web page with the board over WebSerial | Done (2026-12-15, Chrome on Windows, EserLink board) |

## Security notes and limitations

- **What you see depends on the board.** The EserLink board hashes the auth
  preimage itself and shows the network, the amount and the full destination
  of a transfer, so a compromised host cannot pass off a different payment.
  For other contract calls it shows only the function and the contract (the
  arguments and nested calls are flagged in red, not shown). The EgeKey board
  has no display: there the button press is a blind approval.
- **The I2C bus is encrypted, but its key lives in the ESP32 flash.** The
  firmware talks to the SE050 only in an ECKey session (AES + CMAC, session
  keys from ECDH with the SE050), so a probe on the bus does not see the
  ML-DSA seed. The host key that opens the session is in NVS; with flash
  encryption off, someone who can read the flash can open a session
  themselves. The SE050 platform SCP03 keys are not rotated.
- **ESP32-S3 flash encryption and secure boot are off** in this build. The
  flash holds no wallet key, but someone with physical access could replace the
  firmware.
- **Hedged ML-DSA signing** uses the ESP32-S3 hardware RNG. The ECDSA nonce is
  generated inside the SE050.
- **Testnet only**, and nothing here is audited.

## Built during the hackathon

All code in this repository was written during the submission period; the
first commit is from 2026-12-14 20:18 UTC. Two things existed before it:

- The hardware: the **EgeKey board** design (`hardware/EGEKEY_BT.kicad_sch`,
  committed unchanged) and the **EserLink** board, both made before the
  hackathon for other projects. The hackathon work is the firmware that turns
  them into a Stellar signer.
- The third-party libraries listed below.

## Third-party code

- [`mldsa-native`](https://github.com/pq-code-package/mldsa-native) v2.1.0 (Apache-2.0 / ISC / MIT), vendored in `firmware/lib/mldsa_native`.
- NXP [Plug & Trust nano package](https://github.com/NXPPlugNTrust/nano-package) (Apache-2.0) at 26d55b4, vendored in `firmware/lib/se05x_nano` with its ECKey session code. New: the ESP32-S3 port in `port/`, including a PSA Crypto backend for the session (`port/se05x_scp03_crypto_psa.c`; Arduino-ESP32 3.x ships mbedtls 4, which NXP's mbedtls backend does not build against). Two marked changes to NXP files: the auth object ID comes from the build flags, and the session stays plain until a host key is set.
- [`@stellar/stellar-sdk`](https://github.com/stellar/js-stellar-sdk), [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum), [`@noble/curves`](https://github.com/paulmillr/noble-curves).

## License

The software (contract, host, firmware, tools, docs) is under
[Apache-2.0](LICENSE). Vendored libraries keep their own licenses (see above).

The EgeKey schematic in `hardware/` is **not** covered by Apache-2.0: all
rights reserved, published only so the firmware's pin map can be checked
(see [`hardware/LICENSE`](hardware/LICENSE)).
