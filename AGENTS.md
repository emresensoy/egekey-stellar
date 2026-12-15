# AGENTS.md

Notes for coding agents and judges working in this repo.

## Run the demo (testnet, no hardware)

```bash
cd host && npm install && npm run demo
```

Needs Node.js 20+ and internet access (Soroban testnet RPC, friendbot). It
prints a stellar.expert link for each transaction.

## Layout

- `contracts/egekey-account`: Soroban custom account (Rust, soroban-sdk 30). Its
  `__check_auth` verifies ML-DSA-44 (context `egekey/stellar/v1`) and ECDSA
  (secp256r1 verify, or secp256k1 key recovery) over the 32-byte auth payload.
  The host sends the device the auth preimage, not the payload; the device
  hashes it and decodes it for the screen (`firmware/src/auth_preimage.c`).
- `host`: Node CLI (`src/cli.js`) and web page (`web/`, Vite). Code shared by
  both is in `src/core/`: `signers.js` (`SimSigner`, `DeviceSigner` over any
  line transport), `stellar.js` (deploy, fund, send, auth signing) and
  `screen.js` (the device screen, from the firmware decoder built to wasm).
  `src/signers.js` and `src/account.js` add the Node parts: state files in
  `.egekey/`, USB and `tcp://` transports. The web page keeps its state in
  local storage and uses WebSerial (`web/webserial.js`).
- `firmware`: PlatformIO project, envs `egekey` (ESP32-S3 + SE050E2) and
  `eserlink` (ESP32-S3 + SE050C1 + ST7735). Pins in `src/board.h`. The wallet
  key is P-256 at SE050 object `0x53544C01`; the ECKey session's auth object
  is `0x53544C02`, its host key in NVS namespace `stl`.
  `lib/` holds vendored third-party code. Do not edit it, except
  `lib/se05x_nano/port/` (two marked patches in NXP files are listed in the
  README). `flash-remote.sh` flashes through
  `tools/serial_bridge.py`. `tools/wasm/build.sh` rebuilds
  `host/web/public/auth_preimage.wasm` after a change to `src/auth_preimage.c`
  (the native tests fail until it matches).
- `hardware`: KiCad schematic.

## Checks

```bash
cargo test -p egekey-account
stellar contract build
(cd host && npm test)
(cd host && npm run web:build)
firmware/test/run_native_tests.sh     # needs gcc and libssl-dev
(cd firmware && pio run)
```

## Invariants

- The ML-DSA context string must match in three places: `contracts/.../lib.rs`
  `ML_DSA_CONTEXT`, `host/src/core/signers.js` and `firmware/src/main.cpp`.
- ECDSA signatures must be low-S. Soroban rejects high-S. secp256k1
  signatures carry the recovery id as a 65th byte; the host computes it.
- The contract's `Signers` and `HybridSignature` structs are encoded as
  ScMaps with the keys `classic` and `ml_dsa_44`, in that order; `classic` is
  the enum vec `[Secp256r1|Secp256k1, bytes]`.
- On boards that also run other EgeKey apps: never write, delete or create
  SE050 objects in `0x45474B..`, never erase flash or write NVS (`0x9000`),
  never flash merged images. Identify the board (MAC) before any write.
- Never commit `.egekey/`: it holds the fee-payer secret and the simulator keys.
