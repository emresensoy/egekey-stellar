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
  `__check_auth` verifies ML-DSA-44 (context `egekey/stellar/v1`) and
  secp256r1 over the 32-byte auth payload.
- `host`: Node CLI (`src/cli.js`). `src/signers.js` holds `SimSigner` (keys in
  `.egekey/sim-device.json`) and `SerialSigner` (USB protocol, see
  `docs/PROTOCOL.md`). `src/account.js` holds the Stellar operations.
- `firmware`: PlatformIO project for the EgeKey board (ESP32-S3 + SE050E).
  `lib/` holds vendored third-party code. Do not edit it, except
  `lib/se05x_nano/port/`.
- `hardware`: KiCad schematic.

## Checks

```bash
cargo test -p egekey-account
stellar contract build
(cd host && npm test)
firmware/test/run_native_tests.sh     # needs gcc and libssl-dev
(cd firmware && pio run)
```

## Invariants

- The ML-DSA context string must match in three places: `contracts/.../lib.rs`
  `ML_DSA_CONTEXT`, `host/src/config.js` and `firmware/src/main.cpp`.
- P-256 signatures must be low-S. Soroban rejects high-S.
- The contract's `Signers` and `HybridSignature` structs are encoded as
  ScMaps with the keys `ml_dsa_44` and `p256`, in that order.
- Never commit `.egekey/`: it holds the fee-payer secret and the simulator keys.
