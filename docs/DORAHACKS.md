# DoraHacks submission

## Name

EgeKey: Post-Quantum Hardware Wallet for Stellar

## Brief description (250 characters)

Hardware wallet for a Soroban smart account that needs two signatures: ML-DSA-44 (post-quantum) from an ESP32-S3 and ECDSA P-256 from an NXP SE050, both verified on chain. Shows amount and destination before signing. Try it on testnet in the browser.

## Tags

Soroban, Post-Quantum, Hardware Wallet, Smart Account, ML-DSA, Security, Wallet, Infrastructure

## Team

Solo: Emre Şensoy, embedded systems engineer, founder of Ege Robotics. Firmware, smart contract, host CLI, web page and hardware.

## Links

- GitHub Repo: https://github.com/emresensoy/egekey-stellar
- Website: https://eserchain.org/egekey/
- Video: https://youtu.be/N8qphnr7f3s
- LinkedIn: https://linkedin.com/in/egerobotics

## Description

## The problem

A classic Stellar account is one Ed25519 key, and its public key is on chain for anyone to read. A large enough quantum computer could forge signatures for every such key. Protocol 30 brought ML-DSA verification to Soroban, so an account can now be controlled by a post-quantum key.

But ML-DSA is young, and so are its implementations. NIST and national security agencies recommend a **hybrid** transition: keep a proven classical signature next to the new post-quantum one, so a flaw in either one alone does not lose the funds. Nobody wants to do that with keys sitting on a laptop.

**EgeKey does it in hardware.** It is a USB key that controls a Soroban smart account with two signatures at once:

- **ML-DSA-44** (NIST FIPS 204, post-quantum), computed on an ESP32-S3
- **ECDSA P-256**, computed inside an **NXP SE050** secure element

| Attack | Still protected by |
|---|---|
| Quantum computer forges ECDSA | ML-DSA-44 |
| Flaw in ML-DSA or its implementation | ECDSA key inside the SE050 |
| Stolen laptop or host malware | Keys never leave the device; every signature needs a button press, and the device shows what it signs |
| Copy of the ESP32 flash | No wallet key in it: the ML-DSA seed is derived by ECDH from the key inside the SE050 |

**Who it is for:** people and teams who hold value on Stellar for years, such as treasuries, RWA issuers, DAOs and long-term holders. For them, "post-quantum later" means moving every account later. With EgeKey the account is hybrid from day one, and moving to a new device is one `rotate` call.

## How it works

1. **Smart account (Soroban, Rust).** `egekey-account` is a custom account. Its `__check_auth` calls `ml_dsa_44_verify` and `secp256r1_verify` (or `secp256k1_recover`) on the 32-byte auth payload. A transfer goes through only if **both** signatures check out. `rotate` moves the account to new device keys, authorized by the current device.
2. **Host (CLI or web page).** Builds and simulates the transaction, then sends the device the authorization **preimage**, not just a hash.
3. **Device (ESP32-S3 + SE050).** Hashes the preimage itself, decodes the XDR, and shows the network, amount and full destination on its screen. Mainnet, unknown calls and nested calls are flagged in red. Press to approve, hold to reject. Then it signs with ML-DSA-44 on the ESP32-S3 and ECDSA inside the SE050.
4. **Key handling.** The SE050 generates the ECDSA key and never exports it. The ML-DSA seed is `SHA-256(label || ECDH(SE050 key, fixed point))`, so the ESP32's flash holds no wallet key. The ESP32 talks to the SE050 only over an encrypted **ECKey session** (AES + CMAC on the I2C bus).

One hybrid-signed transfer is about 3,500 bytes on chain (2,420-byte ML-DSA signature + 64-byte ECDSA signature). Signing takes about 475 ms on the device.

## Key features

- **Hybrid post-quantum account** on Stellar testnet: both signatures verified on chain in `__check_auth`
- **What you see is what you sign:** the device decodes the Soroban auth preimage and shows the amount and destination before the press, so a compromised computer cannot pass off a different payment
- **Web page** at https://eserchain.org/egekey/: simulator or a real EgeKey over **WebSerial** (Chrome or Edge). The device screen is mirrored by the firmware's own decoder compiled to WebAssembly, and each transfer is read back from the ledger with a link to its signature
- **CLI:** `init`, `send`, `status`, `rotate`, `provision`, `kat`, plus a one-command testnet `demo`
- **Key rotation** to a new device without moving funds
- **secp256k1 option** for the classical key, as well as P-256
- **Two boards:** EgeKey (ESP32-S3-MINI + SE050E2, one button, one LED) and EserLink (ESP32-S3 + SE050C1 + ST7735 display)

## Tech stack

- **Contract:** Rust, soroban-sdk 30 (Protocol 30 `ml_dsa_44_verify`, `secp256r1_verify`, `secp256k1_recover`)
- **Firmware:** C/C++, PlatformIO + Arduino-ESP32 3.x, [mldsa-native](https://github.com/pq-code-package/mldsa-native) (ML-DSA-44), NXP Plug & Trust nano package (SE050, ECKey session) with a new PSA Crypto (mbedtls 4) backend, a Soroban XDR decoder for the screen
- **Host:** Node.js, `@stellar/stellar-sdk`, `@noble/post-quantum`, `@noble/curves`
- **Web:** Vite, WebSerial, WebAssembly (the firmware's decoder built with clang)
- **Tests:** contract unit tests; host tests (simulator, both curves, serial protocol); firmware ML-DSA KAT against an independent implementation; the device's XDR decoder checked against the Stellar SDK (265 vectors, 3,000 bit-flip fuzz cases) under ASan/UBSan

## Hackathon requirements

- **Public repo:** https://github.com/emresensoy/egekey-stellar (Apache-2.0)
- **Live link:** https://eserchain.org/egekey/ (testnet; the simulator needs nothing installed)
- **How to run:** `cd host && npm install && npm run demo` (testnet, no hardware). See README "How to run" and `AGENTS.md`.
- **Contract wasm hash:** `98bf55f9fb0f78607271e34cee6c942447fe5e77b31585f869bd06ca7b61586c`; `stellar contract build` from a fresh clone reproduces it.
- **Testnet evidence (signed by the EserLink board):**

| What | Link |
|---|---|
| Account `CDLK4V7UM252BJNVGPBV3S43LZ36MFMDK2HHVSEEYIFN77GNJRNUSBFX` (board keys) | [contract](https://stellar.expert/explorer/testnet/contract/CDLK4V7UM252BJNVGPBV3S43LZ36MFMDK2HHVSEEYIFN77GNJRNUSBFX) · [deploy](https://stellar.expert/explorer/testnet/tx/eba276f0eb0e63c8827ca616424d66e896352e1006be7c030da8bfe83c3436e7) |
| Transfer; the device decoded and showed amount and destination | [f8cc46f6…](https://stellar.expert/explorer/testnet/tx/f8cc46f6b66bce0082efeec4d0409c81c5e5518ccdb2f37022af7e182cdb5da2) |
| Transfer with the SE050 in an encrypted ECKey session | [5e662905…](https://stellar.expert/explorer/testnet/tx/5e6629053ed49858bc2666059577636ee57154ec7498085c7baf48ee585eebb0) |
| From the web page over WebSerial, account `CCBWZVNGMGNFTL6SBJ7WJKCVPP2T656GUIPFPM4PN5HTVMF5R54YQYM2` | [deploy](https://stellar.expert/explorer/testnet/tx/382918c2db6918d80535e7fb9d2f39a84b9e795fa5748684ad44cd11259fe11c) · [transfer](https://stellar.expert/explorer/testnet/tx/192515663a8adeaf5f9c41e1e46c22ab1583e42a5acac7252aaf68e8f111b0c3) |

To see the ML-DSA signature on stellar.expert: open a transfer, expand the operation (»), and find `__check_auth(…, {"classic": …, "ml_dsa_44": …})`.

- **Built during the hackathon:** all code dates from the submission period (first commit 2026-12-14 20:18 UTC); only the board hardware and the listed third-party libraries existed before.
- **Limitations** (stated in the README): testnet only and not audited; the EgeKey board has no display, so a press there is a blind approval; ESP32 flash encryption and secure boot are off in this build.
