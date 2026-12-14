# EgeKey USB protocol

The EgeKey shows up as a USB-CDC serial port (`/dev/ttyACM*` on Linux, `COMx`
on Windows). The baud rate is ignored. The host sends one command per line,
terminated by `\n`. The device answers with exactly one final line:

- `OK <result>` on success
- `ERR <reason>` on failure

Before the final line, the device may send progress lines that start with `#`.
The host should ignore any other line, so a stray log line cannot be taken for
an answer. The host sends the next command only after the final line of the
previous one has arrived.

| Command | Result after `OK` | Touch | Notes |
|---|---|---|---|
| `INFO` | `{"fw":"0.1.0","alg":"ml-dsa-44+p256","provisioned":true,"se050":"ok"}` | no | |
| `PUBKEY` | `<ml-dsa-44 public key, 1312 B hex> <P-256 public key, 65 B hex>` | no | P-256 key is SEC-1 uncompressed (`04‖X‖Y`) |
| `SIGN <payload>` | `<ml-dsa-44 signature, 2420 B hex> <P-256 signature, 64 B hex>` | yes | `payload` is the 32-byte Soroban auth payload in hex |
| `PROVISION` | `provisioned` | yes | Only once. Fails with `ERR already provisioned` afterwards |
| `KAT` | `<sha256(pk) hex> <sha256(sig) hex>` | no | Fixed test vector, see below |

## Touch

When a command needs a touch, the device sends
`# touch to approve, hold to reject` and blinks the LED.

- A short press approves.
- Holding the button for 1.5 s rejects: `ERR rejected on device`.
- Doing nothing for 30 s gives `ERR touch timeout`.

## Signatures

For `SIGN`, both signatures cover the same 32-byte payload:

- **ML-DSA-44**: FIPS 204 `ML-DSA.Sign` (pure, hedged) with the payload as the
  message and context `egekey/stellar/v1`.
- **P-256**: ECDSA computed by the SE050, with the payload used directly as the
  digest. `s` is normalized to low-S, because Soroban rejects high-S.

The payload is already a SHA-256 hash: Soroban computes it over the
`HashIdPreimage` of the authorization entry.

## Keys

`PROVISION` creates two objects inside the SE050:

- `0x45474B01`: a NIST P-256 key pair, generated on chip.
- `0x45474B02`: a 32-byte HMAC-SHA256 key, taken from the ESP32-S3 hardware
  RNG.

The SE050 never exports either secret. For each `PUBKEY` and `SIGN`, the
firmware derives the ML-DSA-44 seed as follows:

```
seed = PBKDF2-HMAC-SHA256(key = 0x45474B02, salt = "egekey/stellar/ml-dsa-44/v1", iterations = 1, length = 32)
(pk, sk) = ML-DSA-44.KeyGen_internal(seed)
```

After signing, `seed` and `sk` are wiped from RAM.

## Known-answer test

`KAT` runs `KeyGen_internal(seed = 0x07 × 32)`. It then signs
`0x42 × 32` deterministically (`rnd` = 0) with the context above, and returns
the hashes of the public key and the signature. To compare them with an
independent implementation (`@noble/post-quantum`), run
`egekey --device <port> kat`.
