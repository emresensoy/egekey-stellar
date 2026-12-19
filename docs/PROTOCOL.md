# EgeKey USB protocol

The EgeKey shows up as a USB-CDC serial port (`/dev/ttyACM*` on Linux, `COMx`
on Windows). The baud rate is ignored. A board on another PC can be reached
through `tools/serial_bridge.py` (raw TCP; the host takes `-d tcp://host:port`).
Wait about a second after connecting before the first command: the bridge
opens the COM port when a client connects. The host sends one command per line,
terminated by `\n`. The device answers with exactly one final line:

- `OK <result>` on success
- `ERR <reason>` on failure

Before the final line, the device may send progress lines that start with `#`.
The host should ignore any other line, so a stray log line cannot be taken for
an answer. The host sends the next command only after the final line of the
previous one has arrived.

| Command | Result after `OK` | Touch | Notes |
|---|---|---|---|
| `INFO` | `{"fw":"0.7.0","board":"eserlink","alg":"ml-dsa-44+p256","provisioned":true,"se050":"ok","session":"eckey","button":"released"}` | no | `alg` names the ECDSA curve: `p256` (default build) or `secp256k1` (`-DWALLET_SECP256K1`). `session` is `eckey` (encrypted) or `plain`; `provisioned` is true only with `eckey` and the wallet key present |
| `PUBKEY` | `<ml-dsa-44 public key, 1312 B hex> <ECDSA public key, 65 B hex>` | no | ECDSA key is SEC-1 uncompressed (`04‖X‖Y`) |
| `SIGN <preimage>` | `<ml-dsa-44 signature, 2420 B hex> <ECDSA r‖s, 64 B hex>` | yes | `preimage` is the `HashIdPreimage` XDR of the auth entry in hex, 33 to 4096 bytes. The device signs its SHA-256 |
| `PROVISION` | `provisioned` | yes | Creates what is missing: the ECKey session's host key and auth object, then the wallet key (see "SE050 session"). `ERR already provisioned` when nothing is missing |
| `KAT` | `<sha256(pk) hex> <sha256(sig) hex>` | no | Fixed test vector, see below |
| `BOOTLOADER` | `rebooting into download mode` | no | Reboots into the ROM serial downloader, for flashing without the BOOT button |

## Touch

When a command needs a touch, the device sends
`# touch to approve, hold to reject`, blinks the LED and, on boards with a
display, shows the request with a countdown (see "What the device shows").

- A short press approves.
- Holding the button for 1.5 s rejects: `ERR rejected on device`.
- Doing nothing for 30 s gives `ERR touch timeout (loops N, low M)`; the
  counters help tell a missed press from a button that is not read.

## Signatures

For `SIGN`, the device computes the 32-byte payload as SHA-256 of the
preimage, the same hash Soroban checks, and both signatures cover it:

- **ML-DSA-44**: FIPS 204 `ML-DSA.Sign` (pure, hedged) with the payload as the
  message and context `egekey/stellar/v1`.
- **ECDSA**: computed by the SE050, with the payload used directly as the
  digest. `s` is normalized to low-S, because Soroban rejects high-S. For
  secp256k1 the contract recovers the public key, so the host appends the
  recovery id (it tries both and keeps the one that gives the device's key).

The host never sends the hash itself. To get a signature over some payload
it must send bytes that hash to it, and the device decodes those bytes before
asking for the touch.

## What the device shows

`firmware/src/auth_preimage.c` decodes the preimage
(`ENVELOPE_TYPE_SOROBAN_AUTHORIZATION` and `..._WITH_ADDRESS`, protocol 30
XDR). It refuses anything with trailing bytes, unknown union arms, bad padding
or symbols outside `[a-zA-Z0-9_]`. The screen (21 columns, lines in red are
warnings) shows:

| Request | Lines |
|---|---|
| any | network: `Stellar testnet`; `Stellar MAINNET` and `unknown network` in red |
| `transfer(from, to, i128)` on the network's native XLM contract | `send 1.0000000 XLM`, the full `to` address, `from` shortened |
| `transfer` on another token | the amount in raw units, the token contract shortened, `to`, `from` |
| any other contract call | function name and full contract address; argument count in red |
| contract deployment | `deploy a contract` in red |
| sub-invocations | `+N nested calls` in red: they are authorized too, but not shown |
| preimage that does not decode | `cannot decode request` / `blind signature` in red and the payload in hex |

For a transfer the device also sends a note such as
`# transfer 1.0000000 XLM to G...`.

## Keys

The wallet uses one EC key pair inside the SE050, object `0x53544C01`
("STL"), NIST P-256 by default. `PROVISION` makes the SE050 generate it; the
SE050 never exports the private key. The firmware touches no other object, so
objects of other apps on a shared SE050 (EgeKey's `0x45474B..` range) are left
alone.

For each `PUBKEY` and `SIGN`, the firmware derives the ML-DSA-44 seed from the
same key with ECDH against a fixed point `Q`:

```
x    = ECDH(wallet key, Q).x          (computed inside the SE050)
seed = SHA-256("egekey/stellar/ml-dsa-44/v1" || x)
(pk, sk) = ML-DSA-44.KeyGen_internal(seed)
```

`Q` is the first point with x = SHA-256("egekey/stellar/ecdh-point/<curve>" ||
counter) and even y, so its discrete log is unknown and only the holder of the
wallet key can compute `x`. `firmware/tools/ecdh_points.mjs --check` re-derives
both points and compares them with the firmware.

After signing, `seed` and `sk` are wiped from RAM.

## SE050 session

`x` above crosses the I2C bus, so the firmware talks to the SE050 only in an
encrypted **ECKey session** (NXP AN12413; the nano package's
`WITH_ECKEY_SESSION`):

1. `PROVISION`, in a plain session, generates a P-256 host key on the ESP32,
   writes its public half to the SE050 as authentication object
   `0x53544C02`, and stores the private half in NVS (namespace `stl`). Only a
   public key crosses the bus.
2. Every session after that: the ESP32 signs a fresh ephemeral key with the
   host key; the session keys come from ECDH between that ephemeral key and
   the SE050's own key agreement key (`0x7FFF0201`). Each APDU is then
   AES-encrypted and CMACed both ways. Someone listening on the bus sees
   neither the keys nor `x`.
3. With a host key in NVS, a session that fails to come up is an error, not a
   fall back to a plain one. In a plain session the firmware refuses `PUBKEY`
   and `SIGN`.

If setting up the session fails right after step 1, `PROVISION` deletes the
auth object and the NVS key again. A wallet key created before this existed
is kept and used from then on only inside the encrypted session.

If the ESP32 loses its host key (flash erased or replaced), the auth object
left in the SE050 is useless: the firmware falls back to a plain session and
refuses `PUBKEY` and `SIGN`. `PROVISION` (with the button press) then deletes
that auth object and makes a new host key and auth object. The wallet key
stays, so the Stellar account does not change.

The host key is as safe as the ESP32 flash: with flash encryption off, whoever
can read the flash can open a session too. The ECKey session protects the
bus; it does not bind the wallet key to the session (that needs a wallet key
created with a session policy).

## Known-answer test

`KAT` runs `KeyGen_internal(seed = 0x07 × 32)`. It then signs
`0x42 × 32` deterministically (`rnd` = 0) with the context above, and returns
the hashes of the public key and the signature. To compare them with an
independent implementation (`@noble/post-quantum`), run
`egekey --device <port> kat`.
