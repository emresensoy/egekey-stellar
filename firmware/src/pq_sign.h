/* ML-DSA-44 (FIPS 204) key derivation and signing on the ESP32-S3. */
#ifndef EGEKEY_PQ_SIGN_H
#define EGEKEY_PQ_SIGN_H

#include <stddef.h>
#include <stdint.h>

#define PQ_SEED_BYTES 32
#define PQ_PK_BYTES 1312
#define PQ_SK_BYTES 2560
#define PQ_SIG_BYTES 2420

#ifdef __cplusplus
extern "C" {
#endif

/* FIPS 204 ML-DSA.KeyGen_internal from a 32-byte seed. Returns 0 on success. */
int pq_keypair(const uint8_t seed[PQ_SEED_BYTES], uint8_t pk[PQ_PK_BYTES], uint8_t sk[PQ_SK_BYTES]);

/* FIPS 204 ML-DSA.Sign (pure, with context). `rnd` is 32 bytes of fresh
 * randomness for the hedged variant, or all zeros for the deterministic one.
 * Returns 0 on success. */
int pq_sign(const uint8_t sk[PQ_SK_BYTES], const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
    size_t ctx_len, const uint8_t rnd[32], uint8_t sig[PQ_SIG_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* EGEKEY_PQ_SIGN_H */
