/* ML-DSA-44 (FIPS 204) key derivation and signing on the ESP32-S3,
 * on top of mldsa-native's deterministic internal API. */
#include "pq_sign.h"

#include <string.h>

#include "mldsa_native.h"

_Static_assert(MLDSA44_PUBLICKEYBYTES == PQ_PK_BYTES, "pk size");
_Static_assert(MLDSA44_SECRETKEYBYTES == PQ_SK_BYTES, "sk size");
_Static_assert(MLDSA44_BYTES == PQ_SIG_BYTES, "sig size");

int pq_keypair(const uint8_t seed[PQ_SEED_BYTES], uint8_t pk[PQ_PK_BYTES], uint8_t sk[PQ_SK_BYTES])
{
    return mldsa_keypair_internal(pk, sk, seed);
}

int pq_sign(const uint8_t sk[PQ_SK_BYTES], const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
    size_t ctx_len, const uint8_t rnd[32], uint8_t sig[PQ_SIG_BYTES])
{
    /* FIPS 204 Algorithm 2: M' = 0 || len(ctx) || ctx || M. */
    uint8_t pre[2 + 255];
    if (ctx_len > 255) {
        return -1;
    }
    pre[0] = 0;
    pre[1] = (uint8_t)ctx_len;
    memcpy(&pre[2], ctx, ctx_len);
    return mldsa_signature_internal(sig, msg, msg_len, pre, 2 + ctx_len, rnd, sk, 0);
}
