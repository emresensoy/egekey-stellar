/* Host-side tests for the portable firmware code (no ESP32 needed).
 *  1. ecdsa_der_to_raw_low_s against OpenSSL-made P-256 and secp256k1 signatures.
 *  2. ML-DSA-44 known answer: writes pk/sig hex for the cross-check with
 *     an independent implementation (test/crosscheck.mjs). */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

#include "ecdsa_util.h"
#include "pq_sign.h"

static int failures = 0;
#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                 \
        }                                                               \
    } while (0)

static void test_der_conversion(int nid, ecdsa_curve_t curve, const char *name)
{
    EC_KEY *key = EC_KEY_new_by_curve_name(nid);
    assert(key && EC_KEY_generate_key(key));
    BIGNUM *n = BN_new(), *half = BN_new();
    EC_GROUP_get_order(EC_KEY_get0_group(key), n, NULL);
    BN_rshift1(half, n);

    int high_seen = 0;
    for (int i = 0; i < 500; i++) {
        uint8_t digest[32], der[80], raw[64];
        RAND_bytes(digest, sizeof(digest));
        ECDSA_SIG *sig = ECDSA_do_sign(digest, sizeof(digest), key);
        const BIGNUM *r, *s;
        ECDSA_SIG_get0(sig, &r, &s);
        high_seen += BN_cmp(s, half) > 0;
        uint8_t *p = der;
        int der_len = i2d_ECDSA_SIG(sig, &p);

        CHECK(ecdsa_der_to_raw_low_s(curve, der, (size_t)der_len, raw) == 0);
        BIGNUM *r2 = BN_bin2bn(raw, 32, NULL), *s2 = BN_bin2bn(raw + 32, 32, NULL);
        CHECK(BN_cmp(r2, r) == 0);
        CHECK(BN_cmp(s2, half) <= 0);
        ECDSA_SIG *low = ECDSA_SIG_new();
        ECDSA_SIG_set0(low, r2, s2);
        CHECK(ECDSA_do_verify(digest, sizeof(digest), low, key) == 1);
        ECDSA_SIG_free(low);

        /* Truncated or trailing bytes must be rejected. */
        CHECK(ecdsa_der_to_raw_low_s(curve, der, (size_t)der_len - 1, raw) != 0);
        der[der_len] = 0;
        CHECK(ecdsa_der_to_raw_low_s(curve, der, (size_t)der_len + 1, raw) != 0);
        ECDSA_SIG_free(sig);
    }
    CHECK(high_seen > 0); /* the normalization path really ran */

    static const uint8_t zero_r[] = {0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01};
    uint8_t raw[64];
    CHECK(ecdsa_der_to_raw_low_s(curve, zero_r, sizeof(zero_r), raw) != 0);
    BN_free(n);
    BN_free(half);
    EC_KEY_free(key);
    printf("der conversion %s: 500 signatures, %d normalized from high-S\n", name, high_seen);
}

static void write_hex(FILE *f, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        fprintf(f, "%02x", b[i]);
    }
    fputc('\n', f);
}

static void test_mldsa_kat(const char *out_path)
{
    static const uint8_t ctx[] = "egekey/stellar/v1";
    uint8_t seed[32], msg[32], rnd[32] = {0};
    static uint8_t pk[PQ_PK_BYTES], sk[PQ_SK_BYTES], sig[PQ_SIG_BYTES];
    memset(seed, 0x07, sizeof(seed));
    memset(msg, 0x42, sizeof(msg));
    CHECK(pq_keypair(seed, pk, sk) == 0);
    CHECK(pq_sign(sk, msg, sizeof(msg), ctx, sizeof(ctx) - 1, rnd, sig) == 0);
    FILE *f = fopen(out_path, "w");
    assert(f);
    write_hex(f, pk, sizeof(pk));
    write_hex(f, sig, sizeof(sig));
    fclose(f);
    printf("ml-dsa-44 KAT written to %s\n", out_path);
}

int main(int argc, char **argv)
{
    test_der_conversion(NID_X9_62_prime256v1, ECDSA_P256, "p256");
    test_der_conversion(NID_secp256k1, ECDSA_SECP256K1, "secp256k1");
    test_mldsa_kat(argc > 1 ? argv[1] : "kat.txt");
    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    puts("native tests passed");
    return 0;
}
