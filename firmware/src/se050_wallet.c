#include "se050_wallet.h"

#include <string.h>

#include <mbedtls/platform_util.h>
#include <psa/crypto.h>

#include "se05x_APDU_apis.h"

/* Fixed ECDH peer points, derived by firmware/tools/ecdh_points.mjs (run with
 * --check to verify these copies). Their discrete logs are unknown, so the
 * shared secret is known only to whoever holds the wallet's private key. */

/* egekey/stellar/ecdh-point/p256, counter 0 */
static const uint8_t ECDH_POINT_P256[65] = {
    0x04, 0xBE, 0x18, 0x3B, 0x5C, 0xCA, 0xF4, 0xC7, 0xF2, 0xC2, 0xBC, 0x3B, 0x99, 0x44, 0xFA, 0x54,
    0x2A, 0xE1, 0x3E, 0xD4, 0xF1, 0xC6, 0x80, 0x69, 0x84, 0x91, 0x67, 0x6E, 0x88, 0x2C, 0x76, 0xB6,
    0xAB, 0x45, 0xDC, 0x57, 0xC2, 0x93, 0xB8, 0x37, 0xAB, 0x45, 0x41, 0xB1, 0xF5, 0x48, 0x0C, 0x83,
    0x3A, 0xCE, 0x7D, 0xB6, 0xDD, 0xD0, 0x30, 0x97, 0x23, 0x29, 0x10, 0x5F, 0xA0, 0xD6, 0x03, 0x97,
    0x24};
/* egekey/stellar/ecdh-point/secp256k1, counter 0 */
static const uint8_t ECDH_POINT_SECP256K1[65] = {
    0x04, 0x1A, 0xC7, 0xB5, 0x7F, 0x7C, 0x03, 0x22, 0xB6, 0xFB, 0x99, 0x2A, 0xEC, 0xBC, 0x80, 0xBE,
    0x55, 0x00, 0x2F, 0x82, 0x0F, 0x72, 0xBA, 0xEF, 0x44, 0x7F, 0x4D, 0xF3, 0xCC, 0x64, 0x89, 0x80,
    0x8C, 0x0C, 0xE5, 0x34, 0x3E, 0x32, 0x1B, 0xEE, 0xF5, 0xD0, 0x54, 0xDD, 0x89, 0x69, 0x74, 0xDA,
    0x4D, 0x58, 0xA8, 0xDC, 0x0F, 0xED, 0xFA, 0xEE, 0x47, 0xBA, 0x09, 0xB7, 0x3A, 0xDA, 0x75, 0x04,
    0x18};

/* "STL" range; 0x45474B.. ("EGK") belongs to the other EgeKey apps and is never
 * touched. PROVISION generates the key on chip. P-256 by default; build with
 * -DWALLET_SECP256K1 for a secp256k1 key instead. */
#define OBJ_WALLET_KEY 0x53544C01u
#if defined(WALLET_SECP256K1)
#define WALLET_CURVE ECDSA_SECP256K1
#define WALLET_SE_CURVE kSE05x_ECCurve_Secp256k1
#else
#define WALLET_CURVE ECDSA_P256
#define WALLET_SE_CURVE kSE05x_ECCurve_NIST_P256
#endif

static const char SEED_DOMAIN[] = "egekey/stellar/ml-dsa-44/v1";

static Se05xSession_t s_session;
static bool s_open = false;

const char *se_status_str(se_status_t st)
{
    switch (st) {
    case SE_OK:
        return "ok";
    case SE_ERR_IO:
        return "se050 io";
    case SE_ERR_NOT_PROVISIONED:
        return "not provisioned";
    case SE_ERR_ALREADY_PROVISIONED:
        return "already provisioned";
    case SE_ERR_BAD_RESPONSE:
        return "se050 bad response";
    }
    return "unknown";
}

ecdsa_curve_t se_curve(void)
{
    return WALLET_CURVE;
}

const char *se_curve_name(void)
{
    return WALLET_CURVE == ECDSA_SECP256K1 ? "secp256k1" : "p256";
}

se_status_t se_open(void)
{
    if (s_open) {
        return SE_OK;
    }
    memset(&s_session, 0, sizeof(s_session));
    if (Se05x_API_SessionOpen(&s_session) != SM_OK) {
        return SE_ERR_IO;
    }
    s_open = true;
    return SE_OK;
}

static bool exists(uint32_t id)
{
    SE05x_Result_t result = kSE05x_Result_NA;
    return Se05x_API_CheckObjectExists(&s_session, id, &result) == SM_OK && result == kSE05x_Result_SUCCESS;
}

bool se_is_provisioned(void)
{
    return se_open() == SE_OK && exists(OBJ_WALLET_KEY);
}

se_status_t se_provision(void)
{
    se_status_t st = se_open();
    if (st != SE_OK) {
        return st;
    }
    if (exists(OBJ_WALLET_KEY)) {
        return SE_ERR_ALREADY_PROVISIONED;
    }
    /* No private key or value: the SE050 generates the key pair internally,
     * and EC private keys cannot be read back out of the chip. */
    if (Se05x_API_WriteECKey(&s_session, NULL, 0, OBJ_WALLET_KEY, WALLET_SE_CURVE, NULL, 0, NULL, 0,
            kSE05x_INS_NA, kSE05x_KeyPart_Pair) != SM_OK) {
        return SE_ERR_IO;
    }
    return SE_OK;
}

se_status_t se_public_key(uint8_t pub[65])
{
    if (!se_is_provisioned()) {
        return SE_ERR_NOT_PROVISIONED;
    }
    uint8_t buf[128];
    size_t len = sizeof(buf);
    if (Se05x_API_ReadObject(&s_session, OBJ_WALLET_KEY, 0, 0, buf, &len) != SM_OK) {
        return SE_ERR_IO;
    }
    /* Raw 65-byte point, or a DER SubjectPublicKeyInfo ending with it. */
    if (len < 65 || buf[len - 65] != 0x04) {
        return SE_ERR_BAD_RESPONSE;
    }
    memcpy(pub, buf + len - 65, 65);
    return SE_OK;
}

se_status_t se_sign(const uint8_t digest[32], uint8_t sig[64])
{
    if (!se_is_provisioned()) {
        return SE_ERR_NOT_PROVISIONED;
    }
    uint8_t der[80];
    size_t der_len = sizeof(der);
    /* The SE050 treats the input as the already hashed message. */
    if (Se05x_API_ECDSASign(&s_session, OBJ_WALLET_KEY, kSE05x_ECSignatureAlgo_SHA_256, digest, 32, der, &der_len) !=
        SM_OK) {
        return SE_ERR_IO;
    }
    return ecdsa_der_to_raw_low_s(WALLET_CURVE, der, der_len, sig) == 0 ? SE_OK : SE_ERR_BAD_RESPONSE;
}

se_status_t se_mldsa_seed(uint8_t seed[32])
{
    if (!se_is_provisioned()) {
        return SE_ERR_NOT_PROVISIONED;
    }
    const uint8_t *point = WALLET_CURVE == ECDSA_SECP256K1 ? ECDH_POINT_SECP256K1 : ECDH_POINT_P256;
    uint8_t shared[65];
    size_t len = sizeof(shared);
    if (Se05x_API_ECDHGenerateSharedSecret(&s_session, OBJ_WALLET_KEY, point, 65, shared, &len) != SM_OK) {
        return SE_ERR_IO;
    }
    /* The applet returns the x coordinate; accept a full point too. */
    const uint8_t *x;
    if (len == 32) {
        x = shared;
    } else if (len == 65 && shared[0] == 0x04) {
        x = shared + 1;
    } else {
        mbedtls_platform_zeroize(shared, sizeof(shared));
        return SE_ERR_BAD_RESPONSE;
    }
    uint8_t msg[sizeof(SEED_DOMAIN) - 1 + 32];
    memcpy(msg, SEED_DOMAIN, sizeof(SEED_DOMAIN) - 1);
    memcpy(msg + sizeof(SEED_DOMAIN) - 1, x, 32);
    size_t out_len = 0;
    psa_status_t ps = psa_hash_compute(PSA_ALG_SHA_256, msg, sizeof(msg), seed, 32, &out_len);
    mbedtls_platform_zeroize(shared, sizeof(shared));
    mbedtls_platform_zeroize(msg, sizeof(msg));
    return ps == PSA_SUCCESS && out_len == 32 ? SE_OK : SE_ERR_BAD_RESPONSE;
}
