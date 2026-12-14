#include "se050_wallet.h"

#include <string.h>

#include "ecdsa_util.h"
#include "se05x_APDU_apis.h"

/* Object ids in the SE050 user range ("EGK" + index). */
#define OBJ_P256_KEY 0x45474B01u
#define OBJ_SEED_HMAC 0x45474B02u

static const char SEED_SALT[] = "egekey/stellar/ml-dsa-44/v1";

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
    return se_open() == SE_OK && exists(OBJ_P256_KEY) && exists(OBJ_SEED_HMAC);
}

se_status_t se_provision(const uint8_t hmac_key[32])
{
    se_status_t st = se_open();
    if (st != SE_OK) {
        return st;
    }
    if (exists(OBJ_P256_KEY) || exists(OBJ_SEED_HMAC)) {
        return SE_ERR_ALREADY_PROVISIONED;
    }
    /* No private key or value: the SE050 generates the key pair internally.
     * EC private keys and symmetric keys cannot be read back out of the chip. */
    if (Se05x_API_WriteECKey(&s_session, NULL, 0, OBJ_P256_KEY, kSE05x_ECCurve_NIST_P256, NULL, 0, NULL, 0,
            kSE05x_INS_NA, kSE05x_KeyPart_Pair) != SM_OK) {
        return SE_ERR_IO;
    }
    if (Se05x_API_WriteSymmKey(&s_session, NULL, 0, OBJ_SEED_HMAC, SE05x_KeyID_KEK_NONE, hmac_key, 32,
            kSE05x_INS_NA, kSE05x_SymmKeyType_HMAC) != SM_OK) {
        /* Do not leave a half-provisioned device behind. */
        Se05x_API_DeleteSecureObject(&s_session, OBJ_P256_KEY);
        return SE_ERR_IO;
    }
    return SE_OK;
}

se_status_t se_p256_public(uint8_t pub[65])
{
    if (!se_is_provisioned()) {
        return SE_ERR_NOT_PROVISIONED;
    }
    uint8_t buf[128];
    size_t len = sizeof(buf);
    if (Se05x_API_ReadObject(&s_session, OBJ_P256_KEY, 0, 0, buf, &len) != SM_OK) {
        return SE_ERR_IO;
    }
    /* Raw 65-byte point, or a DER SubjectPublicKeyInfo ending with it. */
    if (len < 65 || buf[len - 65] != 0x04) {
        return SE_ERR_BAD_RESPONSE;
    }
    memcpy(pub, buf + len - 65, 65);
    return SE_OK;
}

se_status_t se_p256_sign(const uint8_t digest[32], uint8_t sig[64])
{
    if (!se_is_provisioned()) {
        return SE_ERR_NOT_PROVISIONED;
    }
    uint8_t der[80];
    size_t der_len = sizeof(der);
    /* The SE050 treats the input as the already hashed message. */
    if (Se05x_API_ECDSASign(&s_session, OBJ_P256_KEY, kSE05x_ECSignatureAlgo_SHA_256, digest, 32, der, &der_len) !=
        SM_OK) {
        return SE_ERR_IO;
    }
    return ecdsa_p256_der_to_raw_low_s(der, der_len, sig) == 0 ? SE_OK : SE_ERR_BAD_RESPONSE;
}

se_status_t se_mldsa_seed(uint8_t seed[32])
{
    if (!se_is_provisioned()) {
        return SE_ERR_NOT_PROVISIONED;
    }
    size_t len = 32;
    if (Se05x_API_PBKDF2_extended(&s_session, OBJ_SEED_HMAC, (const uint8_t *)SEED_SALT, sizeof(SEED_SALT) - 1, 0, 1,
            kSE05x_MACAlgo_HMAC_SHA256, 32, 0, seed, &len) != SM_OK) {
        return SE_ERR_IO;
    }
    return len == 32 ? SE_OK : SE_ERR_BAD_RESPONSE;
}
