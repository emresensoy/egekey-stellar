/* Host crypto for the nano package's ECKey session (apdu/scp03/se05x_scp03_crypto.h),
 * on the PSA Crypto API. Arduino-ESP32 3.x ships mbedtls 4 (TF-PSA-Crypto),
 * which no longer has the legacy ctr_drbg/cmac/pk APIs NXP's mbedtls backend
 * uses. Only NIST P-256 and AES-128 are supported, which is what the ECKey
 * session on SE050 needs.
 *
 * SPDX-License-Identifier: Apache-2.0 */
#if defined(WITH_ECKEY_SESSION)

#include <psa/crypto.h>
#include <stdlib.h>
#include <string.h>

#include "se05x_scp03_crypto.h"

/* SubjectPublicKeyInfo prefix of a P-256 point, as the ECKey code expects. */
static const uint8_t SPKI_P256[] = {0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
    0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00};

/* PKCS#8 prefix of a P-256 key pair: prefix || d (32) || A1 44 03 42 00 || Q (65). */
static const uint8_t PKCS8_P256[] = {0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48,
    0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x04, 0x6D, 0x30, 0x6B,
    0x02, 0x01, 0x01, 0x04, 0x20};
#define PKCS8_P256_LEN (sizeof(PKCS8_P256) + 32 + 5 + 65)

typedef struct {
    psa_key_id_t id; /* 0 for a public key */
    uint8_t pub[65];
} eckey_t;

typedef struct {
    psa_key_id_t key;
    psa_mac_operation_t op;
} cmac_t;

static psa_key_id_t import_aes(const uint8_t *key, size_t keylen, psa_key_usage_t usage, psa_algorithm_t alg)
{
    if (keylen != 16) {
        return 0;
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 128);
    psa_set_key_usage_flags(&attr, usage);
    psa_set_key_algorithm(&attr, alg);
    psa_key_id_t id = 0;
    return psa_import_key(&attr, key, keylen, &id) == PSA_SUCCESS ? id : 0;
}

int hcrypto_get_random(uint8_t *buffer, size_t bufferLen)
{
    return psa_generate_random(buffer, bufferLen) == PSA_SUCCESS ? 0 : 1;
}

int hcrypto_cmac_oneshot(
    uint8_t *key, size_t keylen, uint8_t *inData, size_t inDataLen, uint8_t *outSignature, size_t *outSignatureLen)
{
    psa_key_id_t id = import_aes(key, keylen, PSA_KEY_USAGE_SIGN_MESSAGE, PSA_ALG_CMAC);
    if (id == 0) {
        return 1;
    }
    size_t len = 0;
    psa_status_t st = psa_mac_compute(id, PSA_ALG_CMAC, inData, inDataLen, outSignature, 16, &len);
    psa_destroy_key(id);
    if (st != PSA_SUCCESS) {
        return 1;
    }
    *outSignatureLen = len;
    return 0;
}

void *hcrypto_cmac_setup(uint8_t *key, size_t keylen)
{
    cmac_t *ctx = calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        return NULL;
    }
    ctx->key = import_aes(key, keylen, PSA_KEY_USAGE_SIGN_MESSAGE, PSA_ALG_CMAC);
    ctx->op = psa_mac_operation_init();
    if (ctx->key == 0 || psa_mac_sign_setup(&ctx->op, ctx->key, PSA_ALG_CMAC) != PSA_SUCCESS) {
        psa_destroy_key(ctx->key);
        free(ctx);
        return NULL;
    }
    return ctx;
}

static void cmac_free(cmac_t *ctx)
{
    psa_mac_abort(&ctx->op);
    psa_destroy_key(ctx->key);
    free(ctx);
}

int hcrypto_cmac_init(void *cmac_ctx)
{
    (void)cmac_ctx; /* started in hcrypto_cmac_setup */
    return 0;
}

int hcrypto_cmac_update(void *cmac_ctx, uint8_t *inData, size_t inDataLen)
{
    cmac_t *ctx = cmac_ctx;
    if (ctx == NULL) {
        return 1;
    }
    if (psa_mac_update(&ctx->op, inData, inDataLen) != PSA_SUCCESS) {
        cmac_free(ctx); /* like the mbedtls backend: the context is gone on error */
        return 1;
    }
    return 0;
}

int hcrypto_cmac_final(void *cmac_ctx, uint8_t *outSignature, size_t *outSignatureLen)
{
    cmac_t *ctx = cmac_ctx;
    if (ctx == NULL) {
        return 1;
    }
    size_t len = 0;
    psa_status_t st = psa_mac_sign_finish(&ctx->op, outSignature, 16, &len);
    cmac_free(ctx);
    if (st != PSA_SUCCESS) {
        return 1;
    }
    *outSignatureLen = len;
    return 0;
}

static int aes_cbc(bool encrypt, uint8_t *key, size_t keylen, uint8_t *iv, size_t ivLen, const uint8_t *srcData,
    uint8_t *destData, size_t dataLen)
{
    if (ivLen != 16 || dataLen % 16 != 0) {
        return 1;
    }
    psa_key_id_t id =
        import_aes(key, keylen, encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT, PSA_ALG_CBC_NO_PADDING);
    if (id == 0) {
        return 1;
    }
    /* The callers encrypt in place; PSA wants separate buffers. */
    uint8_t *in = malloc(dataLen ? dataLen : 1);
    int ret = 1;
    if (in != NULL) {
        memcpy(in, srcData, dataLen);
        psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
        size_t out1 = 0, out2 = 0;
        psa_status_t st = encrypt ? psa_cipher_encrypt_setup(&op, id, PSA_ALG_CBC_NO_PADDING)
                                  : psa_cipher_decrypt_setup(&op, id, PSA_ALG_CBC_NO_PADDING);
        if (st == PSA_SUCCESS) {
            st = psa_cipher_set_iv(&op, iv, ivLen);
        }
        if (st == PSA_SUCCESS) {
            st = psa_cipher_update(&op, in, dataLen, destData, dataLen, &out1);
        }
        if (st == PSA_SUCCESS) {
            st = psa_cipher_finish(&op, destData + out1, dataLen - out1, &out2);
        }
        psa_cipher_abort(&op);
        ret = st == PSA_SUCCESS && out1 + out2 == dataLen ? 0 : 1;
        memset(in, 0, dataLen);
        free(in);
    }
    psa_destroy_key(id);
    return ret;
}

int hcrypto_aes_cbc_encrypt(
    uint8_t *key, size_t keylen, uint8_t *iv, size_t ivLen, const uint8_t *srcData, uint8_t *destData, size_t dataLen)
{
    return aes_cbc(true, key, keylen, iv, ivLen, srcData, destData, dataLen);
}

int hcrypto_aes_cbc_decrypt(
    uint8_t *key, size_t keylen, uint8_t *iv, size_t ivLen, const uint8_t *srcData, uint8_t *destData, size_t dataLen)
{
    return aes_cbc(false, key, keylen, iv, ivLen, srcData, destData, dataLen);
}

static psa_key_id_t import_p256_private(const uint8_t d[32], psa_key_usage_t usage, psa_algorithm_t alg)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, usage);
    psa_set_key_algorithm(&attr, alg);
    psa_key_id_t id = 0;
    return psa_import_key(&attr, d, 32, &id) == PSA_SUCCESS ? id : 0;
}

/* Ephemeral key for the session's key agreement. */
void *hcrypto_gen_eckey(uint16_t keylen)
{
    if (keylen != 32) {
        return NULL; /* the SE's key agreement key would be P-384: not supported here */
    }
    eckey_t *k = calloc(1, sizeof(*k));
    if (k == NULL) {
        return NULL;
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    size_t len = 0;
    if (psa_generate_key(&attr, &k->id) != PSA_SUCCESS ||
        psa_export_public_key(k->id, k->pub, sizeof(k->pub), &len) != PSA_SUCCESS || len != 65) {
        hcrypto_free_eckey(k);
        return NULL;
    }
    return k;
}

void hcrypto_free_eckey(void *eckey)
{
    eckey_t *k = eckey;
    if (k != NULL) {
        if (k->id != 0) {
            psa_destroy_key(k->id);
        }
        free(k);
    }
}

/* Private: the PKCS#8 layout above (the host authentication key).
 * Public: a P-256 SubjectPublicKeyInfo (the SE's key agreement key). */
void *hcrypto_set_eckey(uint8_t *Buf, size_t Len, int isPrivate)
{
    if (Buf == NULL) {
        return NULL;
    }
    eckey_t *k = calloc(1, sizeof(*k));
    if (k == NULL) {
        return NULL;
    }
    if (isPrivate) {
        if (Len == PKCS8_P256_LEN && memcmp(Buf, PKCS8_P256, sizeof(PKCS8_P256)) == 0) {
            memcpy(k->pub, Buf + Len - 65, 65);
            k->id = import_p256_private(Buf + sizeof(PKCS8_P256), PSA_KEY_USAGE_SIGN_HASH,
                PSA_ALG_ECDSA(PSA_ALG_SHA_256));
        }
        if (k->id == 0) {
            free(k);
            return NULL;
        }
    } else {
        if (Len != sizeof(SPKI_P256) + 65 || memcmp(Buf, SPKI_P256, sizeof(SPKI_P256)) != 0 ||
            Buf[sizeof(SPKI_P256)] != 0x04) {
            free(k);
            return NULL;
        }
        memcpy(k->pub, Buf + sizeof(SPKI_P256), 65);
    }
    return k;
}

int hcrypto_get_publickey(void *privkey, uint8_t *data, size_t *dataLen)
{
    eckey_t *k = privkey;
    if (k == NULL || data == NULL || dataLen == NULL || *dataLen < sizeof(SPKI_P256) + 65) {
        return 1;
    }
    memcpy(data, SPKI_P256, sizeof(SPKI_P256));
    memcpy(data + sizeof(SPKI_P256), k->pub, 65);
    *dataLen = sizeof(SPKI_P256) + 65;
    return 0;
}

/* DER INTEGER of a 32-byte big-endian value. */
static size_t der_int(uint8_t *out, const uint8_t v[32])
{
    size_t skip = 0;
    while (skip < 31 && v[skip] == 0) {
        skip++;
    }
    size_t n = 32 - skip;
    bool pad = (v[skip] & 0x80) != 0;
    out[0] = 0x02;
    out[1] = (uint8_t)(n + pad);
    if (pad) {
        out[2] = 0;
    }
    memcpy(out + 2 + pad, v + skip, n);
    return 2 + pad + n;
}

/* ECDSA-SHA256 over a digest; DER output, as mbedtls_pk_sign gives. */
int hcrypto_sign_digest(void *key, const uint8_t *digest, size_t digestLen, uint8_t *signature, size_t *signatureLen)
{
    eckey_t *k = key;
    if (k == NULL || k->id == 0 || signature == NULL || signatureLen == NULL || *signatureLen < 72) {
        return 1;
    }
    uint8_t rs[64];
    size_t len = 0;
    if (psa_sign_hash(k->id, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest, digestLen, rs, sizeof(rs), &len) !=
            PSA_SUCCESS ||
        len != 64) {
        return 1;
    }
    uint8_t body[70];
    size_t n = der_int(body, rs);
    n += der_int(body + n, rs + 32);
    signature[0] = 0x30;
    signature[1] = (uint8_t)n;
    memcpy(signature + 2, body, n);
    *signatureLen = n + 2;
    return 0;
}

int hcrypto_derive_dh(pSe05xSession_t session_ctx, void *HostKeyPair, void *pubkey, size_t pubkeyLen,
    uint8_t *shSecret, size_t *shSecretLen)
{
    eckey_t *host = HostKeyPair;
    if (session_ctx == NULL || host == NULL || host->id == 0 || shSecret == NULL || shSecretLen == NULL ||
        *shSecretLen < 32) {
        return 1;
    }
    eckey_t *peer = hcrypto_set_eckey(pubkey, pubkeyLen, 0);
    if (peer == NULL) {
        return 1;
    }
    size_t len = 0;
    psa_status_t st = psa_raw_key_agreement(PSA_ALG_ECDH, host->id, peer->pub, 65, shSecret, *shSecretLen, &len);
    hcrypto_free_eckey(peer);
    if (st != PSA_SUCCESS || len != 32) {
        return 1;
    }
    *shSecretLen = len;
    return 0;
}

int hcrypto_digest_one_go(const uint8_t *message, size_t messageLen, uint8_t *digest, size_t *digestLen)
{
    size_t len = 0;
    if (message == NULL || digest == NULL || digestLen == NULL ||
        psa_hash_compute(PSA_ALG_SHA_256, message, messageLen, digest, 32, &len) != PSA_SUCCESS) {
        return 1;
    }
    *digestLen = len;
    return 0;
}

#endif /* WITH_ECKEY_SESSION */
