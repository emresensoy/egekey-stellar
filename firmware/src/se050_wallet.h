/* Wallet keys inside the NXP SE050:
 *  - a NIST P-256 key pair generated on chip (the private key never leaves it),
 *  - an HMAC-SHA256 key from which the ML-DSA-44 seed is derived on demand. */
#ifndef EGEKEY_SE050_WALLET_H
#define EGEKEY_SE050_WALLET_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SE_OK = 0,
    SE_ERR_IO,               /* session or APDU failure */
    SE_ERR_NOT_PROVISIONED,  /* keys missing: run PROVISION */
    SE_ERR_ALREADY_PROVISIONED,
    SE_ERR_BAD_RESPONSE,     /* unexpected data from the SE050 */
} se_status_t;

const char *se_status_str(se_status_t st);

/* Open the session (once). */
se_status_t se_open(void);

/* True when both key objects exist. */
bool se_is_provisioned(void);

/* Create both keys. `hmac_key` is 32 random bytes from the caller; it is
 * written to the SE050 and must be wiped by the caller afterwards. */
se_status_t se_provision(const uint8_t hmac_key[32]);

/* SEC-1 uncompressed public key, 0x04 || X || Y. */
se_status_t se_p256_public(uint8_t pub[65]);

/* ECDSA over a 32-byte digest; output r || s with s normalized to low-S. */
se_status_t se_p256_sign(const uint8_t digest[32], uint8_t sig[64]);

/* seed = PBKDF2-HMAC-SHA256(se050_hmac_key, salt = "egekey/stellar/ml-dsa-44/v1", 1 iteration, 32 bytes). */
se_status_t se_mldsa_seed(uint8_t seed[32]);

#ifdef __cplusplus
}
#endif

#endif /* EGEKEY_SE050_WALLET_H */
