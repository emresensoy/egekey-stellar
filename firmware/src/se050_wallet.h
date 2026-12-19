/* Wallet key inside the NXP SE050.
 *
 * One EC key pair whose private half never leaves the chip does two jobs:
 *  - it makes the classical ECDSA signature, and
 *  - ECDH with a fixed public point gives a secret from which the ML-DSA-44
 *    seed is derived on demand, so no second object is needed.
 *
 * The key lives at 0x53544C01 and is generated on chip by PROVISION. The
 * firmware never touches objects outside that ID, so other apps' objects on
 * a shared SE050 (such as EgeKey's 0x45474B..) stay as they are. */
#ifndef EGEKEY_SE050_WALLET_H
#define EGEKEY_SE050_WALLET_H

#include <stdbool.h>
#include <stdint.h>

#include "ecdsa_util.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SE_OK = 0,
    SE_ERR_IO,               /* session or APDU failure */
    SE_ERR_NOT_PROVISIONED,  /* key missing */
    SE_ERR_ALREADY_PROVISIONED,
    SE_ERR_BAD_RESPONSE,     /* unexpected data from the SE050 */
    SE_ERR_AUTH_ORPHANED,    /* this ESP32 lost its host key and the SE050 kept the auth object */
    SE_ERR_STORAGE,          /* NVS or host key generation failed */
} se_status_t;

const char *se_status_str(se_status_t st);

/* Curve of this board's wallet key, and its name for the host protocol. */
ecdsa_curve_t se_curve(void);
const char *se_curve_name(void);

/* Open the session (once). With a host authentication key in NVS it is an
 * ECKey session: every APDU after it is encrypted and MACed, with keys from
 * an ECDH between a fresh host key and the SE050's own key agreement key.
 * Without one (before PROVISION) it is plain, and the wallet refuses to use
 * the wallet key in it. */
se_status_t se_open(void);

/* "eckey" or "plain". */
const char *se_session_name(void);

/* True when the session is an ECKey session and the wallet key exists. */
bool se_is_provisioned(void);

/* Create whatever is missing: the host authentication key (ESP32 NVS) and
 * its SE050 auth object, then, inside the ECKey session, the wallet key,
 * generated on chip. Fails if everything already exists. */
se_status_t se_provision(void);

/* SEC-1 uncompressed public key, 0x04 || X || Y. */
se_status_t se_public_key(uint8_t pub[65]);

/* ECDSA over a 32-byte digest; output r || s with s normalized to low-S. */
se_status_t se_sign(const uint8_t digest[32], uint8_t sig[64]);

/* seed = SHA-256("egekey/stellar/ml-dsa-44/v1" || x(ECDH(wallet key, fixed point))). */
se_status_t se_mldsa_seed(uint8_t seed[32]);

#ifdef __cplusplus
}
#endif

#endif /* EGEKEY_SE050_WALLET_H */
