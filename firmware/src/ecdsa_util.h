/* ECDSA P-256 signature format helpers (portable C, unit-tested on the host). */
#ifndef EGEKEY_ECDSA_UTIL_H
#define EGEKEY_ECDSA_UTIL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Convert a DER ECDSA-Sig-Value (SEQUENCE { INTEGER r, INTEGER s }) to the
 * fixed 64-byte r || s form and normalize s to the low half of the group
 * order, as Soroban's secp256r1 verifier requires. Returns 0 on success,
 * -1 on malformed input. */
int ecdsa_p256_der_to_raw_low_s(const uint8_t *der, size_t der_len, uint8_t raw[64]);

#ifdef __cplusplus
}
#endif

#endif /* EGEKEY_ECDSA_UTIL_H */
