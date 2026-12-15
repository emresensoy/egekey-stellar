/* Decode a Soroban authorization preimage (XDR HashIdPreimage) for display.
 *
 * The device signs SHA-256 of exactly these bytes, so everything shown on the
 * screen comes from the data that is signed, not from what the host claims.
 * Portable C (no Arduino), unit-tested on the PC against @stellar/stellar-sdk. */
#ifndef EGEKEY_AUTH_PREIMAGE_H
#define EGEKEY_AUTH_PREIMAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    AUTH_NET_OTHER = 0,
    AUTH_NET_TESTNET,
    AUTH_NET_PUBNET,
} auth_network_t;

typedef enum {
    AUTH_UNDECODED = 0,   /* not a Soroban auth preimage this decoder understands */
    AUTH_CONTRACT_CALL,   /* a contract function; arguments are not interpreted */
    AUTH_TRANSFER,        /* transfer(from: Address, to: Address, amount: i128) */
    AUTH_CREATE_CONTRACT, /* contract deployment */
} auth_kind_t;

/* Per-network facts the caller computes once (SHA-256 based, see main.cpp). */
typedef struct {
    uint8_t testnet_id[32];  /* SHA-256 of the network passphrase */
    uint8_t pubnet_id[32];
    uint8_t testnet_xlm[32]; /* contract id of the native XLM asset contract */
    uint8_t pubnet_xlm[32];
} auth_networks_t;

#define AUTH_ADDR_LEN 70 /* longest strkey (M..., 69 chars) + NUL */

typedef struct {
    auth_kind_t kind;
    auth_network_t network;
    uint32_t expiration_ledger;
    char contract[AUTH_ADDR_LEN];  /* C... of the called contract */
    bool native_xlm;               /* the contract is the native XLM contract of this network */
    char function[33];
    uint32_t n_args;
    char from[AUTH_ADDR_LEN];      /* AUTH_TRANSFER only */
    char to[AUTH_ADDR_LEN];
    char amount[56];               /* decimal; 7 decimals ("1.5000000") when native_xlm */
    uint32_t n_nested;             /* sub-invocations at any depth (also authorized) */
} auth_summary_t;

/* Fill `nets` for testnet and pubnet. `sha256` is the platform hash. */
void auth_networks_init(auth_networks_t *nets, void (*sha256)(const uint8_t *data, size_t len, uint8_t out[32]));

/* Returns 0 when the whole buffer was decoded; then out->kind is not
 * AUTH_UNDECODED. On any error out->kind is AUTH_UNDECODED and -1 is returned. */
int auth_decode(const uint8_t *xdr, size_t len, const auth_networks_t *nets, auth_summary_t *out);

/* Screen text for a request: up to `max` lines of at most AUTH_COLS
 * characters. Lines starting with '!' are warnings (shown in red, without
 * the '!'). `payload` is shown when the preimage could not be decoded.
 * Returns the number of lines. */
#define AUTH_COLS 21
int auth_format(const auth_summary_t *s, const uint8_t payload[32], char lines[][AUTH_COLS + 2], int max);

/* Stellar strkey (SEP-23) for a version byte and payload; `out` needs
 * (len + 3) * 8 / 5 + 2 bytes. Exposed for tests. */
void strkey_encode(uint8_t version, const uint8_t *payload, size_t len, char *out);

#ifdef __cplusplus
}
#endif

#endif /* EGEKEY_AUTH_PREIMAGE_H */
