#include "auth_preimage.h"

#include <stdio.h>
#include <string.h>

/* XDR enum values (Stellar-transaction.x / Stellar-contract.x, protocol 30). */
enum {
    ENVELOPE_TYPE_SOROBAN_AUTHORIZATION = 9,
    ENVELOPE_TYPE_SOROBAN_AUTHORIZATION_WITH_ADDRESS = 10,
};
enum { FN_CONTRACT = 0, FN_CREATE_CONTRACT = 1, FN_CREATE_CONTRACT_V2 = 2 };
enum { ADDR_ACCOUNT = 0, ADDR_CONTRACT = 1, ADDR_MUXED_ACCOUNT = 2 };
enum {
    SCV_BOOL = 0, SCV_VOID, SCV_ERROR, SCV_U32, SCV_I32, SCV_U64, SCV_I64, SCV_TIMEPOINT, SCV_DURATION,
    SCV_U128, SCV_I128, SCV_U256, SCV_I256, SCV_BYTES, SCV_STRING, SCV_SYMBOL, SCV_VEC, SCV_MAP,
    SCV_ADDRESS, SCV_CONTRACT_INSTANCE, SCV_LEDGER_KEY_CONTRACT_INSTANCE, SCV_LEDGER_KEY_NONCE,
};
enum { EXEC_WASM = 0, EXEC_STELLAR_ASSET = 1, EXEC_EXTERNAL_REF = 2 };

/* Strkey version bytes (SEP-23). */
#define STRKEY_G (6 << 3)
#define STRKEY_C (2 << 3)
#define STRKEY_M (12 << 3)

#define MAX_DEPTH 8

typedef struct {
    const uint8_t *p;
    const uint8_t *end;
    bool err;
} rd_t;

static bool need(rd_t *r, size_t n)
{
    if (r->err || (size_t)(r->end - r->p) < n) {
        r->err = true;
        return false;
    }
    return true;
}

static uint32_t u32(rd_t *r)
{
    if (!need(r, 4)) {
        return 0;
    }
    uint32_t v = ((uint32_t)r->p[0] << 24) | ((uint32_t)r->p[1] << 16) | ((uint32_t)r->p[2] << 8) | r->p[3];
    r->p += 4;
    return v;
}

static const uint8_t *fixed(rd_t *r, size_t n)
{
    if (!need(r, n)) {
        return NULL;
    }
    const uint8_t *v = r->p;
    r->p += n;
    return v;
}

static void skip(rd_t *r, size_t n)
{
    fixed(r, n);
}

/* Variable-length opaque or string: 4-byte length, data, zero padding to 4. */
static const uint8_t *var(rd_t *r, uint32_t max, uint32_t *len)
{
    *len = u32(r);
    if (r->err || *len > max) {
        r->err = true;
        return NULL;
    }
    const uint8_t *v = fixed(r, *len);
    uint32_t pad = (4 - (*len & 3)) & 3;
    const uint8_t *z = fixed(r, pad);
    for (uint32_t i = 0; z && i < pad; i++) {
        if (z[i] != 0) {
            r->err = true;
        }
    }
    return v;
}

/* Boolean, as XDR encodes it: exactly 0 or 1. */
static bool flag(rd_t *r)
{
    uint32_t v = u32(r);
    if (v > 1) {
        r->err = true;
    }
    return v == 1;
}

static uint16_t crc16_xmodem(const uint8_t *d, size_t n)
{
    uint16_t crc = 0;
    for (size_t i = 0; i < n; i++) {
        crc ^= (uint16_t)d[i] << 8;
        for (int b = 0; b < 8; b++) {
            crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
        }
    }
    return crc;
}

void strkey_encode(uint8_t version, const uint8_t *payload, size_t len, char *out)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    uint8_t buf[48];
    buf[0] = version;
    memcpy(buf + 1, payload, len);
    uint16_t crc = crc16_xmodem(buf, len + 1);
    buf[len + 1] = (uint8_t)(crc & 0xff);
    buf[len + 2] = (uint8_t)(crc >> 8);
    size_t total = len + 3, o = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < total; i++) {
        acc = (acc << 8) | buf[i];
        bits += 8;
        while (bits >= 5) {
            out[o++] = alphabet[(acc >> (bits - 5)) & 31];
            bits -= 5;
        }
    }
    if (bits > 0) {
        out[o++] = alphabet[(acc << (5 - bits)) & 31];
    }
    out[o] = '\0';
}

/* SCAddress. Writes the strkey to `out` (if not NULL) and the contract hash
 * to `contract_id` for contract addresses. Unsupported address kinds fail. */
static void address(rd_t *r, char *out, const uint8_t **contract_id)
{
    uint32_t type = u32(r);
    if (contract_id) {
        *contract_id = NULL;
    }
    if (type == ADDR_ACCOUNT) {
        if (u32(r) != 0) { /* PublicKey: only ed25519 exists */
            r->err = true;
            return;
        }
        const uint8_t *key = fixed(r, 32);
        if (key && out) {
            strkey_encode(STRKEY_G, key, 32, out);
        }
    } else if (type == ADDR_CONTRACT) {
        const uint8_t *id = fixed(r, 32);
        if (id && out) {
            strkey_encode(STRKEY_C, id, 32, out);
        }
        if (contract_id) {
            *contract_id = id;
        }
    } else if (type == ADDR_MUXED_ACCOUNT) {
        const uint8_t *id = fixed(r, 8);
        const uint8_t *key = fixed(r, 32);
        if (id && key && out) {
            uint8_t payload[40]; /* SEP-23: ed25519 key || 8-byte id */
            memcpy(payload, key, 32);
            memcpy(payload + 32, id, 8);
            strkey_encode(STRKEY_M, payload, 40, out);
        }
    } else {
        r->err = true;
    }
}

static void scval_skip(rd_t *r, int depth);

static void executable_skip(rd_t *r)
{
    uint32_t type = u32(r);
    if (type == EXEC_WASM) {
        skip(r, 32);
    } else if (type == EXEC_STELLAR_ASSET) {
        /* void */
    } else if (type == EXEC_EXTERNAL_REF) {
        uint32_t len;
        address(r, NULL, NULL);
        var(r, 0xffff, &len);
    } else {
        r->err = true;
    }
}

static void map_skip(rd_t *r, int depth)
{
    uint32_t n = u32(r);
    for (uint32_t i = 0; i < n && !r->err; i++) {
        scval_skip(r, depth);
        scval_skip(r, depth);
    }
}

static void scval_skip(rd_t *r, int depth)
{
    if (depth > MAX_DEPTH) {
        r->err = true;
        return;
    }
    uint32_t len;
    switch (u32(r)) {
    case SCV_VOID:
    case SCV_LEDGER_KEY_CONTRACT_INSTANCE:
        break;
    case SCV_BOOL:
        flag(r);
        break;
    case SCV_U32:
    case SCV_I32:
        skip(r, 4);
        break;
    case SCV_ERROR:
    case SCV_U64:
    case SCV_I64:
    case SCV_TIMEPOINT:
    case SCV_DURATION:
    case SCV_LEDGER_KEY_NONCE:
        skip(r, 8);
        break;
    case SCV_U128:
    case SCV_I128:
        skip(r, 16);
        break;
    case SCV_U256:
    case SCV_I256:
        skip(r, 32);
        break;
    case SCV_BYTES:
    case SCV_STRING:
        var(r, 0xffffff, &len);
        break;
    case SCV_SYMBOL:
        var(r, 32, &len);
        break;
    case SCV_VEC:
        if (flag(r)) {
            uint32_t n = u32(r);
            for (uint32_t i = 0; i < n && !r->err; i++) {
                scval_skip(r, depth + 1);
            }
        }
        break;
    case SCV_MAP:
        if (flag(r)) {
            map_skip(r, depth + 1);
        }
        break;
    case SCV_ADDRESS:
        address(r, NULL, NULL);
        break;
    case SCV_CONTRACT_INSTANCE:
        executable_skip(r);
        if (flag(r)) {
            map_skip(r, depth + 1);
        }
        break;
    default:
        r->err = true; /* includes types newer than this decoder */
    }
}

/* Unsigned 128-bit (four 32-bit limbs, most significant first) to decimal. */
static void u128_to_dec(uint32_t limb[4], char *out, size_t cap)
{
    char tmp[41];
    int n = 0;
    do {
        uint64_t rem = 0;
        for (int i = 0; i < 4; i++) {
            uint64_t cur = (rem << 32) | limb[i];
            limb[i] = (uint32_t)(cur / 10);
            rem = cur % 10;
        }
        tmp[n++] = (char)('0' + rem);
    } while ((limb[0] | limb[1] | limb[2] | limb[3]) != 0);
    size_t o = 0;
    while (n > 0 && o + 1 < cap) {
        out[o++] = tmp[--n];
    }
    out[o] = '\0';
}

/* i128 (hi: int64, lo: uint64, big-endian) to decimal, optionally with a
 * decimal point `decimals` digits from the right. */
static void i128_format(const uint8_t v[16], int decimals, char *out, size_t cap)
{
    uint32_t limb[4];
    for (int i = 0; i < 4; i++) {
        limb[i] = ((uint32_t)v[4 * i] << 24) | ((uint32_t)v[4 * i + 1] << 16) | ((uint32_t)v[4 * i + 2] << 8) |
                  v[4 * i + 3];
    }
    bool neg = (limb[0] & 0x80000000u) != 0;
    if (neg) { /* two's complement negate */
        uint64_t carry = 1;
        for (int i = 3; i >= 0; i--) {
            uint64_t s = (uint64_t)(uint32_t)~limb[i] + carry;
            limb[i] = (uint32_t)s;
            carry = s >> 32;
        }
    }
    char digits[41];
    u128_to_dec(limb, digits, sizeof(digits));
    size_t nd = strlen(digits);
    char body[48];
    if (decimals > 0) {
        size_t d = (size_t)decimals;
        char padded[48];
        if (nd <= d) { /* left-pad so there is at least one integer digit */
            size_t pad = d + 1 - nd;
            memset(padded, '0', pad);
            memcpy(padded + pad, digits, nd + 1);
        } else {
            memcpy(padded, digits, nd + 1);
        }
        size_t np = strlen(padded);
        snprintf(body, sizeof(body), "%.*s.%s", (int)(np - d), padded, padded + np - d);
    } else {
        snprintf(body, sizeof(body), "%s", digits);
    }
    snprintf(out, cap, "%s%s", neg ? "-" : "", body);
}

static void count_invocations(rd_t *r, int depth, uint32_t *count);

/* Skip one SorobanAuthorizedFunction. */
static void function_skip(rd_t *r)
{
    uint32_t len;
    uint32_t type = u32(r);
    if (type == FN_CONTRACT) {
        address(r, NULL, NULL);
        var(r, 32, &len);
        uint32_t n = u32(r);
        for (uint32_t i = 0; i < n && !r->err; i++) {
            scval_skip(r, 1);
        }
    } else if (type == FN_CREATE_CONTRACT || type == FN_CREATE_CONTRACT_V2) {
        uint32_t pre = u32(r); /* ContractIDPreimage */
        if (pre == 0) {
            address(r, NULL, NULL);
            skip(r, 32); /* salt */
        } else if (pre == 1) {
            uint32_t asset = u32(r);
            if (asset == 1 || asset == 2) {
                skip(r, asset == 1 ? 4 : 12);
                if (u32(r) != 0) { /* issuer AccountID: ed25519 only */
                    r->err = true;
                }
                skip(r, 32);
            } else if (asset != 0) {
                r->err = true;
            }
        } else {
            r->err = true;
        }
        executable_skip(r);
        if (type == FN_CREATE_CONTRACT_V2) {
            uint32_t n = u32(r);
            for (uint32_t i = 0; i < n && !r->err; i++) {
                scval_skip(r, 1);
            }
        }
    } else {
        r->err = true;
    }
}

/* Skip the subInvocations array, counting every invocation in it. */
static void count_invocations(rd_t *r, int depth, uint32_t *count)
{
    if (depth > MAX_DEPTH) {
        r->err = true;
        return;
    }
    uint32_t n = u32(r);
    for (uint32_t i = 0; i < n && !r->err; i++) {
        (*count)++;
        function_skip(r);
        count_invocations(r, depth + 1, count);
    }
}

static int decode(const uint8_t *xdr, size_t len, const auth_networks_t *nets, auth_summary_t *out)
{
    rd_t r = {xdr, xdr + len, false};

    uint32_t envelope = u32(&r);
    if (envelope != ENVELOPE_TYPE_SOROBAN_AUTHORIZATION && envelope != ENVELOPE_TYPE_SOROBAN_AUTHORIZATION_WITH_ADDRESS) {
        return -1;
    }
    const uint8_t *network = fixed(&r, 32);
    skip(&r, 8); /* nonce */
    out->expiration_ledger = u32(&r);
    if (envelope == ENVELOPE_TYPE_SOROBAN_AUTHORIZATION_WITH_ADDRESS) {
        address(&r, NULL, NULL); /* the authorizing address (this account) */
    }
    if (r.err) {
        return -1;
    }
    const uint8_t *xlm = NULL;
    if (memcmp(network, nets->testnet_id, 32) == 0) {
        out->network = AUTH_NET_TESTNET;
        xlm = nets->testnet_xlm;
    } else if (memcmp(network, nets->pubnet_id, 32) == 0) {
        out->network = AUTH_NET_PUBNET;
        xlm = nets->pubnet_xlm;
    }

    /* Root invocation: the call the user is asked to approve. */
    auth_kind_t kind;
    const uint8_t *fn_start = r.p;
    uint32_t fn_type = u32(&r);
    if (fn_type == FN_CONTRACT) {
        const uint8_t *contract_id = NULL;
        uint32_t name_len;
        address(&r, out->contract, &contract_id);
        const uint8_t *name = var(&r, 32, &name_len);
        if (r.err || !contract_id) {
            return -1;
        }
        /* Symbols are [a-zA-Z0-9_]; anything else would be a host bug or an
         * attempt to put misleading text on the screen. */
        for (uint32_t i = 0; i < name_len; i++) {
            char c = (char)name[i];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) {
                return -1;
            }
            out->function[i] = c;
        }
        out->function[name_len] = '\0';
        out->native_xlm = xlm && memcmp(contract_id, xlm, 32) == 0;
        out->n_args = u32(&r);
        kind = AUTH_CONTRACT_CALL;

        const uint8_t *args = r.p;
        if (out->n_args == 3 && strcmp(out->function, "transfer") == 0) {
            /* transfer(from: Address, to: Address, amount: i128) */
            if (u32(&r) == SCV_ADDRESS) {
                address(&r, out->from, NULL);
                if (!r.err && u32(&r) == SCV_ADDRESS) {
                    address(&r, out->to, NULL);
                    if (!r.err && u32(&r) == SCV_I128) {
                        const uint8_t *amount = fixed(&r, 16);
                        if (amount) {
                            i128_format(amount, out->native_xlm ? 7 : 0, out->amount, sizeof(out->amount));
                            kind = AUTH_TRANSFER;
                        }
                    }
                }
            }
            if (kind != AUTH_TRANSFER) { /* other argument types: decode as a generic call */
                r.p = args;
                r.err = false;
                out->from[0] = out->to[0] = out->amount[0] = '\0';
            }
        }
        if (kind != AUTH_TRANSFER) {
            for (uint32_t i = 0; i < out->n_args && !r.err; i++) {
                scval_skip(&r, 1);
            }
        }
    } else if (fn_type == FN_CREATE_CONTRACT || fn_type == FN_CREATE_CONTRACT_V2) {
        r.p = fn_start;
        function_skip(&r);
        kind = AUTH_CREATE_CONTRACT;
    } else {
        return -1;
    }

    count_invocations(&r, 1, &out->n_nested);
    if (r.err || r.p != r.end) {
        return -1;
    }
    out->kind = kind;
    return 0;
}

int auth_decode(const uint8_t *xdr, size_t len, const auth_networks_t *nets, auth_summary_t *out)
{
    memset(out, 0, sizeof(*out));
    if (decode(xdr, len, nets, out) != 0) {
        memset(out, 0, sizeof(*out)); /* never show half-decoded fields */
        return -1;
    }
    return 0;
}

static void network_facts(const char *passphrase, uint8_t id[32], uint8_t xlm[32],
                          void (*sha256)(const uint8_t *, size_t, uint8_t[32]))
{
    sha256((const uint8_t *)passphrase, strlen(passphrase), id);
    /* Contract id of the native asset: SHA-256 of HashIdPreimage
     * ENVELOPE_TYPE_CONTRACT_ID { networkID, CONTRACT_ID_PREIMAGE_FROM_ASSET, ASSET_TYPE_NATIVE }. */
    uint8_t pre[4 + 32 + 4 + 4] = {0, 0, 0, 8};
    memcpy(pre + 4, id, 32);
    pre[39] = 1;
    sha256(pre, sizeof(pre), xlm);
}

void auth_networks_init(auth_networks_t *nets, void (*sha256)(const uint8_t *, size_t, uint8_t[32]))
{
    network_facts("Test SDF Network ; September 2015", nets->testnet_id, nets->testnet_xlm, sha256);
    network_facts("Public Global Stellar Network ; September 2015", nets->pubnet_id, nets->pubnet_xlm, sha256);
}

typedef struct {
    char (*lines)[AUTH_COLS + 2];
    int n;
    int max;
} screen_t;

/* Add `text`, wrapped at AUTH_COLS; `warn` marks every piece as a warning. */
static void put(screen_t *sc, bool warn, const char *text)
{
    size_t len = strlen(text), cols = AUTH_COLS;
    size_t off = 0;
    do {
        if (sc->n >= sc->max) {
            return;
        }
        size_t take = len - off < cols ? len - off : cols;
        char *line = sc->lines[sc->n++];
        size_t o = 0;
        if (warn) {
            line[o++] = '!';
        }
        memcpy(line + o, text + off, take);
        line[o + take] = '\0';
        off += take;
    } while (off < len);
}

/* "CDLK4..USBFX": enough to recognise one's own account, not to verify a stranger's. */
static void shorten(const char *addr, char *out)
{
    size_t n = strlen(addr);
    if (n <= 12) {
        strcpy(out, addr);
        return;
    }
    memcpy(out, addr, 5);
    memcpy(out + 5, "..", 2);
    memcpy(out + 7, addr + n - 5, 6);
}

int auth_format(const auth_summary_t *s, const uint8_t payload[32], char lines[][AUTH_COLS + 2], int max)
{
    screen_t sc = {lines, 0, max};
    char text[96], tmp[16];

    if (s->kind == AUTH_UNDECODED) {
        put(&sc, true, "cannot decode request");
        put(&sc, true, "blind signature");
        put(&sc, false, "payload:");
        for (int i = 0; i < 4; i++) {
            for (int j = 0; j < 8; j++) {
                snprintf(text + 2 * j, 3, "%02x", payload[8 * i + j]);
            }
            put(&sc, false, text);
        }
        return sc.n;
    }

    switch (s->network) {
    case AUTH_NET_TESTNET:
        put(&sc, false, "Stellar testnet");
        break;
    case AUTH_NET_PUBNET:
        put(&sc, true, "Stellar MAINNET");
        break;
    default:
        put(&sc, true, "unknown network");
    }

    if (s->kind == AUTH_TRANSFER) {
        if (s->native_xlm) {
            snprintf(text, sizeof(text), "send %s XLM", s->amount);
            if (strlen(text) > AUTH_COLS) { /* keep the amount on one line */
                put(&sc, false, "send XLM:");
                put(&sc, false, s->amount);
            } else {
                put(&sc, false, text);
            }
        } else {
            put(&sc, false, "send token units:");
            put(&sc, false, s->amount);
            shorten(s->contract, tmp);
            snprintf(text, sizeof(text), "token %s", tmp);
            put(&sc, false, text);
        }
        put(&sc, false, "to:");
        put(&sc, false, s->to);
        shorten(s->from, tmp);
        snprintf(text, sizeof(text), "from %s", tmp);
        put(&sc, false, text);
    } else if (s->kind == AUTH_CONTRACT_CALL) {
        snprintf(text, sizeof(text), "call %s()", s->function);
        put(&sc, false, text);
        put(&sc, false, "on contract:");
        put(&sc, false, s->contract);
        if (s->n_args > 0) {
            snprintf(text, sizeof(text), "%u args not shown", (unsigned)s->n_args);
            put(&sc, true, text);
        }
    } else {
        put(&sc, true, "deploy a contract");
    }
    if (s->n_nested > 0) {
        snprintf(text, sizeof(text), "+%u nested calls", (unsigned)s->n_nested);
        put(&sc, true, text);
    }
    return sc.n;
}
