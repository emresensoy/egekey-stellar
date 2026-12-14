// EgeKey firmware: hybrid ML-DSA-44 + P-256 signer for a Stellar smart account.
//
// Line protocol over USB-CDC (see docs/PROTOCOL.md):
//   INFO               -> OK {"fw":...,"alg":...,"provisioned":...}
//   PUBKEY             -> OK <ml-dsa-44 pk hex> <p256 pk hex>
//   SIGN <32-byte hex> -> (touch) OK <ml-dsa-44 sig hex> <p256 sig hex>
//   PROVISION          -> (touch) OK provisioned
//   KAT                -> OK <sha256(pk) hex> <sha256(sig) hex>   (fixed test vector)
// Lines starting with '#' are progress notes; errors are "ERR <reason>".
#include <Arduino.h>
#include <bootloader_random.h>
#include <esp_log.h>
#include <esp_random.h>
#include <mbedtls/platform_util.h>
#include <psa/crypto.h>

#include "pq_sign.h"
#include "se050_wallet.h"

// ML-DSA-44 signing needs more stack than the default 8 KB loop task.
SET_LOOP_TASK_STACK_SIZE(64 * 1024);

static const char FW_VERSION[] = "0.1.0";
static const uint8_t ML_DSA_CONTEXT[] = "egekey/stellar/v1";
static const size_t ML_DSA_CONTEXT_LEN = sizeof(ML_DSA_CONTEXT) - 1;

static const int PIN_LED = 2;          // D1 via R4, active high
static const int PIN_BUTTON = 1;       // SW1 to GND, internal pull-up
static const uint32_t TOUCH_TIMEOUT_MS = 30000;
static const uint32_t REJECT_HOLD_MS = 1500;

static uint8_t s_pk[PQ_PK_BYTES];
static bool s_pk_ready = false;
static uint8_t s_sk[PQ_SK_BYTES];
static uint8_t s_sig[PQ_SIG_BYTES];

static void reply_hex(const uint8_t *data, size_t len)
{
    static const char digits[] = "0123456789abcdef";
    char chunk[128];
    size_t n = 0;
    for (size_t i = 0; i < len; i++) {
        chunk[n++] = digits[data[i] >> 4];
        chunk[n++] = digits[data[i] & 0x0f];
        if (n == sizeof(chunk)) {
            Serial.write((const uint8_t *)chunk, n);
            n = 0;
        }
    }
    Serial.write((const uint8_t *)chunk, n);
}

static void reply_err(const char *reason)
{
    Serial.printf("ERR %s\n", reason);
}

static bool parse_hex(const char *s, uint8_t *out, size_t len)
{
    if (strlen(s) != len * 2) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        char pair[3] = {s[2 * i], s[2 * i + 1], 0};
        char *end = nullptr;
        out[i] = (uint8_t)strtoul(pair, &end, 16);
        if (end != pair + 2) {
            return false;
        }
    }
    return true;
}

static void sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    size_t out_len = 0;
    psa_hash_compute(PSA_ALG_SHA_256, data, len, out, 32, &out_len);
}

static void wipe_secrets(uint8_t *seed)
{
    mbedtls_platform_zeroize(s_sk, sizeof(s_sk));
    if (seed) {
        mbedtls_platform_zeroize(seed, 32);
    }
}

// Blink the LED until the user presses the button.
// Short press approves, holding for REJECT_HOLD_MS rejects.
enum Touch { TOUCH_APPROVED, TOUCH_REJECTED, TOUCH_TIMEOUT };

static Touch wait_for_touch()
{
    Serial.println("# touch to approve, hold to reject");
    uint32_t start = millis();
    while (digitalRead(PIN_BUTTON) == LOW) {  // ignore a press already in progress
        delay(10);
    }
    while (millis() - start < TOUCH_TIMEOUT_MS) {
        digitalWrite(PIN_LED, ((millis() - start) / 150) % 2);
        if (digitalRead(PIN_BUTTON) == LOW) {
            delay(30);  // debounce
            if (digitalRead(PIN_BUTTON) != LOW) {
                continue;
            }
            uint32_t pressed = millis();
            digitalWrite(PIN_LED, HIGH);
            while (digitalRead(PIN_BUTTON) == LOW) {
                if (millis() - pressed >= REJECT_HOLD_MS) {
                    digitalWrite(PIN_LED, LOW);
                    while (digitalRead(PIN_BUTTON) == LOW) {
                        delay(10);
                    }
                    return TOUCH_REJECTED;
                }
                delay(10);
            }
            return TOUCH_APPROVED;
        }
        delay(10);
    }
    digitalWrite(PIN_LED, LOW);
    return TOUCH_TIMEOUT;
}

static bool require_touch()
{
    switch (wait_for_touch()) {
    case TOUCH_APPROVED:
        return true;
    case TOUCH_REJECTED:
        reply_err("rejected on device");
        return false;
    default:
        reply_err("touch timeout");
        return false;
    }
}

// Derive the ML-DSA key pair from the SE050-held secret into s_pk / s_sk.
static se_status_t load_mldsa_keys(uint8_t seed[32])
{
    se_status_t st = se_mldsa_seed(seed);
    if (st != SE_OK) {
        return st;
    }
    if (pq_keypair(seed, s_pk, s_sk) != 0) {
        return SE_ERR_BAD_RESPONSE;
    }
    s_pk_ready = true;
    return SE_OK;
}

static void cmd_info()
{
    bool provisioned = se_is_provisioned();
    Serial.printf("OK {\"fw\":\"%s\",\"alg\":\"ml-dsa-44+p256\",\"provisioned\":%s,\"se050\":\"%s\"}\n", FW_VERSION,
        provisioned ? "true" : "false", se_status_str(se_open()));
}

static void cmd_pubkey()
{
    uint8_t p256_pub[65];
    se_status_t st = se_p256_public(p256_pub);
    if (st != SE_OK) {
        return reply_err(se_status_str(st));
    }
    if (!s_pk_ready) {
        uint8_t seed[32];
        st = load_mldsa_keys(seed);
        wipe_secrets(seed);
        if (st != SE_OK) {
            return reply_err(se_status_str(st));
        }
    }
    Serial.print("OK ");
    reply_hex(s_pk, sizeof(s_pk));
    Serial.print(' ');
    reply_hex(p256_pub, sizeof(p256_pub));
    Serial.print('\n');
}

static void cmd_sign(const char *arg)
{
    uint8_t payload[32];
    if (!arg || !parse_hex(arg, payload, sizeof(payload))) {
        return reply_err("SIGN needs a 32-byte hex payload");
    }
    if (!se_is_provisioned()) {
        return reply_err(se_status_str(SE_ERR_NOT_PROVISIONED));
    }
    if (!require_touch()) {
        return;
    }
    digitalWrite(PIN_LED, HIGH);
    uint32_t t0 = millis();

    uint8_t seed[32];
    uint8_t rnd[32];
    uint8_t p256_sig[64];
    se_status_t st = load_mldsa_keys(seed);
    if (st == SE_OK) {
        esp_fill_random(rnd, sizeof(rnd));  // hedged ML-DSA signing
        if (pq_sign(s_sk, payload, sizeof(payload), ML_DSA_CONTEXT, ML_DSA_CONTEXT_LEN, rnd, s_sig) != 0) {
            st = SE_ERR_BAD_RESPONSE;
        }
    }
    wipe_secrets(seed);
    if (st == SE_OK) {
        st = se_p256_sign(payload, p256_sig);
    }
    digitalWrite(PIN_LED, LOW);
    if (st != SE_OK) {
        return reply_err(se_status_str(st));
    }
    Serial.printf("# signed in %lu ms\n", (unsigned long)(millis() - t0));
    Serial.print("OK ");
    reply_hex(s_sig, sizeof(s_sig));
    Serial.print(' ');
    reply_hex(p256_sig, sizeof(p256_sig));
    Serial.print('\n');
}

static void cmd_provision()
{
    if (se_open() != SE_OK) {
        return reply_err(se_status_str(SE_ERR_IO));
    }
    if (se_is_provisioned()) {
        return reply_err(se_status_str(SE_ERR_ALREADY_PROVISIONED));
    }
    if (!require_touch()) {
        return;
    }
    // Make sure the hardware RNG has a real entropy source while radios are off.
    uint8_t hmac_key[32];
    bootloader_random_enable();
    esp_fill_random(hmac_key, sizeof(hmac_key));
    bootloader_random_disable();
    se_status_t st = se_provision(hmac_key);
    mbedtls_platform_zeroize(hmac_key, sizeof(hmac_key));
    digitalWrite(PIN_LED, LOW);
    if (st != SE_OK) {
        return reply_err(se_status_str(st));
    }
    s_pk_ready = false;
    Serial.println("OK provisioned");
}

// Known-answer test for the ML-DSA port: fixed seed, deterministic signing.
// The host compares the hashes with an independent implementation.
static void cmd_kat()
{
    uint8_t seed[32];
    uint8_t msg[32];
    uint8_t rnd[32] = {0};
    memset(seed, 0x07, sizeof(seed));
    memset(msg, 0x42, sizeof(msg));
    uint32_t t0 = millis();
    uint8_t pk[PQ_PK_BYTES];
    if (pq_keypair(seed, pk, s_sk) != 0 ||
        pq_sign(s_sk, msg, sizeof(msg), ML_DSA_CONTEXT, ML_DSA_CONTEXT_LEN, rnd, s_sig) != 0) {
        wipe_secrets(nullptr);
        return reply_err("ml-dsa failed");
    }
    wipe_secrets(nullptr);
    uint8_t pk_hash[32], sig_hash[32];
    sha256(pk, sizeof(pk), pk_hash);
    sha256(s_sig, sizeof(s_sig), sig_hash);
    Serial.printf("# keygen+sign in %lu ms\n", (unsigned long)(millis() - t0));
    Serial.print("OK ");
    reply_hex(pk_hash, sizeof(pk_hash));
    Serial.print(' ');
    reply_hex(sig_hash, sizeof(sig_hash));
    Serial.print('\n');
}

static void handle(char *line)
{
    char *arg = strchr(line, ' ');
    if (arg) {
        *arg++ = '\0';
    }
    if (strcmp(line, "INFO") == 0) {
        cmd_info();
    } else if (strcmp(line, "PUBKEY") == 0) {
        cmd_pubkey();
    } else if (strcmp(line, "SIGN") == 0) {
        cmd_sign(arg);
    } else if (strcmp(line, "PROVISION") == 0) {
        cmd_provision();
    } else if (strcmp(line, "KAT") == 0) {
        cmd_kat();
    } else if (line[0] != '\0') {
        reply_err("unknown command");
    }
}

void setup()
{
    // Library logs must never reach the USB-CDC protocol channel.
    esp_log_level_set("*", ESP_LOG_NONE);
    pinMode(PIN_LED, OUTPUT);
    digitalWrite(PIN_LED, LOW);
    pinMode(PIN_BUTTON, INPUT_PULLUP);
    Serial.begin(115200);
    psa_crypto_init();
    se_open();
}

void loop()
{
    static char line[160];
    static size_t len = 0;
    static bool overflow = false;
    while (Serial.available()) {
        char c = (char)Serial.read();
        if (c == '\r') {
            continue;
        }
        if (c == '\n') {
            line[len] = '\0';
            if (overflow) {
                reply_err("line too long");
            } else {
                handle(line);
            }
            len = 0;
            overflow = false;
        } else if (len < sizeof(line) - 1) {
            line[len++] = c;
        } else {
            overflow = true;
        }
    }
    delay(1);
}
