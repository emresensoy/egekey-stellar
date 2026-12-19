// EgeKey firmware: hybrid ML-DSA-44 + ECDSA signer for a Stellar smart account.
// The ECDSA key is P-256 (secp256k1 with -DWALLET_SECP256K1), inside the SE050.
//
// Line protocol over USB-CDC (see docs/PROTOCOL.md):
//   INFO               -> OK {"fw":...,"alg":"ml-dsa-44+<curve>","provisioned":...}
//   PUBKEY             -> OK <ml-dsa-44 pk hex> <ecdsa pk hex>
//   SIGN <preimage hex> -> (touch) OK <ml-dsa-44 sig hex> <ecdsa r||s hex>
//                         signs SHA-256(preimage), the Soroban auth payload, after
//                         showing what the preimage authorizes
//   PROVISION          -> (touch) OK provisioned
//   KAT                -> OK <sha256(pk) hex> <sha256(sig) hex>   (fixed test vector)
//   BOOTLOADER         -> OK, then reboot into the ROM serial downloader (for remote flashing)
// Lines starting with '#' are progress notes; errors are "ERR <reason>".
#include <Arduino.h>
#include <esp_log.h>
#include <esp_random.h>
#include <mbedtls/platform_util.h>
#include <psa/crypto.h>
#include <soc/rtc_cntl_reg.h>

#include "auth_preimage.h"
#include "board.h"
#include "display.h"
#include "pq_sign.h"
#include "se050_wallet.h"

// ML-DSA-44 signing needs more stack than the default 8 KB loop task.
SET_LOOP_TASK_STACK_SIZE(64 * 1024);

static const char FW_VERSION[] = "0.7.1";
static const uint8_t ML_DSA_CONTEXT[] = "egekey/stellar/v1";
static const size_t ML_DSA_CONTEXT_LEN = sizeof(ML_DSA_CONTEXT) - 1;

static const uint32_t TOUCH_TIMEOUT_MS = 30000;
static const uint32_t REJECT_HOLD_MS = 1500;

static uint8_t s_pk[PQ_PK_BYTES];
static bool s_pk_ready = false;
static uint8_t s_sk[PQ_SK_BYTES];
static uint8_t s_sig[PQ_SIG_BYTES];

// Largest HashIdPreimage SIGN accepts; a plain transfer is about 230 bytes.
static const size_t MAX_PREIMAGE = 4096;
static uint8_t s_preimage[MAX_PREIMAGE];
static auth_networks_t s_networks;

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

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

// Hex string to bytes; returns the byte count, or -1 if it is not hex or longer than `max`.
static int parse_hex(const char *s, uint8_t *out, size_t max)
{
    size_t n = strlen(s);
    if (n % 2 != 0 || n / 2 > max) {
        return -1;
    }
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hex_digit(s[2 * i]), lo = hex_digit(s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return (int)(n / 2);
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

// Show the request, blink the LED and wait for the button.
// Short press approves, holding for REJECT_HOLD_MS rejects.
enum Touch { TOUCH_APPROVED, TOUCH_REJECTED, TOUCH_TIMEOUT };

static uint32_t s_touch_loops, s_touch_low;  // diagnostics for a timeout

static Touch wait_for_touch()
{
    Serial.println("# touch to approve, hold to reject");
    uint32_t start = millis();
    s_touch_loops = s_touch_low = 0;
    while (digitalRead(PIN_BUTTON) == LOW) {  // ignore a press already in progress
        delay(10);
    }
    while (millis() - start < TOUCH_TIMEOUT_MS) {
        s_touch_loops++;
        uint32_t elapsed = millis() - start;
        led_set((elapsed / 150) % 2);
        display_countdown(TOUCH_TIMEOUT_MS - elapsed, TOUCH_TIMEOUT_MS);
        if (digitalRead(PIN_BUTTON) == LOW) {
            s_touch_low++;
            delay(30);  // debounce
            if (digitalRead(PIN_BUTTON) != LOW) {
                continue;
            }
            uint32_t pressed = millis();
            led_set(true);
            while (digitalRead(PIN_BUTTON) == LOW) {
                if (millis() - pressed >= REJECT_HOLD_MS) {
                    led_set(false);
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
    led_set(false);
    return TOUCH_TIMEOUT;
}

static bool require_touch(const char *title, const char *const *lines, int n_lines)
{
    display_request(title, lines, n_lines);
    switch (wait_for_touch()) {
    case TOUCH_APPROVED:
        display_result("approved", true);
        return true;
    case TOUCH_REJECTED:
        display_result("rejected", false);
        reply_err("rejected on device");
        return false;
    default:
        display_result("timed out", false);
        Serial.printf("ERR touch timeout (loops %lu, low %lu)\n", (unsigned long)s_touch_loops,
            (unsigned long)s_touch_low);
        return false;
    }
}

static uint32_t s_idle_at = 0;  // when to go back to the idle screen, 0 = not pending

static void show_idle()
{
    s_idle_at = 0;
    display_idle(FW_VERSION, se_is_provisioned());
}

// Leave the result banner up for a moment, then return to the idle screen.
static void schedule_idle()
{
    s_idle_at = millis() + 2500;
    if (s_idle_at == 0) {
        s_idle_at = 1;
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
    Serial.printf("OK {\"fw\":\"%s\",\"board\":\"%s\",\"alg\":\"ml-dsa-44+%s\",\"provisioned\":%s,\"se050\":\"%s\",\"session\":\"%s\",\"button\":%s}\n",
        FW_VERSION, BOARD_NAME, se_curve_name(), provisioned ? "true" : "false", se_status_str(se_open()),
        se_session_name(),
        digitalRead(PIN_BUTTON) == LOW ? "\"pressed\"" : "\"released\"");
}

static void cmd_pubkey()
{
    uint8_t ec_pub[65];
    se_status_t st = se_public_key(ec_pub);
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
    reply_hex(ec_pub, sizeof(ec_pub));
    Serial.print('\n');
}

static void cmd_sign(const char *arg)
{
    int len = arg ? parse_hex(arg, s_preimage, sizeof(s_preimage)) : -1;
    if (len <= 32) {
        return reply_err("SIGN needs the hex auth preimage (33..4096 bytes)");
    }
    if (!se_is_provisioned()) {
        return reply_err(se_status_str(SE_ERR_NOT_PROVISIONED));
    }
    // The device hashes the preimage itself, so the screen describes exactly
    // what the signature authorizes, whatever the host claims.
    uint8_t payload[32];
    sha256(s_preimage, (size_t)len, payload);
    auth_summary_t summary;
    auth_decode(s_preimage, (size_t)len, &s_networks, &summary);
    static char text[10][AUTH_COLS + 2];
    const char *lines[10];
    int n = auth_format(&summary, payload, text, 10);
    for (int i = 0; i < n; i++) {
        lines[i] = text[i];
    }
    if (summary.kind == AUTH_TRANSFER) {
        Serial.printf("# %s %s%s to %s\n", summary.function, summary.amount, summary.native_xlm ? " XLM" : "", summary.to);
    } else if (summary.kind == AUTH_UNDECODED) {
        Serial.println("# cannot decode the preimage: blind signature");
    }
    if (!require_touch("SIGN", lines, n)) {
        schedule_idle();
        return;
    }
    led_set(true);
    uint32_t t0 = millis();

    uint8_t seed[32];
    uint8_t rnd[32];
    uint8_t ec_sig[64];
    se_status_t st = load_mldsa_keys(seed);
    if (st == SE_OK) {
        esp_fill_random(rnd, sizeof(rnd));  // hedged ML-DSA signing
        if (pq_sign(s_sk, payload, sizeof(payload), ML_DSA_CONTEXT, ML_DSA_CONTEXT_LEN, rnd, s_sig) != 0) {
            st = SE_ERR_BAD_RESPONSE;
        }
    }
    wipe_secrets(seed);
    if (st == SE_OK) {
        st = se_sign(payload, ec_sig);
    }
    led_set(false);
    schedule_idle();
    if (st != SE_OK) {
        display_result("signing failed", false);
        return reply_err(se_status_str(st));
    }
    display_result("signed", true);
    Serial.printf("# signed in %lu ms\n", (unsigned long)(millis() - t0));
    Serial.print("OK ");
    reply_hex(s_sig, sizeof(s_sig));
    Serial.print(' ');
    reply_hex(ec_sig, sizeof(ec_sig));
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
    // Before the first ECKey session: host key + auth object, then the wallet
    // key if it is missing (an older wallet key is kept).
    bool secure = strcmp(se_session_name(), "eckey") == 0;
    const char *lines[] = {secure ? "create the wallet key" : "set up the encrypted", secure ? "in the SE050" : "SE050 session",
        secure ? "(P-256, 0x53544C01)" : "(auth key 0x53544C02)", secure ? "" : "+ wallet key if none"};
    if (!require_touch("PROVISION", lines, 4)) {
        schedule_idle();
        return;
    }
    // The SE050 generates the key pair on chip.
    se_status_t st = se_provision();
    led_set(false);
    schedule_idle();
    if (st != SE_OK) {
        display_result("SE050 error", false);
        return reply_err(se_status_str(st));
    }
    display_result(secure ? "key created" : "session secured", true);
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

// Reboot into the ROM downloader so esptool can flash without the BOOT button.
// Flash holds no secrets (keys live in the SE050) and secure boot is off, so this
// grants nothing that physical access to BOOT would not.
static void cmd_bootloader()
{
    Serial.println("OK rebooting into download mode");
    Serial.flush();
    delay(100);
    REG_WRITE(RTC_CNTL_OPTION1_REG, RTC_CNTL_FORCE_DOWNLOAD_BOOT);
    esp_restart();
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
    } else if (strcmp(line, "BOOTLOADER") == 0) {
        cmd_bootloader();
    } else if (line[0] != '\0') {
        reply_err("unknown command");
    }
}

void setup()
{
    // Library logs must never reach the USB-CDC protocol channel.
    esp_log_level_set("*", ESP_LOG_NONE);
    board_init();
    Serial.setRxBufferSize(1024);
    Serial.begin(115200);
    psa_crypto_init();
    auth_networks_init(&s_networks, sha256);
    se_open();
    display_init();
    show_idle();
}

void loop()
{
    static char line[2 * MAX_PREIMAGE + 16];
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
    if (s_idle_at && (int32_t)(millis() - s_idle_at) >= 0) {
        show_idle();
    }
    delay(1);
}
