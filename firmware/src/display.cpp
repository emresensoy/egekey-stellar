#include "display.h"

#include "board.h"

#if defined(BOARD_HAS_TFT)
#include <Adafruit_GFX.h>
#include <Adafruit_ST7735.h>
#include <SPI.h>

// ST7735 128x160, green-tab offsets (col 2, row 1). Rotation 2 matches the
// orientation the EgeKey app uses on this board.
static Adafruit_ST7735 tft(&SPI, PIN_TFT_CS, PIN_TFT_DC, PIN_TFT_RST);
static const int W = 128;
static const int H = 160;
static const uint16_t BG = ST77XX_BLACK;
static const uint16_t FG = ST77XX_WHITE;
static const uint16_t ACCENT = 0x05FF;  // light blue
static int s_bar_w = -1;

static void header(const char *title)
{
    tft.fillScreen(BG);
    tft.fillRect(0, 0, W, 14, ACCENT);
    tft.setTextColor(BG);
    tft.setTextSize(1);
    tft.setCursor(3, 3);
    tft.print(title);
    tft.setTextColor(FG);
}

void display_init()
{
    digitalWrite(PIN_TFT_BL, LOW);  // keep the panel dark until it is cleared
    pinMode(PIN_TFT_BL, OUTPUT);
    SPI.begin(PIN_SPI_SCK, PIN_SPI_MISO, PIN_SPI_MOSI, PIN_TFT_CS);
    tft.initR(INITR_GREENTAB);
    tft.setSPISpeed(16000000);
    tft.setRotation(2);
    tft.setTextWrap(false);
    tft.fillScreen(BG);
    digitalWrite(PIN_TFT_BL, HIGH);
}

void display_idle(const char *fw, bool provisioned)
{
    header("EgeKey  Stellar");
    tft.setCursor(3, 22);
    tft.print("ML-DSA-44 + P-256");
    tft.setCursor(3, 34);
    tft.print("hybrid PQ wallet");
    tft.setCursor(3, 54);
    tft.printf("fw %s", fw);
    tft.setCursor(3, 66);
    tft.setTextColor(provisioned ? ST77XX_GREEN : ST77XX_YELLOW);
    tft.print(provisioned ? "key ready" : "no key: run provision");
    tft.setTextColor(FG);
    tft.setCursor(3, H - 12);
    tft.print("waiting for host");
}

void display_request(const char *title, const char *const *lines, int n_lines)
{
    header(title);
    int y = 22;
    for (int i = 0; i < n_lines && y + 8 <= H - 38; i++, y += 10) {
        const char *text = lines[i];
        bool warn = text[0] == '!';  // warning lines: red, without the marker
        tft.setTextColor(warn ? ST77XX_RED : FG);
        tft.setCursor(1, y);  // 21 columns of 6 px fit from x = 1
        tft.print(warn ? text + 1 : text);
    }
    tft.setTextColor(FG);
    tft.setTextColor(ST77XX_GREEN);
    tft.setCursor(3, H - 34);
    tft.print("USER: approve");
    tft.setTextColor(ST77XX_RED);
    tft.setCursor(3, H - 24);
    tft.print("hold 1.5 s: reject");
    tft.setTextColor(FG);
    s_bar_w = -1;
}

void display_countdown(uint32_t ms_left, uint32_t ms_total)
{
    int w = (int)((uint64_t)ms_left * (W - 6) / ms_total);
    if (w == s_bar_w) {
        return;
    }
    s_bar_w = w;
    tft.fillRect(3, H - 8, W - 6, 4, BG);
    tft.fillRect(3, H - 8, w, 4, ACCENT);
}

void display_result(const char *text, bool ok)
{
    tft.fillRect(0, H - 40, W, 40, BG);
    tft.fillRect(0, H - 30, W, 18, ok ? ST77XX_GREEN : ST77XX_RED);
    tft.setTextColor(BG);
    tft.setCursor(6, H - 25);
    tft.print(text);
    tft.setTextColor(FG);
}

#else

void display_init() {}
void display_idle(const char *, bool) {}
void display_request(const char *, const char *const *, int) {}
void display_countdown(uint32_t, uint32_t) {}
void display_result(const char *, bool) {}

#endif
