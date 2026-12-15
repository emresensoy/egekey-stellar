// Board pin maps. Select with -DBOARD_EGEKEY or -DBOARD_ESERLINK (see platformio.ini).
// Both boards put the SE050 on I2C SDA = IO8, SCL = IO9 (lib/se05x_nano/port/sm_i2c.cpp).
#pragma once
#include <Arduino.h>

#if defined(BOARD_EGEKEY)
// hardware/EGEKEY_BT.kicad_sch: SW1 on IO1 to GND, D1 on IO2 (active high via 1k).
#define BOARD_NAME "egekey"
static const int PIN_BUTTON = 1;
static const int PIN_LED = 2;

static inline void board_init()
{
    pinMode(PIN_BUTTON, INPUT_PULLUP);
    pinMode(PIN_LED, OUTPUT);
    digitalWrite(PIN_LED, LOW);
}

static inline void led_set(bool on)
{
    digitalWrite(PIN_LED, on ? HIGH : LOW);
}

#elif defined(BOARD_ESERLINK)
// EserLink board: USER button SW3 on IO6 to GND (10k pull-up + 100 nF), status LED is
// a WS2812B on IO7. The SX1262 shares the SPI bus, so its NSS (IO10) is held high.
// Relays (IO4/IO5) and RS485_DIR (IO21) are left alone.
#define BOARD_NAME "eserlink"
#define BOARD_HAS_TFT 1
static const int PIN_BUTTON = 6;
static const int PIN_RGB = 7;
static const int PIN_LORA_NSS = 10;
// ST7735 header J11 (no MISO on the panel; IO13 is the SX1262's MISO).
static const int PIN_SPI_SCK = 12, PIN_SPI_MOSI = 11, PIN_SPI_MISO = 13;
static const int PIN_TFT_CS = 39, PIN_TFT_DC = 38, PIN_TFT_RST = 41, PIN_TFT_BL = 40;

static inline void board_init()
{
    pinMode(PIN_LORA_NSS, OUTPUT);
    digitalWrite(PIN_LORA_NSS, HIGH);
    pinMode(PIN_BUTTON, INPUT_PULLUP);
    rgbLedWrite(PIN_RGB, 0, 0, 0);
}

static inline void led_set(bool on)
{
    if (on) {
        rgbLedWrite(PIN_RGB, 0, 0, 48);
    } else {
        rgbLedWrite(PIN_RGB, 0, 0, 0);
    }
}

#else
#error "Define BOARD_EGEKEY or BOARD_ESERLINK"
#endif
