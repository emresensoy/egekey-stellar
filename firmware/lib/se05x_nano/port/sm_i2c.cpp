/* EgeKey (ESP32-S3) I2C port of the Plug & Trust nano package.
 * SE050E on the EgeKey board: SDA = IO8, SCL = IO9, 4.7k pull-ups, address 0x48. */
#include <Arduino.h>
#include <Wire.h>

#include "sm_i2c.h"

#define SE05X_I2C_ADDR 0x48
#define SE05X_PIN_SDA 8
#define SE05X_PIN_SCL 9
#define SE05X_I2C_HZ 400000
/* T=1 over I2C frames are at most 3 + 254 + 2 bytes. */
#define SE05X_I2C_BUFFER 300

static bool s_i2c_ready = false;

i2c_error_t axI2CInit(void **conn_ctx, const char *pDevName)
{
    (void)conn_ctx;
    (void)pDevName;
    if (!s_i2c_ready) {
        Wire.setBufferSize(SE05X_I2C_BUFFER);
        if (!Wire.begin(SE05X_PIN_SDA, SE05X_PIN_SCL, SE05X_I2C_HZ)) {
            return I2C_FAILED;
        }
        s_i2c_ready = true;
    }
    return I2C_OK;
}

void axI2CTerm(void *conn_ctx, int mode)
{
    (void)conn_ctx;
    (void)mode;
}

i2c_error_t axI2CWrite(void *conn_ctx, unsigned char bus, unsigned char addr, unsigned char *pTx, unsigned short txLen)
{
    (void)conn_ctx;
    (void)bus;
    (void)addr;
    Wire.beginTransmission(SE05X_I2C_ADDR);
    Wire.write(pTx, txLen);
    switch (Wire.endTransmission(true)) {
    case 0:
        return I2C_OK;
    case 2:
        /* The SE050 NACKs its address while busy; the T=1 layer retries. */
        return I2C_NACK_ON_ADDRESS;
    default:
        return I2C_FAILED;
    }
}

i2c_error_t axI2CRead(void *conn_ctx, unsigned char bus, unsigned char addr, unsigned char *pRx, unsigned short rxLen)
{
    (void)conn_ctx;
    (void)bus;
    (void)addr;
    size_t got = Wire.requestFrom((uint16_t)SE05X_I2C_ADDR, (size_t)rxLen, true);
    if (got != rxLen) {
        while (Wire.available()) {
            Wire.read();
        }
        return got == 0 ? I2C_NACK_ON_ADDRESS : I2C_FAILED;
    }
    Wire.readBytes(pRx, rxLen);
    return I2C_OK;
}
