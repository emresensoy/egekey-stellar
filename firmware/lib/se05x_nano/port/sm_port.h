/* EgeKey (ESP32-S3) port of the Plug & Trust nano package platform header.
 * Library logs go to the ESP log (UART0 test points), never to the USB-CDC
 * command channel, so they cannot corrupt protocol replies. */
#ifndef SM_PORT_H_INC
#define SM_PORT_H_INC

#include <stdbool.h>
#include <stdlib.h>
#include "esp_log.h"

#define SM_LOG_TAG "se05x"

#define SMLOG_I(...) ESP_LOGI(SM_LOG_TAG, __VA_ARGS__)
#define SMLOG_E(...) ESP_LOGE(SM_LOG_TAG, __VA_ARGS__)
#define SMLOG_W(...) ESP_LOGW(SM_LOG_TAG, __VA_ARGS__)

#ifdef SMLOG_DEBUG_MESSAGES
#define SMLOG_D(...) ESP_LOGD(SM_LOG_TAG, __VA_ARGS__)
#define SMLOG_AU8_D(BUF, LEN) ESP_LOG_BUFFER_HEX_LEVEL(SM_LOG_TAG, BUF, LEN, ESP_LOG_DEBUG)
#define SMLOG_MAU8_D(MSG, BUF, LEN) ESP_LOG_BUFFER_HEX_LEVEL(MSG, BUF, LEN, ESP_LOG_DEBUG)
#else
#define SMLOG_D(...)
#define SMLOG_AU8_D(BUF, LEN)
#define SMLOG_MAU8_D(MSG, BUF, LEN)
#endif

#define sm_malloc malloc
#define sm_free free

/* The firmware talks to the SE050 from a single task, so no APDU mutex. */
#define SM_MUTEX_DEFINE(x)
#define SM_MUTEX_EXTERN_DEFINE(x)
#define SM_MUTEX_INIT(x)
#define SM_MUTEX_DEINIT(x)
#define SM_MUTEX_LOCK(x)
#define SM_MUTEX_UNLOCK(x)

#ifndef FALSE
#define FALSE false
#endif

#ifndef TRUE
#define TRUE true
#endif

#endif /* SM_PORT_H_INC */
