/* EgeKey (ESP32-S3) port of the Plug & Trust nano package timer API. */
#ifndef SM_TIMER_H_INC
#define SM_TIMER_H_INC

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

uint32_t sm_initSleep(void);
void sm_sleep(uint32_t msec);
void sm_usleep(uint32_t microsec);

#ifdef __cplusplus
}
#endif

#endif /* SM_TIMER_H_INC */
