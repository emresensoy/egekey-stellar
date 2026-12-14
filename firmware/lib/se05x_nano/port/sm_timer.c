/* EgeKey (ESP32-S3) port of the Plug & Trust nano package timer API. */
#include "sm_timer.h"

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "rom/ets_sys.h"

uint32_t sm_initSleep(void)
{
    return 0;
}

void sm_sleep(uint32_t msec)
{
    /* Round up so short waits still yield at least one tick. */
    vTaskDelay((msec + portTICK_PERIOD_MS - 1) / portTICK_PERIOD_MS);
}

void sm_usleep(uint32_t microsec)
{
    if (microsec >= 1000) {
        sm_sleep((microsec + 999) / 1000);
    }
    else {
        ets_delay_us(microsec);
    }
}
