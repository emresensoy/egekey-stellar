// Status screen. EserLink has an ST7735 1.8" 128x160 TFT; on boards without a
// display these calls do nothing.
#pragma once
#include <stdint.h>

void display_init();

// Idle screen: firmware version, key state.
void display_idle(const char *fw, bool provisioned);

// Approval request: `title` plus up to a few short lines, then the button hint.
void display_request(const char *title, const char *const *lines, int n_lines);

// Seconds left to approve, shown as a bar at the bottom.
void display_countdown(uint32_t ms_left, uint32_t ms_total);

// Result banner after a request (approved, rejected, timeout, error).
void display_result(const char *text, bool ok);
