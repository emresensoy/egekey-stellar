/* Minimal freestanding <stdio.h> for the wasm build of auth_preimage.c. */
#pragma once
#include <stddef.h>
int snprintf(char *out, size_t cap, const char *fmt, ...);
