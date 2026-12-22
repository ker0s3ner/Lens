#include <stdint.h>

#define CASE __attribute__((noinline, used))
CASE int32_t signed_divide(int32_t a, int32_t b) { return b ? a / b : 0; }
CASE int32_t signed_remainder(int32_t a, int32_t b) { return b ? a % b : 0; }
CASE uint32_t unsigned_divide(uint32_t a, uint32_t b) { return b ? a / b : 0; }
CASE uint32_t unsigned_remainder(uint32_t a, uint32_t b) { return b ? a % b : 0; }
CASE int32_t multiply_add(int32_t a, int32_t b, int32_t c) { return a * b + c; }
int main(void) { return signed_divide(7, 2); }
