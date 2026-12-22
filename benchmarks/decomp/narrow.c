#include <stdint.h>

__attribute__((noinline, used)) int32_t signed_byte(const int8_t *p) { return *p; }
__attribute__((noinline, used)) int32_t signed_half(const int16_t *p) { return *p; }
__attribute__((noinline, used)) uint32_t unsigned_byte(const uint8_t *p) { return *p; }
__attribute__((noinline, used)) uint32_t unsigned_half(const uint16_t *p) { return *p; }

int main(void) { return 0; }
