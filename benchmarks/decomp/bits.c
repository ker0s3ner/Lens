#include <stdint.h>

__attribute__((noinline, used))
uint32_t rotate32(uint32_t x) { return (x >> 7) | (x << 25); }
__attribute__((noinline, used))
uint64_t rotate64(uint64_t x) { return (x >> 13) | (x << 51); }
__attribute__((noinline, used))
uint32_t extract32(uint32_t x) { return (x >> 11) & 0x7fu; }
__attribute__((noinline, used))
int32_t signed_shift32(int32_t x) { return x >> 5; }
__attribute__((noinline, used))
uint64_t logical_shift64(uint64_t x) { return x >> 17; }

int main(void) { return 0; }
