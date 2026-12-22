#include <stdint.h>
#define CASE __attribute__((noinline, used))

CASE uint32_t euclid32(uint32_t a, uint32_t b) {
    while (b) {
        uint32_t remainder = a % b;
        a = b;
        b = remainder;
    }
    return a;
}

CASE uint64_t euclid64(uint64_t a, uint64_t b) {
    while (b) {
        uint64_t remainder = a % b;
        a = b;
        b = remainder;
    }
    return a;
}

int main(void) {
    return (int)(euclid32(30, 18) + euclid64(100, 25));
}
