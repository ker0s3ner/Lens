#include <stdint.h>

__attribute__((noinline)) uint32_t break_loop(uint32_t n, uint32_t stop) {
    uint32_t sum = 0;
    for (uint32_t i = 0; i < n; ++i) {
        if (i == stop) break;
        if (i & 1) continue;
        sum += i;
    }
    return sum;
}

int main(void) {
    return (int)break_loop(4, 3);
}
