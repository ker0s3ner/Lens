#include <stdint.h>
#define CASE __attribute__((noinline, used))

CASE uint32_t lower_bound_words(const uint32_t *p, uint32_t n, uint32_t value) {
    uint32_t lo = 0, hi = n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (p[mid] < value) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

CASE uint32_t count_words(const uint32_t *p, uint32_t n, uint32_t value) {
    uint32_t count = 0;
    for (uint32_t i = 0; i < n; ++i) if (p[i] == value) ++count;
    return count;
}

CASE uint32_t sum_words(const uint32_t *p, uint32_t n) {
    uint32_t sum = 0;
    for (uint32_t i = 0; i < n; ++i) sum += p[i];
    return sum;
}

int main(void) {
    const uint32_t p[] = {1, 2, 2, 4};
    return (int)(lower_bound_words(p, 4, 2) + count_words(p, 4, 2) + sum_words(p, 4));
}
