#include <stdint.h>

struct Item { int32_t count; int32_t value; };

__attribute__((noinline, used)) int sum_values(const int *p, int n) {
    int sum = 0;
    for (int i = 0; i < n; ++i) sum += p[i];
    return sum;
}

__attribute__((noinline, used)) int choose_value(int a, int b, int flag) {
    return flag ? a : b;
}

__attribute__((noinline, used)) int item_value(const struct Item *p) {
    return p->value;
}

__attribute__((noinline, used)) int direct_value(const int *p) {
    return *p;
}

__attribute__((noinline, used)) int clamp_value(int x, int lo, int hi) {
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

__attribute__((noinline, used)) int apply_value(int (*fn)(int), int x) {
    return fn(x);
}

__attribute__((noinline, used)) unsigned mask_value(unsigned x) {
    return (x >> 3) & 31u;
}

__attribute__((noinline, used)) int max_value(int a, int b) {
    return a > b ? a : b;
}

__attribute__((noinline, used)) int indexed_value(const int *p, int index) {
    return p[index];
}

__attribute__((noinline, used)) int absolute_value(int x) {
    return x < 0 ? -x : x;
}

__attribute__((noinline, used)) int count_positive(const int *p, int n) {
    int count = 0;
    for (int i = 0; i < n; ++i) if (p[i] > 0) ++count;
    return count;
}

int main(void) {
    struct Item item = {1, 2};
    int a[] = {1, 2};
    return sum_values(a, 2) + choose_value(1, 2, 1)
        + item_value(&item) + clamp_value(3, 0, 2);
}
