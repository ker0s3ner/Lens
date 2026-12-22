#include <stdint.h>

typedef uint64_t (*callback64)(uint64_t);
__attribute__((noinline, used))
uint64_t lens_width_forward(callback64 fn, uint64_t x) { return fn(x); }
__attribute__((noinline, used))
uint64_t lens_width_tail(callback64 fn, uint64_t x) { return lens_width_forward(fn, x); }
__attribute__((noinline, used))
uint64_t lens_width_inc(uint64_t x) { return x + 1; }
int main(void) {
    return (int)(lens_width_forward(lens_width_inc, 7)
        + lens_width_tail(lens_width_inc, UINT64_C(0x100000000)));
}
