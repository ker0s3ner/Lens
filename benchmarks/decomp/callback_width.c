#include <stdint.h>

__attribute__((noinline, used))
int32_t callback_add32(int32_t (*fn)(int32_t), int32_t x) {
    return fn(x) + 1;
}

__attribute__((noinline, used))
int64_t callback_add64(int64_t (*fn)(int64_t), int64_t x) {
    return fn(x) + 1;
}

__attribute__((noinline, used))
int32_t forward_cb32(int32_t (*fn)(int32_t), int32_t x) { return fn(x); }

__attribute__((noinline, used))
int64_t forward_cb64(int64_t (*fn)(int64_t), int64_t x) { return fn(x); }

__attribute__((noinline, used))
int32_t consume_cb32(int32_t (*fn)(int32_t), int32_t x) { return forward_cb32(fn, x) + 3; }

__attribute__((noinline, used))
int64_t consume_cb64(int64_t (*fn)(int64_t), int64_t x) { return forward_cb64(fn, x) + 3; }

int main(void) { return 0; }
