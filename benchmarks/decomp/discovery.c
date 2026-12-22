#include <stdint.h>

#define CASE __attribute__((noinline, used)) static
CASE int lens_corpus_sum(const int *p, int n) { int s = 0; for (int i = 0; i < n; ++i) s += p[i]; return s; }
CASE int lens_corpus_max(int a, int b) { return a > b ? a : b; }
CASE int lens_corpus_min(int a, int b) { return a < b ? a : b; }
CASE int lens_corpus_clamp(int x, int lo, int hi) { return x < lo ? lo : x > hi ? hi : x; }
CASE unsigned lens_corpus_rotate(unsigned x) { return (x << 7) | (x >> 25); }
CASE int lens_corpus_count(const int *p, int n) { int s = 0; for (int i = 0; i < n; ++i) s += p[i] != 0; return s; }
CASE int lens_corpus_abs(int x) { return x < 0 ? -x : x; }
CASE int lens_corpus_index(const int *p, int n) { return p[n]; }
CASE int lens_corpus_pair(int x) { return lens_corpus_max(x, 2) + lens_corpus_min(x, 7); }
CASE unsigned lens_corpus_mix(unsigned x) { return lens_corpus_rotate(x) ^ 0x12345678u; }
CASE int lens_corpus_switch(int x) {
    switch (x) {
        case 0: return 3; case 1: return 19; case 2: return -5; case 3: return 12;
        case 4: return 8; case 5: return 91; case 6: return 42; case 7: return -9;
        default: return 0;
    }
}
CASE int lens_corpus_byte(const int8_t *p) { return *p; }
CASE int lens_corpus_half(const int16_t *p) { return *p; }
CASE unsigned lens_corpus_mask(unsigned x) { return (x >> 3) & 31u; }
CASE int lens_corpus_choose(int a, int b, int c) { return c ? a : b; }
CASE int lens_corpus_apply(int (*f)(int, int), int a, int b) { return f(a, b); }
CASE float lens_corpus_float_add(float a, float b) { return a + b; }
CASE double lens_corpus_double_mul(double a, double b) { return a * b; }
CASE float lens_corpus_float_load(const float *p) { return *p; }
CASE double lens_corpus_double_load(const double *p) { return *p; }
CASE int lens_corpus_nested(const int **p) { return **p; }
CASE unsigned lens_corpus_unsigned_load(const unsigned *p) { return *p; }

int main(int argc, char **argv) {
    (void)argv;
    int values[] = {argc, 2, 3, 4};
    int8_t byte = 3;
    int16_t half = 4;
    return lens_corpus_sum(values, 4) + lens_corpus_max(argc, 2)
        + lens_corpus_min(argc, 2) + lens_corpus_clamp(argc, 0, 9)
        + (int)lens_corpus_rotate(argc) + lens_corpus_count(values, 4)
        + lens_corpus_abs(argc) + lens_corpus_index(values, 1)
        + lens_corpus_pair(argc) + (int)lens_corpus_mix(argc)
        + lens_corpus_switch(argc) + lens_corpus_byte(&byte) + lens_corpus_half(&half)
        + (int)lens_corpus_mask(argc) + lens_corpus_choose(1, 2, argc)
        + lens_corpus_apply(lens_corpus_max, argc, 2);
}
