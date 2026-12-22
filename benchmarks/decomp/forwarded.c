__attribute__((noinline)) int lens_leaf(int x) { return x + 5; }
__attribute__((noinline)) int lens_forwarded(int x) { return lens_leaf(x) ^ 0x1234; }
__attribute__((noinline)) long long lens_wide(long long x) { return (int)x > 0 ? x >> 33 : x; }
int main(void) { return lens_forwarded(7) == 0; }
