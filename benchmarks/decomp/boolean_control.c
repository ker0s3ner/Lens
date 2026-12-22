#define CASE __attribute__((noinline, used))

CASE int bool_chain(int a, int b, int c) {
    return a > 0 && b > 0 && c > 0;
}

CASE int range_check(int x, int lo, int hi) {
    return x >= lo && x <= hi;
}

CASE int choose_chain(int a, int b, int c) {
    return (a > 0 || b < 0) && c != 0 ? 11 : 27;
}

CASE int early_sum(int a, int b, int c) {
    if (a < 0) return -1;
    if (b < 0) return -2;
    if (c < 0) return -3;
    return a + b + c;
}

int main(void) {
    return bool_chain(1, 2, 3);
}
