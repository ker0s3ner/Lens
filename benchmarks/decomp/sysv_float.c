__attribute__((noinline, used))
double lens_mixed(int n, double x, float y, int m) { return x + (double)y + n - m; }

__attribute__((noinline, used))
double lens_forward(int n, double x, float y, int m) { return lens_mixed(n, x, y, m); }

int main(void) { return 0; }

__attribute__((noinline, used))
double lens_stack(int a, double x, int b, int c, int d, int e, int f, int g, int h, float y) {
    return a + x + b + c + d + e + f + g + h + y;
}

__attribute__((noinline, used))
double lens_stack_forward(int a, double x, int b, int c, int d, int e, int f, int g, int h, float y) {
    return lens_stack(a, x, b, c, d, e, f, g, h, y);
}

__attribute__((noinline, used))
int lens_callback_int(int (*callback)(int, float), int n, float x) {
    return callback(n, x) + 1;
}

__attribute__((noinline, used))
double lens_callback_double(double (*callback)(double, int), double x, int n) {
    return callback(x, n) + 1.0;
}

__attribute__((noinline, used))
int lens_callback_tail(int (*callback)(int, float), int n, float x) {
    return callback(n, x);
}

__attribute__((noinline, used))
int lens_callback_branch(int (*callback)(int, float), int n, float x) {
    if (n == 0) return 7;
    return callback(n, x) + 1;
}

static volatile int lens_callback_sink;

__attribute__((noinline, used))
void lens_callback_touch(int n) { lens_callback_sink = n; }

__attribute__((noinline, used))
int lens_callback_after_call(int (*callback)(int, float), int n, float x) {
    lens_callback_touch(n);
    if (n == 0) return 7;
    return callback(n, x) + 1;
}

__attribute__((noinline, used))
int lens_callback_same_block(int (*callback)(int, float), int n, float x) {
    lens_callback_touch(n);
    return callback(n, x) + 1;
}

__attribute__((noinline, used))
int lens_callback_spill_tail(int (*callback)(int, float), int n, float x) {
    lens_callback_touch(n);
    return callback(n, x);
}

__attribute__((noinline, used))
void lens_callback_replace(int (**slot)(int, float), int (*other)(int, float)) {
    *slot = other;
}

__attribute__((noinline, used))
int lens_callback_mutated(int (*callback)(int, float), int (*other)(int, float), int n, float x) {
    lens_callback_replace(&callback, other);
    return callback(n, x);
}

__attribute__((noinline, used))
double lens_callback_tail_double(double (*callback)(double, int), double x, int n) {
    return callback(x, n);
}
