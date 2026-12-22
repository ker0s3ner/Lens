typedef int Row[4];
typedef const int (*RowPtr)[4];
typedef int (*Callback)(int);
enum Mode { OFF=0, ON=3 };
struct Item { int count; Row values; Callback callback; };
struct Item item;
RowPtr rows;
Callback cb;
enum Mode mode;
__declspec(noinline) int row_at(RowPtr p, int i) { return p[i][2]; }
__declspec(noinline) int invoke(Callback f, int x) { return f(x); }
int main(void) { return row_at(rows, mode); }
int matrix[3][5];
__declspec(noinline) int matrix_at(int i, int j) { return matrix[i][j]; }
int _fltused = 0;
__declspec(noinline) double mixed_fp(int n, double x, float y) { return x + (double)y + n; }
__declspec(noinline) double call_fp(double x) { return mixed_fp(7, x, 2.0f); }
__declspec(noinline) double stack_fp(int a, double x, int b, float y, int c, double z) {
    return a + x + b + y + c + z;
}
__declspec(noinline) double call_stack_fp(int a, double x, int b, float y, int c, double z) {
    return stack_fp(a, x, b, y, c, z);
}
