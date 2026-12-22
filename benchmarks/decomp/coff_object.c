int local_value = 19;
int *local_pointer = &local_value;
int local_zero;
extern int external_call(int);
__declspec(dllimport) int imported_call(int);
__declspec(noinline) int local_add(int x) { return x + 3; }
__declspec(noinline) int local_call(int x) { return local_add(x) + 1; }
__declspec(noinline) int local_get(void) { return local_value; }
__declspec(noinline) int local_get_zero(void) { return local_zero; }
__declspec(noinline) int local_external(int x) { return external_call(x) + imported_call(x); }
