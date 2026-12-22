#include <string.h>

__attribute__((noinline, used))
size_t lens_length(const char *p) { return strlen(p); }

__attribute__((noinline, used))
int lens_compare(const char *p, const char *q) { return strcmp(p, q); }

__attribute__((noinline, used))
void *lens_copy(void *p, const void *q, size_t n) { return memcpy(p, q, n); }

extern void *__memcpy_chk(void *, const void *, size_t, size_t);
__attribute__((noinline, used))
void *lens_checked_copy(void *p, const void *q, size_t n, size_t capacity) {
    return __memcpy_chk(p, q, n, capacity);
}

int main(void) { return 0; }
