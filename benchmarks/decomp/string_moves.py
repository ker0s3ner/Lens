"""Check x86 string operations using recompiled pseudocode."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-string-moves-") as tmp:
        root = Path(tmp)
        source, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        source.write_text("""
#include <stddef.h>
__attribute__((noinline,used)) void copy_bytes(unsigned char *d, const unsigned char *s, size_t n) {
    __asm__ volatile ("cld; rep movsb" : "+D"(d), "+S"(s), "+c"(n) : : "memory", "cc");
}
__attribute__((noinline,used)) void fill_bytes(unsigned char *d, unsigned char v, size_t n) {
    __asm__ volatile ("cld; rep stosb" : "+D"(d), "+c"(n) : "a"(v) : "memory", "cc");
}
__attribute__((noinline,used)) void copy_backward(unsigned char *d, const unsigned char *s, size_t n) {
    __asm__ volatile ("std; rep movsb; cld" : "+D"(d), "+S"(s), "+c"(n) : : "memory", "cc");
}
__attribute__((noinline,used)) unsigned long load_last(const unsigned char *s, size_t n, unsigned long old) {
    __asm__ volatile ("cld; rep lodsb" : "+S"(s), "+c"(n), "+a"(old) : : "memory", "cc");
    return old;
}
__attribute__((noinline,used)) unsigned char load_one(const unsigned char *s) {
    unsigned char v;
    __asm__ volatile ("cld; lodsb" : "=a"(v), "+S"(s) : : "memory", "cc");
    return v;
}
__attribute__((noinline,used)) unsigned long load_last32(const unsigned int *s, size_t n, unsigned long old) {
    __asm__ volatile ("cld; rep lodsl" : "+S"(s), "+c"(n), "+a"(old) : : "memory", "cc");
    return old;
}
__attribute__((noinline,used)) void branched_backward(unsigned char *d, const unsigned char *s, size_t n) {
    __asm__ volatile ("std" : : : "cc");
    if (n & 1) __asm__ volatile ("nop" : : : "memory");
    else __asm__ volatile ("nop; nop" : : : "memory");
    __asm__ volatile ("rep movsb; cld" : "+D"(d), "+S"(s), "+c"(n) : : "memory", "cc");
}
__attribute__((noinline,used)) int compare_bytes(const unsigned char *a, const unsigned char *b) {
    unsigned char lt, eq, signed_lt;
    __asm__ volatile ("cld; cmpsb; setb %0; sete %1; setl %2"
        : "=q"(lt), "=q"(eq), "=q"(signed_lt), "+S"(a), "+D"(b) : : "memory", "cc");
    return lt | (eq << 1) | (signed_lt << 2);
}
__attribute__((noinline,used)) int scan_byte(unsigned char value, const unsigned char *b) {
    unsigned char lt, eq;
    __asm__ volatile ("cld; scasb; setb %0; sete %1"
        : "=q"(lt), "=q"(eq), "+D"(b) : "a"(value) : "memory", "cc");
    return lt | (eq << 1);
}
__attribute__((noinline,used)) int repeat_compare(const unsigned char *a, const unsigned char *b, size_t n,
                                                   unsigned char seed, size_t *remaining) {
    unsigned char lt, eq;
    __asm__ volatile ("cld; cmpb $0, %b[seed]; repe cmpsb; setb %0; sete %1"
        : "=q"(lt), "=q"(eq), "+S"(a), "+D"(b), "+c"(n) : [seed] "q"(seed) : "memory", "cc");
    *remaining = n;
    return lt | (eq << 1);
}
__attribute__((noinline,used)) int repeat_scan(unsigned char value, const unsigned char *b, size_t n,
                                               unsigned char seed, size_t *remaining) {
    unsigned char lt, eq;
    __asm__ volatile ("cld; cmpb $0, %b[seed]; repne scasb; setb %0; sete %1"
        : "=q"(lt), "=q"(eq), "+D"(b), "+c"(n) : "a"(value), [seed] "q"(seed) : "memory", "cc");
    *remaining = n;
    return lt | (eq << 1);
}
__attribute__((noinline,used)) int repeat_compare_back(const unsigned char *a, const unsigned char *b, size_t n,
                                                        unsigned char seed, size_t *remaining) {
    unsigned char lt, eq;
    __asm__ volatile ("cmpb $0, %b[seed]; std; repe cmpsb; cld; setb %0; sete %1"
        : "=q"(lt), "=q"(eq), "+S"(a), "+D"(b), "+c"(n) : [seed] "q"(seed) : "memory", "cc");
    *remaining = n;
    return lt | (eq << 1);
}
int main(void) { return 0; }
""")
        for opt in ("-O0", "-O2"):
            subprocess.run([args.cc, "-arch", "x86_64", opt, "-g", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, "-arch", "x86_64", "-g", str(obj), "-o", str(binary)], check=True)
            subprocess.run(["dsymutil", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            bodies = [subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                      for name in ("copy_bytes", "fill_bytes", "copy_backward", "load_last", "load_one", "load_last32", "branched_backward", "compare_bytes", "scan_byte", "repeat_compare", "repeat_scan", "repeat_compare_back")]
            result_declaration = "struct __x86_compare_result { uint64_t left; uint64_t right; uintptr_t remaining; };"
            bodies = [body.replace(result_declaration, "") for body in bodies]
            if "DF" in bodies[-1]:
                raise AssertionError("direction flag was not propagated across the branch")
            harness = root / "check.c"
            harness.write_text("""
#include <stdint.h>
#include <stddef.h>
struct __x86_compare_result { uint64_t left, right; size_t remaining; };
static struct __x86_compare_result __x86_repe_cmps8(uintptr_t a, uintptr_t b, size_t n, int df) {
    struct __x86_compare_result r = {0, 0, n};
    while (r.remaining) {
        r.left = *(unsigned char *)a; r.right = *(unsigned char *)b; --r.remaining;
        a += df ? -1 : 1; b += df ? -1 : 1;
        if (r.left != r.right) break;
    }
    return r;
}
static struct __x86_compare_result __x86_repne_scas8(unsigned char a, uintptr_t b, size_t n, int df) {
    struct __x86_compare_result r = {a, 0, n};
    while (r.remaining) {
        r.right = *(unsigned char *)b; --r.remaining; b += df ? -1 : 1;
        if (r.left == r.right) break;
    }
    return r;
}
static void __x86_rep_movs8(uintptr_t d, uintptr_t s, size_t n, int df) {
    while (n--) { *(unsigned char *)d = *(unsigned char *)s; d += df ? -1 : 1; s += df ? -1 : 1; }
}
static void __x86_rep_stos8(uintptr_t d, unsigned char v, size_t n, int df) {
    while (n--) { *(unsigned char *)d = v; d += df ? -1 : 1; }
}
static uintptr_t __x86_rep_lods8(uintptr_t s, size_t n, int df, uintptr_t old) {
    while (n--) { old = (old & ~(uintptr_t)255) | *(unsigned char *)s; s += df ? -1 : 1; }
    return old;
}
static uintptr_t __x86_rep_lods32(uintptr_t s, size_t n, int df, uintptr_t old) {
    while (n--) { old = *(uint32_t *)s; s += df ? -4 : 4; }
    return old;
}
""" + "\n".join(bodies) + """
int main(void) {
    for (unsigned a = 0; a < 256; a += 7) for (unsigned b = 0; b < 256; b += 11) {
        unsigned char x = a, y = b;
        int expected = (a < b) | ((a == b) << 1) | (((signed char)x < (signed char)y) << 2);
        if (_compare_bytes(&x, &y) != expected) return 9;
        if (_scan_byte(x, &y) != (expected & 3)) return 10;
    }
    unsigned char a[] = {4, 5, 6, 7}, b[] = {4, 5, 8, 7};
    for (size_t n = 0; n <= 4; ++n) for (unsigned seed = 0; seed <= 1; ++seed) {
        size_t remaining = 99, expected_remaining = n > 2 ? n - 3 : 0;
        int flags = n > 2 ? 1 : n ? 2 : (seed ? 0 : 2);
        if (_repeat_compare(a, b, n, seed, &remaining) != flags || remaining != expected_remaining) return 11;
        flags = n ? 2 : (seed ? 0 : 2);
        if (_repeat_scan(4, b, n, seed, &remaining) != flags || remaining != (n ? n - 1 : 0)) return 12;
        flags = n > 1 ? 1 : n ? 2 : (seed ? 0 : 2);
        if (_repeat_compare_back(a + 3, b + 3, n, seed, &remaining) != flags || remaining != (n > 1 ? n - 2 : 0)) return 13;
        for (unsigned value = 0; value < 10; ++value) {
            size_t left = n; unsigned char last = 0;
            while (left) { last = b[n - left]; --left; if (last == value) break; }
            int f = n ? ((value < last) | ((value == last) << 1)) : (seed ? 0 : 2);
            if (_repeat_scan(value, b, n, seed, &remaining) != f || remaining != left) return 14;
        }
    }
    unsigned int words[] = {7, 42, 123};
    if (_load_last32(words, 0, 0x123456789UL) != 0x123456789UL) return 7;
    if (_load_last32(words, 3, 0x123456789UL) != 123) return 8;
    for (unsigned n = 0; n < 32; ++n) {
        unsigned char src[32], dst[32], back[32];
        for (unsigned i = 0; i < 32; ++i) { src[i] = i + 1; dst[i] = back[i] = 0; }
        _copy_bytes(dst, src, n);
        for (unsigned i = 0; i < 32; ++i) if (dst[i] != (i < n ? src[i] : 0)) return 1;
        _fill_bytes(dst, 0x5a, n);
        for (unsigned i = 0; i < n; ++i) if (dst[i] != 0x5a) return 2;
        _copy_backward(back + 31, src + 31, n);
        for (unsigned i = 0; i < 32; ++i) if (back[i] != (i >= 32 - n ? src[i] : 0)) return 3;
        if (_load_last(src, n, 0x123400) != (0x123400 | (n ? src[n - 1] : 0))) return 4;
        if (_load_one(src + n) != src[n]) return 5;
        for (unsigned i = 0; i < 32; ++i) back[i] = 0;
        _branched_backward(back + 31, src + 31, n);
        for (unsigned i = 0; i < 32; ++i) if (back[i] != (i >= 32 - n ? src[i] : 0)) return 6;
    }
    return 0;
}
""")
            executable = root / "check"
            subprocess.run([args.cc, "-O0", "-Wno-int-conversion", str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
            print("x86_64", opt, "string operations passed")


if __name__ == "__main__":
    main()
