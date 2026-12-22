"""Recompile recovered printf calls with mixed and stack-passed arguments."""
import argparse
import itertools
import json
from pathlib import Path
import re
import subprocess
import tempfile

SOURCE = r"""
extern int printf(const char *, ...);
extern int __printf_chk(int, const char *, ...);
extern int __fprintf_chk(void *, int, const char *, ...);
extern int __sprintf_chk(char *, int, __SIZE_TYPE__, const char *, ...);
extern int __snprintf_chk(char *, __SIZE_TYPE__, int, __SIZE_TYPE__, const char *, ...);
__attribute__((noinline,used)) int anchor(int x) { return x + 1; }
__attribute__((noinline,used)) int print_mix(int a, double b, int c, double d) {
    return printf("%d %.2f %d %.1f\n", a, b, c, d) + 1;
}
__attribute__((noinline,used)) int print_wide(int a, int b, int c, int d, int e, int f, int g, double h) {
    return printf("%d %d %d %d %d %d %d %.1f\n", a,b,c,d,e,f,g,h) + 1;
}
__attribute__((noinline,used)) int print_tail(int a, double b) {
    return printf("%d %.1f\n", a, b);
}
__attribute__((noinline,used)) int print_pos(int width, int precision, double value, int n) {
    return printf("%3$*1$.*2$f %4$d %4$d\n", width, precision, value, n) + 1;
}
__attribute__((noinline,used)) int print_wchars(unsigned int ch, const void *s) {
    return printf("%lc %ls\n", ch, s) + 1;
}
__attribute__((noinline,used)) int print_count(int *count) {
    return printf("abc%n\n", count) + 1;
}
__attribute__((noinline,used)) int fortified_print(int n, double v) {
    return __printf_chk(1, "%d %.1f\n", n, v);
}
__attribute__((noinline,used)) int fortified_buffer(char *buf, __SIZE_TYPE__ len, int n, double v) {
    return __snprintf_chk(buf, len, 1, len, "%d %.1f", n, v);
}
int main(void) { return 0; }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-printf-") as tmp:
        root = Path(tmp)
        source, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        source.write_text(SOURCE)
        for abi, opt in itertools.product(("sysv", "win64"), ("-O0", "-O2")):
            target = ["-arch", "x86_64"] if abi == "sysv" else ["-target", "x86_64-w64-windows-gnu"]
            subprocess.run([args.cc, *target, opt, "-fno-builtin", "-g", "-c", str(source), "-o", str(obj)], check=True)
            if abi == "sysv":
                stub = root / "stub.c"
                stub.write_text("int __printf_chk(int f, const char *s, ...) { return f; }\n"
                                "int __snprintf_chk(char *b, __SIZE_TYPE__ n, int f, __SIZE_TYPE__ z, const char *s, ...) { return f; }\n")
                subprocess.run([args.cc, *target, "-g", str(obj), str(stub), "-o", str(binary)], check=True)
                subprocess.run(["dsymutil", str(binary)], check=True, stdout=subprocess.DEVNULL)
            else:
                binary = obj
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            bodies = [subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
                      for name in ("print_mix", "print_wide", "print_tail", "print_pos", "print_count", "print_wchars", "fortified_print", "fortified_buffer")]
            if abi == "win64":
                bodies = [re.sub(r"\b(print_mix|print_wide|print_tail|print_pos|print_count|print_wchars|fortified_print|fortified_buffer)\s*\(",
                                 r"_\1(", body) for body in bodies]
            candidate = root / "candidate.c"
            candidate.write_text("#include <stdint.h>\n#include <stdio.h>\n#include <wchar.h>\n#include <string.h>\n#include <stdarg.h>\n" + r"""
#define printf_chk __printf_chk
#define snprintf_chk __snprintf_chk
int __printf_chk(int flag, const char *fmt, ...) {
    (void)flag; va_list ap; va_start(ap, fmt); int n = vprintf(fmt, ap); va_end(ap); return n;
}
int __snprintf_chk(char *buf, size_t len, int flag, size_t size, const char *fmt, ...) {
    (void)flag; (void)size; va_list ap; va_start(ap, fmt);
    int n = vsnprintf(buf, len, fmt, ap); va_end(ap); return n;
}
""" + "\n".join(bodies) + r"""
int main(void) {
    _print_mix(1, 2.25, 3, 4.5);
    _print_wide(1,2,3,4,5,6,7,8.5);
    _print_tail(9, 1.5);
    _print_pos(6, 2, 3.25, 7);
    _print_wchars(65, L"wide");
    _fortified_print(7, 2.5);
    char buffer[32];
    if (_fortified_buffer(buffer, sizeof(buffer), 7, 2.5) != 5 || strcmp(buffer, "7 2.5")) return 2;
    int count = 0;
    _print_count(&count);
    if (count != 3) return 1;
    return 0;
}
""")
            exe = root / "check"
            subprocess.run([args.cc, str(candidate), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
            expected = "1 2.25 3 4.5\n1 2 3 4 5 6 7 8.5\n9 1.5\n  3.25 7 7\nA wide\n" + "7 2.5\n" + "abc\n"
            assert result.stdout == expected, (opt, result.stdout, bodies)
            print(abi, opt, "printf variadic behavior passed")


if __name__ == "__main__":
    main()
