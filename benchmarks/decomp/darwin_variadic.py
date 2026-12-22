"""Recompile Darwin arm64 variadic calls with stack-passed arguments."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

SOURCE = r"""
extern int printf(const char *, ...);
extern int sscanf(const char *, const char *, ...);
extern int swprintf(__WCHAR_TYPE__ *, __SIZE_TYPE__, const __WCHAR_TYPE__ *, ...);
__attribute__((noinline,used)) int print_arm(int a, double b, int c, double d) {
    return printf("%d %.2f %d %.1f\n", a,b,c,d) + 1;
}
__attribute__((noinline,used)) int scan_arm(const char *s, int *a, double *b) {
    return sscanf(s, "%d %lf", a,b) + 1;
}
__attribute__((noinline,used)) int wide_arm(__WCHAR_TYPE__ *s, __SIZE_TYPE__ n, int a, double b) {
    return swprintf(s, n, L"%d %.1f", a,b);
}
extern int snprintf(char *, __SIZE_TYPE__, const char *, ...);
__attribute__((noinline,used)) int buffer_arm(char *s, __SIZE_TYPE__ n, int w, int p, double v) {
    return snprintf(s, n, "%*.*f %d %d %d %d %d %d %d %d %d", w,p,v,1,2,3,4,5,6,7,8,9);
}
int main(void) { return 0; }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-darwin-var-") as tmp:
        root = Path(tmp)
        source, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        source.write_text(SOURCE)
        for opt in ("-O0", "-O2"):
            subprocess.run([args.cc, "-arch", "arm64", opt, "-fno-builtin", "-g", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, "-arch", "arm64", str(obj), "-o", str(binary)], check=True)
            subprocess.run(["dsymutil", str(binary)], check=True, stdout=subprocess.DEVNULL)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            bodies = [subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
                      for name in ("print_arm", "scan_arm", "wide_arm", "buffer_arm")]
            candidate = root / "candidate.c"
            candidate.write_text("#include <stdint.h>\n#include <stdio.h>\n#include <wchar.h>\n#include <string.h>\n"
                + "\n".join(bodies) + r"""
int main(void) {
    int a = 0; double b = 0;
    wchar_t buffer[32] = {0};
    if (_print_arm(1, 2.25, 3, 4.5) != 14) return 1;
    if (_scan_arm("-9 4.5", &a, &b) != 3 || a != -9 || b != 4.5) return 2;
    if (_wide_arm(buffer, 32, 7, 2.5) != 5 || wcscmp(buffer, L"7 2.5")) return 3;
    char narrow[80] = {0};
    if (_buffer_arm(narrow, sizeof(narrow), 6, 2, 3.25) != 24 ||
        strcmp(narrow, "  3.25 1 2 3 4 5 6 7 8 9")) return 4;
    return 0;
}
""")
            exe = root / "check"
            subprocess.run([args.cc, str(candidate), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)], capture_output=True, text=True)
            assert result.returncode == 0 and result.stdout == "1 2.25 3 4.5\n", (opt, result, bodies)
            print(opt, "Darwin arm64 variadic behavior passed")


if __name__ == "__main__":
    main()
