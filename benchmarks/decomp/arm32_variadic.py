"""Cross-compile AAPCS32 variadic calls and execute the recovered C on the host."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from linux_a64_variadic import linker_path

SOURCE = r"""
extern int printf(const char *, ...);
extern int snprintf(char *, __SIZE_TYPE__, const char *, ...);
extern int sscanf(const char *, const char *, ...);
__attribute__((noinline,used)) int print_arm(int a, int b) {
    return printf("%d %lld %d\n", a, 1234567890123LL, b) + 1;
}
__attribute__((noinline,used)) int scan_arm(const char *s, int *a, double *b) {
    return sscanf(s, "%d %lf", a, b) + 1;
}
__attribute__((noinline,used)) int buffer_arm(char *s, __SIZE_TYPE__ n, int a) {
    return snprintf(s, n, "%d %.1f %d", a, 2.5, 9);
}
"""
STUB = r"""
int printf(const char *s, ...) { return 0; }
int snprintf(char *s, unsigned n, const char *f, ...) { return 0; }
int sscanf(const char *s, const char *f, ...) { return 0; }
void _start(void) {}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-arm32-var-") as tmp:
        root = Path(tmp)
        source, stub, binary = root / "probe.c", root / "stub.c", root / "probe"
        source.write_text(SOURCE)
        stub.write_text(STUB)
        import itertools
        for mode, float_abi, opt in itertools.product(("-marm", "-mthumb"), ("soft", "hard"), ("-O0", "-O2")):
            target = "armv7-linux-gnueabihf" if float_abi == "hard" else "armv7-linux-gnueabi"
            subprocess.run([args.cc, "--target=" + target, mode, "-mfloat-abi=" + float_abi, "-mfpu=vfpv3-d16",
                            "-fuse-ld=" + linker_path(), "-nostdlib", "-static", "-fno-builtin",
                            opt, "-g", str(source), str(stub), "-o", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            addresses = {f["name"]: f["start"] for f in report["function_records"]}
            bodies = [subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
                      for name in ("print_arm", "scan_arm", "buffer_arm")]
            candidate = root / "candidate.c"
            candidate.write_text("#include <stdint.h>\n#include <stdio.h>\n#include <string.h>\n"
                + "\n".join(bodies) + r"""
int main(void) {
    int a = 0; double b = 0; char buf[64] = {0};
    if (print_arm(7, 9) != 19) return 1;
    if (scan_arm("-9 4.5", &a, &b) != 3 || a != -9 || b != 4.5) return 2;
    if (buffer_arm(buf, sizeof(buf), 7) != 7 || strcmp(buf, "7 2.5 9")) return 3;
    return 0;
}
""")
            exe = root / "check"
            subprocess.run([args.cc, str(candidate), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)], capture_output=True, text=True)
            assert result.returncode == 0 and result.stdout == "7 1234567890123 9\n", (opt, result, bodies)
            print(mode, float_abi, opt, "AAPCS32 recovered C behavior passed on host")


if __name__ == "__main__":
    main()
