"""Recompile scanf-family calls with typed destination pointers."""
import argparse
import itertools
import json
from pathlib import Path
import re
import subprocess
import tempfile

SOURCE = r"""
extern int sscanf(const char *, const char *, ...);
__attribute__((noinline,used)) int anchor(int x) { return x + 1; }
__attribute__((noinline,used)) int scan_mix(const char *s, int *a, double *b, float *c, char *word, long long *d) {
    return sscanf(s, "%d %lf %f %3[a-z] %*d %lld", a,b,c,word,d) + 1;
}
__attribute__((noinline,used)) int scan_alloc(const char *s, char **word) {
    return sscanf(s, "%ms", word) + 1;
}
__attribute__((noinline,used)) int scan_pos(const char *s, int *a, double *b) {
    return sscanf(s, "%2$lf %1$d", a,b) + 1;
}
__attribute__((noinline,used)) int scan_tail(const char *s, int *a, double *b) {
    return sscanf(s, "%d %lf", a,b);
}
int main(void) { return 0; }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-scanf-") as tmp:
        root = Path(tmp)
        source, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        source.write_text(SOURCE)
        for abi, opt in itertools.product(("sysv", "win64"), ("-O0", "-O2")):
            target = ["-arch", "x86_64"] if abi == "sysv" else ["-target", "x86_64-w64-windows-gnu"]
            subprocess.run([args.cc, *target, opt, "-fno-builtin", "-g", "-c", str(source), "-o", str(obj)], check=True)
            if abi == "sysv":
                subprocess.run([args.cc, *target, "-g", str(obj), "-o", str(binary)], check=True)
                subprocess.run(["dsymutil", str(binary)], check=True, stdout=subprocess.DEVNULL)
            else:
                binary = obj
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            bodies = [subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
                      for name in ("scan_mix", "scan_tail", "scan_pos")]
            if abi == "win64":
                bodies = [re.sub(r"\b(scan_mix|scan_tail|scan_pos)\s*\(", r"_\1(", body) for body in bodies]
            if opt == "-O2":
                for ty in ("int *", "double *", "float *", "long long *"):
                    assert f"({ty})" in bodies[0], bodies[0]
            if opt == "-O2":
                assert "(int *)" in bodies[2] and "(double *)" in bodies[2], bodies[2]
            candidate = root / "candidate.c"
            candidate.write_text("#include <stdint.h>\n#include <stdio.h>\n#include <string.h>\n" + "\n".join(bodies) + r"""
int main(void) {
    int a = 0; double b = 0; float c = 0; char word[4] = {0}; long long d = 0;
    if (_scan_mix("17 2.5 3.25 abc 8 12345678901", &a, &b, &c, word, &d) != 6) return 1;
    if (a != 17 || b != 2.5 || c != 3.25f || strcmp(word, "abc") || d != 12345678901LL) return 2;
    if (_scan_tail("-9 4.5", &a, &b) != 2 || a != -9 || b != 4.5) return 3;
    if (_scan_pos("2.5 17", &a, &b) != 3 || a != 17 || b != 2.5) return 4;
    return 0;
}
""")
            exe = root / "check"
            subprocess.run([args.cc, str(candidate), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)])
            assert result.returncode == 0, (opt, result.returncode, bodies)
            alloc = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses["scan_alloc"])], text=True)
            assert "(char **)" in alloc, alloc
            if abi == "win64":
                alloc = re.sub(r"\bscan_alloc\s*\(", "_scan_alloc(", alloc)
            # macOS libc lacks POSIX %m. Supply a small implementation for
            # this single conversion to verify the recovered pointer level.
            candidate.write_text(r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
static int allocated_scan(const char *s, const char *fmt, ...) {
    if (strcmp(fmt, "%ms")) return 0;
    va_list ap; va_start(ap, fmt);
    char **out = va_arg(ap, char **); va_end(ap);
    *out = malloc(strlen(s) + 1);
    if (!*out) return 0;
    strcpy(*out, s); return 1;
}
#define sscanf allocated_scan
""" + alloc + r"""
int main(void) {
    char *word = NULL;
    int n = _scan_alloc("hello", &word);
    int bad = n != 2 || !word || strcmp(word, "hello");
    free(word); return bad;
}
""")
            subprocess.run([args.cc, str(candidate), "-o", str(exe)], check=True)
            assert subprocess.run([str(exe)]).returncode == 0, alloc
            print(abi, opt, "scanf variadic behavior passed")


if __name__ == "__main__":
    main()
