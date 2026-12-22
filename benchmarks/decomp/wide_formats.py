"""Recompile wide-format calls recovered from SysV and Win64 objects."""
import argparse
import itertools
import json
from pathlib import Path
import re
import subprocess
import tempfile

SOURCE = r"""
typedef __WCHAR_TYPE__ W;
extern int swprintf(W *, __SIZE_TYPE__, const W *, ...);
extern int swscanf(const W *, const W *, ...);
__attribute__((noinline,used)) int wide_print(W *buf, __SIZE_TYPE__ n, int a, double b) {
    return swprintf(buf, n, L"%d %.1f", a, b);
}
__attribute__((noinline,used)) int wide_scan(const W *s, int *a, double *b) {
    return swscanf(s, L"%d %lf", a, b);
}
int main(void) { return 0; }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-wide-") as tmp:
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
                      for name in ("wide_print", "wide_scan")]
            if abi == "win64":
                bodies = [re.sub(r"\b(wide_print|wide_scan)\s*\(", r"_\1(", body) for body in bodies]
            candidate = root / "candidate.c"
            candidate.write_text("#include <stdint.h>\n#include <stdio.h>\n#include <wchar.h>\n#include <string.h>\ntypedef wchar_t W;\n"
                + "\n".join(bodies) + r"""
int main(void) {
    wchar_t buffer[32] = {0};
    int a = 0; double b = 0;
    if (_wide_print(buffer, 32, 7, 2.5) != 5 || wcscmp(buffer, L"7 2.5")) return 1;
    if (_wide_scan(L"-9 4.5", &a, &b) != 2 || a != -9 || b != 4.5) return 2;
    return 0;
}
""")
            exe = root / "check"
            subprocess.run([args.cc, str(candidate), "-o", str(exe)], check=True)
            subprocess.run([str(exe)], check=True)
            print(abi, opt, "wide format behavior passed")


if __name__ == "__main__":
    main()
