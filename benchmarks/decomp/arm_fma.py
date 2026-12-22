"""Check ARM64 scalar fused multiply-accumulate operand order and rounding."""
import argparse
import ctypes
import json
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-fma-") as directory:
        root = Path(directory)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("".join(
            f'__attribute__((noinline,used)) float probe_{op}(float a, float b, float c) {{'
            f' __asm__("{op} %s0, %s1, %2.s[0]" : "+w"(a) : "w"(b), "w"(c)); return a; }}\n'
            for op in ("fmla", "fmls")) + "".join(
                f'__attribute__((noinline,used)) float probe_{op}(float a, float b, float c) {{'
                f' float r; __asm__("{op} %s0, %s1, %s2, %s3" : "=w"(r) : "w"(a), "w"(b), "w"(c)); return r; }}\n'
                for op in ("fmadd", "fmsub", "fnmadd", "fnmsub")) + "int main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for op in ("fmla", "fmls", "fmadd", "fmsub", "fnmadd", "fnmsub"):
            name = "probe_" + op
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            recovered, library = root / (op + ".c"), root / (op + ".dylib")
            recovered.write_text("#include <stdint.h>\n#include <math.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(recovered), "-o", str(library)], check=True)
            symbol = re.search(r"\b(\w*probe_" + op + r")\s*\(", code).group(1)
            fn = getattr(ctypes.CDLL(str(library)), symbol)
            fn.argtypes = [ctypes.c_float] * 3
            fn.restype = ctypes.c_float
            # Compile the original functions as a loadable library for exact
            # fused-rounding comparison.
            reference = root / "reference.dylib"
            subprocess.run([args.cc, "-arch", "arm64", "-O2", "-shared", "-fPIC", str(source), "-o", str(reference)], check=True)
            original = getattr(ctypes.CDLL(str(reference)), name)
            original.argtypes = [ctypes.c_float] * 3
            original.restype = ctypes.c_float
            for values in ((1, 2, 3), (-7, 2, 4), (0, 5, -2),
                           (-1, 1 + 2**-23, 1 - 2**-23), (1, 1 + 2**-23, -(1 - 2**-23))):
                assert fn(*values) == original(*values), (op, values, fn(*values), original(*values), code)
    print("ARM64 fused scalar accumulation passed")


if __name__ == "__main__":
    main()
