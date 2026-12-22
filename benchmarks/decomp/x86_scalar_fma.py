"""Check scalar x86 FMA3 operand order, signs and fused rounding."""
import argparse
import ctypes
import json
import math
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", required=True, type=Path)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    libm = ctypes.CDLL(None)
    cases = {}
    for operation in ("fmadd", "fmsub", "fnmadd", "fnmsub"):
        for order in (132, 213, 231):
            for precision in ("ss", "sd"):
                name = f"probe_{operation}{order}{precision}"
                cases[name] = (operation, order, precision)
    with tempfile.TemporaryDirectory(prefix="lens-x86-fma-") as tmp:
        root = Path(tmp)
        assembly, obj = root / "probe.s", root / "probe.obj"
        assembly.write_text(".text\n" + "".join(
            f".globl {name}\n{name}:\n v{operation}{order}{precision} %xmm2, %xmm1, %xmm0\n retq\n"
            for name, (operation, order, precision) in cases.items()))
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c",
                        str(assembly), "-o", str(obj)], check=True)
        lens = str(args.lens.resolve())
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        addresses = {f["name"]: f["start"] for f in report["function_records"]}
        for name, (operation, order, precision) in cases.items():
            code = subprocess.check_output([lens, str(obj), "--decompile", hex(addresses[name])], text=True)
            source, library = root / (name + ".c"), root / (name + ".dylib")
            source.write_text("#include <stdint.h>\n#include <math.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
            scalar = ctypes.c_float if precision == "ss" else ctypes.c_double
            fn = getattr(ctypes.CDLL(str(library)), name)
            fn.argtypes, fn.restype = [scalar] * 3, scalar
            fused = getattr(libm, "fmaf" if precision == "ss" else "fma")
            fused.argtypes, fused.restype = [scalar] * 3, scalar
            epsilon = 2 ** (-23 if precision == "ss" else -52)
            for values in ((1, 2, 3), (-7, 2, 4), (0, 5, -2), (-0.0, 0.0, -0.0),
                           (math.inf, 2, 1), (math.nan, 2, 1),
                           (-1, 1 + epsilon, 1 - epsilon), (1, 1 + epsilon, -(1 - epsilon))):
                dst, src, last = map(lambda x: scalar(x).value, values)
                a, b, c = {132: (dst, last, src), 213: (src, dst, last),
                           231: (src, last, dst)}[order]
                if operation.startswith("fn"):
                    a = -a
                if operation.endswith("sub"):
                    c = -c
                expected, actual = fused(a, b, c), fn(*values)
                assert (math.isnan(actual) if math.isnan(expected) else
                        actual == expected and math.copysign(1, actual) == math.copysign(1, expected)), (name, values, actual, expected, code)
    print("Scalar FMA3 operand order and fused rounding passed")


if __name__ == "__main__":
    main()
