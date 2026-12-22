"""Check x64 scalar min/max selection, including NaNs and signed zeros."""
import argparse
import ctypes
import math
from pathlib import Path
import subprocess
import tempfile
import json


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="lens-minmax-") as tmp:
        root = Path(tmp)
        cases = {}
        for op in ("min", "max"):
            for precision in ("ss", "sd"):
                for vex in (False, True):
                    name = f"probe_{op}{precision}_{int(vex)}"
                    instruction = (f"v{op}{precision} %xmm1, %xmm0, %xmm0" if vex
                                   else f"{op}{precision} %xmm1, %xmm0")
                    cases[name] = (op, precision, instruction)
        asm, obj = root / "probe.s", root / "probe.obj"
        asm.write_text(".text\n" + "".join(
            f".globl {name}\n{name}:\n {instruction}\n retq\n"
            for name, (_, _, instruction) in cases.items()))
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c",
                        str(asm), "-o", str(obj)], check=True)
        lens = str(args.lens.resolve())
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        for name, (op, precision, _) in cases.items():
            code = subprocess.check_output([lens, str(obj), "--decompile",
                                            hex(functions[name])], text=True)
            source, library = root / f"{name}.c", root / f"{name}.so"
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), name)
            scalar = ctypes.c_float if precision == "ss" else ctypes.c_double
            fn.argtypes = [scalar, scalar]
            fn.restype = scalar
            values = (-math.inf, -2.0, -0.0, 0.0, 2.0, math.inf, math.nan)
            for a in values:
                for b in values:
                    expected = a if (a < b if op == "min" else a > b) else b
                    got = fn(a, b)
                    assert (math.isnan(got) if math.isnan(expected) else
                            got == expected and math.copysign(1, got) == math.copysign(1, expected)), (name, a, b, got, expected, code)
    print("Scalar min/max selection passed")


if __name__ == "__main__":
    main()
