"""Check scalar square-root source selection in legacy and VEX instructions."""
import argparse
import ctypes
import json
import math
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-sqrt-") as tmp:
        root = Path(tmp)
        cases = {}
        for precision in ("ss", "sd"):
            for vex in (False, True):
                name = f"probe_sqrt{precision}_{int(vex)}"
                instruction = (f"vsqrt{precision} %xmm0, %xmm1, %xmm0" if vex
                               else f"sqrt{precision} %xmm0, %xmm0")
                cases[name] = (precision, instruction)
        asm, obj = root / "probe.s", root / "probe.obj"
        asm.write_text(".text\n" + "".join(
            f".globl {name}\n{name}:\n {instruction}\n retq\n"
            for name, (_, instruction) in cases.items()))
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c",
                        str(asm), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        for name, (precision, _) in cases.items():
            code = subprocess.check_output([lens, str(obj), "--decompile",
                                            hex(functions[name])], text=True)
            source, library = root / f"{name}.c", root / f"{name}.dylib"
            source.write_text("#include <stdint.h>\n#include <math.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), name)
            scalar = ctypes.c_float if precision == "ss" else ctypes.c_double
            fn.argtypes, fn.restype = [scalar], scalar
            for value in (-1.0, -0.0, 0.0, 4.0, 9.0, math.inf, math.nan):
                expected = math.sqrt(value) if value >= 0 else math.nan
                got = fn(value)
                assert (math.isnan(got) if math.isnan(expected) else
                        got == expected and math.copysign(1, got) == math.copysign(1, expected)), (name, value, got, expected, code)
    print("Scalar sqrt source selection passed")


if __name__ == "__main__":
    main()
