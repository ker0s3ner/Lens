"""Compare recovered integer arithmetic with source on bounded inputs."""
import argparse
import ctypes
import random
import re
import subprocess
import tempfile
from pathlib import Path
import json

CASES = ("signed_divide", "signed_remainder", "unsigned_divide", "unsigned_remainder", "multiply_add")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--arch", required=True, choices=("arm64", "x86_64"))
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    fixture = Path(__file__).with_suffix(".c")
    rng = random.Random(1234)
    values = [(0, 0), (1, 0), (-7, 3), (7, -3), (-7, -3), (100, 9)]
    values += [(rng.randint(-1000, 1000), rng.randint(-100, 100)) for _ in range(100)]
    with tempfile.TemporaryDirectory(prefix="lens-arithmetic-") as tmp:
        root = Path(tmp)
        reference = root / "reference.so"
        subprocess.run([args.cc, "-shared", "-fPIC", str(fixture), "-o", str(reference)], check=True)
        ref = ctypes.CDLL(str(reference))
        for opt in ("-O0", "-O2"):
            binary = root / "fixture"
            subprocess.run([args.cc, "-arch", args.arch, opt, "-g0", str(fixture), "-o", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            for name in CASES:
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                symbol = re.search(r"\b(_?" + name + r")\s*\(", code).group(1)
                source, library = root / "recovered.c", root / (name + opt + ".so")
                source.write_text("#include <stdint.h>\n" + code)
                subprocess.run([args.cc, "-shared", "-fPIC", "-fwrapv", str(source), "-o", str(library)], check=True)
                actual, expected = getattr(ctypes.CDLL(str(library)), symbol), getattr(ref, name)
                ty = ctypes.c_uint32 if name.startswith("unsigned") else ctypes.c_int32
                for fn in (actual, expected):
                    fn.argtypes = [ty] * (3 if name == "multiply_add" else 2)
                    fn.restype = ty
                for a, b in values:
                    inputs = (a, b, 13) if name == "multiply_add" else (a, b)
                    assert actual(*inputs) == expected(*inputs), (opt, name, inputs, code)
                print(opt, name, "passed")


if __name__ == "__main__":
    main()
