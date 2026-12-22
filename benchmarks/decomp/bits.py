"""Recompile bit-operation pseudocode and compare it with the source fixture."""
import argparse
import ctypes
import json
import random
import re
import subprocess
import tempfile
from pathlib import Path

CASES = {
    "rotate32": ctypes.c_uint32, "rotate64": ctypes.c_uint64,
    "extract32": ctypes.c_uint32, "signed_shift32": ctypes.c_int32,
    "logical_shift64": ctypes.c_uint64,
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--arch")
    args = parser.parse_args()
    rng = random.Random(919)
    with tempfile.TemporaryDirectory(prefix="lens-bits-") as tmp:
        root = Path(tmp)
        source = Path(__file__).with_suffix(".c")
        reference = root / "reference.so"
        def shared(src, out):
            subprocess.run([args.cc, "-shared", "-fPIC", "-O0", "-fwrapv",
                            str(src), "-o", str(out)], check=True)
        shared(source, reference)
        ref = ctypes.CDLL(str(reference))
        for opt in ("-O0", "-O2"):
            binary = root / "fixture"
            arch = ["-arch", args.arch] if args.arch else []
            subprocess.run([args.cc, *arch, opt, "-g0", str(source), "-o", str(binary)], check=True)
            analysis = json.loads(subprocess.check_output([str(args.lens.resolve()), str(binary), "--json"], text=True))
            functions = {f["name"].lstrip("_"): f["start"] for f in analysis["function_records"]}
            for name, ty in CASES.items():
                code = subprocess.check_output([str(args.lens.resolve()), str(binary), "--decompile",
                                                hex(functions[name])], text=True)
                symbol = re.search(r"\b(_?" + name + r")\s*\(", code)
                assert symbol, code
                candidate = root / f"{name}.c"
                candidate.write_text("#include <stdint.h>\n" + code)
                library = root / f"{name}.so"
                shared(candidate, library)
                actual = getattr(ctypes.CDLL(str(library)), symbol.group(1))
                expected = getattr(ref, name)
                for fn in (actual, expected):
                    fn.argtypes = [ty]
                    fn.restype = ty
                bits = ctypes.sizeof(ty) * 8
                values = [0, 1, (1 << bits) - 1, 1 << (bits - 1), (1 << (bits - 1)) - 1]
                values += [rng.getrandbits(bits) for _ in range(100)]
                for value in values:
                    want, got = expected(value), actual(value)
                    assert want == got, (name, opt, value, want, got, code)
            print(opt, "bit-operation samples passed")


if __name__ == "__main__":
    main()
