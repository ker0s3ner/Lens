"""Compare recovered unsigned Euclidean loops against source."""
import argparse
import ctypes
import json
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile


def compare(reference, candidate, symbols):
    ref, got = ctypes.CDLL(reference), ctypes.CDLL(candidate)
    rng = random.Random(37)
    for bits, ty in ((32, ctypes.c_uint32), (64, ctypes.c_uint64)):
        name = f"euclid{bits}"
        a, b = getattr(ref, name), getattr(got, symbols[name])
        for fn in (a, b):
            fn.argtypes, fn.restype = [ty, ty], ty
        mask = (1 << bits) - 1
        values = [0, 1, 2, 3, 17, mask, mask - 1, 1 << (bits - 1)]
        pairs = [(x, y) for x in values for y in values]
        pairs += [(rng.getrandbits(bits), rng.getrandbits(bits)) for _ in range(500)]
        for x, y in pairs:
            assert a(x, y) == b(x, y), (name, x, y)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--compare", nargs=3)
    args = parser.parse_args()
    if args.compare:
        compare(args.compare[0], args.compare[1], json.loads(args.compare[2]))
        return
    if not args.lens:
        parser.error("--lens is required")
    source = Path(__file__).with_suffix(".c")
    with tempfile.TemporaryDirectory(prefix="lens-remainder-") as tmp:
        root = Path(tmp)
        reference, candidate, binary = root / "reference.so", root / "candidate.c", root / "fixture"
        subprocess.run([args.cc, "-shared", "-fPIC", "-O0", str(source), "-o", str(reference)], check=True)
        for opt in ("-O0", "-O1", "-O2"):
            subprocess.run([args.cc, "-arch", "arm64", opt, str(source), "-o", str(binary)], check=True)
            report = json.loads(subprocess.check_output(
                [str(args.lens.resolve()), str(binary), "--json"], text=True))
            addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            codes, symbols = [], {}
            for name in ("euclid32", "euclid64"):
                code = subprocess.check_output([str(args.lens.resolve()), str(binary), "--decompile",
                                                hex(addresses[name])], text=True)
                match = re.search(r"\b(_?" + name + r")\s*\(", code)
                assert match, code
                symbols[name] = match.group(1)
                codes.append(code)
            candidate.write_text("#include <stdint.h>\n" + "\n".join(codes))
            library = root / "candidate.so"
            subprocess.run([args.cc, "-shared", "-fPIC", "-O0", str(candidate), "-o", str(library)], check=True)
            try:
                subprocess.run([sys.executable, __file__, "--compare", str(reference), str(library),
                                json.dumps(symbols)], check=True, timeout=10)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                raise AssertionError((opt, codes)) from error
            print("arm64", opt, "remainder loops passed")


if __name__ == "__main__":
    main()
