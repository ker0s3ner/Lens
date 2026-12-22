"""Recompile boolean and early-return recovery and compare sampled behavior."""
import argparse
import ctypes
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


NAMES = ("bool_chain", "range_check", "choose_chain", "early_sum")


def compare(reference, candidate, symbols):
    ref = ctypes.CDLL(reference)
    got = ctypes.CDLL(candidate)
    for name in NAMES:
        a, b = getattr(ref, name), getattr(got, symbols[name])
        for fn in (a, b):
            fn.argtypes = [ctypes.c_int] * 3
            fn.restype = ctypes.c_int
        for x in range(-5, 6):
            for y in range(-5, 6):
                for z in range(-5, 6):
                    assert a(x, y, z) == b(x, y, z), (name, x, y, z)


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
    with tempfile.TemporaryDirectory(prefix="lens-boolean-") as tmp:
        root = Path(tmp)
        reference = root / "reference.so"
        subprocess.run([args.cc, "-shared", "-fPIC", "-O0", str(source), "-o", str(reference)], check=True)
        for arch in (("arm64", "x86_64") if sys.platform == "darwin" else (None,)):
            flags = ["-arch", arch] if arch else []
            for opt in ("-O0", "-O1", "-O2"):
                binary = root / "fixture"
                subprocess.run([args.cc, *flags, opt, "-fno-vectorize", "-fno-slp-vectorize",
                                str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output(
                    [str(args.lens.resolve()), str(binary), "--json"], text=True))
                addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
                codes, symbols = [], {}
                for name in NAMES:
                    code = subprocess.check_output([str(args.lens.resolve()), str(binary), "--decompile",
                                                    hex(addresses[name])], text=True)
                    match = re.search(r"\b(_?" + name + r")\s*\(", code)
                    assert match, code
                    symbols[name] = match.group(1)
                    codes.append(code)
                candidate = root / "candidate.c"
                candidate.write_text("#include <stdint.h>\n" + "\n".join(codes))
                library = root / "candidate.so"
                subprocess.run([args.cc, "-shared", "-fPIC", "-O0", str(candidate), "-o", str(library)], check=True)
                try:
                    subprocess.run([sys.executable, __file__, "--compare", str(reference), str(library),
                                    json.dumps(symbols)], timeout=5, check=True)
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                    raise AssertionError((arch, opt, codes)) from error
                print(arch or "host", opt, "boolean behavior passed")


if __name__ == "__main__":
    main()
