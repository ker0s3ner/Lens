"""Recompile nested loop recovery and compare sampled behavior."""
import argparse
import ctypes
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def compare(reference, candidate, symbol):
    functions = [getattr(ctypes.CDLL(reference), "nested_loop"),
                 getattr(ctypes.CDLL(candidate), symbol)]
    for fn in functions:
        fn.argtypes = [ctypes.c_uint32] * 3
        fn.restype = ctypes.c_uint32
    for n in range(7):
        for m in range(7):
            for stop in range(15):
                expected, actual = (fn(n, m, stop) for fn in functions)
                assert expected == actual, (n, m, stop, expected, actual)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--compare", nargs=3)
    args = parser.parse_args()
    if args.compare:
        compare(*args.compare)
        return
    if not args.lens:
        parser.error("--lens is required")
    lens = str(args.lens.resolve())
    source = Path(__file__).with_suffix(".c")
    with tempfile.TemporaryDirectory(prefix="lens-nested-loops-") as tmp:
        root = Path(tmp)
        reference = root / "reference.so"
        subprocess.run([args.cc, "-shared", "-fPIC", "-O0", str(source), "-o", str(reference)], check=True)
        for arch in ("arm64", "x86_64"):
            for opt in ("-O0", "-O1", "-O2"):
                binary = root / "fixture"
                subprocess.run([args.cc, "-arch", arch, opt, "-fno-vectorize", "-fno-slp-vectorize",
                                str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "nested_loop")
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                symbol = re.search(r"\b(_?nested_loop)\s*\(", code)
                assert symbol, code
                candidate = root / "candidate.c"
                candidate.write_text("#include <stdint.h>\n" + code)
                library = root / f"{arch}{opt}.so"
                subprocess.run([args.cc, "-shared", "-fPIC", "-fwrapv", str(candidate), "-o", str(library)], check=True)
                try:
                    subprocess.run([sys.executable, __file__, "--compare", str(reference), str(library),
                                    symbol.group(1)], check=True, timeout=5)
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                    raise AssertionError((arch, opt, code)) from error
    print("Nested loop behavior passed on ARM64 and x86-64 at O0/O1/O2")


if __name__ == "__main__":
    main()
