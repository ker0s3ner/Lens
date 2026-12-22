"""Recompile recovered array search and accumulation loops."""
import argparse
import ctypes
import json
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile

NAMES = ("lower_bound_words", "count_words", "sum_words")


def compare(reference, candidate, symbols):
    ref, got = ctypes.CDLL(reference), ctypes.CDLL(candidate)
    rng = random.Random(211)
    for name in symbols:
        a, b = getattr(ref, name), getattr(got, symbols[name])
        for fn in (a, b):
            fn.argtypes = [ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32]
            if name != "sum_words":
                fn.argtypes.append(ctypes.c_uint32)
            fn.restype = ctypes.c_uint32
        for n in range(33):
            for trial in range(8):
                values = sorted((rng.getrandbits(32) % 17 if trial < 4 else rng.getrandbits(32))
                                for _ in range(n))
                array = (ctypes.c_uint32 * max(n, 1))(*values)
                for value in (0, 1, 7, 16, 17, 0x7fffffff, 0x80000000, 0xffffffff):
                    args = (array, n) if name == "sum_words" else (array, n, value)
                    expected, actual = a(*args), b(*args)
                    assert expected == actual, (name, values, value, expected, actual)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--arch", choices=("arm64", "x86_64"), help="Test one architecture on macOS")
    parser.add_argument("--function", choices=NAMES, action="append", help="Test selected functions")
    parser.add_argument("--compare", nargs=3)
    args = parser.parse_args()
    if args.compare:
        compare(args.compare[0], args.compare[1], json.loads(args.compare[2]))
        return
    if not args.lens:
        parser.error("--lens is required")
    source = Path(__file__).with_suffix(".c")
    with tempfile.TemporaryDirectory(prefix="lens-search-loops-") as tmp:
        root = Path(tmp)
        reference, binary, candidate, library = (root / n for n in ("reference.so", "fixture", "candidate.c", "candidate.so"))
        subprocess.run([args.cc, "-shared", "-fPIC", "-O0", str(source), "-o", str(reference)], check=True)
        if args.arch and sys.platform != "darwin":
            parser.error("--arch requires macOS")
        for arch in ((args.arch,) if args.arch else (("arm64", "x86_64") if sys.platform == "darwin" else (None,))):
            flags = ["-arch", arch] if arch else []
            for opt in ("-O0", "-O1", "-O2"):
                subprocess.run([args.cc, *flags, opt, "-fno-vectorize", "-fno-slp-vectorize",
                                str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output(
                    [str(args.lens.resolve()), str(binary), "--json"], text=True))
                addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
                codes, symbols = [], {}
                for name in (args.function or NAMES):
                    code = subprocess.check_output([str(args.lens.resolve()), str(binary), "--decompile",
                                                    hex(addresses[name])], text=True)
                    match = re.search(r"\b(_?" + name + r")\s*\(", code)
                    assert match, code
                    symbols[name] = match.group(1)
                    codes.append(code)
                candidate.write_text("#include <stdint.h>\n" + "\n".join(codes))
                subprocess.run([args.cc, "-shared", "-fPIC", "-O0", str(candidate), "-o", str(library)], check=True)
                try:
                    subprocess.run([sys.executable, __file__, "--compare", str(reference), str(library),
                                    json.dumps(symbols)], check=True, timeout=10)
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                    raise AssertionError((arch, opt, codes)) from error
                print(arch or "host", opt, "search loops passed")


if __name__ == "__main__":
    main()
