"""Check recovered loop exits by recompiling and comparing with source."""
import argparse
import ctypes
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def compare(reference, candidate, symbol):
    ref = ctypes.CDLL(reference).break_loop
    actual = getattr(ctypes.CDLL(candidate), symbol)
    for fn in (ref, actual):
        fn.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
        fn.restype = ctypes.c_uint32
    for n in range(25):
        for stop in range(28):
            expected, got = ref(n, stop), actual(n, stop)
            assert expected == got, (n, stop, expected, got)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--compare", nargs=3)
    args = parser.parse_args()
    if args.compare:
        compare(*args.compare)
        return
    if not args.lens:
        parser.error("--lens is required")
    source = Path(__file__).with_suffix(".c")
    with tempfile.TemporaryDirectory(prefix="lens-loop-exits-") as tmp:
        root = Path(tmp)
        def shared(src, out):
            subprocess.run([args.cc, "-shared", "-fPIC", "-O0", "-fwrapv", str(src), "-o", str(out)], check=True)
        reference = root / "reference.so"
        shared(source, reference)
        for arch in ("arm64", "x86_64"):
            for opt in ("-O0", "-O1", "-O2"):
                binary = root / "fixture"
                subprocess.run([args.cc, "-arch", arch, opt, "-fno-vectorize", "-fno-slp-vectorize",
                                "-g0", str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([str(args.lens.resolve()), str(binary), "--json"], text=True))
                function = next(f for f in report["function_records"] if f["name"].lstrip("_") == "break_loop")
                code = subprocess.check_output([str(args.lens.resolve()), str(binary), "--decompile",
                                                hex(function["start"])], text=True)
                symbol = re.search(r"\b(_?break_loop)\s*\(", code)
                assert symbol, code
                candidate = root / "candidate.c"
                candidate.write_text("#include <stdint.h>\n" + code)
                library = root / f"{arch}{opt}.so"
                shared(candidate, library)
                try:
                    subprocess.run([sys.executable, __file__, "--compare", str(reference), str(library),
                                    symbol.group(1)], check=True, timeout=5)
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                    raise AssertionError((arch, opt, code)) from error
    print("Loop exit behavior passed on ARM64 and x86-64 at O0, O1 and O2")


if __name__ == "__main__":
    main()
