"""Recompile an x86 packed-integer memory operation and check lane results."""
import argparse
import ctypes
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-integer-vector-") as directory:
        root = Path(directory)
        source, obj = root / "probe.c", root / "probe.o"
        source.write_text("""
typedef unsigned int lanes __attribute__((vector_size(16)));
__attribute__((noinline, used)) void add_vectors(lanes *a, lanes *b, lanes *out) {
    *out = *a + *b;
}
""")
        target = "x86_64-apple-macos" if sys.platform == "darwin" else "x86_64-linux-gnu"
        subprocess.run([args.cc, "-target", target, "-O2", "-c", str(source), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "add_vectors")
        code = subprocess.check_output([lens, str(obj), "--decompile", hex(address)], text=True)
        assert "__m128i*" in code or "__m128i *" in code, code
        assert code.count("__Paddd(") == 1, code
        assert len(re.findall(r"__m128i\s*\*\s*a[123]\b", code)) == 3, code
        assert "__m128*" not in code, code
        symbol = re.search(r"void\s+(\w+)\s*\(", code).group(1)
        adapter = Path(__file__).with_name("simd_fixture.h").resolve()
        candidate, library = root / "candidate.c", root / "candidate.so"
        candidate.write_text(f'#include "{adapter}"\n' + code)
        subprocess.run([args.cc, "-O2", "-shared", "-fPIC", str(candidate), "-o", str(library)], check=True)
        fn = getattr(ctypes.CDLL(str(library)), symbol)
        fn.argtypes = [ctypes.c_void_p] * 3
        fn.restype = None
        lane_array = ctypes.c_uint32 * 4
        for a, b in (([0, 1, 0xFFFFFFFF, 0x80000000], [1, 2, 1, 0x80000000]),
                     ([17, 91, 123, 444], [9, 8, 7, 6])):
            output = lane_array()
            fn(lane_array(*a), lane_array(*b), output)
            assert list(output) == [(x + y) & 0xFFFFFFFF for x, y in zip(a, b)], code
    print("x86 packed integer vector behavior passed")


if __name__ == "__main__":
    main()
