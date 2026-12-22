"""Recompile signed branch pseudocode and check integer boundary behavior."""
import argparse
import ctypes
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-branches-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("""
volatile int result;
__attribute__((noinline,used)) int classify(int x) {
    if (x < -3) { result = 11; return 1; }
    else if (x < 7) { result = 22; return 2; }
    else if (x < 19) { result = 33; return 3; }
    else { result = 44; return 4; }
}
int main(void) { return 0; }
""")
        subprocess.run([args.cc, "-arch", "arm64", "-O0", "-g0", str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "classify")
        code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
        assert "} else if (" in code, code
        candidate, library = root / "candidate.c", root / "candidate.dylib"
        candidate.write_text("#include <stdint.h>\nvolatile int _result;\n" + code)
        subprocess.run([args.cc, "-dynamiclib", str(candidate), "-o", str(library)], check=True)
        lib = ctypes.CDLL(str(library))
        fn = lib._classify
        fn.argtypes, fn.restype = [ctypes.c_int32], ctypes.c_int32
        result = ctypes.c_int.in_dll(lib, "_result")
        for x in (-2147483648, -2147483647, -4, -3, -2, 0, 6, 7, 18, 19, 20, 2147483647):
            expected = 1 if x < -3 else 2 if x < 7 else 3 if x < 19 else 4
            assert (fn(x), result.value) == (expected, (11, 22, 33, 44)[expected - 1]), (x, code)
    print("Signed branch boundaries and else-if chains passed")


if __name__ == "__main__":
    main()
