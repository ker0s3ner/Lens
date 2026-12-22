"""Check ARM64 floating argument recovery across branch edges and joins."""
import argparse
import ctypes
import json
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-branch-float-") as directory:
        root = Path(directory)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("""
__attribute__((noinline,used)) float branch_float(int flag, float a, float b, float c) {
    if (flag) return a + b;
    return a * c;
}
__attribute__((noinline,used)) double branch_double(int flag, double a, double b, double c) {
    if (flag) return a - b;
    return a / c;
}
int main(void) { return 0; }
""")
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        reference = root / "reference.dylib"
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-shared", "-fPIC",
                        str(source), "-o", str(reference)], check=True)
        original = ctypes.CDLL(str(reference))
        data = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        functions = {f["name"].lstrip("_"): f["start"] for f in data["function_records"]}
        for name, scalar in (("branch_float", ctypes.c_float), ("branch_double", ctypes.c_double)):
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
            recovered, library = root / (name + ".c"), root / (name + ".dylib")
            recovered.write_text("#include <stdint.h>\n#include <math.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(recovered), "-o", str(library)], check=True)
            symbol = re.search(r"\b(\w*" + name + r")\s*\(", code).group(1)
            fn, ref = getattr(ctypes.CDLL(str(library)), symbol), getattr(original, name)
            for function in (fn, ref):
                function.argtypes = [ctypes.c_int, scalar, scalar, scalar]
                function.restype = scalar
            for flag in (0, 1, -1):
                for values in ((1.5, 2.5, 4), (-7, 3, 0.5), (0, -3, 2)):
                    assert fn(flag, *values) == ref(flag, *values), (name, flag, values, code)
    print("ARM64 branched floating arguments passed")


if __name__ == "__main__":
    main()
