"""Check optimized argument forwarding without debug information."""
import argparse
import ctypes
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    arch = ["-arch", "x86_64"] if sys.platform == "darwin" else []
    with tempfile.TemporaryDirectory(prefix="lens-forwarded-") as tmp:
        root = Path(tmp)
        binary = root / "probe"
        subprocess.run([args.cc, *arch, "-O2", "-g0", str(Path(__file__).with_suffix(".c")), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        wide = subprocess.check_output([lens, str(binary), "--decompile", hex(functions["lens_wide"])], text=True)
        assert re.search(r"lens_wide\((?:u?int64_t|long long) a1\)", wide), wide
        bodies = [subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                  for name in ("lens_leaf", "lens_forwarded")]
        if sys.platform == "darwin":
            bodies = [re.sub(r"(?<![\w])lens_leaf\(", "_lens_leaf(", body) for body in bodies]
        source, library = root / "recompiled.c", root / "recompiled.so"
        source.write_text("#include <stdint.h>\n" + "\n".join(bodies))
        subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
        compiled = ctypes.CDLL(str(library))
        fn = getattr(compiled, "_lens_forwarded" if sys.platform == "darwin" else "lens_forwarded")
        fn.argtypes = [ctypes.c_int]
        fn.restype = ctypes.c_int
        for value in (-100, 0, 7, 10000):
            assert fn(value) == ((value + 5) ^ 0x1234), bodies
    print("Optimized argument forwarding behavior passed")


if __name__ == "__main__":
    main()
