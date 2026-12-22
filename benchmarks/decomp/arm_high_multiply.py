"""Check ARM64 high-half multiplication against arbitrary precision arithmetic."""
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
    with tempfile.TemporaryDirectory(prefix="lens-high-mul-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("#include <stdint.h>\n" + "".join(
            f'__attribute__((noinline,used)) uint64_t probe_{op}(uint64_t a, uint64_t b) {{'
            f' uint64_t r; __asm__("{op} %x0, %x1, %x2" : "=r"(r) : "r"(a), "r"(b)); return r; }}\n'
            for op in ("smulh", "umulh")) + "int main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        mask = (1 << 64) - 1
        values = (0, 1, 2, (1 << 63) - 1, 1 << 63, (1 << 63) + 1, mask - 1, mask)
        for op in ("smulh", "umulh"):
            name = "probe_" + op
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            candidate, library = root / f"{op}.c", root / f"{op}.dylib"
            candidate.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-dynamiclib", str(candidate), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            fn.argtypes, fn.restype = [ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64
            for a in values:
                for b in values:
                    left = a - (1 << 64) if op == "smulh" and a >> 63 else a
                    right = b - (1 << 64) if op == "smulh" and b >> 63 else b
                    assert fn(a, b) == ((left * right) >> 64) & mask, (op, a, b, code)
    print("ARM64 high-half multiplication boundaries passed")


if __name__ == "__main__":
    main()
