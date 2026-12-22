"""Recompile ARM64 division pseudocode and check architectural boundary values."""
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
    with tempfile.TemporaryDirectory(prefix="lens-arm-div-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        cases = [(op, width) for op in ("sdiv", "udiv") for width in (32, 64)]
        source.write_text("#include <stdint.h>\n" + "".join(
            f'__attribute__((noinline,used)) uint{width}_t probe_{op}_{width}(uint{width}_t a, uint{width}_t b) {{\n'
            f' uint{width}_t r; __asm__("{op} %{modifier}0, %{modifier}1, %{modifier}2" : "=r"(r) : "r"(a), "r"(b)); return r; }}\n'
            for op, width in cases for modifier in ["w" if width == 32 else "x"])
            + "int main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for op, width in cases:
            name = f"probe_{op}_{width}"
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
            candidate, library = root / f"{name}.c", root / f"{name}.dylib"
            candidate.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-dynamiclib", "-fno-strict-overflow", str(candidate), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            scalar = ctypes.c_uint32 if width == 32 else ctypes.c_uint64
            fn.argtypes, fn.restype = [scalar, scalar], scalar
            mask, sign = (1 << width) - 1, 1 << (width - 1)
            values = (0, 1, 2, 7, sign - 1, sign, sign + 1, mask - 1, mask)
            for a in values:
                for b in values:
                    left, right = a, b
                    if op == "sdiv":
                        left = a - (1 << width) if a & sign else a
                        right = b - (1 << width) if b & sign else b
                    expected = 0 if right == 0 else (abs(left) // abs(right)) * (-1 if (left < 0) != (right < 0) else 1)
                    assert fn(a, b) == (expected & mask), (name, a, b, expected, code)
    print("ARM64 signed and unsigned division boundaries passed")


if __name__ == "__main__":
    main()
