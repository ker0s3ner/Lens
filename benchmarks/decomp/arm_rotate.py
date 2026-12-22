"""Recompile ARM64 immediate and register rotate pseudocode at width boundaries."""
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
    with tempfile.TemporaryDirectory(prefix="lens-rotate-") as directory:
        root = Path(directory)
        source, binary = root / "probe.c", root / "probe"
        functions = []
        cases = [(width, mode) for width in (32, 64) for mode in ("register", "immediate")]
        for width, mode in cases:
            reg = "w" if width == 32 else "x"
            operand = f"%{reg}2" if mode == "register" else "#13"
            functions.append(
                f'__attribute__((noinline,used)) uint{width}_t probe_{width}_{mode}(uint{width}_t x, uint{width}_t n) {{'
                f' uint{width}_t result; __asm__("ror %{reg}0, %{reg}1, {operand}"'
                f' : "=r"(result) : "r"(x), "r"(n)); return result; }}\n'
            )
        source.write_text("#include <stdint.h>\n" + "".join(functions) + "int main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for width, mode in cases:
            name = f"probe_{width}_{mode}"
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            candidate, library = root / f"{name}.c", root / f"{name}.dylib"
            candidate.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-dynamiclib", str(candidate), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            scalar = ctypes.c_uint32 if width == 32 else ctypes.c_uint64
            fn.argtypes = [scalar, scalar]
            fn.restype = scalar
            mask = (1 << width) - 1
            for value in (0, 1, 0x123456789abcdef & mask, mask, 1 << (width - 1)):
                for count in (0, 1, 13, 31, 32, 63, 64, 65, 255, mask):
                    shift = (count if mode == "register" else 13) & (width - 1)
                    expected = ((value >> shift) | (value << ((-shift) & (width - 1)))) & mask
                    assert fn(value, count) == expected, (name, value, count, code)
    print("ARM64 rotate boundaries passed")


if __name__ == "__main__":
    main()
