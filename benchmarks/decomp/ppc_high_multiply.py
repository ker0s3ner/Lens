"""Check PowerPC high products and word sign extension."""
import argparse
import ctypes
from pathlib import Path
import struct
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-ppc-high-") as tmp:
        root = Path(tmp)
        for bits in (32, 64):
            mask = (1 << bits) - 1
            cases = [("mulhw", 75, 32, True), ("mulhwu", 11, 32, False)]
            if bits == 64:
                cases += [("mulhd", 73, 64, True), ("mulhdu", 9, 64, False)]
            for op, xo, width, signed in cases:
                instruction = (31 << 26) | (3 << 21) | (3 << 16) | (4 << 11) | (xo << 1)
                binary = root / f"{op}_{bits}.bin"
                binary.write_bytes(struct.pack(">II", instruction, 0x4e800020))
                code = subprocess.check_output([lens, str(binary), "--arch", f"ppc{bits}",
                                                "--big", "--base", "0x1000", "--entry", "0x1000",
                                                "--decompile", "0x1000"], text=True)
                source, library = root / "candidate.c", root / f"{op}_{bits}.dylib"
                source.write_text("#include <stdint.h>\n" + code)
                subprocess.run([args.cc, "-dynamiclib", str(source), "-o", str(library)], check=True)
                fn = ctypes.CDLL(str(library)).start
                scalar = ctypes.c_uint32 if bits == 32 else ctypes.c_uint64
                fn.argtypes, fn.restype = [scalar, scalar], scalar
                word_mask, sign = (1 << width) - 1, 1 << (width - 1)
                values = (0, 1, 2, sign - 1, sign, sign + 1, word_mask - 1, word_mask, mask)
                for a in values:
                    for b in values:
                        left, right = a & word_mask, b & word_mask
                        if signed and left & sign:
                            left -= 1 << width
                        if signed and right & sign:
                            right -= 1 << width
                        high = (left * right) >> width
                        assert fn(a, b) == high & mask, (bits, op, a, b, high, code)
    print("PowerPC high-half multiplication boundaries passed")


if __name__ == "__main__":
    main()
