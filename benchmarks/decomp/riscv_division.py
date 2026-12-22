"""Recompile RISC-V division and remainder at architectural boundaries."""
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
    with tempfile.TemporaryDirectory(prefix="lens-rv-division-") as directory:
        root = Path(directory)
        binary, source = root / "probe.bin", root / "probe.c"
        for xlen in (32, 64):
            mask = (1 << xlen) - 1
            for word in ((False, True) if xlen == 64 else (False,)):
                width = 32 if word else xlen
                low_mask, sign = (1 << width) - 1, 1 << (width - 1)
                values = (0, 1, 2, sign - 1, sign, sign + 1, low_mask - 1, low_mask,
                          0x1234567880000000 & mask)
                for funct in range(4, 8):
                    unsigned, remainder = funct in (5, 7), funct in (6, 7)
                    instruction = (1 << 25) | (11 << 20) | (10 << 15) | (funct << 12) | (10 << 7) | (0x3b if word else 0x33)
                    binary.write_bytes(struct.pack("<II", instruction, 0x8067))
                    code = subprocess.check_output([lens, str(binary), "--arch", f"riscv{xlen}",
                        "--base", "0x1000", "--entry", "0x1000", "--decompile", "0x1000"], text=True)
                    source.write_text("#include <stdint.h>\n" + code)
                    for opt in ("-O0", "-O2"):
                        library = root / f"case_{xlen}_{int(word)}_{funct}_{opt}.so"
                        subprocess.run([args.cc, "-shared", "-fPIC", opt, str(source), "-o", str(library)], check=True)
                        fn = ctypes.CDLL(str(library)).start
                        scalar = ctypes.c_uint32 if xlen == 32 else ctypes.c_uint64
                        fn.argtypes, fn.restype = [scalar, scalar], scalar
                        for a in values:
                            for b in values:
                                left, right = a & low_mask, b & low_mask
                                if not unsigned:
                                    left = left - (1 << width) if left & sign else left
                                    right = right - (1 << width) if right & sign else right
                                if right == 0:
                                    result = left if remainder else -1
                                elif not unsigned and left == -sign and right == -1:
                                    result = 0 if remainder else left
                                else:
                                    quotient = abs(left) // abs(right)
                                    if (left < 0) != (right < 0):
                                        quotient = -quotient
                                    result = left - quotient * right if remainder else quotient
                                result &= low_mask
                                if word and result & sign:
                                    result -= 1 << width
                                expected = result & mask
                                actual = fn(a, b)
                                assert actual == expected, (xlen, word, funct, hex(a), hex(b), hex(expected), hex(actual), code)
    print("RISC-V division and remainder boundaries passed")


if __name__ == "__main__":
    main()
