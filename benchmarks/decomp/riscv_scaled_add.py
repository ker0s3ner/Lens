"""Recompile Zba operations and verify operand order and word extension."""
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
    with tempfile.TemporaryDirectory(prefix="lens-rv-zba-") as directory:
        root = Path(directory)
        binary, source = root / "probe.bin", root / "probe.c"
        for width in (32, 64):
            mask = (1 << width) - 1
            scalar = ctypes.c_uint64 if width == 64 else ctypes.c_uint32
            cases = []
            for shift, funct3 in ((1, 2), (2, 4), (3, 6)):
                for unsigned_word in (False, True) if width == 64 else (False,):
                    opcode = 0x3b if unsigned_word else 0x33
                    instruction = (0x10 << 25) | (11 << 20) | (10 << 15) | (funct3 << 12) | (10 << 7) | opcode
                    cases.append((instruction, lambda a, b, s=shift, u=unsigned_word:
                                  b + ((a & 0xffffffff if u else a) << s)))
            if width == 64:
                cases.append(((0x04 << 25) | (11 << 20) | (10 << 15) | (10 << 7) | 0x3b,
                              lambda a, b: (a & 0xffffffff) + b))
                for shift in (0, 1, 31, 32, 63):
                    cases.append(((2 << 26) | (shift << 20) | (10 << 15) | (1 << 12) | (10 << 7) | 0x1b,
                                  lambda a, b, s=shift: (a & 0xffffffff) << s))
            for instruction, operation in cases:
                binary.write_bytes(struct.pack("<II", instruction, 0x8067))
                code = subprocess.check_output([str(args.lens.resolve()), str(binary), "--arch", f"riscv{width}",
                    "--base", "0x1000", "--entry", "0x1000", "--decompile", "0x1000"], text=True)
                assert "start(" in code, (width, hex(instruction), code)
                source.write_text("#include <stdint.h>\n" + code)
                library = root / f"{width}_{instruction:x}.so"
                subprocess.run([args.cc, "-shared", "-fPIC", "-O2", str(source), "-o", str(library)], check=True)
                fn = ctypes.CDLL(str(library)).start
                fn.argtypes, fn.restype = [scalar, scalar], scalar
                for a in (0, 1, 0x80000000, 0xffffffff, mask):
                    for b in (0, 1, 0x80000000, mask):
                        expected, actual = operation(a, b) & mask, fn(a, b)
                        assert actual == expected, (width, hex(instruction), hex(a), hex(b), expected, actual, code)
    print("RISC-V Zba scaled addition passed")


if __name__ == "__main__":
    main()
