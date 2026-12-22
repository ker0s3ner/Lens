"""Check RV64 word arithmetic and shift results as full-width values."""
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
    mask = (1 << 64) - 1
    values = (0, 1, 2, 31, 32, 63, 0x7fffffff, 0x80000000, 0xffffffff,
              0x1234567880000000, mask)

    def signed_word(value):
        value &= 0xffffffff
        return value - (1 << 32) if value & 0x80000000 else value

    # (funct7, funct3, operation) for R-type W instructions.
    cases = [(0, 0, "add"), (0x20, 0, "sub"), (1, 0, "mul"),
             (0, 1, "sll"), (0, 5, "srl"), (0x20, 5, "sra")]
    with tempfile.TemporaryDirectory(prefix="lens-rv-words-") as directory:
        root = Path(directory)
        binary, source = root / "probe.bin", root / "probe.c"
        for funct7, funct3, op in cases:
            instruction = (funct7 << 25) | (11 << 20) | (10 << 15) | (funct3 << 12) | (10 << 7) | 0x3b
            binary.write_bytes(struct.pack("<II", instruction, 0x8067))
            code = subprocess.check_output([lens, str(binary), "--arch", "riscv64", "--base", "0x1000",
                "--entry", "0x1000", "--decompile", "0x1000"], text=True)
            source.write_text("#include <stdint.h>\n" + code)
            for opt in ("-O0", "-O2"):
                library = root / f"{op}_{opt}.so"
                subprocess.run([args.cc, "-shared", "-fPIC", opt, str(source), "-o", str(library)], check=True)
                fn = ctypes.CDLL(str(library)).start
                fn.argtypes, fn.restype = [ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64
                for a in values:
                    for b in values:
                        lo, shift = a & 0xffffffff, b & 31
                        result = {"add": lambda: lo + b, "sub": lambda: lo - b,
                                  "mul": lambda: lo * b, "sll": lambda: lo << shift,
                                  "srl": lambda: lo >> shift,
                                  "sra": lambda: signed_word(lo) >> shift}[op]()
                        expected = signed_word(result) & mask
                        actual = fn(a, b)
                        assert actual == expected, (op, hex(a), hex(b), hex(expected), hex(actual), code)
        immediate_cases = []
        for imm in (-2048, -1, 0, 1, 2047):
            instruction = ((imm & 0xfff) << 20) | (10 << 15) | (10 << 7) | 0x1b
            immediate_cases.append((instruction, lambda a, imm=imm: a + imm))
        for width, immediate in ((8, 0x604), (16, 0x605)):
            instruction = (immediate << 20) | (10 << 15) | (1 << 12) | (10 << 7) | 0x13
            def sign_extend(a, width=width):
                low = a & ((1 << width) - 1)
                return low - (1 << width) if low & (1 << (width - 1)) else low
            immediate_cases.append((instruction, sign_extend))
        zext_h = (0x04 << 25) | (10 << 15) | (4 << 12) | (10 << 7) | 0x3b
        immediate_cases.append((zext_h, lambda a: a & 0xffff))
        for shift in (0, 1, 15, 31):
            for funct3, upper, operation in (
                (1, 0, lambda a, n: a << n),
                (5, 0, lambda a, n: (a & 0xffffffff) >> n),
                (5, 0x20, lambda a, n: signed_word(a) >> n),
            ):
                instruction = (upper << 25) | (shift << 20) | (10 << 15) | (funct3 << 12) | (10 << 7) | 0x1b
                immediate_cases.append((instruction, lambda a, op=operation, n=shift: op(a, n)))
        for index, (instruction, operation) in enumerate(immediate_cases):
            binary.write_bytes(struct.pack("<II", instruction, 0x8067))
            code = subprocess.check_output([lens, str(binary), "--arch", "riscv64", "--base", "0x1000",
                "--entry", "0x1000", "--decompile", "0x1000"], text=True)
            source.write_text("#include <stdint.h>\n" + code)
            library = root / f"immediate_{index}.so"
            subprocess.run([args.cc, "-shared", "-fPIC", "-O2", str(source), "-o", str(library)], check=True)
            fn = ctypes.CDLL(str(library)).start
            fn.argtypes, fn.restype = [ctypes.c_uint64], ctypes.c_uint64
            for a in values:
                expected, actual = signed_word(operation(a)) & mask, fn(a)
                assert actual == expected, (hex(instruction), hex(a), hex(expected), hex(actual), code)
    print("RV64 word arithmetic boundaries passed")


if __name__ == "__main__":
    main()
