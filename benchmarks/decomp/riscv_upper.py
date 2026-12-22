"""Recompile RISC-V upper-immediate results at both XLENs."""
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
    with tempfile.TemporaryDirectory(prefix="lens-rv-upper-") as directory:
        root = Path(directory)
        binary, source, library = (root / name for name in ("probe.bin", "probe.c", "probe.so"))
        for bits in (32, 64):
            mask = (1 << bits) - 1
            cases = []
            for upper in (0, 1, 0x7ffff, 0x80000, 0xfffff):
                signed = ((upper << 12) ^ 0x80000000) - 0x80000000
                for opcode in (0x37, 0x17):  # LUI and AUIPC
                    instruction = (upper << 12) | (10 << 7) | opcode
                    expected = (signed + (0x1000 if opcode == 0x17 else 0)) & mask
                    cases.append((struct.pack("<I", instruction), expected))
            for immediate in (1, 15, 31, 32, 63):
                instruction = 0x6001 | (10 << 7) | ((immediate & 31) << 2) | ((immediate >> 5) << 12)
                signed = immediate - 64 if immediate & 32 else immediate
                cases.append((struct.pack("<H", instruction), (signed << 12) & mask))
            for instruction, expected in cases:
                binary.write_bytes(instruction + struct.pack("<I", 0x00008067))
                code = subprocess.check_output([lens, str(binary), "--arch", f"riscv{bits}",
                    "--base", "0x1000", "--entry", "0x1000", "--decompile", "0x1000"], text=True)
                source.write_text("#include <stdint.h>\n" + code)
                subprocess.run([args.cc, "-shared", "-fPIC", "-O0", str(source), "-o", str(library)], check=True)
                # Use a unique path so the dynamic loader does not cache an earlier build.
                unique = root / f"case_{bits}_{instruction.hex()}.so"
                library.rename(unique)
                fn = ctypes.CDLL(str(unique)).start
                fn.argtypes = []
                fn.restype = ctypes.c_uint32 if bits == 32 else ctypes.c_uint64
                actual = fn()
                assert actual == expected, (bits, instruction.hex(), hex(expected), hex(actual), code)
    print("RISC-V upper-immediate boundaries passed")


if __name__ == "__main__":
    main()
