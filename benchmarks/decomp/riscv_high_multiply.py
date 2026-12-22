"""Recompile RISC-V high products for both XLENs and signedness combinations."""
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
    with tempfile.TemporaryDirectory(prefix="lens-rv-high-") as tmp:
        root = Path(tmp)
        for bits in (32, 64):
            mask = (1 << bits) - 1
            sign = 1 << (bits - 1)
            values = (0, 1, 2, sign - 1, sign, sign + 1, mask - 1, mask)
            for op, funct in (("mulh", 1), ("mulhsu", 2), ("mulhu", 3)):
                # R-type M-extension instruction: a0 = high(a0 * a1), then ret.
                instruction = (1 << 25) | (11 << 20) | (10 << 15) | (funct << 12) | (10 << 7) | 0x33
                binary = root / f"{op}_{bits}.bin"
                binary.write_bytes(struct.pack("<II", instruction, 0x00008067))
                code = subprocess.check_output([lens, str(binary), "--arch", f"riscv{bits}",
                                                "--base", "0x1000", "--entry", "0x1000",
                                                "--decompile", "0x1000"], text=True)
                source, library = root / "candidate.c", root / f"{op}_{bits}.dylib"
                source.write_text("#include <stdint.h>\n" + code)
                subprocess.run([args.cc, "-dynamiclib", str(source), "-o", str(library)], check=True)
                fn = ctypes.CDLL(str(library)).start
                scalar = ctypes.c_uint32 if bits == 32 else ctypes.c_uint64
                fn.argtypes, fn.restype = [scalar, scalar], scalar
                for a in values:
                    for b in values:
                        left = a - (1 << bits) if op != "mulhu" and a & sign else a
                        right = b - (1 << bits) if op == "mulh" and b & sign else b
                        assert fn(a, b) == ((left * right) >> bits) & mask, (bits, op, a, b, code)
    print("RISC-V high-half multiplication boundaries passed")


if __name__ == "__main__":
    main()
