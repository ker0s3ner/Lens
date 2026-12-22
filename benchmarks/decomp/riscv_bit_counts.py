"""Recompile Zbb count pseudocode and check zero and high-bit boundaries."""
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
    with tempfile.TemporaryDirectory(prefix="lens-rv-count-") as directory:
        root = Path(directory)
        binary, source = root / "probe.bin", root / "probe.c"
        for xlen in (32, 64):
            for word in (False, True) if xlen == 64 else (False,):
                width = 32 if word else xlen
                mask = (1 << width) - 1
                for immediate, name in ((0x600, "clz"), (0x601, "ctz"), (0x602, "cpop")):
                    instruction = (immediate << 20) | (10 << 15) | (1 << 12) | (10 << 7) | (0x1b if word else 0x13)
                    binary.write_bytes(struct.pack("<II", instruction, 0x8067))
                    code = subprocess.check_output([lens, str(binary), "--arch", f"riscv{xlen}",
                        "--base", "0x1000", "--entry", "0x1000", "--decompile", "0x1000"], text=True)
                    source.write_text("#include <stdint.h>\n" + code)
                    library = root / f"count_{xlen}_{word}_{name}.so"
                    subprocess.run([args.cc, "-shared", "-fPIC", "-O2", str(source), "-o", str(library)], check=True)
                    fn = ctypes.CDLL(str(library)).start
                    scalar = ctypes.c_uint64 if xlen == 64 else ctypes.c_uint32
                    fn.argtypes, fn.restype = [scalar], scalar
                    for value in (0, 1, 2, 0x80000000, 0xffffffff, 1 << (xlen - 1), (1 << xlen) - 1, 0x100000001):
                        value &= (1 << xlen) - 1
                        low = value & mask
                        expected = {"clz": lambda: width - low.bit_length(),
                                    "ctz": lambda: (low & -low).bit_length() - 1 if low else width,
                                    "cpop": lambda: low.bit_count()}[name]()
                        actual = fn(value)
                        assert actual == expected, (xlen, word, name, hex(value), expected, actual, code)
    print("RISC-V Zbb bit counts passed")


if __name__ == "__main__":
    main()
