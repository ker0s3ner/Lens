"""Check Zbs register and immediate operations by recompiling pseudocode."""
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
    with tempfile.TemporaryDirectory(prefix="lens-rv-zbs-") as directory:
        root = Path(directory)
        binary, source = root / "probe.bin", root / "probe.c"
        for width in (32, 64):
            mask = (1 << width) - 1
            scalar = ctypes.c_uint32 if width == 32 else ctypes.c_uint64
            for name, funct6, funct3 in (("set", 0x0a, 1), ("clear", 0x12, 1),
                                         ("invert", 0x1a, 1), ("extract", 0x12, 5)):
                for immediate in (False, True):
                    for index in (0, width - 1) if immediate else (11,):
                        instruction = ((funct6 << 26) | (index << 20) | (10 << 15)
                                       | (funct3 << 12) | (10 << 7) | (0x13 if immediate else 0x33))
                        binary.write_bytes(struct.pack("<II", instruction, 0x8067))
                        code = subprocess.check_output([str(args.lens.resolve()), str(binary), "--arch",
                            f"riscv{width}", "--base", "0x1000", "--entry", "0x1000",
                            "--decompile", "0x1000"], text=True)
                        assert "start(" in code, (width, name, immediate, index, code)
                        source.write_text("#include <stdint.h>\n" + code)
                        library = root / f"{width}_{name}_{immediate}_{index}.so"
                        subprocess.run([args.cc, "-shared", "-fPIC", "-O2", str(source), "-o", str(library)], check=True)
                        fn = ctypes.CDLL(str(library)).start
                        fn.argtypes, fn.restype = [scalar, scalar], scalar
                        for value in (0, 1, 0xaaaaaaaaaaaaaaaa & mask, mask):
                            for bit in (0, 1, 31, 32, 63, 64, 127):
                                selected = index if immediate else bit & (width - 1)
                                flag = 1 << selected
                                expected = {"set": value | flag, "clear": value & ~flag,
                                            "invert": value ^ flag, "extract": (value >> selected) & 1}[name] & mask
                                actual = fn(value, bit)
                                assert actual == expected, (width, name, immediate, value, bit, expected, actual, code)
    print("RISC-V Zbs single-bit operations passed")


if __name__ == "__main__":
    main()
