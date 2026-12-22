"""Cross-compile ARM32 bit fields and execute the recovered C on the host."""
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
    cases = [(op, lsb, width) for op in ("sbfx", "ubfx")
             for lsb, width in ((0, 1), (5, 7), (16, 16), (0, 32))]
    with tempfile.TemporaryDirectory(prefix="lens-arm32-fields-") as directory:
        root = Path(directory)
        assembly, obj = root / "probe.s", root / "probe.o"
        assembly.write_text(".syntax unified\n.arm\n.text\n" + "".join(
            f".global field_{op}_{lsb}_{width}\n.type field_{op}_{lsb}_{width},%function\n"
            f"field_{op}_{lsb}_{width}:\n {op} r0,r0,#{lsb},#{width}\n bx lr\n"
            f".size field_{op}_{lsb}_{width},.-field_{op}_{lsb}_{width}\n"
            for op, lsb, width in cases))
        subprocess.run([args.cc, "--target=armv7-linux-gnueabi", "-c", str(assembly), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        addresses = {f["name"]: f["start"] for f in report["function_records"]}
        for op, lsb, width in cases:
            name = f"field_{op}_{lsb}_{width}"
            code = subprocess.check_output([lens, str(obj), "--decompile", hex(addresses[name])], text=True)
            source, library = root / (name + ".c"), root / (name + ".so")
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), name)
            fn.argtypes, fn.restype = [ctypes.c_uint32], ctypes.c_uint32
            mask = (1 << width) - 1
            for value in (0, 1, 0x7fffffff, 0x80000000, 0xffffffff, 0x12345678, 0xabcdef01):
                field = (value >> lsb) & mask
                if op == "sbfx" and field & (1 << (width - 1)):
                    field -= 1 << width
                assert fn(value) == field & 0xffffffff, (name, value, code)
    print("ARM32 signed and unsigned bit-field boundaries passed")


if __name__ == "__main__":
    main()
