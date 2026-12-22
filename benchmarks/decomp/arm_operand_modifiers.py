"""Recompile ARM64 shifted and extended register operands and check boundaries."""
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
    cases = [(kind, shift) for kind in ("sxtw", "uxtw", "sxth", "uxth", "sxtb", "uxtb")
             for shift in (0, 2, 4)] + [("ror", n) for n in (1, 13, 63)]
    with tempfile.TemporaryDirectory(prefix="lens-arm-operands-") as directory:
        root = Path(directory)
        assembly, main_source, binary = root / "probe.s", root / "main.c", root / "probe"
        functions = []
        for kind, shift in cases:
            name = f"probe_{kind}_{shift}"
            instruction = (f"eor x0,x0,x1,ror #{shift}" if kind == "ror"
                           else f"add x0,x0,w1,{kind} #{shift}")
            functions.append(f".globl _{name}\n.p2align 2\n_{name}:\n {instruction}\n ret\n")
        assembly.write_text(".text\n" + "".join(functions))
        main_source.write_text("int main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", str(assembly), str(main_source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for kind, shift in cases:
            name = f"probe_{kind}_{shift}"
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            source, library = root / (name + ".c"), root / (name + ".so")
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            fn.argtypes, fn.restype = [ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64
            mask64 = (1 << 64) - 1
            for base in (0, 1, 0x8000000000000000, mask64):
                for value in (0, 1, 0x80, 0x8000, 0x80000000, 0xffffffff, mask64):
                    if kind == "ror":
                        expected = base ^ ((value >> shift | value << (64 - shift)) & mask64)
                    else:
                        width = {"w": 32, "h": 16, "b": 8}[kind[-1]]
                        field = value & ((1 << width) - 1)
                        if kind.startswith("s") and field & (1 << (width - 1)):
                            field -= 1 << width
                        expected = (base + (field << shift)) & mask64
                    assert fn(base, value) == expected, (name, base, value, code)
    print("ARM64 extended and rotated operand boundaries passed")


if __name__ == "__main__":
    main()
