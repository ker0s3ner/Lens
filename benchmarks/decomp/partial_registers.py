"""Verify x64 partial register writes preserve the correct surrounding bits."""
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
    cases = {"low_byte": ("movb %dl, %al", 0xff, 0),
             "high_byte": ("movb %dl, %ah", 0xff00, 8),
             "low_word": ("movw %dx, %ax", 0xffff, 0),
             "low_dword": ("movl %edx, %eax", 0xffffffff, 0)}
    with tempfile.TemporaryDirectory(prefix="lens-partial-reg-") as tmp:
        root = Path(tmp)
        assembly, obj = root / "probe.s", root / "probe.obj"
        assembly.write_text(".text\n" + "".join(
            f".globl {name}\n{name}:\n movq %rcx, %rax\n {instruction}\n retq\n"
            for name, (instruction, _, _) in cases.items()))
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c",
                        str(assembly), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        for name, (_, mask, shift) in cases.items():
            code = subprocess.check_output([lens, str(obj), "--decompile",
                                            hex(functions[name])], text=True)
            source, lib = root / f"{name}.c", root / f"{name}.so"
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-O2", "-shared", "-fPIC", str(source), "-o", str(lib)], check=True)
            fn = getattr(ctypes.CDLL(str(lib)), name)
            fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            fn.restype = ctypes.c_uint32 if name == "low_dword" else ctypes.c_uint64
            for old in (0, 1, 0x123456789abcdef0, 0xffffffffffffffff):
                for new in (0, 1, 0x87654321, 0xffffffffffffffff):
                    expected = ((old & ~mask) | ((new << shift) & mask))
                    if name == "low_dword":
                        expected &= 0xffffffff
                    assert fn(old, new) == expected, (name, old, new, code)
    print("Partial register writes passed")


if __name__ == "__main__":
    main()
