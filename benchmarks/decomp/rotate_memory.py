"""Check x64 memory rotates preserve operand widths and behavior."""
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
    cases = [(8, "b", "rol", 3), (16, "w", "rol", 3),
             (32, "l", "rol", 7), (64, "q", "ror", 13)]
    with tempfile.TemporaryDirectory(prefix="lens-rotate-") as tmp:
        root = Path(tmp)
        assembly, obj = root / "probe.s", root / "probe.obj"
        asm = [".text"]
        for bits, suffix, op, count in cases:
            load = {8: "movzbl (%rcx), %eax", 16: "movzwl (%rcx), %eax",
                    32: "movl (%rcx), %eax", 64: "movq (%rcx), %rax"}[bits]
            name = f"rotate_memory{bits}"
            asm += [f".globl {name}", f"{name}:", f" {op}{suffix} ${count}, (%rcx)",
                    f" {load}", " retq"]
        assembly.write_text("\n".join(asm) + "\n")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c",
                        str(assembly), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        for bits, _, op, count in cases:
            name = f"rotate_memory{bits}"
            code = subprocess.check_output([lens, str(obj), "--decompile",
                                            hex(functions[name])], text=True)
            source, library = root / f"{name}.c", root / f"{name}.so"
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), name)
            ty = {8: ctypes.c_uint8, 16: ctypes.c_uint16,
                  32: ctypes.c_uint32, 64: ctypes.c_uint64}[bits]
            fn.argtypes = [ctypes.POINTER(ty)]
            fn.restype = ctypes.c_uint64 if bits == 64 else ctypes.c_uint32
            mask = (1 << bits) - 1
            for value in [0, 1, 0x123456789abcdef, mask, mask >> 1, 1 << (bits - 1)]:
                value &= mask
                expected = (((value << count) | (value >> (bits - count))) if op == "rol"
                            else ((value >> count) | (value << (bits - count)))) & mask
                cell = ty(value)
                actual = fn(ctypes.byref(cell))
                assert actual == expected and cell.value == expected, (bits, value, actual, code)
    print("Memory rotate widths and behavior passed")


if __name__ == "__main__":
    main()
