"""Verify recovered CPUID input and all four implicit output registers."""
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
    with tempfile.TemporaryDirectory(prefix="lens-cpuid-") as tmp:
        root = Path(tmp)
        asm, obj = root / "probe.s", root / "probe.obj"
        registers = ("eax", "ebx", "ecx", "edx")
        lines = [".text"]
        for reg in registers:
            name = "probe_" + reg
            lines += [f".globl {name}", f"{name}:", " movl %ecx, %eax",
                      " movl %edx, %ecx", " cpuid", f" movl %{reg}, %eax", " retq"]
        asm.write_text("\n".join(lines) + "\n")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c", str(asm), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        for index, reg in enumerate(registers):
            name = "probe_" + reg
            code = subprocess.check_output([lens, str(obj), "--decompile", hex(functions[name])], text=True)
            assert "__x86_cpuid(" in code and "." + reg in code, code
            declaration = """
struct __x86_cpuid_result __x86_cpuid(uint32_t a, uint32_t b) {
    return (struct __x86_cpuid_result){a+1, b+2, a^b, a-b};
}
"""
            split = code.index("};") + 2
            source, lib = root / (name + ".c"), root / (name + ".dylib")
            source.write_text("#include <stdint.h>\n" + code[:split] + declaration + code[split:])
            subprocess.run([args.cc, "-O0", "-w", "-dynamiclib", str(source), "-o", str(lib)], check=True)
            fn = getattr(ctypes.CDLL(str(lib)), name)
            fn.argtypes, fn.restype = [ctypes.c_uint32, ctypes.c_uint32], ctypes.c_uint32
            for a, b in ((0, 0), (1, 2), (0xffffffff, 7), (0x12345678, 0xabcdef)):
                expected = (a+1, b+2, a^b, a-b)[index] & 0xffffffff
                assert fn(a, b) == expected, code
    print("x86 CPUID outputs passed")


if __name__ == "__main__":
    main()
