"""Check BMI bit-isolation operations and their defined flags after recompilation."""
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
    conditions = ("c", "nc", "z", "nz", "s", "o", "be", "l")
    cases = [(op, cc) for op in ("blsi", "blsr", "blsmsk") for cc in conditions]
    with tempfile.TemporaryDirectory(prefix="lens-bmi-") as tmp:
        root = Path(tmp)
        asm, obj = root / "probe.s", root / "probe.obj"
        lines = [".text"]
        for op, cc in cases:
            name = f"probe_{op}_{cc}"
            lines += [f".globl {name}", f"{name}:", f" {op}q %rcx, %rax",
                      f" set{cc} %al", " movzbl %al, %eax", " retq"]
        asm.write_text("\n".join(lines) + "\n")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c", str(asm), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        bodies = []
        for op, cc in cases:
            name = f"probe_{op}_{cc}"
            bodies.append(subprocess.check_output([lens, str(obj), "--decompile", hex(functions[name])], text=True))
        source, lib = root / "check.c", root / "check.dylib"
        source.write_text("#include <stdint.h>\n" + "\n".join(bodies))
        subprocess.run([args.cc, "-O0", "-w", "-dynamiclib", str(source), "-o", str(lib)], check=True)
        loaded = ctypes.CDLL(str(lib))
        mask = (1 << 64) - 1
        for op, cc in cases:
            fn = getattr(loaded, f"probe_{op}_{cc}")
            fn.argtypes, fn.restype = [ctypes.c_uint64], ctypes.c_uint32
            for x in (0, 1, 2, 3, 0x8000000000000000, 0xffffffffffffffff, 0x123456789abcdef0):
                result = {"blsi": x & -x, "blsr": x & (x - 1), "blsmsk": x ^ (x - 1)}[op] & mask
                carry = (x != 0) if op == "blsi" else (x == 0)
                sign, zero = bool(result >> 63), result == 0
                expected = {"c": carry, "nc": not carry, "z": zero, "nz": not zero,
                            "s": sign, "o": False, "be": carry or zero, "l": sign}[cc]
                assert fn(x) == expected, (op, cc, hex(x), fn(x), expected)
    print("x86 BMI flag outputs passed")


if __name__ == "__main__":
    main()
