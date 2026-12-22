"""Verify extracted values and defined BMI flags in recompiled pseudocode."""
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
    cases = [(op, bits, cc) for op in ("bzhi", "bextr") for bits in (32, 64)
             for cc in (("value", "c", "z", "o", "s") if op == "bzhi" else ("value", "c", "z", "o"))]
    with tempfile.TemporaryDirectory(prefix="lens-extract-") as tmp:
        root = Path(tmp)
        asm, obj = root / "probe.s", root / "probe.obj"
        lines = [".text"]
        for op, bits, cc in cases:
            name = f"probe_{op}_{bits}_{cc}"
            suffix, src, ctl, dst = ("l", "%ecx", "%edx", "%eax") if bits == 32 else ("q", "%rcx", "%rdx", "%rax")
            lines += [f".globl {name}", f"{name}:", f" {op}{suffix} {ctl}, {src}, {dst}"]
            if cc != "value":
                lines += [f" set{cc} %al", " movzbl %al, %eax"]
            lines += [" retq"]
        asm.write_text("\n".join(lines) + "\n")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c", str(asm), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        bodies = []
        for op, bits, cc in cases:
            name = f"probe_{op}_{bits}_{cc}"
            bodies.append(subprocess.check_output([lens, str(obj), "--decompile", hex(functions[name])], text=True))
        source, lib = root / "check.c", root / "check.dylib"
        source.write_text("#include <stdint.h>\n" + "\n".join(bodies))
        subprocess.run([args.cc, "-O0", "-w", "-dynamiclib", str(source), "-o", str(lib)], check=True)
        loaded = ctypes.CDLL(str(lib))
        for op, bits, cc in cases:
            fn = getattr(loaded, f"probe_{op}_{bits}_{cc}")
            fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            fn.restype = ctypes.c_uint64
            mask = (1 << bits) - 1
            for value in (0, 1, 0x80000000, 0x8000000000000000, 0xffffffffffffffff, 0x123456789abcdef0):
                for control in (0, 1, 31, 32, 63, 64, 255, 0x100, 0x101, 0x8010, 0xffff):
                    x, start = value & mask, control & 255
                    if op == "bzhi":
                        result = x if start >= bits else x & ((1 << start) - 1)
                        carry = start >= bits
                    else:
                        length = (control >> 8) & 255
                        result = 0 if start >= bits else (x >> start) & ((1 << length) - 1)
                        carry = False
                    expected = {"value": result, "c": carry, "z": result == 0,
                                "o": False, "s": bool(result >> (bits - 1))}[cc]
                    actual = fn(value, control)
                    assert actual == expected, (op, bits, cc, hex(value), hex(control), actual, expected)
    print("x86 BMI extraction outputs passed")


if __name__ == "__main__":
    main()
