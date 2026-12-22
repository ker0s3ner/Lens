"""Recompile x64 multiword arithmetic and verify carry, borrow and overflow."""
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
    cases = [(bits, op, result) for bits in (32, 64) for op in ("add", "sub")
             for result in ("high", "carry", "overflow", "zero")]
    with tempfile.TemporaryDirectory(prefix="lens-carry-") as tmp:
        root = Path(tmp)
        asm = [".text"]
        for bits, op, result in cases:
            name = f"{op}_{bits}_{result}"
            suffix, low, high, rhslo, rhshi, mov = ("l", "%eax", "%edx", "%r8d", "%r9d", "movl") if bits == 32 else (
                "q", "%rax", "%rdx", "%r8", "%r9", "movq")
            first = "%ecx" if bits == 32 else "%rcx"
            asm += [f".globl {name}", f"{name}:", f" {mov} {first}, {low}",
                    f" {op}{suffix} {rhslo}, {low}",
                    f" {'inc' if op == 'add' else 'dec'}{suffix} {rhslo}",
                    f" {mov} {high}, {low}",
                    f" {'adc' if op == 'add' else 'sbb'}{suffix} {rhshi}, {low}"]
            if result != "high":
                cc = {"carry": "c", "overflow": "o", "zero": "z"}[result]
                asm += [f" set{cc} %al", " movzbl %al, %eax"]
            asm += [" retq"]
        source, obj = root / "probe.s", root / "probe.obj"
        source.write_text("\n".join(asm) + "\n")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c",
                        str(source), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        for bits, op, result in cases:
            name = f"{op}_{bits}_{result}"
            code = subprocess.check_output([lens, str(obj), "--decompile",
                                            hex(functions[name])], text=True)
            source, lib = root / f"{name}.c", root / f"{name}.so"
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-O2", "-w", "-shared", "-fPIC", str(source), "-o", str(lib)], check=True)
            fn = getattr(ctypes.CDLL(str(lib)), name)
            ty = ctypes.c_uint32 if bits == 32 else ctypes.c_uint64
            fn.argtypes = [ty] * 4
            fn.restype = ty if result == "high" else ctypes.c_uint32
            mask, sign = (1 << bits) - 1, 1 << (bits - 1)
            values = (0, 1, 2, sign - 1, sign, mask - 1, mask)
            for low in values:
                for high in values:
                    for low_b in values:
                        for high_b in values:
                            carry = int(low + low_b > mask) if op == "add" else int(low < low_b)
                            raw = high + high_b + carry if op == "add" else high - high_b - carry
                            signed = lambda x: x - (1 << bits) if x & sign else x
                            signed_raw = (signed(high) + signed(high_b) + carry if op == "add"
                                          else signed(high) - signed(high_b) - carry)
                            expected = {"high": raw & mask, "carry": int(raw < 0 or raw > mask),
                                        "overflow": int(not -sign <= signed_raw < sign),
                                        "zero": int((raw & mask) == 0)}[result]
                            actual = fn(low, high, low_b, high_b)
                            assert actual == expected, (name, low, high, low_b, high_b, actual, expected, code)
    print("Multiword carry and borrow passed")


if __name__ == "__main__":
    main()
