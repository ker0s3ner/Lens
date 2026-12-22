"""Recompile rotate-through-carry recovery for all x64 operand widths."""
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
    cases = [(bits, op, mode) for bits in (8, 16, 32, 64) for op in ("rcl", "rcr")
             for mode in ("value", "carry", "overflow", "zero", "l", "ge", "le", "g")]
    with tempfile.TemporaryDirectory(prefix="lens-rotate-carry-") as tmp:
        root = Path(tmp)
        asm = [".text"]
        for bits, op, mode in cases:
            name = f"{op}_{bits}_{mode}"
            suffix, reg = {8: ("b", "%al"), 16: ("w", "%ax"),
                           32: ("l", "%eax"), 64: ("q", "%rax")}[bits]
            asm += [f".globl {name}", f"{name}:", " movq %rcx, %rax"]
            signed = mode in ("l", "ge", "le", "g")
            if signed:
                asm += [" cmpq $0, %rcx", f" {op}{suffix} $1, {reg}"]
            elif mode in ("overflow", "zero"):
                asm += [f" cmp{suffix} $0, {reg}", " btq $0, %r8", f" {op}{suffix} $1, {reg}"]
            else:
                asm += [" movb %dl, %cl", " btq $0, %r8", f" {op}{suffix} %cl, {reg}"]
            if mode != "value":
                cc = {"carry": "c", "overflow": "o", "zero": "z"}.get(mode, mode)
                asm += [f" set{cc} %al", " movzbl %al, %eax"]
            elif bits == 8:
                asm += [" movzbl %al, %eax"]
            elif bits == 16:
                asm += [" movzwl %ax, %eax"]
            asm += [" retq"]
        source, obj = root / "probe.s", root / "probe.obj"
        source.write_text("\n".join(asm) + "\n")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c",
                        str(source), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        for bits, op, mode in cases:
            name = f"{op}_{bits}_{mode}"
            code = subprocess.check_output([lens, str(obj), "--decompile",
                                            hex(functions[name])], text=True)
            candidate, lib = root / f"{name}.c", root / f"{name}.so"
            candidate.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-O2", "-w", "-shared", "-fPIC", str(candidate), "-o", str(lib)], check=True)
            fn = getattr(ctypes.CDLL(str(lib)), name)
            fn.argtypes = [ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint64]
            fn.restype = ctypes.c_uint64 if bits == 64 and mode == "value" else ctypes.c_uint32
            mask = (1 << bits) - 1
            for value in (0, 1, 2, mask, mask >> 1, 1 << 63, 0x123456789abcdef & mask):
                signed = mode in ("l", "ge", "le", "g")
                counts = (1,) if mode in ("overflow", "zero") or signed else (0, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 63, 64, 255)
                for count in counts:
                    for carry in (0, 1):
                        n = count & (63 if bits == 64 else 31)
                        if bits < 32:
                            n %= bits + 1
                        ring_mask = (1 << (bits + 1)) - 1
                        ring = ((0 if signed else carry) << bits) | (value & mask)
                        if op == "rcl":
                            ring = ((ring << n) | (ring >> (bits + 1 - n))) & ring_mask
                        else:
                            ring = ((ring >> n) | (ring << (bits + 1 - n))) & ring_mask
                        if mode == "carry":
                            expected = ring >> bits
                        elif mode == "overflow":
                            sign = (ring >> (bits - 1)) & 1
                            other = (ring >> bits) if op == "rcl" else (ring >> (bits - 2)) & 1
                            expected = sign ^ other
                        elif mode == "zero":
                            expected = int((value & mask) == 0)
                        elif signed:
                            sign = (ring >> (bits - 1)) & 1
                            other = (ring >> bits) if op == "rcl" else (ring >> (bits - 2)) & 1
                            less = bool(value >> 63) ^ bool(sign ^ other)
                            zero = value == 0
                            expected = int({"l": less, "ge": not less, "le": zero or less,
                                            "g": not zero and not less}[mode])
                        else:
                            expected = ring & mask
                        actual = fn(value, count, carry)
                        assert actual == expected, (name, value, count, carry, actual, expected, code)
    print("Rotate-through-carry values and flags passed")


if __name__ == "__main__":
    main()
