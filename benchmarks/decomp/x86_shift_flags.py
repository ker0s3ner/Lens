"""Check x86 shift results and defined flags, including zero-count preservation."""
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
    with tempfile.TemporaryDirectory(prefix="lens-shift-flags-") as tmp:
        root = Path(tmp)
        asm, obj = root / "probe.s", root / "probe.obj"
        cases = [(bits, op, flag) for bits in (32, 64) for op in ("shl", "shr", "sar")
                 for flag in ("result", "c", "o", "z", "s", "p")]
        lines = [".text"]
        for bits, op, flag in cases:
            name = f"shift_{bits}_{op}_{flag}"
            source, dest, suffix = ("%ecx", "%eax", "l") if bits == 32 else ("%rcx", "%rax", "q")
            lines += [f".globl {name}", f"{name}:", f" mov{suffix} {source}, {dest}",
                      " movl %edx, %ecx", " addl %r8d, %r8d", f" {op}{suffix} %cl, {dest}"]
            if flag != "result":
                lines += [f" set{flag} %al", " movzbl %al, %eax"]
            lines += [" retq"]
        asm.write_text("\n".join(lines) + "\n")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c", str(asm), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        for bits, op, flag in cases:
            name = f"shift_{bits}_{op}_{flag}"
            code = subprocess.check_output([lens, str(obj), "--decompile", hex(functions[name])], text=True)
            source, lib = root / (name + ".c"), root / (name + ".dylib")
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-O0", "-w", "-dynamiclib", str(source), "-o", str(lib)], check=True)
            fn = getattr(ctypes.CDLL(str(lib)), name)
            scalar = ctypes.c_uint32 if bits == 32 else ctypes.c_uint64
            fn.argtypes, fn.restype = [scalar, ctypes.c_uint32, ctypes.c_uint32], scalar
            mask, sign = (1 << bits) - 1, 1 << (bits - 1)
            for value in (0, 1, 2, sign - 1, sign, sign + 1, mask):
                for raw_count in (0, 1, 2, 7, bits - 1, bits, bits + 1, 63, 64, 255):
                    count = raw_count & (63 if bits == 64 else 31)
                    for seed in (0, 1, 0x40000000, 0x80000000, 0xffffffff):
                        initial = (seed * 2) & 0xffffffff
                        old = {"c": seed >> 31, "o": int(seed >> 30 in (1, 2)),
                               "z": int(initial == 0), "s": initial >> 31,
                               "p": int((initial & 255).bit_count() % 2 == 0)}
                        if count == 0:
                            result, flags = value, old
                        else:
                            signed = value - (1 << bits) if value & sign else value
                            result = ((value << count) if op == "shl" else
                                      (signed >> count) if op == "sar" else value >> count) & mask
                            carry = ((value >> (bits - count)) & 1 if op == "shl"
                                     else (value >> (count - 1)) & 1)
                            overflow = (((result >> (bits - 1)) & 1) ^ carry if op == "shl"
                                        else (value >> (bits - 1)) if op == "shr" else 0)
                            flags = {"c": carry, "o": overflow, "z": int(result == 0),
                                     "s": int(bool(result & sign)), "p": int((result & 255).bit_count() % 2 == 0)}
                        if flag == "o" and count > 1:
                            continue  # OF is undefined for multi-bit shifts.
                        expected = result if flag == "result" else flags[flag]
                        actual = fn(value, raw_count, seed)
                        assert actual == expected, (name, value, raw_count, seed, actual, expected, code)
    print("x86 shift flags passed")


if __name__ == "__main__":
    main()
