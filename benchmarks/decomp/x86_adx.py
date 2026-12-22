"""Recompile interleaved ADCX/ADOX chains and check their independent flags."""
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
    with tempfile.TemporaryDirectory(prefix="lens-adx-") as tmp:
        root = Path(tmp)
        asm, obj = root / "probe.s", root / "probe.obj"
        cases = [(bits, flag) for bits in (32, 64) for flag in ("result", "c", "o", "z", "s")]
        lines = [".text"]
        for bits, flag in cases:
            name = f"adx_{bits}_{flag}"
            a, b, c, d, temp, out = (("%ecx", "%edx", "%r8d", "%r9d", "%r10d", "%eax") if bits == 32
                                    else ("%rcx", "%rdx", "%r8", "%r9", "%r10", "%rax"))
            suffix = "l" if bits == 32 else "q"
            lines += [f".globl {name}", f"{name}:", f" mov{suffix} {a}, {temp}",
                      f" add{suffix} {b}, {temp}", f" mov{suffix} {c}, {temp}",
                      f" adcx{suffix} {d}, {temp}", f" adox{suffix} {b}, {temp}",
                      f" adcx{suffix} {a}, {temp}"]
            if flag == "result":
                lines += [f" mov{suffix} {temp}, {out}"]
            else:
                lines += [f" set{flag} %al", " movzbl %al, %eax"]
            lines += [" retq"]
        asm.write_text("\n".join(lines) + "\n")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c", str(asm), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        for bits, flag in cases:
            name = f"adx_{bits}_{flag}"
            code = subprocess.check_output([lens, str(obj), "--decompile", hex(functions[name])], text=True)
            source, lib = root / (name + ".c"), root / (name + ".dylib")
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-O0", "-w", "-dynamiclib", str(source), "-o", str(lib)], check=True)
            fn = getattr(ctypes.CDLL(str(lib)), name)
            scalar = ctypes.c_uint32 if bits == 32 else ctypes.c_uint64
            fn.argtypes, fn.restype = [scalar] * 4, scalar
            mask, sign = (1 << bits) - 1, 1 << (bits - 1)
            values = (0, 1, sign - 1, sign, mask - 1, mask)
            for a in values:
                for b in values:
                    for c in values:
                        for d in values:
                            initial = (a + b) & mask
                            carry = a + b > mask
                            overflow = bool((~(a ^ b) & (a ^ initial)) & sign)
                            first = c + d + carry
                            second = (first & mask) + b + overflow
                            third = (second & mask) + a + (first > mask)
                            expected = {"result": third & mask, "c": third > mask,
                                        "o": second > mask, "z": initial == 0,
                                        "s": bool(initial & sign)}[flag]
                            actual = fn(a, b, c, d)
                            assert actual == expected, (name, a, b, c, d, actual, expected, code)
    print("x86 ADX independent carry chains passed")


if __name__ == "__main__":
    main()
