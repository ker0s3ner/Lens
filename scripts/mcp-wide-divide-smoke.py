"""Recompile x86 double-width division with nonstandard high halves."""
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
    with tempfile.TemporaryDirectory(prefix="lens-wide-div-") as directory:
        root = Path(directory)
        assembly, obj = root / "probe.s", root / "probe.obj"
        cases = [(bits, signed, rem) for bits in (8, 16, 32, 64)
                 for signed in (False, True) for rem in (False, True)]
        lines = [".text"]
        for bits, signed, rem in cases:
            name = f"wide_{bits}_{int(signed)}_{int(rem)}"
            if bits == 8:
                lines += [f".globl {name}", f"{name}:", " movq %rdx, %rax",
                          " movb %cl, %ah", f" {'idiv' if signed else 'div'}b %r8b",
                          f" movzbl {'%ah' if rem else '%al'}, %eax", " retq"]
                continue
            suffix, low, high, divisor = {
                16: ("w", "%ax", "%dx", "%r8w"),
                32: ("l", "%eax", "%edx", "%r8d"),
                64: ("q", "%rax", "%rdx", "%r8"),
            }[bits]
            lines += [f".globl {name}", f"{name}:", " movq %rdx, %rax", " movq %rcx, %rdx",
                      f" {'idiv' if signed else 'div'}{suffix} {divisor}"]
            if bits == 16:
                lines += [f" movzwl {high if rem else low}, %eax"]
            elif rem:
                lines += [f" mov{suffix} {high}, {low}"]
            lines += [" retq"]
        assembly.write_text("\n".join(lines) + "\n")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c", str(assembly), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        bodies = []
        for bits, signed, rem in cases:
            name = f"wide_{bits}_{int(signed)}_{int(rem)}"
            code = subprocess.check_output([lens, str(obj), "--decompile", hex(functions[name])], text=True)
            assert "__wide_dividend" not in code, code
            bodies.append(code)
        source, library = root / "recovered.c", root / "recovered.so"
        # Recovered signatures can contain 128-bit parameters and returns.
        # A C bridge keeps ctypes on the portable uint64_t ABI.
        bridges = []
        for bits, signed, rem in cases:
            name = f"wide_{bits}_{int(signed)}_{int(rem)}"
            bridges.append(f"uint64_t bridge_{name}(uint64_t a, uint64_t b, uint64_t c) "
                           f"{{ return (uint64_t){name}(a, b, c); }}")
        source.write_text("#include <stdint.h>\n" + "\n".join(bodies + bridges))
        subprocess.run([args.cc, "-shared", "-fPIC", "-O2", "-fwrapv", str(source), "-o", str(library)], check=True)
        lib = ctypes.CDLL(str(library))
        for index, (bits, signed, rem) in enumerate(cases):
            name = f"wide_{bits}_{int(signed)}_{int(rem)}"
            fn = getattr(lib, "bridge_" + name)
            fn.argtypes = [ctypes.c_uint64] * 3
            fn.restype = ctypes.c_uint64
            mask, sign = (1 << bits) - 1, 1 << (bits - 1)
            for hi, lo, divisor in [(0, 7, 3), (0, mask, 7), (1, 0, 3), (1, mask, mask),
                                    (mask, mask - 6, 3), (mask, sign, mask - 1),
                                    (0, sign, 2), (mask, mask, 1)]:
                dividend = (hi << bits) | lo
                if signed:
                    if hi & sign:
                        dividend -= 1 << (bits * 2)
                if signed and divisor & sign:
                    divisor -= 1 << bits
                if not divisor:
                    continue
                q = abs(dividend) // abs(divisor) * (-1 if (dividend < 0) != (divisor < 0) else 1)
                if not ((-sign <= q < sign) if signed else (0 <= q <= mask)):
                    continue  # x86 traps on quotient overflow.
                expected = (dividend - q * divisor if rem else q) & mask
                got = fn(hi, lo, divisor & mask) & mask
                assert got == expected, (name, hi, lo, divisor, got, expected, bodies[index])
    print("x86 wide division behavior passed")


if __name__ == "__main__":
    main()
