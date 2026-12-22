"""Check PEXT and PDEP pseudocode against bitwise reference operations."""
import argparse
import ctypes
import json
from pathlib import Path
import random
import subprocess
import tempfile


def reference(op, value, mask):
    result, bit = 0, 1
    while mask:
        low = mask & -mask
        if op == "pext" and value & low:
            result |= bit
        if op == "pdep" and value & bit:
            result |= low
        mask &= mask - 1
        bit <<= 1
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    cases = [(op, bits) for op in ("pext", "pdep") for bits in (32, 64)]
    with tempfile.TemporaryDirectory(prefix="lens-permute-") as tmp:
        root = Path(tmp)
        asm, obj = root / "probe.s", root / "probe.obj"
        lines = [".text"]
        for op, bits in cases:
            name = f"probe_{op}_{bits}"
            suffix, src, mask, dst = ("l", "%ecx", "%edx", "%eax") if bits == 32 else ("q", "%rcx", "%rdx", "%rax")
            lines += [f".globl {name}", f"{name}:", f" {op}{suffix} {mask}, {src}, {dst}", " retq"]
        asm.write_text("\n".join(lines) + "\n")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c", str(asm), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        rng = random.Random(7)
        for op, bits in cases:
            name = f"probe_{op}_{bits}"
            code = subprocess.check_output([lens, str(obj), "--decompile", hex(functions[name])], text=True)
            assert f"__x86_{op}_u64" in code, code
            source, lib = root / (name + ".c"), root / (name + ".dylib")
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-O0", "-w", "-dynamiclib", str(source), "-o", str(lib)], check=True)
            fn = getattr(ctypes.CDLL(str(lib)), name)
            fn.argtypes, fn.restype = [ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64
            mask = (1 << bits) - 1
            samples = [(0, 0), (mask, mask), (1, 1 << (bits - 1)), (mask, 0)]
            samples += [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(200)]
            for value, selector in samples:
                expected = reference(op, value & mask, selector & mask)
                assert fn(value, selector) == expected, (code, value, selector, expected)
    print("x86 bit permutation outputs passed")


if __name__ == "__main__":
    main()
