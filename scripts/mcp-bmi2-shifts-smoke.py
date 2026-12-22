"""Recompile BMI2 shifts and rotates, checking width and unchanged carry."""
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
    with tempfile.TemporaryDirectory(prefix="lens-bmi2-") as directory:
        root = Path(directory)
        assembly, obj = root / "probe.s", root / "probe.obj"
        cases = [(bits, op, flag) for bits in (32, 64) for op in ("shlx", "shrx", "sarx", "rorx")
                 for flag in (False, True)]
        lines = [".text"]
        for bits, op, flag in cases:
            name = f"bmi_{bits}_{op}_{int(flag)}"
            suffix, value, count, dest = ("l", "%ecx", "%edx", "%eax") if bits == 32 else (
                "q", "%rcx", "%rdx", "%rax")
            lines += [f".globl {name}", f"{name}:", " addl %r8d, %r8d"]
            if op == "rorx":
                lines += [f" rorx{suffix} $13, {value}, {dest}"]
            else:
                lines += [f" {op}{suffix} {count}, {value}, {dest}"]
            if flag:
                lines += [" setc %al", " movzbl %al, %eax"]
            lines += [" retq"]
        assembly.write_text("\n".join(lines) + "\n")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c", str(assembly), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        bodies = []
        for bits, op, flag in cases:
            name = f"bmi_{bits}_{op}_{int(flag)}"
            bodies.append(subprocess.check_output([lens, str(obj), "--decompile", hex(functions[name])], text=True))
        source, library = root / "recovered.c", root / "recovered.so"
        source.write_text("#include <stdint.h>\n" + "\n".join(bodies))
        subprocess.run([args.cc, "-shared", "-fPIC", "-fwrapv", str(source), "-o", str(library)], check=True)
        lib = ctypes.CDLL(str(library))
        for index, (bits, op, flag) in enumerate(cases):
            name = f"bmi_{bits}_{op}_{int(flag)}"
            fn = getattr(lib, name)
            scalar = ctypes.c_uint32 if bits == 32 else ctypes.c_uint64
            fn.argtypes = [scalar, ctypes.c_uint32, ctypes.c_uint32]
            fn.restype = ctypes.c_uint32 if flag else scalar
            mask, sign = (1 << bits) - 1, 1 << (bits - 1)
            for value in (0, 1, 3, sign - 1, sign, sign + 1, mask, 0x12345678):
                for raw in (0, 1, 13, 31, 32, 63, 64, 255):
                    for seed in (0, 0x80000000):
                        n = raw & (bits - 1)
                        signed = value - (1 << bits) if value & sign else value
                        result = {"shlx": (value << n) & mask, "shrx": value >> n,
                                  "sarx": (signed >> n) & mask,
                                  "rorx": ((value >> 13) | (value << (bits - 13))) & mask}[op]
                        expected = seed >> 31 if flag else result
                        assert fn(value, raw, seed) == expected, (name, value, raw, seed, bodies[index])
    print("BMI2 shifts and flag preservation passed")


if __name__ == "__main__":
    main()
