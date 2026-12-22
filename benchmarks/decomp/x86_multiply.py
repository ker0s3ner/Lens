"""Recompile x64 implicit-operand multiply results and carry/overflow."""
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
    with tempfile.TemporaryDirectory(prefix="lens-x86-mul-") as tmp:
        root = Path(tmp)
        assembly, binary = root / "probe.s", root / "probe"
        cases = {}
        for width, suffix, arg, acc, high in (
            (8, "b", "%sil", "%al", "%ah"),
            (16, "w", "%si", "%ax", "%dx"),
            (32, "l", "%esi", "%eax", "%edx"),
            (64, "q", "%rsi", "%rax", "%rdx"),
        ):
            for signed in (False, True):
                for part in ("low", "high", "carry"):
                    name = f"probe_{width}_{int(signed)}_{part}"
                    move = f"mov{suffix} " + {8: "%dil", 16: "%di", 32: "%edi", 64: "%rdi"}[width] + f", {acc}"
                    multiply = ("imul" if signed else "mul") + suffix + " " + arg
                    if part == "carry":
                        finish = "setc %al\n movzbl %al, %eax"
                    elif part == "high":
                        finish = {8: "movzbl %ah, %eax", 16: "movzwl %dx, %eax",
                                  32: "movl %edx, %eax", 64: "movq %rdx, %rax"}[width]
                    else:
                        finish = {8: "movzbl %al, %eax", 16: "movzwl %ax, %eax",
                                  32: "movl %eax, %eax", 64: "movq %rax, %rax"}[width]
                    cases[name] = (width, signed, part, f"{move}\n {multiply}\n {finish}")
        assembly.write_text(".text\n" + "".join(
            f".globl _{name}\n_{name}:\n {body}\n retq\n" for name, (_, _, _, body) in cases.items()))
        subprocess.run([args.cc, "-arch", "x86_64", str(assembly), "-o", str(binary),
                        "-Wl,-e,_probe_8_0_low"], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for name, (width, signed, part, _) in cases.items():
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            source, library = root / "candidate.c", root / f"{name}.dylib"
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-Wno-parentheses", "-O2", "-dynamiclib", str(source), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            fn.argtypes, fn.restype = [ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64
            mask, sign = (1 << width) - 1, 1 << (width - 1)
            values = (0, 1, 2, sign - 1, sign, sign + 1, mask - 1, mask)
            for a in values:
                for b in values:
                    left = a - (1 << width) if signed and a & sign else a
                    right = b - (1 << width) if signed and b & sign else b
                    product = left * right
                    expected = {"low": product & mask, "high": (product >> width) & mask,
                                "carry": int(not (-sign <= product < sign) if signed else product > mask)}[part]
                    got = fn(a, b)
                    assert got & ((1 << (64 if "int64_t _" in code else 32)) - 1) == expected, (name, a, b, got, expected, code)
    print("x64 implicit multiply boundaries passed")


if __name__ == "__main__":
    main()
