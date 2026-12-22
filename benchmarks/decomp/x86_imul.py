"""Check explicit x64 IMUL results and overflow flags."""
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
    with tempfile.TemporaryDirectory(prefix="lens-imul-") as tmp:
        root = Path(tmp)
        assembly, binary = root / "probe.s", root / "probe"
        cases = {}
        for width, suffix, src, dst in ((16, "w", "%si", "%ax"), (32, "l", "%esi", "%eax"),
                                        (64, "q", "%rsi", "%rax")):
            for immediate in (False, True):
                for flag in (False, True):
                    name = f"probe_{width}_{int(immediate)}_{int(flag)}"
                    move = f"mov{suffix} " + {16: "%di", 32: "%edi", 64: "%rdi"}[width] + f", {dst}"
                    op = f"imul{suffix} $-7, {src}, {dst}" if immediate else f"imul{suffix} {src}, {dst}"
                    finish = ("setc %al\n movzbl %al, %eax" if flag else
                              {16: "movzwl %ax, %eax", 32: "movl %eax, %eax", 64: "movq %rax, %rax"}[width])
                    cases[name] = (width, immediate, flag, f"{move}\n {op}\n {finish}")
        assembly.write_text(".text\n" + "".join(
            f".globl _{name}\n_{name}:\n {body}\n retq\n" for name, (_, _, _, body) in cases.items()))
        subprocess.run([args.cc, "-arch", "x86_64", str(assembly), "-o", str(binary),
                        "-Wl,-e,_probe_16_0_0"], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for name, (width, immediate, flag, _) in cases.items():
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            source, library = root / "candidate.c", root / f"{name}.dylib"
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-O2", "-Wno-parentheses", "-dynamiclib", str(source), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            fn.argtypes, fn.restype = [ctypes.c_uint64, ctypes.c_uint64], ctypes.c_uint64
            mask, sign = (1 << width) - 1, 1 << (width - 1)
            values = (0, 1, 2, sign - 1, sign, sign + 1, mask - 1, mask)
            signed = lambda n: n - (1 << width) if n & sign else n
            for a in values:
                for b in values:
                    product = signed(b) * -7 if immediate else signed(a) * signed(b)
                    expected = int(not (-sign <= product < sign)) if flag else product & mask
                    assert fn(a, b) & mask == expected, (name, a, b, expected, code)
    print("Explicit IMUL boundaries passed")


if __name__ == "__main__":
    main()
