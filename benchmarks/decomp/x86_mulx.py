"""Check BMI2 MULX destination order, widths and flag preservation."""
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
    with tempfile.TemporaryDirectory(prefix="lens-mulx-") as tmp:
        root = Path(tmp)
        assembly, binary = root / "probe.s", root / "probe"
        cases = {}
        for width, suffix, first, second, implicit, low, high in (
            (32, "l", "%edi", "%esi", "%edx", "%eax", "%ecx"),
            (64, "q", "%rdi", "%rsi", "%rdx", "%rax", "%rcx"),
        ):
            for part in ("low", "high", "flag"):
                name = f"probe_{width}_{part}"
                finish = {"low": "", "high": f"mov{suffix} {high}, {low}",
                          "flag": "setz %al\n movzbl %al, %eax"}[part]
                cases[name] = (width, part, f"mov{suffix} {first}, {implicit}\n"
                               f" cmpl $0, %edi\n mulx{suffix} {second}, {low}, {high}\n {finish}")
        assembly.write_text(".text\n" + "".join(
            f".globl _{name}\n_{name}:\n {body}\n retq\n" for name, (_, _, body) in cases.items()))
        subprocess.run([args.cc, "-arch", "x86_64", str(assembly), "-o", str(binary),
                        "-Wl,-e,_probe_32_low"], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for name, (width, part, _) in cases.items():
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            source, library = root / "candidate.c", root / f"{name}.dylib"
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-O2", "-Wno-parentheses", "-dynamiclib", str(source), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            scalar = ctypes.c_uint32 if width == 32 or part == "flag" else ctypes.c_uint64
            fn.argtypes, fn.restype = [scalar, scalar], scalar
            mask, sign = (1 << width) - 1, 1 << (width - 1)
            values = (0, 1, 2, sign - 1, sign, sign + 1, mask - 1, mask)
            for a in values:
                for b in values:
                    expected = {"low": a * b & mask, "high": a * b >> width,
                                "flag": int((a & 0xffffffff) == 0)}[part]
                    assert fn(a, b) == expected, (name, a, b, expected, code)
    print("MULX destination and flag checks passed")


if __name__ == "__main__":
    main()
