"""Check x64 SIMD arithmetic does not replace integer condition flags."""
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
    cases = {
        "legacy_scalar": "addss %xmm2, %xmm1",
        "vex_scalar": "vaddss %xmm2, %xmm1, %xmm3",
        "legacy_packed": "xorps %xmm1, %xmm1",
        "vex_packed": "vaddps %xmm2, %xmm1, %xmm3",
    }
    with tempfile.TemporaryDirectory(prefix="lens-simd-flags-") as tmp:
        root = Path(tmp)
        asm, obj = root / "probe.s", root / "probe.obj"
        conditions = ("e", "ne", "b", "ae", "be", "a", "p", "np", "l", "ge", "le", "g",
                      "s", "ns", "o", "no")
        asm.write_text(".text\n" + "".join(
            f".globl {name}\n{name}:\n cmpl $0, %ecx\n {op}\n setz %al\n movzbl %al, %eax\n retq\n"
            for name, op in cases.items()) + "".join(
            f".globl float_{cc}\nfloat_{cc}:\n ucomiss %xmm1, %xmm0\n set{cc} %al\n movzbl %al, %eax\n retq\n"
            for cc in conditions) + "".join(
            f".globl self_{cc}\nself_{cc}:\n ucomiss %xmm0, %xmm0\n set{cc} %al\n movzbl %al, %eax\n retq\n"
            for cc in conditions))
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c",
                        str(asm), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        for name in cases:
            code = subprocess.check_output([lens, str(obj), "--decompile",
                                            hex(functions[name])], text=True)
            source, library = root / f"{name}.c", root / f"{name}.so"
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), name)
            # SIMD operands are dead at the return. Extra arguments are harmless
            # when the recovered signature omits them.
            fn.argtypes = [ctypes.c_int32, ctypes.c_float, ctypes.c_float]
            fn.restype = ctypes.c_uint32
            for value in (-9, 0, 1, 123):
                assert fn(value, 1.0, 2.0) == int(value == 0), (name, code)
        for cc in conditions:
            name = f"float_{cc}"
            code = subprocess.check_output([lens, str(obj), "--decompile",
                                            hex(functions[name])], text=True)
            source, library = root / f"{name}.c", root / f"{name}.so"
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), name)
            fn.argtypes = [ctypes.c_float, ctypes.c_float]
            fn.restype = ctypes.c_uint32
            for left, right in ((1, 2), (2, 1), (1, 1), (float("nan"), 1),
                                (1, float("nan")), (float("inf"), float("inf"))):
                unordered = left != left or right != right
                expected = {"e": unordered or left == right, "ne": not unordered and left != right,
                            "b": unordered or left < right, "ae": not unordered and left >= right,
                            "be": unordered or left <= right, "a": not unordered and left > right,
                            "p": unordered, "np": not unordered, "l": False, "ge": True,
                            "le": unordered or left == right, "g": not unordered and left != right,
                            "s": False, "ns": True, "o": False, "no": True}[cc]
                assert fn(left, right) == int(expected), (cc, left, right, code)
            name = f"self_{cc}"
            code = subprocess.check_output([lens, str(obj), "--decompile",
                                            hex(functions[name])], text=True)
            source, library = root / f"{name}.c", root / f"{name}.so"
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), name)
            fn.argtypes = [ctypes.c_float]
            fn.restype = ctypes.c_uint32
            for value in (0.0, 1.0, float("nan")):
                unordered = value != value
                expected = {"e": True, "ne": False, "b": unordered, "ae": not unordered,
                            "be": True, "a": False, "p": unordered, "np": not unordered,
                            "l": False, "ge": True, "le": True, "g": False,
                            "s": False, "ns": True, "o": False, "no": True}[cc]
                assert fn(value) == int(expected), (cc, value, code)
    print("SIMD flag preservation passed")


if __name__ == "__main__":
    main()
