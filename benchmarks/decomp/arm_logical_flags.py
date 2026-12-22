"""Check ARM64 logical shifts and NZCV conditions by recompiling pseudocode."""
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
    cases = [(width, op, shift, cc) for width in (32, 64)
             for op in ("ands", "bics", "tst")
             for shift in ("lsl", "lsr", "asr", "ror")
             for cc in ("eq", "mi", "lt", "cs", "vs")]
    with tempfile.TemporaryDirectory(prefix="lens-logical-flags-") as directory:
        root = Path(directory)
        assembly, main_source, binary = root / "probe.s", root / "main.c", root / "probe"
        functions = []
        for width, op, shift, cc in cases:
            name = f"probe_{width}_{op}_{shift}_{cc}"
            reg = "w" if width == 32 else "x"
            operands = f"{reg}0,{reg}1,{shift} #7"
            instruction = f"{op} {'' if op == 'tst' else reg + '2,'}{operands}"
            functions.append(f".globl _{name}\n.p2align 2\n_{name}:\n {instruction}\n cset w0,{cc}\n ret\n")
        assembly.write_text(".text\n" + "".join(functions))
        main_source.write_text("int main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", str(assembly), str(main_source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for width, op, shift, cc in cases:
            name = f"probe_{width}_{op}_{shift}_{cc}"
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            source, library = root / "check.c", root / (name + ".so")
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            fn.restype = ctypes.c_uint32
            mask = (1 << width) - 1
            for a in (0, 1, 0x80000000, 0x8000000000000000, mask):
                for b in (0, 1, 0x80000000, 0x8000000000000000, mask):
                    a, b = a & mask, b & mask
                    signed = b - (1 << width) if b >> (width - 1) else b
                    shifted = {"lsl": b << 7, "lsr": b >> 7, "asr": signed >> 7,
                               "ror": (b >> 7) | (b << (width - 7))}[shift] & mask
                    result = a & (~shifted if op == "bics" else shifted) & mask
                    negative = bool(result >> (width - 1))
                    expected = {"eq": result == 0, "mi": negative, "lt": negative,
                                "cs": False, "vs": False}[cc]
                    assert fn(a, b) == expected, (name, a, b, expected, code)
    print("ARM64 logical flags and shifted operands passed")


if __name__ == "__main__":
    main()
