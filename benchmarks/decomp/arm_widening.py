"""Check ARM64 widening multiply and multiply-accumulate semantics."""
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
    ops = ("smull", "umull", "smaddl", "umaddl", "smsubl", "umsubl")
    with tempfile.TemporaryDirectory(prefix="lens-wide-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        functions = []
        for op in ops:
            accumulate = not op.endswith("mull")
            inputs = '"r"(a), "r"(b)' + (', "r"(c)' if accumulate else "")
            operands = "%x0, %w1, %w2" + (", %x3" if accumulate else "")
            functions.append(f'__attribute__((noinline,used)) uint64_t probe_{op}(uint32_t a, uint32_t b, uint64_t c) {{'
                             f' uint64_t r; __asm__("{op} {operands}" : "=r"(r) : {inputs}); return r; }}\n')
        source.write_text("#include <stdint.h>\n" + "".join(functions) + "int main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for op in ops:
            name = "probe_" + op
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            candidate, library = root / f"{op}.c", root / f"{op}.dylib"
            candidate.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-dynamiclib", str(candidate), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            fn.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint64]
            fn.restype = ctypes.c_uint64
            values = (0, 1, 2, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff)
            for a in values:
                for b in values:
                    left, right = a, b
                    if op.startswith("s"):
                        left = a - (1 << 32) if a & (1 << 31) else a
                        right = b - (1 << 32) if b & (1 << 31) else b
                    for c in (0, 1, 0xffffffffffffffff, 0x8000000000000000):
                        product = left * right
                        expected = product if op.endswith("mull") else (c - product if op.endswith("subl") else product + c)
                        assert fn(a, b, c) == expected & 0xffffffffffffffff, (op, a, b, c, expected, code)
    print("ARM64 widening multiplication boundaries passed")


if __name__ == "__main__":
    main()
