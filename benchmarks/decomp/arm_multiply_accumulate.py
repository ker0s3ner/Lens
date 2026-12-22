"""Check ARM64 multiply-accumulate destination-width arithmetic."""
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
    with tempfile.TemporaryDirectory(prefix="lens-arm-macc-") as directory:
        root = Path(directory)
        source, binary = root / "probe.c", root / "probe"
        functions = []
        for op in ("madd", "msub", "mneg"):
            for width in (32, 64):
                result = f"uint{width}_t"
                if width == 64:
                    instruction = f"uxtw x9, %w1\\n\\tuxtw x10, %w2\\n\\t{op} %x0, x9, x10"
                    instruction += ", %x3" if op != "mneg" else ""
                    clobbers = ' : "x9", "x10"'
                else:
                    instruction = f"{op} %w0, %w1, %w2" + (", %w3" if op != "mneg" else "")
                    clobbers = ""
                functions.append(
                    f'__attribute__((noinline,used)) {result} probe_{op}_{width}'
                    f'(uint32_t a, uint32_t b, uint64_t c) {{ {result} r; '
                    f'__asm__("{instruction}" : "=r"(r) : "r"(a), "r"(b), "r"(c){clobbers}); return r; }}\n')
        source.write_text("#include <stdint.h>\n" + "".join(functions) + "int main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        values = (0, 1, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff)
        for op in ("madd", "msub", "mneg"):
            for width in (32, 64):
                name = f"probe_{op}_{width}"
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
                candidate, library = root / f"{name}.c", root / f"{name}.dylib"
                candidate.write_text("#include <stdint.h>\n" + code)
                subprocess.run([args.cc, "-dynamiclib", str(candidate), "-o", str(library)], check=True)
                fn = getattr(ctypes.CDLL(str(library)), "_" + name)
                fn.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint64]
                fn.restype = ctypes.c_uint32 if width == 32 else ctypes.c_uint64
                for a in values:
                    for b in values:
                        for c in (0, 1, 0x8000000000000000, 0xffffffffffffffff):
                            expected = a * b + c if op == "madd" else c - a * b if op == "msub" else -a * b
                            assert fn(a, b, c) == expected & ((1 << width) - 1), (name, a, b, c, code)
    print("ARM64 multiply-accumulate boundaries passed")


if __name__ == "__main__":
    main()
