"""Check numeric constants that coincide with named image addresses."""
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
    with tempfile.TemporaryDirectory(prefix="lens-literals-") as tmp:
        root = Path(tmp)
        source, binary, reference = root / "probe.c", root / "probe", root / "reference.dylib"
        source.write_text("""
#include <stdint.h>
__attribute__((noinline,used)) uint64_t add_wide(uint32_t x) { return x + UINT64_C(0x100000000); }
__attribute__((noinline,used)) uint64_t select_wide(int x, uint32_t y) { return x ? UINT64_C(0x100000000) : y; }
__attribute__((noinline,used)) uint64_t mask_wide(uint64_t x) { return x & UINT64_C(0x1FFFFFFFF); }
int main(void) { return 0; }
""")
        subprocess.run([args.cc, "-dynamiclib", str(source), "-o", str(reference)], check=True)
        ref = ctypes.CDLL(str(reference))
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        lens = str(args.lens.resolve())
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for name, types, inputs in (
            ("add_wide", [ctypes.c_uint32], [(0,), (1,), (0xFFFFFFFF,)]),
            ("select_wide", [ctypes.c_int, ctypes.c_uint32], [(0, 0), (0, 0xFFFFFFFF), (1, 42)]),
            ("mask_wide", [ctypes.c_uint64], [(0,), (0xFFFFFFFFFFFFFFFF,), (0x200000001,)]),
        ):
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
            assert "__mh_execute_header" not in code, code
            candidate, library = root / f"{name}.c", root / f"{name}.dylib"
            candidate.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-dynamiclib", str(candidate), "-o", str(library)], check=True)
            actual, expected = getattr(ctypes.CDLL(str(library)), "_" + name), getattr(ref, name)
            for fn in (actual, expected):
                fn.argtypes, fn.restype = types, ctypes.c_uint64
            for values in inputs:
                assert actual(*values) == expected(*values), (name, values, code)
    print("Numeric image-address collisions passed")


if __name__ == "__main__":
    main()
