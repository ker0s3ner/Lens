"""Recompile ARM64 acquire loads and release stores and check their values."""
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
    with tempfile.TemporaryDirectory(prefix="lens-a64-atomic-") as directory:
        root = Path(directory)
        source, binary = root / "probe.c", root / "probe"
        functions = []
        for width, suffix, register in ((8, "b", "w"), (16, "h", "w"),
                                         (32, "", "w"), (64, "", "x")):
            ty = f"uint{width}_t"
            functions += [
                f'__attribute__((noinline,used)) {ty} load{width}({ty} *p) {{ '
                f'{ty} r; __asm__ volatile("ldar{suffix} %{register}0, [%1]" '
                f': "=r"(r) : "r"(p) : "memory"); return r; }}',
                f'__attribute__((noinline,used)) void store{width}({ty} *p, {ty} v) {{ '
                f'__asm__ volatile("stlr{suffix} %{register}1, [%0]" '
                f': : "r"(p), "r"(v) : "memory"); }}',
            ]
        source.write_text("#include <stdint.h>\n" + "\n".join(functions) +
                          "\nint main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for width, scalar in ((8, ctypes.c_uint8), (16, ctypes.c_uint16),
                              (32, ctypes.c_uint32), (64, ctypes.c_uint64)):
            for operation in ("load", "store"):
                name = f"{operation}{width}"
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
                intrinsic = "__atomic_load_n" if operation == "load" else "__atomic_store_n"
                assert intrinsic in code, code
                candidate, library = root / f"{name}.c", root / f"{name}.dylib"
                candidate.write_text("#include <stdint.h>\n" + code)
                subprocess.run([args.cc, "-O2", "-dynamiclib", str(candidate), "-o", str(library)], check=True)
                fn = getattr(ctypes.CDLL(str(library)), "_" + name)
                fn.argtypes = [ctypes.c_void_p] + ([scalar] if operation == "store" else [])
                fn.restype = scalar if operation == "load" else None
                for value in (0, 1, (1 << (width - 1)), (1 << width) - 1):
                    cell = scalar(value if operation == "load" else 0)
                    if operation == "load":
                        assert fn(ctypes.byref(cell)) == value, code
                    else:
                        fn(ctypes.byref(cell), value)
                        assert cell.value == value, code
    print("ARM64 acquire/release loads and stores passed")


if __name__ == "__main__":
    main()
