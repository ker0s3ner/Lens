"""Recompile paired ARM64 compare-and-swap and check both observed halves."""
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
    with tempfile.TemporaryDirectory(prefix="lens-casp-") as directory:
        root = Path(directory)
        assembly, main_c, binary = root / "probe.s", root / "main.c", root / "probe"
        cases, lines = [], [".text", ".arch armv8.1-a+lse"]
        for width, reg in ((32, "w"), (64, "x")):
            for suffix in ("", "a", "l", "al"):
                for half in (0, 1):
                    name = f"pair_{width}_{suffix or 'relaxed'}_{half}"
                    lines += [f".globl _{name}", f"_{name}:",
                              f" mov {reg}6, {reg}1", f" mov {reg}7, {reg}2",
                              f" mov {reg}8, {reg}3", f" mov {reg}9, {reg}4",
                              f" casp{suffix} {reg}6, {reg}7, {reg}8, {reg}9, [x0]",
                              f" mov {reg}0, {reg}{6 + half}", " ret"]
                    cases.append((name, width, half))
        assembly.write_text("\n".join(lines) + "\n")
        main_c.write_text("int main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", "-march=armv8.1-a+lse", str(assembly),
                        str(main_c), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for name, width, half in cases:
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            assert "__atomic_compare_exchange_n" in code, (name, code)
            candidate, library = root / f"{name}.c", root / f"{name}.dylib"
            candidate.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-O2", "-dynamiclib", str(candidate), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            scalar = ctypes.c_uint32 if width == 32 else ctypes.c_uint64
            fn.argtypes, fn.restype = [ctypes.c_void_p] + [scalar] * 4, scalar
            mask = (1 << width) - 1
            for old, expected, desired in (((1, 2), (1, 2), (3, 4)),
                                           ((1, 2), (0, 2), (3, 4)),
                                           ((1, 2), (1, 0), (3, 4)),
                                           ((mask, 0), (mask, 0), (0, mask))):
                # Paired atomics require alignment to the total pair width.
                storage = ctypes.create_string_buffer(32)
                alignment = width // 4
                address = (ctypes.addressof(storage) + alignment - 1) & -alignment
                cell = (scalar * 2).from_address(address)
                cell[:] = old
                result = fn(cell, *expected, *desired)
                assert (result, tuple(cell)) == (old[half], desired if old == expected else old), (name, code, result, tuple(cell))
    print("ARM64 paired compare-and-swap passed")


if __name__ == "__main__":
    main()
