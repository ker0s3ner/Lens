"""Check ARM64 widening shifts consumed by scalar integer-to-float conversions."""
import argparse
import ctypes
import json
import platform
from pathlib import Path
import subprocess
import struct
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    if sys.platform != "darwin" or platform.machine() != "arm64":
        print("ARM64 execution requires Apple Silicon macOS")
        return
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-widen-scalar-") as directory:
        root = Path(directory)
        assembly = [".text"]
        cases = []
        for bits, shape, narrow, scalar in ((16, "4s", "4h", "s"), (32, "2d", "2s", "d")):
            for signed in (False, True):
                for high in (False, True):
                    for shift in (0, bits - 1):
                        name = f"probe_{bits}_{int(signed)}_{int(high)}_{shift}"
                        op, conv = ("sshll", "scvtf") if signed else ("ushll", "ucvtf")
                        source_shape = ("8h" if bits == 16 else "4s") if high else narrow
                        assembly.extend([f".globl _{name}", ".p2align 2", f"_{name}:",
                                         " ldr q0, [x0]" if high else " ldr d0, [x0]",
                                         f" {op}{'2' if high else ''} v0.{shape}, v0.{source_shape}, #{shift}",
                                         f" {conv} {scalar}0, {scalar}0", " ret"])
                        cases.append((name, bits, signed, high, shift))
        asm, main_source, binary = root / "probe.s", root / "main.c", root / "probe"
        asm.write_text("\n".join(assembly) + "\n")
        main_source.write_text("int main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", str(asm), str(main_source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for name, bits, signed, high, shift in cases:
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            assert "__a64_vector_" not in code, (name, code)
            candidate, library = root / f"{name}.c", root / f"{name}.dylib"
            candidate.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-arch", "arm64", "-dynamiclib", str(candidate), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            fn.argtypes = [ctypes.c_void_p]
            fn.restype = ctypes.c_float if bits == 16 else ctypes.c_double
            for value in (0, 1, (1 << (bits - 1)) - 1, 1 << (bits - 1), (1 << bits) - 1):
                low = value | (0x1234 << bits)
                data = ctypes.create_string_buffer(struct.pack("<QQ", 0xDEADBEEF if high else low, low if high else 0))
                expected = value - (1 << bits) if signed and value & (1 << (bits - 1)) else value
                expected = float(expected << shift)
                if bits == 16:
                    expected = ctypes.c_float(expected).value
                assert fn(ctypes.byref(data)) == expected, (name, value, expected, code)
    print("ARM64 scalar widening conversions passed")


if __name__ == "__main__":
    main()
