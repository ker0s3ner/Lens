"""Verify signed lookup hints and recompile bounded table returns."""
import argparse
import ctypes
import json
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-lookup-") as tmp:
        root = Path(tmp)
        for arch in ("arm64", "x86_64"):
            binary = root / ("fixture-" + arch)
            subprocess.run([args.cc, "-arch", arch, "-O2", "-g0",
                            str(Path(__file__).with_suffix(".c")), "-o", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            cases = {
                "lookup_signed": ("int32_t", [3, 19, -5, 12, 8, 91, 42, -9]),
                "lookup_wide": ("uint32_t", [0x80000000, 0x12345678, 0xdeadbeef, 0x98765432,
                                              0x76543210, 0xabcdef01, 0x87654321, 0xfedcba98]),
            }
            for name, (result_type, values) in cases.items():
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                assert code.startswith(result_type + " "), code
                symbol = re.search(r"\b(_?" + name + r")\s*\(", code)
                assert symbol, code
                if name == "lookup_signed":
                    table = re.search(r"static const int32_t (lookup_[0-9A-Fa-f]+)\[\] = \{ ([^}]+) \};", code)
                    assert table and [int(v.strip()) for v in table[2].split(",")] == values, code
                    assert table[1] + "[" in code and "&unk_" not in code, code
                else:
                    table = re.search(r"static const uint32_t (lookup_[0-9A-Fa-f]+)\[\] = \{ ([^}]+) \};", code)
                    assert table and [int(v.strip().removesuffix("u")) for v in table[2].split(",")] == values, code
                    assert table[1] + "[" in code and "&unk_" not in code, code
                source, library = root / (arch + name + ".c"), root / (arch + name + ".so")
                source.write_text("#include <stdint.h>\n" + code)
                subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
                fn = getattr(ctypes.CDLL(str(library)), symbol.group(1))
                fn.argtypes = [ctypes.c_uint32]
                fn.restype = ctypes.c_int32 if result_type == "int32_t" else ctypes.c_uint32
                for index in [*range(12), 0x80000000, 0xffffffff]:
                    assert fn(index) == (values[index] if index < len(values) else 0), (name, index, code)
    print("Signed and wide lookup return types and behavior passed")


if __name__ == "__main__":
    main()
