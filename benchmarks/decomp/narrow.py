"""Check narrow-load signatures and sampled behavior after recompilation."""
import argparse
import ctypes
import json
import re
import subprocess
import tempfile
from pathlib import Path

CASES = {
    "signed_byte": (ctypes.c_int8, "int8_t", (-128, -1, 0, 1, 127)),
    "signed_half": (ctypes.c_int16, "int16_t", (-32768, -1, 0, 1, 32767)),
    "unsigned_byte": (ctypes.c_uint8, "uint8_t", (0, 1, 127, 128, 255)),
    "unsigned_half": (ctypes.c_uint16, "uint16_t", (0, 1, 32767, 32768, 65535)),
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--arch")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    source = Path(__file__).with_name("narrow.c")
    with tempfile.TemporaryDirectory(prefix="lens-narrow-") as tmp:
        root = Path(tmp)
        reference = root / "reference.so"
        subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(reference)], check=True)
        ref = ctypes.CDLL(str(reference))
        for opt in ("-O0", "-O2"):
            binary = root / "fixture"
            arch = ["-arch", args.arch] if args.arch else []
            subprocess.run([args.cc, *arch, opt, "-g0", str(source), "-o", str(binary)], check=True)
            analysis = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            functions = {f["name"].lstrip("_"): f["start"] for f in analysis["function_records"]}
            for name, (ctype, pointee, values) in CASES.items():
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                signature = code.splitlines()[0]
                if not re.search(r"^(?:u?int32_t|unsigned int|int)\s+.*\b" + pointee + r"\s*\*", signature):
                    raise AssertionError((opt, name, signature))
                symbol = re.search(r"\b(_?" + name + r")\s*\(", signature).group(1)
                candidate_src = root / f"{name}{opt}.c"
                library = root / f"{name}{opt}.so"
                candidate_src.write_text("#include <stdint.h>\n" + code)
                subprocess.run([args.cc, "-shared", "-fPIC", str(candidate_src), "-o", str(library)], check=True)
                actual = getattr(ctypes.CDLL(str(library)), symbol)
                expected = getattr(ref, name)
                for fn in (actual, expected):
                    fn.argtypes = [ctypes.POINTER(ctype)]
                    fn.restype = ctypes.c_uint32 if name.startswith("unsigned") else ctypes.c_int32
                for value in values:
                    item = ctype(value)
                    if actual(ctypes.byref(item)) != expected(ctypes.byref(item)):
                        raise AssertionError((opt, name, value))
                print(opt, name, "passed")


if __name__ == "__main__":
    main()
