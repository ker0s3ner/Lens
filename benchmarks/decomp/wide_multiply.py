"""Check recovered wide multiply types and high-half behavior."""
import argparse
import ctypes
import json
from pathlib import Path
import re
import subprocess
import tempfile

SOURCE = """
#include <stdint.h>
__attribute__((noinline, used)) uint64_t unsigned_high(uint64_t a, uint64_t b) {
    return (uint64_t)(((unsigned __int128)a * b) >> 64);
}
__attribute__((noinline, used)) int64_t signed_high(int64_t a, int64_t b) {
    return (int64_t)(((__int128)a * b) >> 64);
}
int main(void) { return 0; }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-wide-mul-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        source.write_text(SOURCE)
        for arch in ("arm64", "x86_64"):
            subprocess.run([args.cc, "-arch", arch, "-O2", str(source), "-o", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            for name, ty, ctype in (("unsigned_high", "uint64_t", ctypes.c_uint64),
                                    ("signed_high", "int64_t", ctypes.c_int64)):
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == name)
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                assert re.search(rf"\({ty}\s+a1,\s*{ty}\s+a2\)", code), (arch, name, code)
                symbol = re.search(r"\b(_?" + name + r")\s*\(", code).group(1)
                candidate, library = root / "candidate.c", root / f"{arch}-{name}.so"
                candidate.write_text("#include <stdint.h>\n" + code)
                subprocess.run([args.cc, "-shared", "-fPIC", "-fwrapv", str(candidate), "-o", str(library)], check=True)
                fn = getattr(ctypes.CDLL(str(library)), symbol)
                fn.argtypes, fn.restype = [ctype, ctype], ctype
                values = [0, 1, 2, (1 << 63) - 1, 1 << 63, (1 << 64) - 1]
                for a in values:
                    for b in values:
                        expected = ctype((ctype(a).value * ctype(b).value) >> 64).value
                        assert fn(ctype(a).value, ctype(b).value) == expected, (arch, name, a, b, code)
    print("Wide multiply types and behavior passed")


if __name__ == "__main__":
    main()
