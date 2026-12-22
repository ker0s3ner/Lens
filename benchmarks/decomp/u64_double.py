"""Recompile the x86-64 SSE2 unsigned-to-double conversion idiom."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

SOURCE = """
#include <stdint.h>
__attribute__((noinline,used)) double convert(uint64_t a) { return (double)a; }
__attribute__((noinline,used)) double combine(double a, uint64_t b) { return a + (double)b; }
int main(void) { return 0; }
"""

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-u64-double-") as tmp:
        root = Path(tmp)
        source, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        source.write_text(SOURCE)
        subprocess.run([args.cc, "-arch", "x86_64", "-O2", "-g", "-c", str(source), "-o", str(obj)], check=True)
        subprocess.run([args.cc, "-arch", "x86_64", "-g", str(obj), "-o", str(binary)], check=True)
        subprocess.run(["dsymutil", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        for name in ("convert", "combine"):
            address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == name)
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
            symbol = re.search(r"\b(_?" + name + r")\s*\(", code).group(1)
            assert "(uint64_t)" in code and "(double)" in code, code
            call = f"{symbol}(v)" if name == "convert" else f"{symbol}(0.25, v)"
            expected = "(double)v" if name == "convert" else "0.25 + (double)v"
            candidate = root / "candidate.c"
            candidate.write_text("#include <stdint.h>\n" + code + f"""
int main(void) {{
    uint64_t values[] = {{0, 1, 0xffffffff, 0x100000000ULL, 0x1fffffffffffffULL,
        0x20000000000001ULL, 0x7fffffffffffffffULL, 0x8000000000000000ULL,
        0xffffffffffffffffULL}};
    for (unsigned i = 0; i < sizeof(values)/sizeof(values[0]); ++i) {{
        uint64_t v = values[i];
        if ({call} != ({expected})) return 1;
    }}
    return 0;
}}
""")
            exe = root / "candidate"
            subprocess.run([args.cc, "-O2", str(candidate), "-o", str(exe)], check=True)
            assert subprocess.run([str(exe)], timeout=5).returncode == 0, code
    print("SSE2 unsigned-to-double conversion behavior passed")

if __name__ == "__main__":
    main()
