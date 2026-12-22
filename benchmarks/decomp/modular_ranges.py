"""Check recovered unsigned range arithmetic with undefined-behavior checks."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

SOURCE = """
#include <stdint.h>
__attribute__((noinline, used)) int unsigned_range(uint64_t x) {
    return x > 7 && x < 200;
}
int main(void) { return 0; }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-modular-range-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        source.write_text(SOURCE)
        for arch in ("arm64", "x86_64"):
            subprocess.run([args.cc, "-arch", arch, "-O2", str(source), "-o", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "unsigned_range")
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
            symbol = re.search(r"\b(_?unsigned_range)\s*\(", code).group(1)
            candidate, executable = root / "candidate.c", root / "candidate"
            candidate.write_text("#include <stdint.h>\n" + code + f"""
int main(void) {{
    uint64_t cases[] = {{0, 7, 8, 199, 200, UINT64_C(1)<<63, UINT64_MAX}};
    for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); ++i) {{
        uint64_t x = cases[i];
        if ({symbol}(x) != (x > 7 && x < 200)) return 1;
    }}
    return 0;
}}
""")
            subprocess.run([args.cc, "-fsanitize=undefined", "-fno-sanitize-recover=all",
                            str(candidate), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True, timeout=5)
    print("Modular range behavior passed under UBSan")


if __name__ == "__main__":
    main()
