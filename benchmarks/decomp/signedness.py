"""Check width-matched signed and unsigned pointer interpretations."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-signedness-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("""
#include <stdint.h>
__attribute__((noinline, used)) int unsigned_cmp(uint32_t *p, uint32_t x) { return *p < x; }
__attribute__((noinline, used)) int signed_cmp(int32_t *p, int32_t x) { return *p < x; }
__attribute__((noinline, used)) uint32_t unsigned_div(uint32_t *p, uint32_t x) { return *p / (x | 1); }
__attribute__((noinline, used)) int32_t signed_div(int32_t *p, int32_t x) { return *p / (x | 1); }
__attribute__((noinline, used)) uint64_t wide_div(uint64_t *p, uint64_t x) { return *p / (x | 1); }
__attribute__((noinline, used)) int unsigned_scalar_cmp(uint32_t a, uint32_t b) { return a < b; }
__attribute__((noinline, used)) int signed_scalar_cmp(int32_t a, int32_t b) { return a < b; }
__attribute__((noinline, used)) uint32_t unsigned_scalar_div(uint32_t a, uint32_t b) { return a / (b | 1); }
__attribute__((noinline, used)) uint32_t barrier(uint32_t x) { return x * 7; }
__attribute__((noinline, used)) uint32_t cross_unsigned(uint32_t *p, uint32_t x, int flag) {
    if (flag) x = barrier(x);
    return *p / (x | 1);
}
__attribute__((noinline, used)) int32_t cross_signed_byte(int8_t *p, uint32_t x, int flag) {
    if (flag) x = barrier(x);
    return (int32_t)*p + (int32_t)(x & 7);
}
__attribute__((noinline, used)) int32_t cross_signed_half(int16_t *p, uint32_t x, int flag) {
    if (flag) x = barrier(x);
    return (int32_t)*p + (int32_t)(x & 7);
}
int main(void) { return 0; }
""")
        arches = ["arm64", "x86_64"] if sys.platform == "darwin" else [None]
        expected = {"unsigned_cmp": "uint32_t", "signed_cmp": "int32_t",
                    "unsigned_div": "uint32_t", "signed_div": "int32_t", "wide_div": "uint64_t",
                    "cross_unsigned": "uint32_t", "cross_signed_byte": "int8_t",
                    "cross_signed_half": "int16_t"}
        for arch in arches:
            for opt in ("-O0", "-O2"):
                flags = ["-arch", arch] if arch else []
                subprocess.run([args.cc, *flags, opt, "-g0", str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
                for name, ty in expected.items():
                    output = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                    signature = output.splitlines()[0]
                    assert re.search(rf"\b{ty}\s*\*\s*a1\b", signature), (name, signature, output)
                if opt == "-O2":
                    for name, ty in (("unsigned_scalar_cmp", "uint32_t"), ("signed_scalar_cmp", "int32_t")):
                        output = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                        signature = output.splitlines()[0]
                        assert re.search(rf"\({ty}\s+a1,\s*{ty}\s+a2\)", signature), (name, signature, output)
                    output = subprocess.check_output([lens, str(binary), "--decompile", hex(functions["unsigned_scalar_div"])], text=True)
                    assert re.search(r"\(uint32_t\s+a1\b", output.splitlines()[0]), output
                    assert output.splitlines()[0].startswith("uint32_t "), output
                print(arch or "host", opt, "pointer signedness passed")


if __name__ == "__main__":
    main()
