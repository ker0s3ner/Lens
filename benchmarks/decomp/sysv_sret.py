"""Recompile SysV AMD64 memory-class record returns."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

DECL = """
#include <stdint.h>
struct Big { uint64_t a, b, c; };
struct __attribute__((packed)) Unaligned { uint8_t a; uint32_t b; };
"""
SOURCE = DECL + """
__attribute__((noinline,used)) struct Big make_big(uint64_t a,uint64_t b,uint64_t c) {
    return (struct Big){a+1,b^3,c+5};
}
__attribute__((noinline,used)) struct Big conditional(uint64_t a,uint64_t b) {
    if (a & 1) return (struct Big){a,b,7};
    return (struct Big){b,a,9};
}
__attribute__((noinline,used)) struct Big copy_big(struct Big p,uint64_t c) {
    p.b += c;
    return p;
}
__attribute__((noinline,used)) struct Big many(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,uint64_t g) {
    return (struct Big){a+b,c+d,e+f+g};
}
__attribute__((noinline,used)) uint32_t unaligned_arg(struct Unaligned p,uint32_t c) {
    return p.a + p.b + c;
}
__attribute__((noinline,used)) uint32_t unaligned_stack(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,struct Unaligned p,uint32_t g) {
    return a+b+c+d+e+f+p.a+p.b+g;
}
__attribute__((noinline,used)) struct Unaligned unaligned(uint8_t a,uint32_t b) {
    return (struct Unaligned){a,b};
}
int main(void) { return 0; }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    cases = (
        ("make_big", "struct Big", "7,9,3", "r.a != 8 || r.b != 10 || r.c != 8"),
        ("conditional", "struct Big", "6,9", "r.a != 9 || r.b != 6 || r.c != 9"),
        ("conditional", "struct Big", "7,9", "r.a != 7 || r.b != 9 || r.c != 7"),
        ("copy_big", "struct Big", "(struct Big){7,9,3},4", "r.a != 7 || r.b != 13 || r.c != 3"),
        ("many", "struct Big", "1,2,3,4,5,6,7", "r.a != 3 || r.b != 7 || r.c != 18"),
        ("unaligned_arg", "uint32_t", "(struct Unaligned){7,123456},4", "r != 123467"),
        ("unaligned_stack", "uint32_t", "1,2,3,4,5,6,(struct Unaligned){7,300},8", "r != 336"),
        ("unaligned", "struct Unaligned", "7,123456", "r.a != 7 || r.b != 123456"),
    )
    with tempfile.TemporaryDirectory(prefix="lens-sysv-sret-") as tmp:
        root = Path(tmp)
        src, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        src.write_text(SOURCE)
        for opt in ("-O0", "-O2"):
            subprocess.run([args.cc, "-arch", "x86_64", opt, "-fno-vectorize", "-fno-slp-vectorize",
                            "-g", "-c", str(src), "-o", str(obj)], check=True)
            subprocess.run([args.cc, "-arch", "x86_64", "-g", str(obj), "-o", str(binary)], check=True)
            subprocess.run(["dsymutil", str(binary)], check=True, stdout=subprocess.DEVNULL)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            for name, ty, call, check in cases:
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == name)
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                symbol = re.search(r"\b(_?" + name + r")\s*\(", code).group(1)
                candidate = root / "candidate.c"
                candidate.write_text(DECL + code + f"\nint main(void) {{ {ty} r = {symbol}({call}); return {check}; }}\n")
                exe = root / "candidate"
                subprocess.run([args.cc, "-fwrapv", str(candidate), "-o", str(exe)], check=True)
                assert subprocess.run([str(exe)], timeout=5).returncode == 0, (opt, name, code)
    print("SysV memory-class return behavior passed")


if __name__ == "__main__":
    main()
