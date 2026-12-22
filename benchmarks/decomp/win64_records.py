"""Cross-compile Win64 record functions and execute recovered C on the host."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

DECL = """
#include <stdint.h>
typedef unsigned long long __m128 __attribute__((vector_size(16), aligned(1)));
typedef unsigned int uint32_t;
struct Pair { uint32_t a, b; };
struct FloatInt { float a; uint32_t b; };
struct FloatPair { float a, b; };
struct Nested { struct Pair pair; };
struct Big { unsigned long long a, b, c; };
struct BigMixed { double a; float b; uint32_t c; unsigned long long d; };
struct __attribute__((packed)) Packed4 { unsigned char a; unsigned short b; unsigned char c; };
struct __attribute__((packed)) Packed8 { unsigned char a; float b; unsigned short c; unsigned char d; };
struct __attribute__((packed)) Packed3 { unsigned char a; unsigned short b; };
struct __attribute__((packed)) Packed5 { uint32_t a; unsigned char b; };
struct __attribute__((packed)) Packed7 { unsigned char a; uint32_t b; unsigned short c; };
"""
SOURCE = DECL + """
__attribute__((noinline,used)) int anchor(int a) { return a + 1; }
__attribute__((noinline,used)) uint32_t pair_arg(struct Pair p, uint32_t c) { return p.a + (p.b ^ c); }
__attribute__((noinline,used)) struct Pair pair_ret(uint32_t a, uint32_t b) { return (struct Pair){a+1,b^3}; }
__attribute__((noinline,used)) float mixed_arg(struct FloatInt p, float c) { return p.a + c + (float)(p.b & 1); }
__attribute__((noinline,used)) struct FloatInt mixed_ret(float a, uint32_t b) { return (struct FloatInt){a,b}; }
__attribute__((noinline,used)) float float_pair_arg(struct FloatPair p, float c) { return p.a + p.b * 2 + c; }
__attribute__((noinline,used)) uint32_t nested_arg(struct Nested p, uint32_t c) { return p.pair.a ^ p.pair.b ^ c; }
__attribute__((noinline,used)) unsigned int packed4_arg(struct Packed4 p, unsigned int c) { return p.a + p.b + p.c + c; }
__attribute__((noinline,used)) float packed8_arg(struct Packed8 p, float c) { return p.b + p.a + p.c + p.d + c; }
__attribute__((noinline,used)) struct Packed4 make_packed4(unsigned char a,unsigned short b,unsigned char c) { return (struct Packed4){a,b,c}; }
__attribute__((noinline,used)) struct Packed8 make_packed8(unsigned char a,float b,unsigned short c,unsigned char d) { return (struct Packed8){a,b,c,d}; }
__attribute__((noinline,used)) unsigned int packed3_arg(struct Packed3 p, unsigned int c) { return p.a + p.b + c; }
__attribute__((noinline,used)) unsigned int packed5_arg(struct Packed5 p, unsigned int c) { return p.a ^ p.b ^ c; }
__attribute__((noinline,used)) unsigned int packed7_arg(struct Packed7 p, unsigned int c) { return p.a + p.b + p.c + c; }
__attribute__((noinline,used)) unsigned int packed_stack(unsigned int a,unsigned int b,unsigned int c,unsigned int d,struct Packed3 p) {
    return a+b+c+d+p.a+p.b;
}
__attribute__((noinline,used)) struct Packed5 make_packed5(uint32_t a,unsigned char b) { return (struct Packed5){a,b}; }
__attribute__((noinline,used)) struct Packed3 make_packed3(unsigned char a, unsigned short b) { return (struct Packed3){a,b}; }
__attribute__((noinline,used)) struct BigMixed make_big_mixedret(double a, float b, uint32_t c, unsigned long long d) { return (struct BigMixed){a,b,c,d}; }
__attribute__((noinline,used)) struct Big make_big_cond(unsigned long long a, unsigned long long b) {
    if (a & 1) return (struct Big){a,b,7};
    return (struct Big){b,a,9};
}
__attribute__((noinline,used)) struct Big make_big_mixed(struct FloatInt p, float c, unsigned long long d) {
    return (struct Big){p.b, (unsigned long long)(p.a + c), d};
}
__attribute__((noinline,used)) struct Big make_big_zero(void) { return (struct Big){1,2,3}; }
__attribute__((noinline,used)) struct Big make_big(unsigned long long a, unsigned long long b, unsigned long long c) { return (struct Big){a+1,b^3,c+5}; }
__attribute__((noinline,used)) struct Big make_big_stack(unsigned long long a,unsigned long long b,unsigned long long c,unsigned long long d) { return (struct Big){a+b,c,d}; }
__attribute__((noinline,used)) struct Big make_big_copy(struct Big p, unsigned long long c) { p.b += c; return p; }
__attribute__((noinline,used)) unsigned long long big_arg(struct Big p, unsigned long long c) { return p.a + (p.b ^ p.c) + c; }
__attribute__((noinline,used)) unsigned long long big_mutate(struct Big p) { p.b += 5; return p.a + p.b + p.c; }
__attribute__((noinline,used)) unsigned long long big_stack(uint32_t a,uint32_t b,uint32_t c,uint32_t d,struct Big p) { return a+b+c+d+p.a+p.b+p.c; }
__attribute__((noinline,used)) uint32_t stack_arg(uint32_t a, uint32_t b, uint32_t c, uint32_t d, struct Pair p) {
    return a+b+c+d+(p.a ^ p.b);
}
"""

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    cases = (
        ("pair_arg", "(struct Pair){7,9}, 3", "r != 17"),
        ("pair_ret", "7, 9", "r.a != 8 || r.b != 10"),
        ("mixed_arg", "(struct FloatInt){2.5f, 3}, 4.0f", "r != 7.5f"),
        ("mixed_ret", "2.5f, 3", "r.a != 2.5f || r.b != 3"),
        ("float_pair_arg", "(struct FloatPair){2,4}, 3", "r != 13.0f"),
        ("nested_arg", "(struct Nested){{7,9}}, 3", "r != 13"),
        ("packed4_arg", "(struct Packed4){7,300,9}, 4", "r != 320"),
        ("packed8_arg", "(struct Packed8){2,3.5f,4,5}, 1.0f", "r != 15.5f"),
        ("make_packed4", "7,300,9", "r.a != 7 || r.b != 300 || r.c != 9"),
        ("make_packed8", "2,3.5f,4,5", "r.a != 2 || r.b != 3.5f || r.c != 4 || r.d != 5"),
        ("packed3_arg", "(struct Packed3){7,300}, 4", "r != 311"),
        ("packed5_arg", "(struct Packed5){7,3}, 4", "r != 0"),
        ("packed7_arg", "(struct Packed7){7,300,9}, 4", "r != 320"),
        ("packed_stack", "1,2,3,4,(struct Packed3){7,300}", "r != 317"),
        ("make_packed5", "123456,7", "r.a != 123456 || r.b != 7"),
        ("make_packed3", "7,300", "r.a != 7 || r.b != 300"),
        ("make_big_mixedret", "2.5,3.5f,4,5", "r.a != 2.5 || r.b != 3.5f || r.c != 4 || r.d != 5"),
        ("make_big_cond", "7,9", "r.a != 7 || r.b != 9 || r.c != 7"),
        ("make_big_cond", "6,9", "r.a != 9 || r.b != 6 || r.c != 9"),
        ("make_big_mixed", "(struct FloatInt){2.5f,3}, 4.0f, 9", "r.a != 3 || r.b != 6 || r.c != 9"),
        ("make_big_zero", "", "r.a != 1 || r.b != 2 || r.c != 3"),
        ("make_big", "7,9,3", "r.a != 8 || r.b != 10 || r.c != 8"),
        ("make_big_stack", "1,2,3,4", "r.a != 3 || r.b != 3 || r.c != 4"),
        ("make_big_copy", "(struct Big){7,9,3}, 4", "r.a != 7 || r.b != 13 || r.c != 3"),
        ("big_arg", "(struct Big){7,9,3}, 4", "r != 21"),
        ("big_mutate", "(struct Big){7,9,3}", "r != 24"),
        ("big_stack", "1,2,3,4,(struct Big){7,9,3}", "r != 29"),
        ("stack_arg", "1, 2, 3, 4, (struct Pair){7,9}", "r != 24"),
    )
    with tempfile.TemporaryDirectory(prefix="lens-win64-records-") as tmp:
        root = Path(tmp)
        src, obj = root / "probe.c", root / "probe.o"
        src.write_text(SOURCE)
        for opt in ("-O0", "-O2"):
            subprocess.run([args.cc, "-target", "x86_64-w64-windows-gnu", opt, "-g", "-c", str(src), "-o", str(obj)], check=True)
            report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
            for name, call, check in cases:
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == name)
                code = subprocess.check_output([lens, str(obj), "--decompile", hex(address)], text=True)
                symbol = re.search(r"\b(_?" + name + r")\s*\(", code).group(1)
                result_type = "struct Packed4" if name == "make_packed4" else "struct Packed8" if name == "make_packed8" else "float" if name == "packed8_arg" else "struct Packed5" if name == "make_packed5" else "struct Packed3" if name == "make_packed3" else "struct BigMixed" if name == "make_big_mixedret" else "struct Big" if name.startswith("make_big") else "unsigned long long" if name.startswith("big_") else "struct Pair" if name == "pair_ret" else "struct FloatInt" if name == "mixed_ret" else "float" if name in ("mixed_arg", "float_pair_arg") else "uint32_t"
                candidate = root / "candidate.c"
                candidate.write_text(DECL + code + f"\nint main(void) {{ {result_type} r = {symbol}({call}); return {check}; }}\n")
                exe = root / "candidate"
                subprocess.run([args.cc, "-fwrapv", str(candidate), "-o", str(exe)], check=True)
                assert subprocess.run([str(exe)], timeout=5).returncode == 0, (opt, name, code)
    print("Win64 record entry and return behavior passed")

if __name__ == "__main__":
    main()
