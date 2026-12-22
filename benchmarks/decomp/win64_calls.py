"""Recompile callers with Win64 small-record arguments."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
from win64_records import DECL, SOURCE

WRAPPERS = """
__attribute__((noinline,used)) uint32_t wrap_pair(uint32_t a, uint32_t b, uint32_t c) {
    return pair_arg((struct Pair){a,b}, c) + 1;
}
__attribute__((noinline,used)) float wrap_mixed(float a, uint32_t b, float c) {
    return mixed_arg((struct FloatInt){a,b}, c) + 1.0f;
}
__attribute__((noinline,used)) float wrap_float_pair(float a, float b, float c) {
    return float_pair_arg((struct FloatPair){a,b}, c) + 1.0f;
}
__attribute__((noinline,used)) uint32_t wrap_nested(uint32_t a, uint32_t b, uint32_t c) {
    return nested_arg((struct Nested){{a,b}}, c) + 1;
}
__attribute__((noinline,used)) unsigned long long wrap_big(unsigned long long a, unsigned long long b, unsigned long long c, unsigned long long d) {
    return big_arg((struct Big){a,b,c}, d) + 1;
}
__attribute__((noinline,used)) unsigned long long wrap_big_stack(uint32_t a, uint32_t b, uint32_t c) {
    return big_stack(1,2,3,4,(struct Big){a,b,c}) + 1;
}
__attribute__((noinline,used)) double use_big_mixed(double a,float b,uint32_t c,unsigned long long d) {
    struct BigMixed p = make_big_mixedret(a,b,c,d);
    return p.a + (double)p.b + (double)(int)p.c;
}
__attribute__((noinline,used)) struct Big forward_big(unsigned long long a,unsigned long long b,unsigned long long c) {
    return make_big(a,b,c);
}
__attribute__((noinline,used)) unsigned long long use_big(unsigned long long a,unsigned long long b,unsigned long long c) {
    struct Big p = make_big(a,b,c);
    return p.a + p.b + p.c;
}
__attribute__((noinline,used)) unsigned int wrap_packed4(unsigned char a,unsigned short b,unsigned char c,unsigned int d) {
    return packed4_arg((struct Packed4){a,b,c},d) + 1;
}
__attribute__((noinline,used)) float wrap_packed8(unsigned char a,float b,unsigned short c,unsigned char d,float e) {
    return packed8_arg((struct Packed8){a,b,c,d},e) + 1.0f;
}
__attribute__((noinline,used)) float use_packed8(unsigned char a,float b,unsigned short c,unsigned char d) {
    struct Packed8 p = make_packed8(a,b,c,d);
    return p.b + p.a + p.c + p.d;
}
__attribute__((noinline,used)) unsigned int wrap_packed3(unsigned char a, unsigned short b, unsigned int c) {
    return packed3_arg((struct Packed3){a,b}, c) + 1;
}
__attribute__((noinline,used)) unsigned int wrap_packed5(uint32_t a, unsigned char b, unsigned int c) {
    return packed5_arg((struct Packed5){a,b}, c) + 1;
}
__attribute__((noinline,used)) unsigned int wrap_packed7(unsigned char a, uint32_t b, unsigned short c, unsigned int d) {
    return packed7_arg((struct Packed7){a,b,c}, d) + 1;
}
__attribute__((noinline,used)) unsigned int wrap_packed_stack(unsigned char a,unsigned short b) {
    return packed_stack(1,2,3,4,(struct Packed3){a,b}) + 1;
}
__attribute__((noinline,used)) unsigned int use_packed3(unsigned char a, unsigned short b) {
    struct Packed3 p = make_packed3(a,b);
    return p.a + p.b;
}
__attribute__((noinline,used)) uint32_t wrap_stack(uint32_t a, uint32_t b) {
    return stack_arg(1,2,3,4,(struct Pair){a,b}) + 1;
}
"""
STUBS = {
    "pair_arg": "uint32_t {symbol}(struct Pair p, uint32_t c) {{ return p.a + (p.b ^ c); }}",
    "mixed_arg": "float {symbol}(struct FloatInt p, float c) {{ return p.a + c + (float)(p.b & 1); }}",
    "float_pair_arg": "float {symbol}(struct FloatPair p, float c) {{ return p.a + p.b * 2 + c; }}",
    "nested_arg": "uint32_t {symbol}(struct Nested p, uint32_t c) {{ return p.pair.a ^ p.pair.b ^ c; }}",
    "make_big_mixedret": "struct BigMixed {symbol}(double a,float b,uint32_t c,unsigned long long d) {{ return (struct BigMixed){{a,b,c,d}}; }}",
    "make_big": "struct Big {symbol}(unsigned long long a,unsigned long long b,unsigned long long c) {{ return (struct Big){{a+1,b^3,c+5}}; }}",
    "packed_stack": "unsigned int {symbol}(unsigned int a,unsigned int b,unsigned int c,unsigned int d,struct Packed3 p) {{ return a+b+c+d+p.a+p.b; }}",
    "packed3_arg": "unsigned int {symbol}(struct Packed3 p, unsigned int c) {{ return p.a+p.b+c; }}",
    "packed4_arg": "unsigned int {symbol}(struct Packed4 p, unsigned int c) {{ return p.a+p.b+p.c+c; }}",
    "packed8_arg": "float {symbol}(struct Packed8 p, float c) {{ return p.b+p.a+p.c+p.d+c; }}",
    "make_packed8": "struct Packed8 {symbol}(unsigned char a,float b,unsigned short c,unsigned char d) {{ return (struct Packed8){{a,b,c,d}}; }}",
    "packed7_arg": "unsigned int {symbol}(struct Packed7 p, unsigned int c) {{ return p.a+p.b+p.c+c; }}",
    "packed5_arg": "unsigned int {symbol}(struct Packed5 p, unsigned int c) {{ return p.a^p.b^c; }}",
    "make_packed3": "struct Packed3 {symbol}(unsigned char a,unsigned short b) {{ return (struct Packed3){{a,b}}; }}",
    "big_arg": "unsigned long long {symbol}(struct Big p, unsigned long long c) {{ return p.a + (p.b ^ p.c) + c; }}",
    "big_stack": "unsigned long long {symbol}(uint32_t a,uint32_t b,uint32_t c,uint32_t d,struct Big p) {{ return a+b+c+d+p.a+p.b+p.c; }}",
    "stack_arg": "uint32_t {symbol}(uint32_t a,uint32_t b,uint32_t c,uint32_t d,struct Pair p) {{ return a+b+c+d+(p.a ^ p.b); }}",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-win64-calls-") as tmp:
        root = Path(tmp)
        src, obj = root / "probe.c", root / "probe.o"
        src.write_text(SOURCE + WRAPPERS)
        for opt in ("-O0", "-O2"):
            subprocess.run([args.cc, "-target", "x86_64-w64-windows-gnu", opt, "-g",
                            "-fno-optimize-sibling-calls", "-c", str(src), "-o", str(obj)], check=True)
            report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
            for name, callee, call, expected in (
                ("wrap_pair", "pair_arg", "7,9,3", "18"),
                ("wrap_mixed", "mixed_arg", "2.5f,3,4.0f", "8.5f"),
                ("wrap_float_pair", "float_pair_arg", "2,4,3", "14.0f"),
                ("wrap_nested", "nested_arg", "7,9,3", "14"),
                ("wrap_big", "big_arg", "7,9,3,4", "22"),
                ("wrap_big_stack", "big_stack", "7,9,3", "30"),
                ("use_big_mixed", "make_big_mixedret", "2.5,3.5f,4,5", "10.0"),
                ("forward_big", "make_big", "7,9,3", "r.a != 8 || r.b != 10 || r.c != 8"),
                ("use_big", "make_big", "7,9,3", "26"),
                ("wrap_packed4", "packed4_arg", "7,300,9,4", "321"),
                ("wrap_packed8", "packed8_arg", "2,3.5f,4,5,1.0f", "16.5f"),
                ("use_packed8", "make_packed8", "2,3.5f,4,5", "14.5f"),
                ("wrap_packed3", "packed3_arg", "7,300,4", "312"),
                ("wrap_packed3", "packed3_arg", "255,43981,9", "44246"),
                ("wrap_packed7", "packed7_arg", "255,305419896,43981,9", "305464142"),
                ("wrap_packed_stack", "packed_stack", "7,300", "318"),
                ("wrap_packed5", "packed5_arg", "7,3,4", "1"),
                ("use_packed3", "make_packed3", "7,300", "307"),
                ("wrap_stack", "stack_arg", "7,9", "25"),
            ):
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == name)
                code = subprocess.check_output([lens, str(obj), "--decompile", hex(address)], text=True)
                symbol = re.search(r"\b(_?" + name + r")\s*\(", code).group(1)
                target = re.search(r"\b(_?" + callee + r")\s*\(", code)
                if target is None:
                    raise AssertionError((opt, name, code))
                candidate = root / "candidate.c"
                main = (f"struct Big r = {symbol}({call}); return {expected};" if name == "forward_big"
                        else f"return {symbol}({call}) != {expected};")
                candidate.write_text(DECL + STUBS[callee].format(symbol=target.group(1)) + "\n" + code
                    + f"\nint main(void) {{ {main} }}\n")
                exe = root / "candidate"
                subprocess.run([args.cc, "-fwrapv", str(candidate), "-o", str(exe)], check=True)
                assert subprocess.run([str(exe)], timeout=5).returncode == 0, (opt, name, code)
    print("Win64 aggregate call behavior passed")


if __name__ == "__main__":
    main()
