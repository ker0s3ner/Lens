"""Recompile declared SysV integer aggregate returns from recovered C."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

DECL = """
#include <stdint.h>
struct Pair { uint64_t first, second; };
struct Small { uint32_t first, second; };
struct Doubles { double first, second; };
struct Mixed { uint64_t first; double second; };
struct Reverse { double first; uint64_t second; };
struct FloatPair { float first, second; };
struct Big { uint64_t first, second, third; };
struct Nested { struct Pair pair; uint64_t third; };
struct Array { uint64_t values[2][3]; };
struct ArrayRecords { struct Pair pairs[2]; };
struct FloatInt { float value; uint32_t tag; };
struct IntFloat { uint32_t tag; float value; };
struct FloatArray { float values[2]; };
struct NestedFloat { struct FloatArray pair; uint32_t tag; };
struct NestedMixed { struct FloatInt pair; double value; };
"""
SOURCE = DECL + """
__attribute__((noinline,used)) struct Pair pair(uint64_t a, uint64_t b) {
    return (struct Pair){a + 3, b ^ 5};
}
__attribute__((noinline,used)) struct Small small(uint32_t a, uint32_t b) {
    return (struct Small){a + 3, b ^ 5};
}
__attribute__((noinline,used)) struct Doubles doubles(double a, double b) {
    return (struct Doubles){a + 1.5, b * 2};
}
__attribute__((noinline,used)) struct Mixed mixed(uint64_t a, double b) {
    return (struct Mixed){a + 3, b * 2};
}
__attribute__((noinline,used)) struct Reverse reverse(double a, uint64_t b) {
    return (struct Reverse){a + 1.5, b ^ 5};
}
__attribute__((noinline,used)) struct FloatPair floats(float a, float b) {
    return (struct FloatPair){a + 1.0f, b * 2.0f};
}
__attribute__((noinline,used)) struct FloatPair float_bits(uint32_t a, uint32_t b) {
    return (struct FloatPair){__builtin_bit_cast(float, a), __builtin_bit_cast(float, b)};
}
__attribute__((noinline,used)) uint64_t pair_arg(struct Pair p, uint64_t tail) {
    return p.first + (p.second ^ tail);
}
__attribute__((noinline,used)) uint64_t small_arg(struct Small p, uint64_t tail) {
    return (uint64_t)p.first + p.second + tail;
}
__attribute__((noinline,used)) double mixed_arg(struct Mixed p, double tail, int32_t end) {
    return p.second + tail + (double)((p.first & 1) + (end & 1));
}
__attribute__((noinline,used)) double reverse_arg(struct Reverse p, double tail, int32_t end) {
    return p.first + tail + (double)((p.second & 1) + (end & 1));
}
__attribute__((noinline,used)) uint64_t big_arg(struct Big p, uint64_t tail) {
    return (p.first ^ p.second) + p.third + tail;
}
__attribute__((noinline,used)) uint64_t nested_arg(struct Nested p, uint64_t tail) {
    return (p.pair.first ^ p.pair.second) + p.third + tail;
}
__attribute__((noinline,used)) uint64_t array_arg(struct Array p, uint64_t tail) {
    return (p.values[0][1] ^ p.values[1][0]) + p.values[1][2] + tail;
}
__attribute__((noinline,used)) uint64_t array_records_arg(struct ArrayRecords p, uint64_t tail) {
    return (p.pairs[0].first ^ p.pairs[1].second) + tail;
}
__attribute__((noinline,used)) uint64_t exhausted_arg(uint64_t a, uint64_t b, uint64_t c,
    uint64_t d, uint64_t e, struct Pair p, uint64_t tail) {
    return a + b + c + d + e + (p.first ^ p.second) + tail;
}
__attribute__((noinline,used)) struct FloatInt float_int(float value, uint32_t tag) {
    return (struct FloatInt){value, tag};
}
__attribute__((noinline,used)) struct IntFloat int_float(uint32_t tag, float value) {
    return (struct IntFloat){tag, value};
}
__attribute__((noinline,used)) uint32_t float_int_arg(struct FloatInt p, uint32_t tail) {
    return (uint32_t)p.value + p.tag + tail;
}
__attribute__((noinline,used)) uint32_t int_float_arg(struct IntFloat p, uint32_t tail) {
    return (uint32_t)p.value + p.tag + tail;
}
__attribute__((noinline,used)) double nested_float_arg(struct NestedFloat p, double tail) {
    return p.pair.values[0] + p.pair.values[1] + p.tag + tail;
}
__attribute__((noinline,used)) double nested_mixed_arg(struct NestedMixed p, double tail) {
    return p.pair.value + p.pair.tag + p.value + tail;
}
__attribute__((noinline,used)) struct NestedMixed nested_mixed(float a, uint32_t b, double c) {
    return (struct NestedMixed){{a, b}, c};
}
__attribute__((noinline,used)) float float_pair_arg(struct FloatPair p, float tail) {
    return p.first + p.second * 2.0f + tail;
}
int main(void) { return 0; }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-sysv-records-") as tmp:
        root = Path(tmp)
        source, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        source.write_text(SOURCE)
        for opt in ("-O0", "-O2"):
            subprocess.run([args.cc, "-arch", "x86_64", opt, "-fno-vectorize", "-fno-slp-vectorize", "-g", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, "-arch", "x86_64", "-g", str(obj), "-o", str(binary)], check=True)
            subprocess.run(["dsymutil", str(binary)], check=True, stdout=subprocess.DEVNULL)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            for name in ("pair", "small"):
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == name)
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                symbol = re.search(r"\b(_?" + name + r")\s*\(", code).group(1)
                ty = "Pair" if name == "pair" else "Small"
                assert f"(struct {ty})" in code, (opt, name, code)
                harness = root / "candidate.c"
                harness.write_text(DECL + code + f"""
int main(void) {{
    uint64_t values[] = {{0, 1, 123, UINT32_MAX, UINT64_MAX}};
    for (unsigned i = 0; i < 5; ++i) for (unsigned j = 0; j < 5; ++j) {{
        uint64_t a = values[i], b = values[j];
        struct {ty} r = {symbol}(a, b);
        if (r.first != ({'uint64_t' if name == 'pair' else 'uint32_t'})(a + 3) ||
            r.second != ({'uint64_t' if name == 'pair' else 'uint32_t'})(b ^ 5)) return 1;
    }}
    return 0;
}}
""")
                executable = root / "candidate"
                subprocess.run([args.cc, "-fwrapv", str(harness), "-o", str(executable)], check=True)
                result = subprocess.run([str(executable)], timeout=5)
                assert result.returncode == 0, (opt, name, code)
            for name, ty, call, check in (
                ("doubles", "Doubles", "1.25, 3.5", "r.first != 2.75 || r.second != 7.0"),
                ("mixed", "Mixed", "17, 3.5", "r.first != 20 || r.second != 7.0"),
                ("reverse", "Reverse", "1.25, 17", "r.first != 2.75 || r.second != 20"),
            ):
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == name)
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                symbol = re.search(r"\b(_?" + name + r")\s*\(", code).group(1)
                assert f"(struct {ty})" in code, (opt, name, code)
                harness = root / "candidate.c"
                harness.write_text(DECL + code + f"\nint main(void) {{ struct {ty} r = {symbol}({call}); return {check}; }}\n")
                executable = root / "candidate"
                subprocess.run([args.cc, "-fwrapv", str(harness), "-o", str(executable)], check=True)
                result = subprocess.run([str(executable)], timeout=5)
                assert result.returncode == 0, (opt, name, code)
            for name, call, check in (
                ("floats", "1.25f, 3.5f", "r.first != 2.25f || r.second != 7.0f"),
                ("float_bits", "0x3f800000u, 0x40000000u", "r.first != 1.0f || r.second != 2.0f"),
            ):
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == name)
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                symbol = re.search(r"\b(_?" + name + r")\s*\(", code).group(1)
                assert "(struct FloatPair)" in code, (opt, name, code)
                harness = root / "candidate.c"
                harness.write_text(DECL + code + f"\nint main(void) {{ struct FloatPair r = {symbol}({call}); return {check}; }}\n")
                executable = root / "candidate"
                subprocess.run([args.cc, "-fwrapv", str(harness), "-o", str(executable)], check=True)
                result = subprocess.run([str(executable)], timeout=5)
                assert result.returncode == 0, (opt, name, code)
            address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "nested_mixed")
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
            symbol = re.search(r"\b(_?nested_mixed)\s*\(", code).group(1)
            assert "(struct NestedMixed)" in code, (opt, code)
            harness = root / "candidate.c"
            harness.write_text(DECL + code + f"\nint main(void) {{ struct NestedMixed r = {symbol}(2.5f, 17, 4.5); return r.pair.value != 2.5f || r.pair.tag != 17 || r.value != 4.5; }}\n")
            executable = root / "candidate"
            subprocess.run([args.cc, "-fwrapv", str(harness), "-o", str(executable)], check=True)
            assert subprocess.run([str(executable)], timeout=5).returncode == 0, (opt, code)
            for name, ty, call in (("float_int", "FloatInt", "2.5f, 17"),
                                   ("int_float", "IntFloat", "17, 2.5f")):
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == name)
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                symbol = re.search(r"\b(_?" + name + r")\s*\(", code).group(1)
                harness = root / "candidate.c"
                harness.write_text(DECL + code + f"\nint main(void) {{ struct {ty} r = {symbol}({call}); return r.value != 2.5f || r.tag != 17; }}\n")
                executable = root / "candidate"
                subprocess.run([args.cc, "-fwrapv", str(harness), "-o", str(executable)], check=True)
                assert subprocess.run([str(executable)], timeout=5).returncode == 0, (opt, name, code)
            for name, call, check in (
                ("nested_float_arg", "(struct NestedFloat){{{1.5f, 2.5f}}, 3}, 4", "r != 11"),
                ("nested_mixed_arg", "(struct NestedMixed){{2.5f, 3}, 4}, 5", "r != 14.5"),
                ("pair_arg", "(struct Pair){7, 9}, 3", "r != 17"),
                ("small_arg", "(struct Small){7, 9}, 3", "r != 19"),
                ("mixed_arg", "(struct Mixed){7, 2.5}, 3.5, 4", "r != 7.0"),
                ("reverse_arg", "(struct Reverse){2.5, 7}, 3.5, 4", "r != 7.0"),
                ("big_arg", "(struct Big){7, 9, 3}, 4", "r != 21"),
                ("nested_arg", "(struct Nested){{7, 9}, 3}, 4", "r != 21"),
                ("array_arg", "(struct Array){{{1, 7, 2}, {9, 3, 5}}}, 4", "r != 23"),
                ("array_records_arg", "(struct ArrayRecords){{{7, 1}, {2, 9}}}, 4", "r != 18"),
                ("exhausted_arg", "1, 2, 3, 4, 5, (struct Pair){7, 9}, 4", "r != 33"),
                ("float_int_arg", "(struct FloatInt){2.5f, 17}, 4", "r != 23"),
                ("int_float_arg", "(struct IntFloat){17, 2.5f}, 4", "r != 23"),
                ("float_pair_arg", "(struct FloatPair){2.5f, 4.0f}, 3.0f", "r != 13.5"),
            ):
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == name)
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                symbol = re.search(r"\b(_?" + name + r")\s*\(", code).group(1)
                harness = root / "candidate.c"
                harness.write_text(DECL + code + f"\nint main(void) {{ double r = {symbol}({call}); return {check}; }}\n")
                executable = root / "candidate"
                subprocess.run([args.cc, "-fwrapv", str(harness), "-o", str(executable)], check=True)
                result = subprocess.run([str(executable)], timeout=5)
                assert result.returncode == 0, (opt, name, code)
    print("SysV integer and scalar SSE aggregate argument and return behavior passed")


if __name__ == "__main__":
    main()
