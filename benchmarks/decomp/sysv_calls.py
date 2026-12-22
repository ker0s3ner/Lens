"""Recompile callers with declared SysV aggregate arguments."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
from sysv_records import DECL, SOURCE

WRAPPERS = """
__attribute__((noinline,used)) uint64_t wrap_pair(uint64_t a, uint64_t b, uint64_t c) {
    return pair_arg((struct Pair){a, b}, c) + 1;
}
__attribute__((noinline,used)) uint64_t wrap_small(uint32_t a, uint32_t b, uint64_t c) {
    return small_arg((struct Small){a, b}, c) + 1;
}
__attribute__((noinline,used)) double wrap_mixed(uint64_t a, double b, double c, int32_t d) {
    return mixed_arg((struct Mixed){a, b}, c, d) + 1;
}
__attribute__((noinline,used)) uint64_t wrap_big(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    return big_arg((struct Big){a, b, c}, d) + 1;
}
__attribute__((noinline,used)) uint64_t wrap_exhausted(uint64_t a, uint64_t b, uint64_t c) {
    return exhausted_arg(1, 2, 3, 4, 5, (struct Pair){a, b}, c) + 1;
}
__attribute__((noinline,used)) uint32_t wrap_float_int(float a, uint32_t b, uint32_t c) {
    return float_int_arg((struct FloatInt){a, b}, c) + 1;
}
__attribute__((noinline,used)) uint32_t wrap_int_float(uint32_t a, float b, uint32_t c) {
    return int_float_arg((struct IntFloat){a, b}, c) + 1;
}
__attribute__((noinline,used)) float wrap_float_pair(float a, float b, float c) {
    return float_pair_arg((struct FloatPair){a, b}, c) + 1.0f;
}
"""
STUBS = {
    "pair_arg": "uint64_t {symbol}(struct Pair p, uint64_t tail) {{ return p.first + (p.second ^ tail); }}",
    "small_arg": "uint64_t {symbol}(struct Small p, uint64_t tail) {{ return (uint64_t)p.first + p.second + tail; }}",
    "mixed_arg": "double {symbol}(struct Mixed p, double tail, int32_t end) {{ return p.second + tail + (double)((p.first & 1) + (end & 1)); }}",
    "big_arg": "uint64_t {symbol}(struct Big p, uint64_t tail) {{ return (p.first ^ p.second) + p.third + tail; }}",
    "exhausted_arg": "uint64_t {symbol}(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, struct Pair p, uint64_t tail) {{ return a+b+c+d+e+(p.first^p.second)+tail; }}",
    "float_int_arg": "uint32_t {symbol}(struct FloatInt p, uint32_t tail) {{ return (uint32_t)p.value + p.tag + tail; }}",
    "int_float_arg": "uint32_t {symbol}(struct IntFloat p, uint32_t tail) {{ return (uint32_t)p.value + p.tag + tail; }}",
    "float_pair_arg": "float {symbol}(struct FloatPair p, float tail) {{ return p.first + p.second * 2.0f + tail; }}",
}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-sysv-calls-") as tmp:
        root = Path(tmp)
        src, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        src.write_text(SOURCE + WRAPPERS)
        for opt in ("-O0", "-O2"):
            subprocess.run([args.cc, "-arch", "x86_64", opt, "-g", "-fno-optimize-sibling-calls", "-c", str(src), "-o", str(obj)], check=True)
            subprocess.run([args.cc, "-arch", "x86_64", "-g", str(obj), "-o", str(binary)], check=True)
            subprocess.run(["dsymutil", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            for name, callee, call, expected in (
                ("wrap_pair", "pair_arg", "7, 9, 3", "18"),
                ("wrap_small", "small_arg", "7, 9, 3", "20"),
                ("wrap_mixed", "mixed_arg", "7, 2.5, 3.5, 4", "8.0"),
                ("wrap_big", "big_arg", "7, 9, 3, 4", "22"),
                ("wrap_exhausted", "exhausted_arg", "7, 9, 4", "34"),
                ("wrap_float_int", "float_int_arg", "2.5f, 17, 4", "24"),
                ("wrap_int_float", "int_float_arg", "17, 2.5f, 4", "24"),
                ("wrap_float_pair", "float_pair_arg", "2.5f, 4.0f, 3.0f", "14.5f"),
            ):
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == name)
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                symbol = re.search(r"\b(_?" + name + r")\s*\(", code).group(1)
                target = re.search(r"\b(_?" + callee + r")\s*\(", code).group(1)
                candidate = root / "candidate.c"
                candidate.write_text(DECL + STUBS[callee].format(symbol=target) + "\n" + code
                    + f"\nint main(void) {{ return {symbol}({call}) != {expected}; }}\n")
                exe = root / "candidate"
                subprocess.run([args.cc, "-fwrapv", str(candidate), "-o", str(exe)], check=True)
                assert subprocess.run([str(exe)], timeout=5).returncode == 0, (opt, name, code)
    print("SysV aggregate call behavior passed")

if __name__ == "__main__":
    main()
