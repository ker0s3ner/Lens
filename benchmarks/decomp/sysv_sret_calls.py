"""Recompile SysV callers of memory-class record returns."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
from sysv_sret import DECL, SOURCE

WRAPPERS = """
__attribute__((noinline,used)) struct Big forward_big(uint64_t a,uint64_t b,uint64_t c) {
    return make_big(a,b,c);
}
__attribute__((noinline,used)) uint64_t use_big(uint64_t a,uint64_t b,uint64_t c) {
    struct Big p = make_big(a,b,c);
    return p.a + p.b + p.c;
}
__attribute__((noinline,used)) uint32_t wrap_unaligned(uint8_t a,uint32_t b,uint32_t c) {
    return unaligned_arg((struct Unaligned){a,b},c) + 1;
}
__attribute__((noinline,used)) uint32_t wrap_unaligned_stack(uint8_t a,uint32_t b) {
    return unaligned_stack(1,2,3,4,5,6,(struct Unaligned){a,b},8) + 1;
}
__attribute__((noinline,used)) uint64_t use_many(void) {
    struct Big p = many(1,2,3,4,5,6,7);
    return p.a + p.b + p.c;
}
"""
STUBS = {
    "unaligned_arg": "uint32_t {symbol}(struct Unaligned p,uint32_t c) {{ return p.a+p.b+c; }}",
    "unaligned_stack": "uint32_t {symbol}(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,struct Unaligned p,uint32_t g) {{ return a+b+c+d+e+f+p.a+p.b+g; }}",
    "make_big": "struct Big {symbol}(uint64_t a,uint64_t b,uint64_t c) {{ return (struct Big){{a+1,b^3,c+5}}; }}",
    "many": "struct Big {symbol}(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,uint64_t g) {{ return (struct Big){{a+b,c+d,e+f+g}}; }}",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-sysv-sret-calls-") as tmp:
        root = Path(tmp)
        src, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        src.write_text(SOURCE.replace("int main(void) { return 0; }", "") + WRAPPERS + "\nint main(void) { return 0; }\n")
        for opt in ("-O0", "-O2"):
            subprocess.run([args.cc, "-arch", "x86_64", opt, "-fno-vectorize", "-fno-slp-vectorize",
                            "-fno-optimize-sibling-calls", "-g", "-c", str(src), "-o", str(obj)], check=True)
            subprocess.run([args.cc, "-arch", "x86_64", "-g", str(obj), "-o", str(binary)], check=True)
            subprocess.run(["dsymutil", str(binary)], check=True, stdout=subprocess.DEVNULL)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            for name, callee, call, check in (
                ("forward_big", "make_big", "7,9,3", "r.a != 8 || r.b != 10 || r.c != 8"),
                ("use_big", "make_big", "7,9,3", "r != 26"),
                ("wrap_unaligned", "unaligned_arg", "7,300,4", "r != 312"),
                ("wrap_unaligned_stack", "unaligned_stack", "7,300", "r != 337"),
                ("use_many", "many", "", "r != 28"),
            ):
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == name)
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                symbol = re.search(r"\b(_?" + name + r")\s*\(", code).group(1)
                target = re.search(r"\b(_?" + callee + r")\s*\(", code).group(1)
                ty = "struct Big" if name == "forward_big" else "uint64_t"
                candidate = root / "candidate.c"
                candidate.write_text(DECL + STUBS[callee].format(symbol=target) + "\n" + code
                    + f"\nint main(void) {{ {ty} r = {symbol}({call}); return {check}; }}\n")
                exe = root / "candidate"
                subprocess.run([args.cc, "-fwrapv", str(candidate), "-o", str(exe)], check=True)
                assert subprocess.run([str(exe)], timeout=5).returncode == 0, (opt, name, code)
    print("SysV memory-class return calls passed")


if __name__ == "__main__":
    main()
