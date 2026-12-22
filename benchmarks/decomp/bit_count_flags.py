"""Recompile x86 bit-count flag consumers and compare their results."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    cases = {
        "pop_zero": ("popcnt", "setz", "x == 0"),
        "pop_carry": ("popcnt", "setc", "0"),
        "tz_carry": ("tzcnt", "setc", "x == 0"),
        "tz_zero": ("tzcnt", "setz", "(x & 1) != 0"),
        "lz_carry": ("lzcnt", "setc", "x == 0"),
        "lz_zero": ("lzcnt", "setz", "(x >> 63) != 0"),
        "bs_zero": ("bsf", "setz", "x == 0"),
    }
    counts = {
        "pop_value": ("popcnt", "pop_reference(x)"),
        "tz_value": ("tzcnt", "x ? tz_reference(x) : 64"),
        "lz_value": ("lzcnt", "x ? 63 - msb_reference(x) : 64"),
        "bsf_value": ("bsf", "tz_reference(x)"),
        "bsr_value": ("bsr", "msb_reference(x)"),
    }
    with tempfile.TemporaryDirectory(prefix="lens-count-flags-") as tmp:
        root = Path(tmp)
        source, obj, binary = root / "fixture.c", root / "fixture.o", root / "fixture"
        declarations = []
        for name, (op, flag, _) in cases.items():
            declarations.append(f"""
__attribute__((noinline,used)) unsigned {name}(unsigned long long x) {{
    unsigned long long result;
    unsigned char flag;
    __asm__ volatile ("{op} %2, %0; {flag} %1" : "=&r"(result), "=qm"(flag) : "r"(x) : "cc");
    return flag;
}}
""")
        for name, (op, _) in counts.items():
            declarations.append(f"""
__attribute__((noinline,used)) unsigned long long {name}(unsigned long long x) {{
    unsigned long long result;
    __asm__ volatile ("{op} %1, %0" : "=r"(result) : "r"(x) : "cc");
    return result;
}}
""")
        source.write_text("\n".join(declarations) + "\nint main(void) { return 0; }\n")
        for opt in ("-O0", "-O2"):
            subprocess.run([args.cc, "-arch", "x86_64", opt, "-g", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, "-arch", "x86_64", "-g", str(obj), "-o", str(binary)], check=True)
            subprocess.run(["dsymutil", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            bodies = [subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                      for name in [*cases, *counts]]
            harness = root / "check.c"
            checks = "\n".join(f"if (_{name}(x) != (unsigned)({expected})) return {i + 1};"
                               for i, (name, (_, _, expected)) in enumerate(cases.items()))
            for i, (name, (_, expected)) in enumerate(counts.items()):
                guard = "x && " if name in ("bsf_value", "bsr_value") else ""
                checks += f"\nif ({guard}_{name}(x) != (unsigned long long)({expected})) return {i + 20};"
            references = """
static unsigned pop_reference(unsigned long long x) {
    unsigned n = 0; while (x) { n += x & 1; x >>= 1; } return n;
}
static unsigned tz_reference(unsigned long long x) {
    unsigned n = 0; while (!(x & 1)) { ++n; x >>= 1; } return n;
}
static unsigned msb_reference(unsigned long long x) {
    unsigned n = 0; while (x >>= 1) ++n; return n;
}
"""
            harness.write_text("#include <stdint.h>\n" + references + "\n".join(bodies) + """
int main(void) {
    for (unsigned long long i = 0; i < 65536; ++i) {
        unsigned long long x = i;
        if (i & 2) x <<= 48;
""" + checks + "\n    }\n    return 0;\n}\n")
            executable = root / "check"
            subprocess.run([args.cc, "-O0", str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
            print("x86_64", opt, "bit-count flags passed")


if __name__ == "__main__":
    main()
