"""Check Windows x64 positional scalar argument recovery from COFF."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--avx", action="store_true", help="Compile the analyzed fixture with AVX")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-win-float-") as tmp:
        root = Path(tmp)
        source, obj = root / "probe.c", root / "probe.obj"
        source.write_text("""
__declspec(noinline) int mixed(float x, int n) { return n + (int)x; }
__declspec(noinline) int other(int n, float x) { return n + (int)x; }
__declspec(noinline) int two(float x, float y) { return (int)(x + y); }
__declspec(noinline) float add_float(float x, float y) { return x + y; }
__declspec(noinline) double mul_double(double x, double y) { return x * y; }
__declspec(noinline) float from_int(int x) { return (float)x; }
__declspec(noinline) double from_wide(long long x) { return (double)x; }
__declspec(noinline) double widen(float x) { return (double)x; }
__declspec(noinline) float select_float(int n, float a, float b) { if (n > 0) return a * b; return a / b; }
""")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", *(["-mavx"] if args.avx else []), "-O2", "-c",
                        str(source), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        bodies = []
        for name, signature in (("mixed", "float a1, int32_t a2"),
                                ("other", "int32_t a1, float a2"),
                                ("two", "float a1, float a2")):
            body = subprocess.check_output([lens, str(obj), "--decompile", hex(functions[name])], text=True)
            assert re.search(r"int32_t\s+_?" + name + r"\(" + re.escape(signature) + r"\)", body), body
            bodies.append(body)
        for name, signature in (("add_float", "float add_float(float a1, float a2)"),
                                ("mul_double", "double mul_double(double a1, double a2)"),
                                ("from_int", "float from_int(int32_t a1)"),
                                ("from_wide", "double from_wide(int64_t a1)"),
                                ("widen", "double widen(float a1)"),
                                ("select_float", "float select_float(int32_t a1, float a2, float a3)")):
            body = subprocess.check_output([lens, str(obj), "--decompile", hex(functions[name])], text=True)
            assert signature in body, body
            bodies.append(body)
        harness = root / "check.c"
        harness.write_text("#include <stdint.h>\n" + "\n".join(bodies) + """
int main(void) {
    for (int i = -20; i < 20; ++i) {
        float x = i + 0.75f;
        if (mixed(x, 7) != 7 + (int)x) return 1;
        if (other(7, x) != 7 + (int)x) return 2;
        if (two(x, 0.25f) != (int)(x + 0.25f)) return 3;
        if (add_float(x, 0.25f) != x + 0.25f) return 4;
        if (mul_double(x, 0.25) != (double)x * 0.25) return 5;
        if (from_int(i) != (float)i) return 6;
        if (from_wide(-10000000007LL + i) != (double)(-10000000007LL + i)) return 7;
        if (widen(x) != (double)x) return 8;
        if (select_float(1, x, 0.25f) != x * 0.25f) return 9;
        if (select_float(0, x, 0.25f) != x / 0.25f) return 10;
    }
    return 0;
}
""")
        exe = root / "check"
        subprocess.run([args.cc, str(harness), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
    print("Windows x64 positional floating-point arguments passed")


if __name__ == "__main__":
    main()
