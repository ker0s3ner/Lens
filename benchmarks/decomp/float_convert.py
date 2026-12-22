"""Check SysV x86-64 scalar SSE conversion types and sampled behavior."""
import argparse
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--avx", action="store_true", help="Compile the analyzed fixture with AVX")
    args = parser.parse_args()
    if sys.platform != "darwin" and platform.machine().lower() not in ("x86_64", "amd64"):
        parser.error("requires an x86-64 SysV compiler and runtime")
    flags = ["-arch", "x86_64"] if sys.platform == "darwin" else []
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-float-convert-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("""
#include <xmmintrin.h>
volatile float global_scale = 3.0f;
__attribute__((noinline,used)) int trunc_float(float x) { return _mm_cvttss_si32(_mm_set_ss(x)); }
__attribute__((noinline,used)) int round_float(float x) { return _mm_cvtss_si32(_mm_set_ss(x)); }
__attribute__((noinline,used)) int mixed(float x, int n) { return n + (int)x; }
__attribute__((noinline,used)) int two(float x, float y) { return (int)(x + y); }
__attribute__((noinline,used)) float add_float(float x, float y) { return x + y; }
__attribute__((noinline,used)) double mul_double(double x, double y) { return x * y; }
__attribute__((noinline,used)) float from_int(int x) { return (float)x; }
__attribute__((noinline,used)) double from_wide(long long x) { return (double)x; }
__attribute__((noinline,used)) double widen(float x) { return (double)x; }
__attribute__((noinline,used)) float select_float(int n, float a, float b) { if (n > 0) return a * b; return a / b; }
__attribute__((noinline,used)) float select_scale(int n, float a, float b) { if (n > 0) return a * 2.0f; return b * 3.0f; }
__attribute__((noinline,used)) float scale_mutable(float x) { return x * global_scale; }
int main(void) { return 0; }
""")
        subprocess.run([args.cc, *flags, *(["-mavx"] if args.avx else []), "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        bodies = []
        names = []
        for name in ("trunc_float", "round_float"):
            body = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
            match = re.search(r"int32_t\s+(_?" + name + r")\(float a1\)", body)
            assert match, body
            names.append(match.group(1))
            bodies.append(body)
        assert "nearbyint" not in bodies[0] and "nearbyint" in bodies[1], bodies
        for name, signature in (("mixed", "int32_t a1, float a2"), ("two", "float a1, float a2")):
            body = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
            match = re.search(r"int32_t\s+(_?" + name + r")\(" + re.escape(signature) + r"\)", body)
            assert match, body
            names.append(match.group(1))
            bodies.append(body)
        for name, ty in (("add_float", "float"), ("mul_double", "double")):
            body = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
            match = re.search(ty + r"\s+(_?" + name + r")\(" + ty + r" a1, " + ty + r" a2\)", body)
            assert match, body
            names.append(match.group(1))
            bodies.append(body)
        conversion_names = []
        for name, ty in (("from_int", "float"), ("from_wide", "double"), ("widen", "double")):
            body = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
            match = re.search(ty + r"\s+(_?" + name + r")\(", body)
            assert match, body
            conversion_names.append(match.group(1))
            bodies.append(body)
        branch = subprocess.check_output([lens, str(binary), "--decompile", hex(functions["select_float"])], text=True)
        match = re.search(r"float\s+(_?select_float)\(int32_t a1, float a2, float a3\)", branch)
        assert match, branch
        branch_name = match.group(1)
        bodies.append(branch)
        scale = subprocess.check_output([lens, str(binary), "--decompile", hex(functions["select_scale"])], text=True)
        match = re.search(r"float\s+(_?select_scale)\(int32_t a1, float a2, float a3\)", scale)
        assert match and "push(" not in scale, scale
        scale_name = match.group(1)
        bodies.append(scale)
        mutable = subprocess.check_output([lens, str(binary), "--decompile", hex(functions["scale_mutable"])], text=True)
        assert "global_scale" in mutable, mutable
        harness = root / "check.c"
        harness.write_text("#include <stdint.h>\n#include <math.h>\n" + "\n".join(bodies) + f"""
int main(void) {{
    float values[] = {{-100.75f, -2.5f, -1.6f, -0.5f, 0.0f, 0.5f, 1.6f, 2.5f, 100.75f}};
    for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {{
        if ({names[0]}(values[i]) != (int)values[i]) return 1;
        if ({names[1]}(values[i]) != (int)nearbyintf(values[i])) return 2;
        if ({names[2]}(17, values[i]) != 17 + (int)values[i]) return 3;
        if ({names[3]}(values[i], 0.25f) != (int)(values[i] + 0.25f)) return 4;
        if ({names[4]}(values[i], 0.25f) != values[i] + 0.25f) return 5;
        if ({names[5]}(values[i], 0.25) != (double)values[i] * 0.25) return 6;
        if ({conversion_names[0]}((int)values[i]) != (float)(int)values[i]) return 7;
        if ({conversion_names[1]}(-10000000007LL + (long long)i) != (double)(-10000000007LL + (long long)i)) return 8;
        if ({conversion_names[2]}(values[i]) != (double)values[i]) return 9;
        if ({branch_name}(1, values[i], 0.25f) != values[i] * 0.25f) return 10;
        if ({branch_name}(0, values[i], 0.25f) != values[i] / 0.25f) return 11;
        if ({scale_name}(1, values[i], 0.25f) != values[i] * 2.0f) return 12;
        if ({scale_name}(0, values[i], 0.25f) != 0.75f) return 13;
    }}
    return 0;
}}
""")
        check = root / "check"
        subprocess.run([args.cc, *flags, str(harness), "-lm", "-o", str(check)], check=True)
        subprocess.run([str(check)], check=True)
    print("Scalar SSE conversion types and behavior passed")


if __name__ == "__main__":
    main()
