"""Verify scalar floating-point pointer loads, stores and arithmetic in x64 COFF."""
import argparse
import ctypes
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
    with tempfile.TemporaryDirectory(prefix="lens-float-pointees-") as tmp:
        root = Path(tmp)
        source = root / "probe.c"
        source.write_text("""
float add_float(const float *p, float x) { return *p + x; }
double mul_double(const double *p, int i) { return p[i] * 2.0; }
void store_float(float *p, float x) { *p = x; }
void store_double(double *p, double x) { *p = x; }
float sum_float(const float *p, int n) { float s = 0; for (int i = 0; i < n; ++i) s += p[i]; return s; }
double sum_double(const double *p, int n) { double s = 0; for (int i = 0; i < n; ++i) s += p[i]; return s; }
""")
        for opt in ("-O0", "-O2"):
            obj = root / "probe.obj"
            subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", opt,
                            "-c", str(source), "-o", str(obj)], check=True)
            report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
            functions = {f["name"]: f["start"] for f in report["function_records"]}
            for name in ("add_float", "mul_double", "store_float", "store_double"):
                code = subprocess.check_output([lens, str(obj), "--decompile",
                                                hex(functions[name])], text=True)
                ty = ctypes.c_float if "float" in name else ctypes.c_double
                assert ("float *" if ty == ctypes.c_float else "double *") in code, code
                candidate, library = root / f"{name}.c", root / f"{name}.so"
                candidate.write_text("#include <stdint.h>\n" + code)
                subprocess.run([args.cc, "-shared", "-fPIC", str(candidate), "-o", str(library)], check=True)
                fn = getattr(ctypes.CDLL(str(library)), name)
                fn.argtypes = [ctypes.POINTER(ty), ctypes.c_int32 if name == "mul_double" else ty]
                fn.restype = None if name.startswith("store") else ty
                for value in (-3.5, 0.0, 0.25, 16.0):
                    cells = (ty * 3)(1.25, value, -2.0)
                    if name.startswith("store"):
                        fn(cells, value)
                        assert cells[0] == value, code
                    elif name == "add_float":
                        assert fn(cells, value) == ty(1.25 + value).value, code
                    else:
                        assert fn(cells, 1) == value * 2.0, code
            for name, ty in (("sum_float", ctypes.c_float), ("sum_double", ctypes.c_double)):
                code = subprocess.check_output([lens, str(obj), "--decompile",
                                                hex(functions[name])], text=True)
                assert code.startswith("float " if ty == ctypes.c_float else "double "), code
                candidate, library = root / f"{name}.c", root / f"{name}.so"
                candidate.write_text("#include <stdint.h>\n" + code)
                subprocess.run([args.cc, "-shared", "-fPIC", str(candidate), "-o", str(library)], check=True)
                fn = getattr(ctypes.CDLL(str(library)), name)
                fn.argtypes = [ctypes.POINTER(ty), ctypes.c_int32]
                fn.restype = ty
                values = [i * 0.25 - 2 for i in range(24)]
                cells = (ty * len(values))(*values)
                for count in (-1, 0, 1, 7, 8, 9, 16, 19, 24):
                    assert fn(cells, count) == sum(values[:max(count, 0)]), (count, code)
    print("Scalar floating-point pointee behavior passed at O0 and O2")


if __name__ == "__main__":
    main()
