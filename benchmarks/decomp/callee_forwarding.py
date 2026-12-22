"""Recompile direct-call wrappers with inferred scalar pointer and float returns."""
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
    with tempfile.TemporaryDirectory(prefix="lens-callee-forward-") as directory:
        root = Path(directory)
        source = root / "probe.c"
        source.write_text("""
__attribute__((noinline, used)) double read_double(const double *p) { return *p + 2.0; }
__attribute__((noinline, used)) double forward_double(const double *p) { return read_double(p) + 1.0; }
__attribute__((noinline, used)) double tail_double(const double *p) { return read_double(p); }
__attribute__((noinline, used)) float read_float(const float *p) { return *p + 2.0f; }
__attribute__((noinline, used)) float forward_float(const float *p) { return read_float(p) + 1.0f; }
__attribute__((noinline, used)) float tail_float(const float *p) { return read_float(p); }
__attribute__((noinline, used)) double value_double(double x) { return x * 2.0; }
__attribute__((noinline, used)) double tail_value_double(double x) { return value_double(x); }
int main(void) { return 0; }
""")
        for arch in ("arm64", "x86_64"):
            for opt in ("-O0", "-O2"):
                binary = root / "probe"
                subprocess.run([args.cc, "-arch", arch, opt, "-g0", str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
                for kind, scalar in (("double", ctypes.c_double), ("float", ctypes.c_float)):
                    names = ("read_" + kind, "forward_" + kind, "tail_" + kind)
                    codes = [subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])],
                                                     text=True) for name in names]
                    assert f"const {kind} *" in codes[1], (arch, opt, codes)
                    assert f"const {kind} *" in codes[2], (arch, opt, codes)
                    candidate = root / (arch + opt + kind + ".c")
                    library = root / (arch + opt + kind + ".dylib")
                    candidate.write_text("#include <stdint.h>\n" +
                                         f"#define read_{kind} _read_{kind}\n" + "\n".join(codes))
                    subprocess.run([args.cc, "-dynamiclib", str(candidate), "-o", str(library)], check=True)
                    lib = ctypes.CDLL(str(library))
                    fn = getattr(lib, "_forward_" + kind)
                    tail = getattr(lib, "_tail_" + kind)
                    for function in (fn, tail):
                        function.argtypes, function.restype = [ctypes.POINTER(scalar)], scalar
                    for value in (-100.5, -2.0, 0.0, 1.5, 100.0):
                        argument = scalar(value)
                        assert fn(ctypes.byref(argument)) == value + 3, (arch, opt, kind, value, codes)
                        assert tail(ctypes.byref(argument)) == value + 2, (arch, opt, kind, value, codes)
                names = ("value_double", "tail_value_double")
                codes = [subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])],
                                                 text=True) for name in names]
                candidate = root / (arch + opt + "value.c")
                library = root / (arch + opt + "value.dylib")
                candidate.write_text("#include <stdint.h>\n#define value_double _value_double\n" + "\n".join(codes))
                subprocess.run([args.cc, "-dynamiclib", str(candidate), "-o", str(library)], check=True)
                fn = getattr(ctypes.CDLL(str(library)), "_tail_value_double")
                fn.argtypes, fn.restype = [ctypes.c_double], ctypes.c_double
                for value in (-100.5, -2.0, 0.0, 1.5, 100.0):
                    assert fn(value) == value * 2, (arch, opt, value, codes)
    print("Callee forwarding boundaries passed")


if __name__ == "__main__":
    main()
