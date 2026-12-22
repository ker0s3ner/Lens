"""Check bounded stack-array inference without debug information."""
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
    with tempfile.TemporaryDirectory(prefix="lens-inferred-arrays-") as directory:
        root = Path(directory)
        source = root / "probe.c"
        source.write_text("""
__attribute__((noinline, used)) int local_index(int x, unsigned i) {
    int a[4] = {x, x+1, x+2, x+3};
    return a[i & 3];
}
__attribute__((noinline, used)) int local_update(int x, unsigned i) {
    int a[4] = {x, x+1, x+2, x+3};
    a[i & 3] = x+10;
    return a[(i+1) & 3];
}
__attribute__((noinline, used)) int local_sparse(int x, unsigned i) {
    int a[6] = {x, x+1, x+2, x+3, x+4, x+5};
    return a[i & 5];
}
__attribute__((noinline, used)) int local_sparse_update(int x, unsigned i) {
    int a[6] = {x, x+1, x+2, x+3, x+4, x+5};
    a[i & 5] = x+10;
    return a[(i+1) & 5];
}
__attribute__((noinline, used)) int unbounded(int x, unsigned i) {
    int a[4] = {x, x+1, x+2, x+3};
    return a[i];
}
__attribute__((noinline)) void escape(int *p) { p[0] += 1; }
__attribute__((noinline, used)) int escaped(int x, unsigned i) {
    int a[4] = {x, x+1, x+2, x+3};
    escape(a);
    return a[i & 3];
}
int main(void) { return local_index(2, 1); }
""")
        reference = root / "reference.so"
        subprocess.run([args.cc, "-shared", "-fPIC", "-O0", str(source), "-o", str(reference)], check=True)
        ref = ctypes.CDLL(str(reference))
        for arch in ("arm64", "x86_64"):
            binary = root / "probe"
            subprocess.run([args.cc, "-arch", arch, "-O0", "-g0", "-fno-stack-protector",
                            str(source), "-o", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            for name in ("local_index", "local_update", "local_sparse", "local_sparse_update", "unbounded", "escaped"):
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                if name in ("unbounded", "escaped"):
                    assert "stack_array_" not in code, (arch, name, code)
                    continue
                extent = 6 if "sparse" in name else 4
                assert "stack_array_" in code and f"[{extent}];" in code, (arch, name, code)
                candidate = root / "candidate.c"
                candidate.write_text("#include <stdint.h>\n" + code)
                library = root / f"{arch}-{name}.so"
                subprocess.run([args.cc, "-shared", "-fPIC", "-O0", str(candidate), "-o", str(library)], check=True)
                actual = getattr(ctypes.CDLL(str(library)), "_" + name)
                expected = getattr(ref, name)
                for fn in (actual, expected):
                    fn.argtypes = [ctypes.c_int, ctypes.c_uint]
                    fn.restype = ctypes.c_int
                for x in (-100, -1, 0, 1, 100):
                    for i in range(16):
                        assert actual(x, i) == expected(x, i), (arch, name, x, i, code)
    print("Inferred stack array recovery passed on ARM64 and x86-64")


if __name__ == "__main__":
    main()
