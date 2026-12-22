"""Check source-described stack arrays and indexed accesses in recovered C."""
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
    with tempfile.TemporaryDirectory(prefix="lens-stack-arrays-") as directory:
        root = Path(directory)
        source = root / "probe.c"
        source.write_text("""
#include <stdint.h>
__attribute__((noinline, used)) int local_index(int x, unsigned i) {
    int a[4] = {x, x+1, x+2, x+3};
    return a[i & 3];
}
__attribute__((noinline, used)) int local_update(int x, unsigned i) {
    int a[4] = {x, x+1, x+2, x+3};
    a[i & 3] = x+10;
    return a[(i+1) & 3];
}
int main(void) { return local_index(2, 1) + local_update(3, 0); }
""")
        reference = root / "reference.so"
        subprocess.run([args.cc, "-shared", "-fPIC", "-O0", str(source), "-o", str(reference)], check=True)
        ref = ctypes.CDLL(str(reference))
        for arch in ("arm64", "x86_64"):
            obj, binary = root / "probe.o", root / "probe"
            subprocess.run([args.cc, "-arch", arch, "-O0", "-g", "-fno-stack-protector",
                            "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, "-arch", arch, str(obj), "-o", str(binary)], check=True)
            subprocess.run(["dsymutil", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            for name in ("local_index", "local_update"):
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                assert "int a[4];" in code and "a[0]" in code and "a[3]" in code, (arch, name, code)
                assert "a[(" in code, (arch, name, code)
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
    print("Debug stack array recovery passed on ARM64 and x86-64")


if __name__ == "__main__":
    main()
