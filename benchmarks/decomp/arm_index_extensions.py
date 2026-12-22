"""Check ARM64 indexed loads with SXTW and UXTW address extensions."""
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
    with tempfile.TemporaryDirectory(prefix="lens-arm-index-") as directory:
        root = Path(directory)
        source, binary, assembly = root / "probe.c", root / "probe", root / "probe.s"
        source.write_text("""
__attribute__((noinline, used)) int load_signed(const int *p, int i) { return p[i]; }
__attribute__((noinline, used)) int load_unsigned(const int *p, unsigned i) { return p[i]; }
int main(void) { return 0; }
""")
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", "-S", str(source), "-o", str(assembly)], check=True)
        asm = assembly.read_text()
        assert "sxtw" in asm and "uxtw" in asm, asm
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for name, extension in (("load_signed", "int64_t"), ("load_unsigned", "uint64_t")):
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
            assert extension in code, code
            generated, library = root / (name + ".c"), root / (name + ".so")
            generated.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(generated), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            fn.argtypes = [ctypes.POINTER(ctypes.c_int32), ctypes.c_int32]
            fn.restype = ctypes.c_int32
            data = (ctypes.c_int32 * 9)(*range(9))
            base = ctypes.cast(ctypes.byref(data, 4 * 4), ctypes.POINTER(ctypes.c_int32))
            indices = range(-4, 5) if name == "load_signed" else range(5)
            for index in indices:
                assert fn(base, index) == index + 4, (name, index, code)
    print("ARM64 signed and unsigned indexed loads passed")


if __name__ == "__main__":
    main()
