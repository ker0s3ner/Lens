"""Check recovered pointer-to-pointer types and behavior on stripped fixtures."""
import argparse
import ctypes
import json
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-indirect-") as tmp:
        root = Path(tmp)
        source = root / "fixture.c"
        source.write_text("""
__attribute__((noinline, used)) int read_ptr(int **p) { return **p; }
__attribute__((noinline, used)) void write_ptr(int **p, int x) { **p = x; }
__attribute__((noinline, used)) int index_ptr(int **p, int i) { return *p[i]; }
__attribute__((noinline, used)) float read_float_ptr(float **p) { return **p; }
__attribute__((noinline, used)) double read_double_ptr(double **p) { return **p; }
__attribute__((noinline, used)) int read_i8_ptr(signed char **p) { return **p; }
__attribute__((noinline, used)) int read_i16_ptr(short **p) { return **p; }
__attribute__((noinline, used)) int read_u8_ptr(unsigned char **p) { return **p; }
__attribute__((noinline, used)) int read_u16_ptr(unsigned short **p) { return **p; }
int main(void) { int x = 1; int *p = &x; return read_ptr(&p); }
""")
        for arch in ("arm64", "x86_64"):
            for opt in ("-O0", "-O2"):
                binary = root / "fixture"
                subprocess.run([args.cc, "-arch", arch, opt, "-g0", str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
                bodies = []
                symbols = {}
                for name in ("read_ptr", "write_ptr", "index_ptr"):
                    code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                    signature = code.splitlines()[0]
                    assert re.search(r"int32_t\s*\*\s*\*a1\b", signature), code
                    if name == "write_ptr":
                        assert "const " not in signature, signature
                    symbols[name] = re.search(r"\b(_?" + name + r")\s*\(", signature).group(1)
                    bodies.append(code)
                for name, ty in (("read_i8_ptr", "int8_t"), ("read_i16_ptr", "int16_t"),
                                 ("read_u8_ptr", "uint8_t"), ("read_u16_ptr", "uint16_t")):
                    code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                    signature = code.splitlines()[0]
                    assert re.search(r"\b" + ty + r"\s*\*\s*\*a1\b", signature), code
                    symbols[name] = re.search(r"\b(_?" + name + r")\s*\(", signature).group(1)
                    bodies.append(code)
                for name, ty in (("read_float_ptr", "float"), ("read_double_ptr", "double")):
                    code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                    signature = code.splitlines()[0]
                    assert re.search(r"^" + ty + r"\s+_?" + name + r"\((?:const\s+)?" + ty + r"\s*\*\s*\*a1\b", signature), code
                    symbols[name] = re.search(r"\b(_?" + name + r")\s*\(", signature).group(1)
                    bodies.append(code)
                recovered, library = root / "recovered.c", root / "recovered.so"
                recovered.write_text("#include <stdint.h>\n" + "\n".join(bodies))
                subprocess.run([args.cc, "-w", "-shared", "-fPIC", str(recovered), "-o", str(library)], check=True)
                lib = ctypes.CDLL(str(library))
                ptr = ctypes.POINTER(ctypes.c_int32)
                read = getattr(lib, symbols["read_ptr"])
                read.argtypes, read.restype = [ctypes.POINTER(ptr)], ctypes.c_int32
                write = getattr(lib, symbols["write_ptr"])
                write.argtypes, write.restype = [ctypes.POINTER(ptr), ctypes.c_int32], None
                index = getattr(lib, symbols["index_ptr"])
                index.argtypes, index.restype = [ctypes.POINTER(ptr), ctypes.c_int32], ctypes.c_int32
                values = [ctypes.c_int32(x) for x in (-123, 0, 456)]
                pointers = (ptr * 3)(*(ctypes.pointer(x) for x in values))
                for i, value in enumerate(values):
                    assert read(ctypes.byref(pointers[i])) == value.value
                    assert index(pointers, i) == value.value
                    write(ctypes.byref(pointers[i]), i + 17)
                    assert value.value == i + 17
                for name, scalar in (("read_float_ptr", ctypes.c_float), ("read_double_ptr", ctypes.c_double)):
                    read_float = getattr(lib, symbols[name])
                    read_float.argtypes, read_float.restype = [ctypes.POINTER(ctypes.POINTER(scalar))], scalar
                    for number in (-3.5, 0.0, 7.25):
                        value = scalar(number)
                        pointer = ctypes.pointer(value)
                        assert read_float(ctypes.byref(pointer)) == number
                for name, scalar in (("read_i8_ptr", ctypes.c_int8), ("read_i16_ptr", ctypes.c_int16)):
                    read_signed = getattr(lib, symbols[name])
                    read_signed.argtypes, read_signed.restype = [ctypes.POINTER(ctypes.POINTER(scalar))], ctypes.c_int32
                    for number in (-100, -1, 0, 100):
                        value = scalar(number)
                        pointer = ctypes.pointer(value)
                        assert read_signed(ctypes.byref(pointer)) == number
                for name, scalar, maximum in (("read_u8_ptr", ctypes.c_uint8, 255),
                                              ("read_u16_ptr", ctypes.c_uint16, 65535)):
                    read_unsigned = getattr(lib, symbols[name])
                    read_unsigned.argtypes, read_unsigned.restype = [ctypes.POINTER(ctypes.POINTER(scalar))], ctypes.c_int32
                    for number in (0, 1, maximum // 2, maximum):
                        value = scalar(number)
                        pointer = ctypes.pointer(value)
                        assert read_unsigned(ctypes.byref(pointer)) == number
                print(arch, opt, "indirect pointers passed")


if __name__ == "__main__":
    main()
