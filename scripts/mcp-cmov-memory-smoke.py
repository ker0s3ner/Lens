"""Verify unconditional x86 CMOV memory reads in recovered pseudocode."""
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
    with tempfile.TemporaryDirectory(prefix="lens-cmov-") as directory:
        root = Path(directory)
        assembly, obj = root / "probe.s", root / "probe.obj"
        assembly.write_text("""
.text
.globl cmov_read
cmov_read:
 movq %r8, %rax
 testq %rdx, %rdx
 cmovneq (%rcx), %rax
 retq
.globl cmov_false
cmov_false:
 xorl %eax, %eax
 cmovneq (%rcx), %rax
 retq
""")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c", str(assembly), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        bodies = [subprocess.check_output([lens, str(obj), "--decompile", hex(functions[name])], text=True)
                  for name in ("cmov_read", "cmov_false")]
        # Even a statically false condition must retain the memory read.
        assert "*" in bodies[1].split("{", 1)[1] and "return 0" in bodies[1], bodies[1]
        source, library = root / "recovered.c", root / "recovered.so"
        source.write_text("#include <stdint.h>\n" + "\n".join(bodies))
        llvm = root / "recovered.ll"
        subprocess.run([args.cc, "-O2", "-S", "-emit-llvm", str(source), "-o", str(llvm)], check=True)
        ir = llvm.read_text().split("@cmov_false(", 1)[1].split("}", 1)[0]
        assert "load volatile i64" in ir, ir
        subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
        lib = ctypes.CDLL(str(library))
        lib.cmov_read.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint64, ctypes.c_uint64]
        lib.cmov_read.restype = ctypes.c_uint64
        lib.cmov_false.argtypes = [ctypes.POINTER(ctypes.c_uint64)]
        lib.cmov_false.restype = ctypes.c_uint64
        for value in (0, 1, 0xffffffffffffffff, 0x8000000000000000):
            cell = ctypes.c_uint64(value)
            assert lib.cmov_false(ctypes.byref(cell)) == 0
            for condition in (0, 1, 0xffffffffffffffff):
                for fallback in (0, 3, 0xffffffffffffffff):
                    assert lib.cmov_read(ctypes.byref(cell), condition, fallback) == (value if condition else fallback)
    print("CMOV memory recovery passed")


if __name__ == "__main__":
    main()
