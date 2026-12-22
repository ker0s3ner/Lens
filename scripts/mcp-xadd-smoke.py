"""Recompile recovered x86 XADD and check values, memory and carry."""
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
    with tempfile.TemporaryDirectory(prefix="lens-xadd-") as directory:
        root = Path(directory)
        assembly, obj = root / "probe.s", root / "probe.obj"
        assembly.write_text("""
.text
.globl xadd_reg
xadd_reg:
 movq %rcx, %rax
 xaddq %rdx, %rax
 retq
.globl xadd_mem
xadd_mem:
 xaddq %rdx, (%rcx)
 movq %rdx, %rax
 retq
.globl xadd_locked
xadd_locked:
 lock xaddq %rdx, (%rcx)
 movq %rdx, %rax
 retq
.globl xadd_carry
xadd_carry:
 movq %rcx, %rax
 xaddq %rdx, %rax
 setc %al
 movzbl %al, %eax
 retq
""")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c", str(assembly), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        names = ("xadd_reg", "xadd_mem", "xadd_locked", "xadd_carry")
        bodies = [subprocess.check_output([lens, str(obj), "--decompile", hex(functions[name])], text=True)
                  for name in names]
        assert "__atomic_fetch_add" in bodies[2], bodies[2]
        source, library = root / "recovered.c", root / "recovered.so"
        source.write_text("#include <stdint.h>\n" + "\n".join(bodies))
        subprocess.run([args.cc, "-shared", "-fPIC", "-fwrapv", str(source), "-o", str(library)], check=True)
        lib = ctypes.CDLL(str(library))
        lib.xadd_reg.argtypes = lib.xadd_carry.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        lib.xadd_reg.restype, lib.xadd_carry.restype = ctypes.c_uint64, ctypes.c_int
        for name in ("xadd_mem", "xadd_locked"):
            fn = getattr(lib, name)
            fn.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint64]
            fn.restype = ctypes.c_uint64
        mask = (1 << 64) - 1
        values = (0, 1, 2, 0x7fffffffffffffff, 0x8000000000000000, mask, 0x123456789abcdef0)
        for a in values:
            for b in values:
                assert lib.xadd_reg(a, b) == (a + b) & mask, (a, b, bodies[0])
                assert lib.xadd_carry(a, b) == (a + b > mask), (a, b, bodies[3])
                for name in ("xadd_mem", "xadd_locked"):
                    value = ctypes.c_uint64(a)
                    old = getattr(lib, name)(ctypes.byref(value), b)
                    assert old == a and value.value == (a + b) & mask, (name, a, b, bodies)
    print("x86 XADD behavior passed")


if __name__ == "__main__":
    main()
