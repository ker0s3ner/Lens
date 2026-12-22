"""Recompile x86 compare-exchange recovery and check values and flags."""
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
    with tempfile.TemporaryDirectory(prefix="lens-cas-") as directory:
        root = Path(directory)
        assembly, obj = root / "probe.s", root / "probe.obj"
        assembly.write_text("""
.text
.globl cas_locked
cas_locked:
 movq %rdx, %rax
 lock cmpxchgq %r8, (%rcx)
 retq
.globl cas_plain
cas_plain:
 movq %rdx, %rax
 cmpxchgq %r8, (%rcx)
 retq
.globl cas_flag
cas_flag:
 movq %rdx, %rax
 lock cmpxchgq %r8, (%rcx)
 setz %al
 movzbl %al, %eax
 retq
.globl cas_reg
cas_reg:
 movq %rcx, %rax
 cmpxchgq %r8, %rdx
 movq %rdx, %rax
 retq
""")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c", str(assembly), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        names = ("cas_locked", "cas_plain", "cas_flag", "cas_reg")
        bodies = [subprocess.check_output([lens, str(obj), "--decompile", hex(functions[name])], text=True)
                  for name in names]
        assert "__atomic_compare_exchange_n" in bodies[0] and "__atomic_compare_exchange_n" not in bodies[1]
        source, library = root / "recovered.c", root / "recovered.so"
        source.write_text("#include <stdint.h>\n" + "\n".join(bodies))
        subprocess.run([args.cc, "-shared", "-fPIC", "-fwrapv", str(source), "-o", str(library)], check=True)
        lib = ctypes.CDLL(str(library))
        for name in names[:3]:
            fn = getattr(lib, name)
            fn.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint64, ctypes.c_uint64]
            fn.restype = ctypes.c_int if name == "cas_flag" else ctypes.c_uint64
        lib.cas_reg.argtypes = [ctypes.c_uint64] * 3
        lib.cas_reg.restype = ctypes.c_uint64
        values = (0, 1, 2, 0x7fffffffffffffff, 0x8000000000000000, 0xffffffffffffffff)
        for actual in values:
            for expected in values:
                for desired in values:
                    for name in names[:3]:
                        value = ctypes.c_uint64(actual)
                        result = getattr(lib, name)(ctypes.byref(value), expected, desired)
                        assert result == (actual == expected if name == "cas_flag" else actual), (name, bodies)
                        assert value.value == (desired if actual == expected else actual), (name, bodies)
                    assert lib.cas_reg(expected, actual, desired) == (desired if actual == expected else actual), bodies
    print("x86 CMPXCHG behavior passed")


if __name__ == "__main__":
    main()
