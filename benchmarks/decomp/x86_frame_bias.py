"""Recompile recovered C for Windows x86 frames with a biased frame pointer."""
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
    bodies = {
        "x86_64": ("probe", """
 pushq %rbp
 subq $192, %rsp
 leaq 128(%rsp), %rbp
 movl %ecx, -4(%rbp)
 addl $1, %ecx
 movl %ecx, 4(%rbp)
 movl -4(%rbp), %eax
 addl 4(%rbp), %eax
 addq $192, %rsp
 popq %rbp
 retq
"""),
        "i686": ("_probe", """
 pushl %ebp
 subl $192, %esp
 leal 128(%esp), %ebp
 movl 72(%ebp), %eax
 movl %eax, -4(%ebp)
 addl $1, %eax
 movl %eax, 4(%ebp)
 movl -4(%ebp), %eax
 addl 4(%ebp), %eax
 addl $192, %esp
 popl %ebp
 retl
"""),
    }
    with tempfile.TemporaryDirectory(prefix="lens-frame-bias-") as tmp:
        root = Path(tmp)
        for arch, (name, body) in bodies.items():
            asm, obj = root / "probe.s", root / "probe.obj"
            asm.write_text(f".text\n.globl {name}\n.def {name}; .scl 2; .type 32; .endef\n{name}:\n{body}")
            subprocess.run([args.cc, f"--target={arch}-pc-windows-msvc", "-c", str(asm), "-o", str(obj)], check=True)
            report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
            address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "probe")
            recovered = subprocess.check_output([lens, str(obj), "--decompile", hex(address)], text=True)
            assert "var_fp_4" in recovered and "var_4" in recovered, (arch, recovered)
            c, libpath = root / "recovered.c", root / (arch + ".so")
            c.write_text("#include <stdint.h>\n" + recovered)
            subprocess.run([args.cc, "-shared", "-fPIC", str(c), "-o", str(libpath)], check=True)
            lib = ctypes.CDLL(str(libpath))
            fn = getattr(lib, name)
            fn.argtypes, fn.restype = [ctypes.c_int32], ctypes.c_int32
            for value in (-100, -1, 0, 1, 12345):
                assert fn(value) == 2 * value + 1, (arch, value, recovered)
    print("Biased Windows x86 and x64 frame recovery passed")


if __name__ == "__main__":
    main()
