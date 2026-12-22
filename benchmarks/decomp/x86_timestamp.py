"""Check timestamp register outputs by recompiling recovered pseudocode."""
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
    with tempfile.TemporaryDirectory(prefix="lens-timestamp-") as tmp:
        root = Path(tmp)
        asm, obj = root / "probe.s", root / "probe.obj"
        cases = [(op, reg) for op in ("rdtsc", "rdtscp") for reg in
                 (("eax", "edx") if op == "rdtsc" else ("eax", "edx", "ecx"))]
        lines = [".text"]
        for op, reg in cases:
            name = f"probe_{op}_{reg}"
            lines += [f".globl {name}", f"{name}:", f" {op}", f" movl %{reg}, %eax", " retq"]
        asm.write_text("\n".join(lines) + "\n")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c", str(asm), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        for op, reg in cases:
            name = f"probe_{op}_{reg}"
            code = subprocess.check_output([lens, str(obj), "--decompile", hex(functions[name])], text=True)
            assert f"__x86_{op}(" in code, code
            split = code.index("};") + 2
            helper = f"struct __x86_timestamp_result __x86_{op}(void) {{ return (struct __x86_timestamp_result){{11, 22, 33}}; }}"
            source, lib = root / (name + ".c"), root / (name + ".dylib")
            source.write_text("#include <stdint.h>\n" + code[:split] + helper + code[split:])
            subprocess.run([args.cc, "-O0", "-w", "-dynamiclib", str(source), "-o", str(lib)], check=True)
            fn = getattr(ctypes.CDLL(str(lib)), name)
            fn.argtypes, fn.restype = [], ctypes.c_uint32
            assert fn() == {"eax": 11, "edx": 22, "ecx": 33}[reg], code
    print("x86 timestamp outputs passed")


if __name__ == "__main__":
    main()
