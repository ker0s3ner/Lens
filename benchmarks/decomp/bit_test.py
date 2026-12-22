"""Recompile x64 register bit tests and verify carry and modified values."""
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
    cases = [(bits, op, result) for bits in (32, 64)
             for op in ("bt", "bts", "btr", "btc")
             for result in (("carry",) if op == "bt" else ("carry", "value"))]
    memory_cases = [(bits, op, index, result) for bits in (16, 32, 64)
                    for op in ("bt", "bts", "btr", "btc")
                    for index in (0, bits - 1, 255)
                    for result in (("carry",) if op == "bt" else ("carry", "value"))]
    with tempfile.TemporaryDirectory(prefix="lens-bit-test-") as tmp:
        root = Path(tmp)
        asm = [".text"]
        for bits, op, result in cases:
            name = f"{op}_{bits}_{result}"
            suffix, value, index, move = ("l", "%eax", "%edx", "movl %ecx, %eax") if bits == 32 else (
                "q", "%rax", "%rdx", "movq %rcx, %rax")
            asm += [f".globl {name}", f"{name}:", f" {move}", f" {op}{suffix} {index}, {value}"]
            if result == "carry":
                asm += [" setc %al", " movzbl %al, %eax"]
            asm += [" retq"]
        asm += [".globl preserved_zero", "preserved_zero:", " cmpl $0, %ecx",
                " btsq %rdx, %rcx", " setz %al", " movzbl %al, %eax", " retq"]
        asm += [".globl memory_zero", "memory_zero:", " cmpw $0, (%rcx)",
                " btsw $0, (%rcx)", " setz %al", " movzbl %al, %eax", " retq"]
        for bits, op, index, result in memory_cases:
            name = f"mem_{op}_{bits}_{index}_{result}"
            suffix = {16: "w", 32: "l", 64: "q"}[bits]
            load = {16: "movzwl (%rcx), %eax", 32: "movl (%rcx), %eax",
                    64: "movq (%rcx), %rax"}[bits]
            asm += [f".globl {name}", f"{name}:", f" {op}{suffix} ${index}, (%rcx)"]
            asm += [" setc %al", " movzbl %al, %eax"] if result == "carry" else [f" {load}"]
            asm += [" retq"]
        for bits in (16, 32, 64):
            suffix, index = {16: ("w", "%dx"), 32: ("l", "%edx"), 64: ("q", "%rdx")}[bits]
            for op in ("bt", "bts", "btr", "btc"):
                name = f"indexed_{op}_{bits}"
                asm += [f".globl {name}", f"{name}:", f" {op}{suffix} {index}, (%rcx)",
                        " setc %al", " movzbl %al, %eax", " retq"]
        assembly, obj = root / "probe.s", root / "probe.obj"
        assembly.write_text("\n".join(asm) + "\n")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c",
                        str(assembly), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        for bits, op, result in cases:
            name = f"{op}_{bits}_{result}"
            code = subprocess.check_output([lens, str(obj), "--decompile",
                                            hex(functions[name])], text=True)
            source, library = root / f"{name}.c", root / f"{name}.so"
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), name)
            ty = ctypes.c_uint32 if bits == 32 else ctypes.c_uint64
            fn.argtypes = [ty, ty]
            fn.restype = ctypes.c_uint32 if result == "carry" else ty
            mask = (1 << bits) - 1
            for value in (0, 1, 0x123456789abcdef & mask, mask, 1 << (bits - 1)):
                for index in (0, 1, bits - 1, bits, bits + 3, 255):
                    bit = 1 << (index & (bits - 1))
                    expected = {"bt": value, "bts": value | bit, "btr": value & ~bit,
                                "btc": value ^ bit}[op]
                    if result == "carry":
                        expected = int(bool(value & bit))
                    actual = fn(value, index)
                    assert actual == expected, (name, value, index, actual, expected, code)
        code = subprocess.check_output([lens, str(obj), "--decompile",
                                        hex(functions["preserved_zero"])], text=True)
        source, library = root / "zero.c", root / "zero.so"
        source.write_text("#include <stdint.h>\n" + code)
        subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
        fn = ctypes.CDLL(str(library)).preserved_zero
        fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        fn.restype = ctypes.c_uint32
        for value in (0, 1, 0x8000000000000000):
            for index in (0, 3, 63, 64):
                assert fn(value, index) == int((value & 0xffffffff) == 0), code
        code = subprocess.check_output([lens, str(obj), "--decompile",
                                        hex(functions["memory_zero"])], text=True)
        source, library = root / "memory_zero.c", root / "memory_zero.so"
        source.write_text("#include <stdint.h>\n" + code)
        subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
        fn = ctypes.CDLL(str(library)).memory_zero
        fn.argtypes = [ctypes.POINTER(ctypes.c_uint16)]
        fn.restype = ctypes.c_uint32
        for value in (0, 1, 2, 0xffff):
            cell = ctypes.c_uint16(value)
            assert fn(ctypes.byref(cell)) == int(value == 0) and cell.value == value | 1, code
        for bits, op, index, result in memory_cases:
            name = f"mem_{op}_{bits}_{index}_{result}"
            code = subprocess.check_output([lens, str(obj), "--decompile",
                                            hex(functions[name])], text=True)
            source, library = root / f"{name}.c", root / f"{name}.so"
            source.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), name)
            ty = {16: ctypes.c_uint16, 32: ctypes.c_uint32, 64: ctypes.c_uint64}[bits]
            fn.argtypes = [ctypes.POINTER(ty)]
            fn.restype = ctypes.c_uint64 if bits == 64 and result == "value" else ctypes.c_uint32
            mask = (1 << bits) - 1
            bit = 1 << (index & (bits - 1))
            for value in (0, 1, mask, mask >> 1):
                cell = ty(value)
                expected = {"bt": value, "bts": value | bit, "btr": value & ~bit,
                            "btc": value ^ bit}[op]
                actual = fn(ctypes.byref(cell))
                assert cell.value == expected, (name, value, cell.value, expected, code)
                assert actual == (int(bool(value & bit)) if result == "carry" else expected), (name, code)
        for bits in (16, 32, 64):
            ty = {16: ctypes.c_uint16, 32: ctypes.c_uint32, 64: ctypes.c_uint64}[bits]
            signed = {16: ctypes.c_int16, 32: ctypes.c_int32, 64: ctypes.c_int64}[bits]
            mask = (1 << bits) - 1
            for op in ("bt", "bts", "btr", "btc"):
                name = f"indexed_{op}_{bits}"
                code = subprocess.check_output([lens, str(obj), "--decompile",
                                                hex(functions[name])], text=True)
                source, library = root / f"{name}.c", root / f"{name}.so"
                source.write_text("#include <stdint.h>\n" + code)
                subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
                fn = getattr(ctypes.CDLL(str(library)), name)
                fn.argtypes = [ctypes.POINTER(ty), signed]
                fn.restype = ctypes.c_uint32
                for index in (-2 * bits - 1, -bits, -1, 0, 1, bits - 1, bits, 2 * bits + 1):
                    values = [(0x123456789abcdef * (i + 1)) & mask for i in range(9)]
                    cells = (ty * 9)(*values)
                    pointer = ctypes.cast(ctypes.byref(cells, 4 * ctypes.sizeof(ty)), ctypes.POINTER(ty))
                    word, bit = divmod(index, bits)
                    old = values[4 + word]
                    expected_carry = int(bool(old & (1 << bit)))
                    values[4 + word] = {"bt": old, "bts": old | (1 << bit),
                                        "btr": old & ~(1 << bit), "btc": old ^ (1 << bit)}[op]
                    assert fn(pointer, index) == expected_carry and list(cells) == values, (name, index, code)
    print("Register and memory bit tests passed")


if __name__ == "__main__":
    main()
