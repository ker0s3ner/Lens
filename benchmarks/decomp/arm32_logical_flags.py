"""Recompile ARM32 logical flags with immediate and register barrel shifts."""
import argparse
import ctypes
import json
from pathlib import Path
import subprocess
import tempfile


def shifted(value, kind, count, carry):
    mask = 0xffffffff
    if count == 0:
        return value, carry
    if kind == "lsl":
        return (value << count) & mask, (value >> (32 - count)) & 1 if count <= 32 else 0
    if kind == "lsr":
        return value >> count if count < 32 else 0, (value >> (count - 1)) & 1 if count <= 32 else 0
    if kind == "asr":
        signed = value - (1 << 32) if value >> 31 else value
        return (signed >> min(count, 31)) & mask, (value >> min(count - 1, 31)) & 1
    count &= 31
    result = ((value >> count) | (value << ((-count) & 31))) & mask
    return result, result >> 31


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    conditions = {"cs": "cc", "eq": "ne", "mi": "pl", "vs": "vc"}
    cases = [(op, shift, mode, cc) for op in ("ands", "bics", "tst")
             for shift in ("lsl", "lsr", "asr", "ror")
             for mode in ("immediate", "register") for cc in conditions]
    literals = [(rotation, byte, cc) for rotation, byte in ((0, 7), (1, 0), (1, 2), (4, 0x80))
                for cc in ("cs", "vs")]
    with tempfile.TemporaryDirectory(prefix="lens-arm32-flags-") as directory:
        root = Path(directory)
        assembly, obj = root / "probe.s", root / "probe.o"
        functions = []
        for op, shift, mode, cc in cases:
            name = f"probe_{op}_{shift}_{mode}_{cc}"
            operand = f"{shift} " + ("#7" if mode == "immediate" else "r3")
            instruction = f"{op} " + ("" if op == "tst" else "r12,") + f"r0,r1,{operand}"
            functions.append(f".global {name}\n.type {name},%function\n{name}:\n"
                             f" cmp r2,#1\n {instruction}\n mov{cc} r0,#1\n"
                             f" mov{conditions[cc]} r0,#0\n bx lr\n.size {name},.-{name}\n")
        for rotation, byte, cc in literals:
            name = f"literal_{rotation}_{byte}_{cc}"
            word = 0xe210c000 | (rotation << 8) | byte
            functions.append(f".global {name}\n.type {name},%function\n{name}:\n"
                             f" cmp r2,#1\n .inst {word}\n mov{cc} r0,#1\n"
                             f" mov{conditions[cc]} r0,#0\n bx lr\n.size {name},.-{name}\n")
        assembly.write_text(".syntax unified\n.arm\n.text\n" + "".join(functions))
        subprocess.run([args.cc, "--target=armv7-linux-gnueabi", "-c", str(assembly), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        addresses = {f["name"]: f["start"] for f in report["function_records"]}
        recovered = []
        for op, shift, mode, cc in cases:
            name = f"probe_{op}_{shift}_{mode}_{cc}"
            recovered.append(subprocess.check_output([lens, str(obj), "--decompile", hex(addresses[name])], text=True))
        for rotation, byte, cc in literals:
            name = f"literal_{rotation}_{byte}_{cc}"
            recovered.append(subprocess.check_output([lens, str(obj), "--decompile", hex(addresses[name])], text=True))
        source, library = root / "check.c", root / "check.so"
        source.write_text("#include <stdint.h>\n" + "\n".join(recovered))
        subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
        lib = ctypes.CDLL(str(library))
        for index, (op, shift, mode, cc) in enumerate(cases):
            name = f"probe_{op}_{shift}_{mode}_{cc}"
            fn = getattr(lib, name)
            fn.argtypes, fn.restype = [ctypes.c_uint32] * 4, ctypes.c_uint32
            for a in (0, 0x80000000, 0xffffffff, 0x12345678):
                for b in (0, 1, 0x80000000, 0xffffffff):
                    for prior in (0, 1, 0x80000000, 0xffffffff):
                        for count in (0, 1, 7, 31, 32, 33, 255, 256):
                            operand, carry = shifted(b, shift, 7 if mode == "immediate" else count & 255, prior >= 1)
                            result = a & (~operand if op == "bics" else operand) & 0xffffffff
                            expected = {"cs": carry, "eq": result == 0, "mi": bool(result >> 31),
                                        "vs": prior == 0x80000000}[cc]
                            assert fn(a, b, prior, count) == expected, (name, a, b, prior, count, recovered[index])
        for rotation, byte, cc in literals:
            name = f"literal_{rotation}_{byte}_{cc}"
            fn = getattr(lib, name)
            fn.argtypes, fn.restype = [ctypes.c_uint32] * 4, ctypes.c_uint32
            expanded = ((byte >> (rotation * 2)) | (byte << ((-rotation * 2) & 31))) & 0xffffffff
            for prior in (0, 1, 0x80000000, 0xffffffff):
                expected = (prior >= 1 if rotation == 0 else bool(expanded >> 31)) if cc == "cs" else prior == 0x80000000
                assert fn(0xffffffff, 0, prior, 0) == expected, (name, prior)
    print("ARM32 logical flags and barrel shifts passed")


if __name__ == "__main__":
    main()
