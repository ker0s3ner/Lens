"""Check ARM64 LSE read-modify-write recovery by recompiling the output."""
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
    with tempfile.TemporaryDirectory(prefix="lens-a64-lse-") as directory:
        root = Path(directory)
        cases, functions = [], []
        for width, narrow, register in ((8, "b", "w"), (16, "h", "w"),
                                         (32, "", "w"), (64, "", "x")):
            for op in ("cas", "swp", "ldadd", "ldset", "ldclr", "ldeor",
                       "ldsmin", "ldsmax", "ldumin", "ldumax"):
                for ordering in ("", "a", "l", "al"):
                    name = f"probe_{width}_{op}_{ordering or 'relaxed'}"
                    mnemonic = op + ordering + narrow
                    ty = f"uint{width}_t"
                    if op == "cas":
                        asm = (f'"{mnemonic} %{register}0, %{register}2, [%1]" '
                               f': "+r"(a) : "r"(p), "r"(b) : "memory"')
                        body = f'__asm__ volatile({asm}); return a;'
                    else:
                        asm = (f'"{mnemonic} %{register}2, %{register}0, [%1]" '
                               f': "=&r"(r) : "r"(p), "r"(a) : "memory"')
                        body = f'{ty} r; __asm__ volatile({asm}); return r;'
                    functions.append(f'__attribute__((noinline,used)) {ty} {name}({ty} *p, {ty} a, {ty} b) {{ {body} }}')
                    cases.append((name, width, op, ordering))
            for op in ("stadd", "stset", "stclr", "steor", "stsmin", "stsmax", "stumin", "stumax"):
                for ordering in ("", "l"):
                    name = f"probe_{width}_{op}_{ordering or 'relaxed'}"
                    mnemonic = op + ordering + narrow
                    ty = f"uint{width}_t"
                    functions.append(f'__attribute__((noinline,used)) void {name}({ty} *p, {ty} a) {{ '
                                     f'__asm__ volatile("{mnemonic} %{register}1, [%0]" '
                                     f': : "r"(p), "r"(a) : "memory"); }}')
                    cases.append((name, width, op, ordering))
        source, binary = root / "probe.c", root / "probe"
        source.write_text("#include <stdint.h>\n" + "\n".join(functions) + "\nint main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", "-march=armv8.1-a+lse", "-O2", "-g0",
                        str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for name, width, op, ordering in cases:
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            assert "__atomic_" in code, (name, code)
            candidate, library = root / f"{name}.c", root / f"{name}.dylib"
            candidate.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-O2", "-dynamiclib", str(candidate), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            scalar = {8: ctypes.c_uint8, 16: ctypes.c_uint16, 32: ctypes.c_uint32, 64: ctypes.c_uint64}[width]
            store = op.startswith("st")
            fn.argtypes = [ctypes.c_void_p, scalar] if store else [ctypes.c_void_p, scalar, scalar]
            fn.restype = None if store else scalar
            mask = (1 << width) - 1
            for old, a, b in ((0, 0, 3), (7, 7, 9), (7, 2, 9), (mask, 1, 0), (1, mask, 2)):
                cell = scalar(old)
                result = fn(ctypes.byref(cell), a) if store else fn(ctypes.byref(cell), a, b)
                signed = lambda n: n - (1 << width) if n & (1 << (width - 1)) else n
                smin = min((old, a), key=signed)
                smax = max((old, a), key=signed)
                expected = {"cas": b if old == a else old, "swp": a, "ldadd": (old + a) & mask,
                            "ldset": old | a, "ldclr": old & ~a, "ldeor": old ^ a,
                            "stadd": (old + a) & mask, "stset": old | a,
                            "stclr": old & ~a, "steor": old ^ a,
                            "ldsmin": smin, "ldsmax": smax, "ldumin": min(old, a), "ldumax": max(old, a),
                            "stsmin": smin, "stsmax": smax, "stumin": min(old, a), "stumax": max(old, a)}[op]
                assert (result, cell.value) == (None if store else old, expected), (name, old, a, b, result, cell.value, code)
    print("ARM64 LSE read-modify-write behavior passed")


if __name__ == "__main__":
    main()
