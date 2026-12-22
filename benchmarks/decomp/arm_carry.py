"""Recompile ARM64 carry-chain results and flags against boundary inputs."""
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
    conditions = ("eq", "ne", "lt", "ge", "gt", "le", "cs", "cc", "mi", "pl", "vs", "vc")
    with tempfile.TemporaryDirectory(prefix="lens-carry-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        functions = []
        for width, mod in ((32, "w"), (64, "x")):
            for op in ("adc", "adcs", "sbc", "sbcs"):
                for cc in (("result",) if op in ("adc", "sbc") else ("result",) + conditions):
                    name = f"carry_{width}_{op}_{cc}"
                    output = f"{op} %{mod}0, %{mod}2, %{mod}3"
                    if cc != "result":
                        output += f"\\n\\tcset %w1, {cc}"
                    functions.append((name, width, op, cc,
                        f'__attribute__((noinline,used)) uint{width}_t {name}(uint{width}_t a, uint{width}_t b, uint{width}_t c) {{'
                        f' uint{width}_t r; unsigned f; __asm__("cmp %{mod}4, #1\\n\\t{output}"'
                        f' : "=&r"(r), "=&r"(f) : "r"(a), "r"(b), "r"(c) : "cc");'
                        f' return {"r" if cc == "result" else "f"}; }}\n'))
        source.write_text("#include <stdint.h>\n" + "".join(f[4] for f in functions)
                          + "int main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        lens = str(args.lens.resolve())
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for name, width, op, cc, _ in functions:
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            candidate, library = root / (name + ".c"), root / (name + ".dylib")
            candidate.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-dynamiclib", str(candidate), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            scalar = ctypes.c_uint32 if width == 32 else ctypes.c_uint64
            fn.argtypes, fn.restype = [scalar] * 3, scalar
            sign, mask = 1 << (width - 1), (1 << width) - 1
            signed = lambda n: n - (1 << width) if n & sign else n
            values = (0, 1, sign - 1, sign, sign + 1, mask - 1, mask)
            for a in values:
                for b in values:
                    for c in (0, 1):
                        subtract = op.startswith("s")
                        total = a - b - (1-c) if subtract else a + b + c
                        stotal = signed(a) - signed(b) - (1-c) if subtract else signed(a) + signed(b) + c
                        result = total & mask
                        n, z, v = bool(result & sign), result == 0, not -sign <= stotal < sign
                        carry = total >= 0 if subtract else total > mask
                        expected = {"result": result, "eq": z, "ne": not z, "lt": n != v,
                                    "ge": n == v, "gt": not z and n == v, "le": z or n != v,
                                    "cs": carry, "cc": not carry, "mi": n, "pl": not n,
                                    "vs": v, "vc": not v}[cc]
                        assert fn(a, b, c) == expected, (name, a, b, c, expected, code)
    print("ARM64 carry chains passed")


if __name__ == "__main__":
    main()
