"""Recompile ARM64 addition flag conditions and check boundary inputs."""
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
    with tempfile.TemporaryDirectory(prefix="lens-add-flags-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("#include <stdint.h>\n" + "".join(
            f'__attribute__((noinline,used)) int flag_{width}_{cc}(uint{width}_t a, uint{width}_t b) {{'
            f' uint{width}_t r; int v; __asm__("adds %{modifier}0, %{modifier}2, %{modifier}3'
            f'\\n\\tcset %w1, {cc}" : "=&r"(r), "=r"(v) : "r"(a), "r"(b) : "cc"); return v; }}\n'
            for width, modifier in ((32, "w"), (64, "x")) for cc in conditions)
            + "int main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        lens = str(args.lens.resolve())
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for width in (32, 64):
            for cc in conditions:
                name = f"flag_{width}_{cc}"
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                candidate, library = root / f"{name}.c", root / f"{name}.dylib"
                candidate.write_text("#include <stdint.h>\n" + code)
                subprocess.run([args.cc, "-dynamiclib", str(candidate), "-o", str(library)], check=True)
                fn = getattr(ctypes.CDLL(str(library)), "_" + name)
                scalar = ctypes.c_uint32 if width == 32 else ctypes.c_uint64
                fn.argtypes, fn.restype = [scalar, scalar], ctypes.c_int
                sign, mask = 1 << (width - 1), (1 << width) - 1
                values = (0, 1, 2, sign - 1, sign, sign + 1, mask - 1, mask)
                signed = lambda n: n - (1 << width) if n & sign else n
                for a in values:
                    for b in values:
                        result = (a + b) & mask
                        total = signed(a) + signed(b)
                        overflow = not -sign <= total < sign
                        less = total < 0
                        expected = {"eq": result == 0, "ne": result != 0, "lt": less, "ge": not less,
                                    "gt": result != 0 and not less, "le": result == 0 or less,
                                    "cs": a + b > mask, "cc": a + b <= mask,
                                    "mi": bool(result & sign), "pl": not result & sign,
                                    "vs": overflow, "vc": not overflow}[cc]
                        assert fn(a, b) == expected, (name, a, b, expected, code)
    print("ARM64 addition flags passed")


if __name__ == "__main__":
    main()
