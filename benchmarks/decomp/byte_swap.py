"""Verify x86 byte-swap and MOVBE lifting with recompiled pseudocode."""
import argparse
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
    with tempfile.TemporaryDirectory(prefix="lens-byte-swap-") as tmp:
        root = Path(tmp)
        source, obj, binary = root / "fixture.c", root / "fixture.o", root / "fixture"
        declarations = ["#include <stdint.h>"]
        names = []
        for width in (16, 32, 64):
            ty = f"uint{width}_t"
            for operation, body in (
                ("load", f'{ty} v; __asm__("movbe %1, %0" : "=r"(v) : "m"(*p)); return v;'),
                ("store", '__asm__("movbe %1, %0" : "=m"(*p) : "r"(v));'),
            ):
                name = f"{operation}{width}"
                names.append(name)
                signature = f"{ty} {name}(const {ty} *p)" if operation == "load" else f"void {name}({ty} *p, {ty} v)"
                declarations.append(f"__attribute__((noinline,used)) {signature} {{ {body} }}")
            if width != 16:
                name = f"swap{width}"
                names.append(name)
                declarations.append(f'__attribute__((noinline,used)) {ty} {name}({ty} v) '
                                    '{ __asm__("bswap %0" : "+r"(v)); return v; }')
        source.write_text("\n".join(declarations) + "\nint main(void) { return 0; }\n")
        for opt in ("-O0", "-O2"):
            subprocess.run([args.cc, "-arch", "x86_64", opt, "-g", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, "-arch", "x86_64", "-g", str(obj), "-o", str(binary)], check=True)
            subprocess.run(["dsymutil", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            bodies = [subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                      for name in names]
            checks = []
            for width in (16, 32, 64):
                checks.append(f"""
                {{ uint{width}_t value = (uint{width}_t)x, stored = 0;
                   uint{width}_t expected = __builtin_bswap{width}(value);
                   if (_load{width}(&value) != expected) return 1;
                   _store{width}(&stored, value);
                   if (stored != expected) return 2;
                """)
                if width != 16:
                    checks.append(f"if (_swap{width}(value) != expected) return 3;")
                checks.append("}")
            harness = root / "check.c"
            harness.write_text("#include <stdint.h>\n" + "\n".join(bodies) + """
int main(void) {
    uint64_t x = 0x123456789abcdef0ULL;
    for (unsigned i = 0; i < 65536; ++i) {
""" + "\n".join(checks) + """
        x = x * 6364136223846793005ULL + 1;
    }
    return 0;
}
""")
            executable = root / "check"
            subprocess.run([args.cc, "-O0", str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
            print("x86_64", opt, "byte swaps passed")


if __name__ == "__main__":
    main()
