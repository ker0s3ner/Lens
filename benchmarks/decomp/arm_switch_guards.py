"""Check inclusive and exclusive ARM64 switch guards against adjacent table bytes."""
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
    with tempfile.TemporaryDirectory(prefix="lens-switch-guards-") as directory:
        root = Path(directory)
        asm, binary = root / "probe.s", root / "probe"
        functions = []
        for name, condition, bound in (("inclusive", "hi", 2), ("exclusive", "hs", 3)):
            functions.append(f"""
.globl _probe_{name}
.p2align 2
_probe_{name}:
    cmp w0, #{bound}
    b.{condition} Ldefault_{name}
    adr x9, Ltable_{name}
    ldrb w10, [x9, w0, uxtw]
    adr x11, Lbase_{name}
    add x11, x11, x10, lsl #2
    br x11
Lbase_{name}:
    mov w0, #10
    ret
    mov w0, #20
    ret
    mov w0, #30
    ret
Ldefault_{name}:
    mov w0, #99
    ret
Ltable_{name}:
    .byte 0, 2, 4, 6
.p2align 2
""")
        asm.write_text(".text\n" + "".join(functions) +
                       ".globl _main\n_main:\n mov w0, #0\n ret\n")
        subprocess.run([args.cc, "-arch", "arm64", str(asm), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        for name in ("inclusive", "exclusive"):
            function = next(f for f in report["function_records"] if f["name"] == "_probe_" + name)
            table = next(t for t in report["switch_records"] if function["start"] <= t["jump"] < function["end"])
            # The fourth byte points into executable code but is outside the guard.
            assert table["case_indices"] == [0, 1, 2] and len(table["targets"]) == 3, table
    print("ARM64 inclusive and exclusive switch guards passed")


if __name__ == "__main__":
    main()
