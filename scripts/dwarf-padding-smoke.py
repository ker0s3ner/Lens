"""Verify unnamed DWARF bitfields do not discard named record members."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

# Emit the padding DIEs explicitly. Clang commonly omits them from DWARF.
ASSEMBLY = """
.section .debug_abbrev,"",%progbits
.uleb128 1
.uleb128 0x11
.byte 1
.byte 0,0
.uleb128 2
.uleb128 0x24
.byte 0
.uleb128 3
.uleb128 8
.uleb128 0x0b
.uleb128 0x0b
.uleb128 0x3e
.uleb128 0x0b
.byte 0,0
.uleb128 3
.uleb128 0x13
.byte 1
.uleb128 3
.uleb128 8
.uleb128 0x0b
.uleb128 0x0b
.byte 0,0
.uleb128 4
.uleb128 0x0d
.byte 0
.uleb128 3
.uleb128 8
.uleb128 0x49
.uleb128 0x13
.uleb128 0x0d
.uleb128 0x0b
.uleb128 0x6b
.uleb128 0x0f
.byte 0,0
.uleb128 5
.uleb128 0x0d
.byte 0
.uleb128 0x49
.uleb128 0x13
.uleb128 0x0d
.uleb128 0x0b
.uleb128 0x6b
.uleb128 0x0f
.byte 0,0
.byte 0
.section .debug_info,"",%progbits
.Lunit:
.long .Lend-.Lheader
.Lheader:
.short 4
.long 0
.byte 8
.uleb128 1
.Luint:
.uleb128 2
.asciz "unsigned int"
.byte 4,7
.uleb128 3
.asciz "Padded"
.byte 4
.uleb128 4
.asciz "first"
.long .Luint-.Lunit
.byte 3
.uleb128 0
.uleb128 5
.long .Luint-.Lunit
.byte 5
.uleb128 3
.uleb128 5
.long .Luint-.Lunit
.byte 0
.uleb128 8
.uleb128 4
.asciz "last"
.long .Luint-.Lunit
.byte 9
.uleb128 16
.byte 0
.byte 0
.Lend:
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", required=True, type=Path)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    linker = shutil.which("ld.lld")
    if not linker:
        root = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        host = next(line.split(": ", 1)[1] for line in subprocess.check_output(
            ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
        linker = str(Path(root) / "lib/rustlib" / host / "bin/gcc-ld/ld.lld")
    with tempfile.TemporaryDirectory(prefix="lens-padding-") as tmp:
        root = Path(tmp)
        assembly, source, binary = root / "debug.s", root / "main.c", root / "fixture"
        assembly.write_text(ASSEMBLY)
        source.write_text("int _start(void) { return 0; }")
        subprocess.run([args.cc, "--target=aarch64-linux-gnu", "-fuse-ld=" + linker,
                        "-nostdlib", str(source), str(assembly), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([str(args.lens.resolve()), str(binary), "--json"], text=True))
        record = next(row for row in report["debug_type_records"] if row["name"] == "Padded")
        fields = [(f["name"], f["off"], f["bit_offset"], f["bit_width"]) for f in record["fields"]]
        assert record["size"] == 4 and fields == [("first", 0, 0, 3), ("last", 2, 0, 9)], record
    print("Unnamed DWARF padding passed")


if __name__ == "__main__":
    main()
