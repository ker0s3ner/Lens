"""Verify packed DWARF bitfields in little- and big-endian ELF images."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--linker")
    args = parser.parse_args()
    linker = args.linker or shutil.which("ld.lld")
    if not linker:
        sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        host = next(line.split(": ", 1)[1] for line in subprocess.check_output(
            ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
        linker = str(Path(sysroot) / "lib/rustlib" / host / "bin/gcc-ld/ld.lld")
    with tempfile.TemporaryDirectory(prefix="lens-bitfields-") as tmp:
        source, binary = Path(tmp) / "bits.c", Path(tmp) / "bits"
        source.write_text("""
struct __attribute__((packed)) Bits { unsigned int a:3; signed int b:9; unsigned int c:4; };
volatile struct Bits bits = {5, -37, 9};
int _start(void) { return bits.b; }
""")
        for target in ("aarch64-linux-gnu", "aarch64_be-linux-gnu"):
            subprocess.run([args.cc, "--target=" + target, "-fuse-ld=" + linker, "-nostdlib",
                            "-g", "-O0", str(source), "-o", str(binary)], check=True)
            report = json.loads(subprocess.check_output([str(args.lens.resolve()), str(binary), "--json"], text=True))
            layout = next(t for t in report["debug_type_records"] if t["name"] == "Bits")
            fields = [(f["name"], f["off"], f["size"], f["bit_offset"], f["bit_width"]) for f in layout["fields"]]
            assert layout["size"] == 2 and fields == [
                ("a", 0, 1, 0, 3), ("b", 0, 2, 3, 9), ("c", 1, 1, 4, 4)], layout
            image = binary.read_bytes()
            endian = "<" if image[5] == 1 else ">"
            address = next(row["address"] for row in report["debug_global_data_types"] if row["name"] == "bits")
            phoff = struct.unpack_from(endian + "Q", image, 32)[0]
            stride, count = struct.unpack_from(endian + "HH", image, 54)
            for i in range(count):
                kind, _, offset, virtual, _, size, _, _ = struct.unpack_from(endian + "IIQQQQQQ", image, phoff + i * stride)
                if kind == 1 and virtual <= address and address + 2 <= virtual + size:
                    data = image[offset + address - virtual:offset + address - virtual + 2]
                    break
            else:
                raise AssertionError("bits not mapped")
            raw = int.from_bytes(data, "little" if endian == "<" else "big")
            signed = (raw >> (3 if endian == "<" else 4)) & 511
            assert signed - 512 == -37, (target, data)
    print("Packed DWARF bitfields passed for both byte orders")


if __name__ == "__main__":
    main()
