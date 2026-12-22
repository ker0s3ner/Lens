"""Verify DWARF import of packed 64-bit fields spanning nine bytes."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-wide-bits-") as directory:
        root = Path(directory)
        source, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        source.write_text("""
struct __attribute__((packed)) WideBits {
    unsigned long long prefix:1;
    unsigned long long wide:64;
    signed long long negative:63;
};
struct WideBits global_bits;
int main(void) { return global_bits.prefix; }
""")
        arches = ["arm64", "x86_64"] if sys.platform == "darwin" else [None]
        for arch in arches:
            flags = ["-arch", arch] if arch else []
            subprocess.run([args.cc, *flags, "-g", "-O0", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, *flags, "-g", str(obj), "-o", str(binary)], check=True)
            if sys.platform == "darwin":
                subprocess.run(["dsymutil", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            record = next(row for row in report["debug_type_records"] if row["name"] == "WideBits")
            fields = [(f["name"], f["off"], f["size"], f["bit_offset"], f["bit_width"])
                      for f in record["fields"]]
            assert record["size"] == 16, record
            assert fields == [("prefix", 0, 1, 0, 1), ("wide", 0, 9, 1, 64),
                              ("negative", 8, 8, 1, 63)], record
            print(arch or "host", "packed wide DWARF fields passed")


if __name__ == "__main__":
    main()
