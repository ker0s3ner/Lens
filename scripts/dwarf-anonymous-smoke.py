"""Check promotion of anonymous C struct and union members in DWARF."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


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
    with tempfile.TemporaryDirectory(prefix="lens-anonymous-") as tmp:
        source, binary = Path(tmp) / "fixture.c", Path(tmp) / "fixture"
        source.write_text("""
struct Outer {
    int tag;
    union { int word; float real; };
    struct { short x; short y; };
    struct { int z; union { unsigned bits:3; unsigned other:3; }; };
    int tail;
};
struct Outer value;
struct Container {
    struct { int a; short b; } item;
    union { int x; float y; } value;
};
struct Container container;
int _start(void) { return value.tag + value.word + value.x + value.y + value.z + value.bits + value.tail; }
""")
        for version in (4, 5):
            for target in ("aarch64-linux-gnu", "aarch64_be-linux-gnu"):
                subprocess.run([args.cc, "--target=" + target, "-fuse-ld=" + linker, "-nostdlib",
                                "-g", "-gdwarf-" + str(version), "-O0", str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([str(args.lens.resolve()), str(binary), "--json"], text=True))
                record = next(row for row in report["debug_type_records"] if row["name"] == "Outer")
                fields = {field["name"]: field for field in record["fields"]}
                offsets = {name: fields[name]["off"] for name in ("tag", "word", "real", "x", "y", "z", "bits", "other", "tail")}
                assert offsets == {"tag": 0, "word": 4, "real": 4, "x": 8, "y": 10,
                                   "z": 12, "bits": 16, "other": 16, "tail": 20}, record
                assert fields["bits"]["bit_width"] == fields["other"]["bit_width"] == 3, record
                assert record["size"] == 24, record
                records = {row["name"]: row for row in report["debug_type_records"]}
                container = records["Container"]
                members = {field["name"]: field for field in container["fields"]}
                assert members["item"]["off"] == 0 and members["value"]["off"] == 8, container
                item = records[members["item"]["ty"].removeprefix("struct ")]
                value = records[members["value"]["ty"].removeprefix("union ")]
                assert [(f["name"], f["off"]) for f in item["fields"]] == [("a", 0), ("b", 4)], item
                assert value["is_union"] and [(f["name"], f["off"]) for f in value["fields"]] == [("x", 0), ("y", 0)], value
    print("Anonymous DWARF aggregates passed for DWARF 4/5 and both byte orders")


if __name__ == "__main__":
    main()
