"""Check compiler-reported alignment and nested over-aligned layouts."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang++")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="lens-dwarf-align-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.cpp", root / "probe"
        source.write_text("""
struct alignas(32) Aligned { int value; };
struct Outer { char prefix; Aligned item; char suffix; };
Aligned global_aligned;
Outer global_outer;
int main() { return global_outer.item.value; }
""")
        obj = root / "probe.o"
        subprocess.run([args.cc, "-g", "-O0", "-c", str(source), "-o", str(obj)], check=True)
        subprocess.run([args.cc, str(obj), "-o", str(binary)], check=True)
        if sys.platform == "darwin":
            subprocess.run(["dsymutil", str(binary)], check=True)
        report = json.loads(subprocess.check_output([str(args.lens.resolve()), str(binary), "--json"], text=True))
        types = {row["name"]: row for row in report["debug_type_records"]}
        aligned, outer = types["Aligned"], types["Outer"]
        assert (aligned["size"], aligned["alignment"]) == (32, 32), aligned
        fields = {field["name"]: field["off"] for field in outer["fields"]}
        assert fields == {"prefix": 0, "item": 32, "suffix": 64}, outer
        # The producer may omit Outer alignment when it is implicit.
        assert outer["size"] == 96, outer
        print("DWARF over-alignment passed")


if __name__ == "__main__":
    main()
