"""Check that C++ DWARF globals retain namespace and static-member scopes."""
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
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-scoped-globals-") as directory:
        root = Path(directory)
        source = root / "probe.cpp"
        source.write_text("""
namespace Alpha {
int value = 11;
struct Holder { static int value; };
int Holder::value = 22;
}
namespace Beta { int value = 33; }
int main() { return Alpha::value + Alpha::Holder::value + Beta::value; }
""")
        arches = ["arm64", "x86_64"] if sys.platform == "darwin" else [None]
        for arch in arches:
            flags = ["-arch", arch] if arch else []
            obj, binary = root / "probe.o", root / "probe"
            subprocess.run([args.cc, *flags, "-g", "-O0", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, *flags, str(obj), "-o", str(binary)], check=True)
            if sys.platform == "darwin":
                subprocess.run(["dsymutil", str(binary)], check=True)
                subprocess.run(["strip", "-x", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            data = {entry["name"]: entry["type"] for entry in report["debug_global_data_types"]}
            for name in ("Alpha::value", "Alpha::Holder::value", "Beta::value"):
                assert data.get(name) == "int", (name, data)
            print(arch or "host", "scoped globals passed")


if __name__ == "__main__":
    main()
