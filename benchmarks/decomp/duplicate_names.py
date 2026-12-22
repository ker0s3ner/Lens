"""Verify DWARF signatures for same-named static functions in separate units."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-duplicate-") as tmp:
        root = Path(tmp)
        sources = {
            "a": "__attribute__((noinline,used)) static int local_value(int x) { return x+1; }\n"
                 "int first(int x) { return local_value(x); }\n",
            "b": "__attribute__((noinline,used)) static long local_value(long x, int y) { return x+y; }\n"
                 "long second(long x) { return local_value(x, 2); }\n",
            "main": "int first(int); long second(long); int main(void) { return first(2)+second(3); }\n",
        }
        objects = []
        for name, source in sources.items():
            path, obj = root / (name + ".c"), root / (name + ".o")
            path.write_text(source)
            subprocess.run([args.cc, "-g", "-O2", "-c", str(path), "-o", str(obj)], check=True)
            objects.append(str(obj))
        binary = root / "fixture"
        subprocess.run([args.cc, *objects, "-o", str(binary)], check=True)
        if sys.platform == "darwin":
            subprocess.run(["dsymutil", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        matches = [f for f in report["function_records"] if f["name"].lstrip("_") == "local_value"]
        assert len(matches) == 2, matches
        signatures = [subprocess.check_output([lens, str(binary), "--decompile", hex(f["start"])],
                      text=True).splitlines()[0] for f in matches]
        assert any(re.match(r"int _?local_value\(int x\)", s) for s in signatures), signatures
        assert any(re.match(r"long _?local_value\(long x, int y\)", s) for s in signatures), signatures
    print("Distinct static function signatures passed")


if __name__ == "__main__":
    main()
