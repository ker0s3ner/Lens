"""Check indexed element and incoming scalar recovery in x86-64 loops."""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from compare_types_ida import lens_signature


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    arch = ["-arch", "x86_64"] if sys.platform == "darwin" else []
    with tempfile.TemporaryDirectory(prefix="lens-indexed-types-") as tmp:
        binary = Path(tmp) / "fixture"
        for opt in ("-O0", "-O2"):
            subprocess.run([args.cc, *arch, opt, "-g0", str(Path(__file__).with_name("discovery.c")),
                            "-o", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            for name in ("lens_corpus_sum", "lens_corpus_count"):
                output = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                actual = lens_signature(output, name)
                assert actual == ["i32", "ptr:i32", "i32"], (opt, name, actual, output)
    print("Indexed type recovery passed")


if __name__ == "__main__":
    main()
