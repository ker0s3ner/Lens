"""Check forwarded callback width across stack-canary checks."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-canary-") as tmp:
        binary = Path(tmp) / "fixture"
        for arch in ("arm64", "x86_64"):
            subprocess.run([args.cc, "-arch", arch, "-O2", "-g0",
                            str(Path(__file__).with_name("discovery.c")), "-o", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            address = next(row["start"] for row in report["function_records"]
                           if row["name"].lstrip("_") == "lens_corpus_apply")
            body = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
            assert re.match(r"int32_t\s+_?lens_corpus_apply\(", body), (arch, body)
            assert re.search(r"int32_t\s*\(\*a1\)\(int32_t, int32_t\)", body.splitlines()[0]), (arch, body)
            assert re.search(r"int32_t a2, int32_t a3\)", body.splitlines()[0]), (arch, body)
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0",
                        str(Path(__file__).with_name("argument_width.c")), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        address = next(row["start"] for row in report["function_records"]
                       if row["name"].lstrip("_") == "lens_width_forward")
        body = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
        assert re.search(r"int64_t a2\)", body.splitlines()[0]), body
    print("ARM64 and x86-64 callback results across canary checks passed")


if __name__ == "__main__":
    main()
