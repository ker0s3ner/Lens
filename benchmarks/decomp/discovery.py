"""Measure function entry recovery against pre-strip symbol addresses."""
import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from compare_types_ida import EXPECTED


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--arch")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    source = Path(__file__).with_name("discovery.c")
    reports = []
    with tempfile.TemporaryDirectory(prefix="lens-discovery-") as tmp:
        root = Path(tmp)
        for opt in ("-O0", "-O1", "-O2", "-O3"):
            binary = root / "fixture"
            arch = ["-arch", args.arch] if args.arch else []
            obj = root / "fixture.o"
            subprocess.run([args.cc, *arch, opt, "-g", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, *arch, "-g", str(obj), "-o", str(binary)], check=True)
            if sys.platform == "darwin" and shutil.which("dsymutil"):
                shutil.rmtree(root / "fixture.dSYM", ignore_errors=True)
                subprocess.run(["dsymutil", str(binary)], check=True)
            symbols = subprocess.check_output(["nm", "-n", str(binary)], text=True)
            expected = {}
            for line in symbols.splitlines():
                match = re.match(r"^([0-9a-fA-F]+)\s+[tT]\s+_?(lens_corpus_\w+)$", line)
                if match:
                    expected[int(match.group(1), 16)] = match.group(2)
            if len(expected) != len(EXPECTED):
                raise RuntimeError(f"Expected {len(EXPECTED)} fixture functions, found {len(expected)}")
            stripped = root / "stripped"
            shutil.copyfile(binary, stripped)
            # Apple strip removes local symbols with -x. GNU strip removes all.
            flags = ["-S", "-x"] if sys.platform == "darwin" else ["--strip-all"]
            subprocess.run(["strip", *flags, str(stripped)], check=True)
            remaining = subprocess.check_output(["nm", str(stripped)], text=True,
                                                stderr=subprocess.DEVNULL)
            if "lens_corpus_" in remaining:
                raise RuntimeError("Stripping retained fixture symbols")
            for mode, path in (("debug", binary), ("stripped", stripped)):
                data = json.loads(subprocess.check_output([lens, str(path), "--json"], text=True))
                found = {f["start"] for f in data["function_records"]}
                missing = [name for address, name in expected.items() if address not in found]
                reports.append({"optimization": opt, "mode": mode, "expected": len(expected),
                                "recovered": len(expected) - len(missing), "missing": sorted(missing),
                                "other_function_entries": len(found - expected.keys())})
    print(json.dumps(reports, indent=2))


if __name__ == "__main__":
    main()
