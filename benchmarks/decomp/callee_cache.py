"""Check reuse of callee summaries during whole-program JSON export."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--arch")
    parser.add_argument("--count", type=int, default=100)
    args = parser.parse_args()
    if args.count < 2:
        parser.error("--count must be at least 2")
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-callee-cache-") as tmp:
        root = Path(tmp)
        source, binary = root / "fixture.c", root / "fixture"
        source.write_text(
            "__attribute__((noinline, used)) unsigned rotate(unsigned x) { return x >> 3 | x << 29; }\n"
            + "".join(
                f"__attribute__((noinline, used)) unsigned caller_{i}(unsigned x) "
                f"{{ return rotate(x) ^ {i}u; }}\n" for i in range(args.count)
            ) + "int main(void) { return 0; }\n"
        )
        arch = ["-arch", args.arch] if args.arch else []
        subprocess.run([args.cc, *arch, "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        start = time.monotonic()
        report = subprocess.run([lens, str(binary), "--json"], env=dict(os.environ, LENS_TRACE="1"),
                                capture_output=True, text=True, check=True)
        elapsed = time.monotonic() - start
        match = re.search(r"callee summaries: (\d+) cache hits, (\d+) analyses, (\d+) cached", report.stderr)
        assert match and int(match.group(1)) > 0, report.stderr
        data = json.loads(report.stdout)
        functions = {f["name"].lstrip("_"): f["start"] for f in data["function_records"]}
        records = {r["address"]: r["text"] for r in data["pseudocode_records"]}
        for index in (0, args.count - 1):
            address = functions[f"caller_{index}"]
            single = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
            assert single.splitlines()[0] == records[address].splitlines()[0]
        print(f"{args.count} callers, {match.group(1)} cache hits, {elapsed:.3f}s")


if __name__ == "__main__":
    main()
