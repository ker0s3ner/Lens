"""Measure entry precision and recall in a dedicated Mach-O code section."""
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
from compare_types_ida import EXPECTED


def code_section(path):
    data = path.read_bytes()
    if data[:4] != b"\xcf\xfa\xed\xfe":
        raise ValueError("Expected a thin little-endian Mach-O 64 image")
    ncmds = struct.unpack_from("<I", data, 16)[0]
    offset = 32
    for _ in range(ncmds):
        command, size = struct.unpack_from("<II", data, offset)
        if size < 8 or offset + size > len(data):
            raise ValueError("Invalid load command")
        if command == 0x19:  # LC_SEGMENT_64
            count = struct.unpack_from("<I", data, offset + 64)[0]
            for i in range(count):
                section = offset + 72 + 80 * i
                name = data[section:section + 16].split(b"\0", 1)[0]
                if name == b"__lens_cases":
                    address, extent = struct.unpack_from("<QQ", data, section + 32)
                    return address, address + extent
        offset += size
    raise ValueError("Fixture code section not found")


def remove_function_starts(source, destination):
    """Create an analysis-only image without the function-starts payload."""
    data = bytearray(source.read_bytes())
    offset = 32
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        command, size = struct.unpack_from("<II", data, offset)
        if size < 8 or offset + size > len(data):
            raise ValueError("Invalid load command")
        if command == 0x26:  # LC_FUNCTION_STARTS
            struct.pack_into("<I", data, offset + 12, 0)
            destination.write_bytes(data)
            return
        offset += size
    raise ValueError("LC_FUNCTION_STARTS not found")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", required=True, type=Path)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--arch", choices=("arm64", "x86_64"))
    parser.add_argument("--check", action="store_true", help="Enforce fixture precision and recall floors")
    args = parser.parse_args()
    source = Path(__file__).with_name("discovery.c").read_text()
    original = "#define CASE __attribute__((noinline, used)) static"
    if original not in source:
        raise ValueError("Discovery fixture macro changed")
    source = source.replace(original, '#define CASE __attribute__((noinline, used, section("__TEXT,__lens_cases,regular,pure_instructions"))) static')
    results = []
    with tempfile.TemporaryDirectory(prefix="lens-precision-") as tmp:
        root = Path(tmp)
        fixture = root / "fixture.c"
        fixture.write_text(source)
        for optimization in ("-O0", "-O1", "-O2", "-O3", "-Os"):
            binary = root / "fixture"
            arch = ["-arch", args.arch] if args.arch else []
            subprocess.run([args.cc, *arch, optimization, "-g0", str(fixture), "-o", str(binary)], check=True)
            lo, hi = code_section(binary)
            symbols = subprocess.check_output(["nm", "-n", str(binary)], text=True)
            expected = {}
            for line in symbols.splitlines():
                match = re.match(r"^([0-9a-fA-F]+)\s+[tTsS]\s+_?(lens_corpus_\w+)$", line)
                if match:
                    address = int(match.group(1), 16)
                    if lo <= address < hi:
                        expected[address] = match.group(2)
            if len(expected) != len(EXPECTED):
                raise ValueError(f"Expected {len(EXPECTED)} fixture symbols, found {len(expected)}")
            stripped = root / "stripped"
            shutil.copyfile(binary, stripped)
            subprocess.run(["strip", "-S", "-x", str(stripped)], check=True)
            if code_section(stripped) != (lo, hi):
                raise ValueError("Stripping changed the fixture section")
            no_starts = root / "stripped-no-starts"
            remove_function_starts(stripped, no_starts)
            for mode, image in (("symbols", binary), ("stripped", stripped), ("stripped_no_starts", no_starts)):
                data = json.loads(subprocess.check_output([str(args.lens.resolve()), str(image), "--json"], text=True))
                found = {f["start"] for f in data["function_records"] if lo <= f["start"] < hi}
                hits = found & expected.keys()
                precision = len(hits) / len(found) if found else 0
                recall = len(hits) / len(expected)
                results.append({"optimization": optimization, "mode": mode, "expected": len(expected),
                                "true_positives": len(hits), "false_positives": len(found - expected.keys()),
                                "precision": precision, "recall": recall,
                                "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0,
                                "missing": sorted(expected[a] for a in expected.keys() - found),
                                "extra_entries": [hex(a) for a in sorted(found - expected.keys())]})
    print(json.dumps({"scope": "Dedicated fixture code section only", "architecture": args.arch or "host",
                      "results": results}, indent=2))
    if args.check and any(row["precision"] < 0.95 or row["recall"] < 0.90 for row in results):
        raise SystemExit("Discovery precision or recall fell below the fixture floor")


if __name__ == "__main__":
    main()
