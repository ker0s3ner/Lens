"""Compare function-entry recall on the same benign fixture using licensed IDA."""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from compare_types_ida import EXPECTED
from fixture_binary import fixture_symbols, strip_fixture


def export_ida(ida, binary, directory):
    output = directory / "functions.tsv"
    script = directory / "export.idc"
    script.write_text("""#include <idc.idc>
static main() {
    auto f, ea;
    auto_wait();
    f = fopen(%s, "w");
    if (f == 0) { qexit(2); return; }
    ea = get_next_func(0);
    while (ea != BADADDR) {
        fprintf(f, "%%llX\\t%%s\\n", ea, get_func_name(ea));
        ea = get_next_func(ea);
    }
    fclose(f);
    qexit(0);
}
""" % json.dumps(str(output)))
    command = [str(ida), "-A", "-L" + str(directory / "ida.log"),
               "-o" + str(directory / "analysis.i64"), "-S" + str(script), str(binary)]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("IDA did not finish within 180 seconds") from error
    if result.returncode or not output.exists():
        log = (directory / "ida.log").read_text(errors="replace") if (directory / "ida.log").exists() else ""
        raise RuntimeError(f"IDA export failed ({result.returncode}): {(result.stderr + log)[-1500:]}")
    entries = {}
    for line in output.read_text(errors="replace").splitlines():
        address, name = line.split("\t", 1)
        entries[int(address, 16)] = name.lstrip("_")
    return entries


def score(expected, recovered):
    missing = {name for address, name in expected.items() if address not in recovered}
    return {"expected": len(expected), "recovered": len(expected) - len(missing),
            "missing": sorted(missing)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--ida", type=Path, help="Licensed IDA executable")
    mode.add_argument("--lens-only", action="store_true", help="Measure Lens without IDA")
    parser.add_argument("--keep-symbols", action="store_true", help="Analyze the original symbol-bearing fixture")
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--arch")
    args = parser.parse_args()
    reports = []
    with tempfile.TemporaryDirectory(prefix="lens-ida-compare-") as tmp:
        for opt in ("-O0", "-O2"):
            directory = Path(tmp) / opt[1:]
            directory.mkdir()
            binary = directory / "fixture"
            arch = ["-arch", args.arch] if args.arch else []
            subprocess.run([args.cc, *arch, opt, "-g0",
                            str(Path(__file__).with_name("discovery.c")), "-o", str(binary)], check=True)
            expected = fixture_symbols(binary, len(EXPECTED))
            if not args.keep_symbols:
                stripped = directory / "fixture-stripped"
                strip_fixture(binary, stripped)
                binary = stripped
            ida = None if args.lens_only else export_ida(args.ida.resolve(), binary, directory)
            lens = json.loads(subprocess.check_output(
                [str(args.lens.resolve()), str(binary), "--json"], text=True))
            found = {f["start"] for f in lens["function_records"]}
            reports.append({"optimization": opt, "architecture": args.arch or "host",
                            "symbols": "retained" if args.keep_symbols else "stripped",
                            "lens": score(expected, found), "ida": None if ida is None else score(expected, ida)})
    print(json.dumps({"scope": "fixture function-entry recall only", "results": reports}, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        raise SystemExit(1)
