"""Compare recompiled scalar pseudocode with the source-known fixture."""
import argparse
import ctypes
import json
import random
import re
import subprocess
import tempfile
from pathlib import Path


CASES = {
    "choose_value": (3, False),
    "clamp_value": (3, False),
    "mask_value": (1, True),
    "max_value": (2, False),
    "absolute_value": (1, False),
}


def compile_library(cc, source, output):
    return subprocess.run(
        [cc, "-shared", "-fPIC", "-O0", "-fwrapv", str(source), "-o", str(output)],
        capture_output=True, text=True,
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--measurements", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    rows = json.loads(args.measurements.read_text())["results"]
    expected_rows = {(name, opt) for name in CASES for opt in ("-O0", "-O2")}
    actual_rows = [(row["function"], row["optimization"]) for row in rows
                   if row["function"] in CASES]
    if set(actual_rows) != expected_rows or len(actual_rows) != len(expected_rows):
        raise ValueError("Measurement report must contain each scalar function at both optimization levels once")
    fixture = Path(__file__).with_name("fixture.c")
    rng = random.Random(7281)
    values = [-2147483647, -100, -1, 0, 1, 31, 32, 2147483647]
    values += [rng.randint(-2147483647, 2147483647) for _ in range(24)]
    results = []
    with tempfile.TemporaryDirectory(prefix="lens-behavior-") as tmp:
        directory = Path(tmp)
        reference = directory / "reference.so"
        build = compile_library(args.cc, fixture, reference)
        if build.returncode:
            raise RuntimeError(build.stderr)
        ref = ctypes.CDLL(str(reference))
        for index, row in enumerate(rows):
            name = row["function"]
            if name not in CASES:
                continue
            arity, unsigned = CASES[name]
            entry = {"function": name, "optimization": row["optimization"]}
            source = directory / f"candidate{index}.c"
            source.write_text("#include <stdint.h>\n" + row["pseudocode"])
            library = directory / f"candidate{index}.so"
            build = compile_library(args.cc, source, library)
            if build.returncode:
                entry.update(status="compile_failed", diagnostic=build.stderr[:1500])
                results.append(entry)
                continue
            match = re.search(r"\b(_?" + re.escape(name) + r")\s*\(", row["pseudocode"])
            if not match:
                entry.update(status="missing_symbol")
                results.append(entry)
                continue
            try:
                candidate = ctypes.CDLL(str(library))
                actual = getattr(candidate, match.group(1))
            except (OSError, AttributeError) as error:
                entry.update(status="load_failed", diagnostic=str(error))
                results.append(entry)
                continue
            expected = getattr(ref, name)
            for fn in (actual, expected):
                fn.argtypes = [ctypes.c_uint32 if unsigned else ctypes.c_int32] * arity
                fn.restype = ctypes.c_uint32 if unsigned else ctypes.c_int32
            mismatch = None
            for i, value in enumerate(values):
                inputs = tuple((value if k == 0 else values[(i * (k + 3) + k) % len(values)])
                               for k in range(arity))
                want, got = expected(*inputs), actual(*inputs)
                if want != got:
                    mismatch = {"inputs": inputs, "expected": want, "actual": got}
                    break
            entry.update(status="mismatch" if mismatch else "passed", cases_tested=i + 1)
            if mismatch:
                entry["example"] = mismatch
            results.append(entry)
    print(json.dumps(results, indent=2))
    if args.strict and any(r["status"] != "passed" for r in results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
