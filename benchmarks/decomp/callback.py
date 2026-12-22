"""Recompile and sample the fixture's recovered indirect calls."""
import argparse
import ctypes
import json
import re
import subprocess
import tempfile
from pathlib import Path


def build(cc, source, output):
    subprocess.run([cc, "-shared", "-fPIC", "-O0", str(source), "-o", str(output)],
                   check=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--measurements", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    rows = [r for r in json.loads(args.measurements.read_text())["results"]
            if r["function"] == "apply_value"]
    if len(rows) != 2 or {r["optimization"] for r in rows} != {"-O0", "-O2"}:
        raise ValueError("Expected both callback optimization levels")
    integer = {"int32_t": ctypes.c_int32, "int64_t": ctypes.c_int64,
               "int": ctypes.c_int}
    with tempfile.TemporaryDirectory(prefix="lens-callback-") as tmp:
        directory = Path(tmp)
        reference = directory / "reference.so"
        build(args.cc, Path(__file__).with_name("fixture.c"), reference)
        expected = ctypes.CDLL(str(reference)).apply_value
        ref_callback = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_int32)
        expected.argtypes = [ref_callback, ctypes.c_int32]
        expected.restype = ctypes.c_int32
        reference_fn = ref_callback(lambda x: x * 3 - 7)
        for i, row in enumerate(rows):
            code = row["pseudocode"]
            signature = re.search(
                r"(int32_t|int64_t|int)\s+(_?apply_value)\s*\(\s*"
                r"(int32_t|int64_t|int)\s*\(\s*\*\s*\w+\s*\)\s*"
                r"\(\s*(int32_t|int64_t|int)\s*\)\s*,\s*"
                r"(int32_t|int64_t|int)\s+\w+\s*\)", code)
            if not signature:
                raise ValueError(f"Unrecognized callback signature: {code.splitlines()[0]}")
            result, symbol, cb_result, cb_arg, arg = signature.groups()
            source, library = directory / f"candidate{i}.c", directory / f"candidate{i}.so"
            source.write_text("#include <stdint.h>\n" + code)
            build(args.cc, source, library)
            candidate = getattr(ctypes.CDLL(str(library)), symbol)
            callback_type = ctypes.CFUNCTYPE(integer[cb_result], integer[cb_arg])
            candidate.argtypes = [callback_type, integer[arg]]
            candidate.restype = integer[result]
            callback = callback_type(lambda x: x * 3 - 7)
            for value in (-1000, -31, -1, 0, 1, 32, 1000):
                want, got = expected(reference_fn, value), candidate(callback, value)
                if want != got:
                    raise AssertionError((row["optimization"], value, want, got))
            print(row["optimization"], "callback samples passed")


if __name__ == "__main__":
    main()
