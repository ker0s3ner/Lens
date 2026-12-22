"""Compare recovered switch dispatch and its state changes with source."""
import argparse
import ctypes
import json
import re
import subprocess
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--arch")
    args = parser.parse_args()
    source = Path(__file__).with_suffix(".c")
    with tempfile.TemporaryDirectory(prefix="lens-switch-") as tmp:
        root = Path(tmp)
        reference = root / "reference.so"
        def shared(src, out):
            subprocess.run([args.cc, "-shared", "-fPIC", "-O0", "-fwrapv", str(src), "-o", str(out)], check=True)
        shared(source, reference)
        ref = ctypes.CDLL(str(reference))
        for opt in ("-O0", "-O2"):
            binary = root / "fixture"
            arch = ["-arch", args.arch] if args.arch else []
            subprocess.run([args.cc, *arch, opt, "-g0", str(source), "-o", str(binary)], check=True)
            analysis = json.loads(subprocess.check_output([str(args.lens.resolve()), str(binary), "--json"], text=True))
            function = next(f for f in analysis["function_records"] if f["name"].lstrip("_") == "switch_dispatch")
            code = subprocess.check_output([str(args.lens.resolve()), str(binary), "--decompile",
                                            hex(function["start"])], text=True)
            if any(function["start"] <= table["jump"] < function["end"] for table in analysis["switch_records"]):
                assert "switch (" in code, code
            symbol = re.search(r"\b(_?switch_dispatch)\s*\(", code)
            assert symbol, code
            candidate = root / "candidate.c"
            candidate.write_text("#include <stdint.h>\nint32_t _switch_state;\n" + code)
            library = root / f"candidate{opt}.so"
            shared(candidate, library)
            actual = ctypes.CDLL(str(library))
            expected_fn = ref.switch_dispatch
            actual_fn = getattr(actual, symbol.group(1))
            for fn in (expected_fn, actual_fn):
                fn.argtypes = [ctypes.c_int32, ctypes.c_int32]
                fn.restype = ctypes.c_int32
            expected_state = ctypes.c_int32.in_dll(ref, "switch_state")
            actual_state = ctypes.c_int32.in_dll(actual, "_switch_state")
            for selector in range(-5, 20):
                for value in (-1000, -1, 0, 1, 1000):
                    want = expected_fn(selector, value), expected_state.value
                    got = actual_fn(selector, value), actual_state.value
                    assert want == got, (opt, selector, value, want, got, code)
            dense = next(f for f in analysis["function_records"] if f["name"].lstrip("_") == "switch_dense")
            dense_code = subprocess.check_output([str(args.lens.resolve()), str(binary), "--decompile",
                                                  hex(dense["start"])], text=True)
            if opt == "-O2":
                assert any(dense["start"] <= table["jump"] < dense["end"]
                           for table in analysis["switch_records"]), analysis["switch_records"]
                assert "switch (" in dense_code, dense_code
                assert re.match(r"^(?:u?int32_t|(?:unsigned )?int)\s+_?switch_dense\(", dense_code), dense_code
                if args.arch in ("arm64", "x86_64"):
                    table = next(t for t in analysis["switch_records"]
                                 if dense["start"] <= t["jump"] < dense["end"])
                    assert table["case_indices"] == list(range(20, 36)), table
                    assert "case 20:" in dense_code and "case 35:" in dense_code, dense_code
            dense_symbol = re.search(r"\b(_?switch_dense)\s*\(", dense_code)
            assert dense_symbol, dense_code
            candidate.write_text('#include <stdint.h>\n#include "' +
                                 str(source.with_name("switch_helpers.h").resolve()) + '"\n' + dense_code)
            dense_library = root / f"dense{opt}.so"
            shared(candidate, dense_library)
            dense_actual = getattr(ctypes.CDLL(str(dense_library)), dense_symbol.group(1))
            dense_expected = ref.switch_dense
            for fn in (dense_actual, dense_expected):
                fn.argtypes, fn.restype = [ctypes.c_int32, ctypes.c_int32], ctypes.c_int32
            for selector in [-(1 << 31), -1, 0, *range(15, 41), (1 << 31) - 1]:
                for value in (-1000, -1, 0, 1, 1000):
                    assert dense_actual(selector, value) == dense_expected(selector, value), (opt, selector, value, dense_code)
            print(opt, "switch behavior passed")


if __name__ == "__main__":
    main()
