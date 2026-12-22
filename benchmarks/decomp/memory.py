"""Sample memory-reading pseudocode against the fixture in isolated workers."""
import argparse
import ctypes
import json
import multiprocessing
import random
import re
import subprocess
import tempfile
from pathlib import Path

FUNCTIONS = {"sum_values", "count_positive", "indexed_value", "item_value", "direct_value"}


class Item(ctypes.Structure):
    _fields_ = [("count", ctypes.c_int32), ("value", ctypes.c_int32)]


def compile_library(cc, source, output, shim=None):
    flags = ["-include", str(shim), "-Wno-int-conversion", "-Wno-incompatible-pointer-types"] if shim else []
    return subprocess.run(
        [cc, "-shared", "-fPIC", "-O0", "-fwrapv", *flags, str(source), "-o", str(output)],
        capture_output=True, text=True,
    )


def compare(candidate, reference, symbol, name, queue):
    try:
        try:
            import resource
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except ImportError:
            pass
        actual = getattr(ctypes.CDLL(candidate), symbol)
        expected = getattr(ctypes.CDLL(reference), name)
        for fn in (actual, expected):
            fn.argtypes = [ctypes.c_void_p]
            if name in ("sum_values", "count_positive", "indexed_value"):
                fn.argtypes += [ctypes.c_int32]
            fn.restype = ctypes.c_int32
        rng = random.Random(31415)
        tested = 0
        for length in (1, 2, 4, 8, 16, 32):
            values = [rng.randint(-1000, 1000) for _ in range(length)]
            values[0] = -1
            if name == "direct_value":
                inputs = [(ctypes.pointer(ctypes.c_int32(v)),) for v in values]
            elif name == "item_value":
                inputs = [(ctypes.pointer(Item(v, -v)),) for v in values]
            else:
                array = (ctypes.c_int32 * length)(*values)
                if name == "indexed_value":
                    inputs = [(array, i) for i in range(length)]
                else:
                    inputs = [(array, n) for n in range(length + 1)]
            for valueset in inputs:
                want, got = expected(*valueset), actual(*valueset)
                tested += 1
                if want != got:
                    queue.put({"status": "mismatch", "cases_tested": tested,
                               "expected": want, "actual": got})
                    return
        queue.put({"status": "passed", "cases_tested": tested})
    except (OSError, AttributeError, ValueError) as error:
        queue.put({"status": "load_failed", "diagnostic": str(error)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--measurements", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    rows = json.loads(args.measurements.read_text())["results"]
    selected = [r for r in rows if r["function"] in FUNCTIONS]
    required = {(name, opt) for name in FUNCTIONS for opt in ("-O0", "-O2")}
    if len(selected) != len(required) or {(r["function"], r["optimization"]) for r in selected} != required:
        raise ValueError("Incomplete memory-function measurement report")
    results = []
    with tempfile.TemporaryDirectory(prefix="lens-memory-") as tmp:
        directory = Path(tmp)
        reference = directory / "reference.so"
        build = compile_library(args.cc, Path(__file__).with_name("fixture.c"), reference)
        if build.returncode:
            raise RuntimeError(build.stderr)
        for i, row in enumerate(selected):
            name = row["function"]
            entry = {"function": name, "optimization": row["optimization"]}
            source, library = directory / f"candidate{i}.c", directory / f"candidate{i}.so"
            source.write_text("#include <stdint.h>\n" + row["pseudocode"])
            build = compile_library(args.cc, source, library, Path(__file__).with_name("simd_fixture.h"))
            symbol = re.search(r"\b(_?" + re.escape(name) + r")\s*\(", row["pseudocode"])
            if build.returncode or not symbol:
                entry.update(status="compile_failed", diagnostic=build.stderr[:1500])
            else:
                ctx = multiprocessing.get_context("spawn")
                queue = ctx.Queue()
                worker = ctx.Process(target=compare, args=(str(library), str(reference), symbol.group(1), name, queue))
                worker.start()
                worker.join(10)
                if worker.is_alive():
                    worker.terminate()
                    worker.join()
                    entry.update(status="timeout")
                elif worker.exitcode != 0:
                    entry.update(status="worker_failed", exitcode=worker.exitcode)
                else:
                    try:
                        entry.update(queue.get(timeout=1))
                    except Exception:
                        entry.update(status="worker_failed")
                queue.close()
            results.append(entry)
    print(json.dumps(results, indent=2))
    if args.strict and any(r["status"] != "passed" for r in results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
