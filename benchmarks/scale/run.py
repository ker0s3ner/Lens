#!/usr/bin/env python3
"""Measure Lens analysis on generated native programs without executing them."""
import argparse
import json
import platform
import re
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def measure_child(lens, binary, timeout):
    """Run in a fresh worker so RUSAGE_CHILDREN contains only Lens."""
    start = time.monotonic()
    try:
        run = subprocess.run([lens, binary, "--report"], capture_output=True,
                             text=True, timeout=timeout)
        result = {"exit_code": run.returncode, "status": "ok" if run.returncode == 0 else "failed",
                  "stdout": run.stdout, "stderr": run.stderr[-1000:]}
    except subprocess.TimeoutExpired:
        result = {"status": "timeout", "stdout": "", "stderr": ""}
    rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    result["peak_rss_bytes"] = rss if platform.system() == "Darwin" else rss * 1024
    result["elapsed_seconds"] = round(time.monotonic() - start, 3)
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, default=Path("target/debug/lens"))
    parser.add_argument("--functions", type=int, nargs="+", default=[100, 1000, 5000])
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--workload", choices=("leaf", "mixed"), default="leaf")
    parser.add_argument("--stripped", action="store_true", help="remove local and debug symbols before analysis")
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    if min(args.functions) < 1 or args.timeout < 1:
        parser.error("function counts and timeout must be positive")
    lens = args.lens.resolve(strict=True)
    results = []
    with tempfile.TemporaryDirectory(prefix="lens-scale-") as directory:
        root = Path(directory)
        for count in args.functions:
            source, binary = root / "scale.c", root / "scale"
            with source.open("w") as out:
                for i in range(count):
                    if args.workload == "mixed":
                        out.write(f"static __attribute__((noinline,used)) int f_{i}(const int *p, int n) {{ "
                                  f"int s = {i % 31}; for (int j = 0; j < n; ++j) "
                                  f"{{ int v = p[j]; if (v > {i % 17}) s += v; else s ^= v; }} return s; }}\n")
                    else:
                        out.write(f"static __attribute__((noinline,used)) int f_{i}(int x) {{ return (x ^ {i + 1}) + {i % 31}; }}\n")
                out.write("int main(int argc, char **argv) { int p[1] = {argc}; return f_0(p, 1); }\n"
                          if args.workload == "mixed" else
                          "int main(int argc, char **argv) { return f_0(argc); }\n")
            subprocess.run([args.cc, "-O1", str(source), "-o", str(binary)], check=True)
            if args.stripped:
                subprocess.run(["strip", "-x", str(binary)], check=True)
            result = {"functions_requested": count, "stripped": args.stripped, "workload": args.workload, "file_bytes": binary.stat().st_size}
            worker = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--measure",
                                     str(lens), str(binary), str(args.timeout)],
                                    check=True, capture_output=True, text=True)
            measurement = json.loads(worker.stdout)
            stdout = measurement.pop("stdout")
            stderr = measurement.pop("stderr")
            result.update(measurement)
            result["analysis_stats"] = stdout.splitlines()[-1:]
            match = re.search(r"(\d+) functions, (\d+) instructions", stdout)
            if match:
                result["functions_recovered"] = int(match.group(1))
                result["instructions_recovered"] = int(match.group(2))
            if result["status"] == "ok" and (not match or int(match.group(1)) < count):
                result["status"] = "incomplete"
            if stderr: result["stderr"] = stderr
            results.append(result)
    report = {"platform": platform.platform(), "machine": platform.machine(), "results": results}
    rendered = json.dumps(report, indent=2)
    if args.report:
        args.report.write_text(rendered + "\n")
    print(rendered)
    return int(any(r["status"] != "ok" for r in results))


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--measure":
        measure_child(sys.argv[2], sys.argv[3], int(sys.argv[4]))
    else:
        raise SystemExit(main())
