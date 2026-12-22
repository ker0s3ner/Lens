"""Measure structural recovery on a small source-known corpus without executing it."""
import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path


def run(*args):
    return subprocess.check_output(args, text=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", required=True, type=Path)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--arch", help="Apple clang architecture, such as x86_64 or arm64")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    source = Path(__file__).with_name("fixture.c")
    checks = {
        "sum_values": {"loop": r"\b(for|while|do)\b", "return": r"\breturn\b"},
        "choose_value": {"selection": r"\?|\bif\b", "return": r"\breturn\b"},
        "item_value": {"memory_read": r"\*\s*\(|->|\[[^]]+\]", "return": r"\breturn\b"},
        "direct_value": {"memory_read": r"\*\s*\(|->|\[[^]]+\]", "return": r"\breturn\b"},
        "clamp_value": {"selection": r"\?|\bif\b", "return": r"\breturn\b"},
        "apply_value": {"call": r"\b(?:a\d+|[a-zA-Z_]\w*)\s*\(", "return": r"\breturn\b"},
        "mask_value": {"mask": r"&|extract|bitfield", "return": r"\breturn\b"},
        "max_value": {"selection": r"\?|\bif\b", "return": r"\breturn\b"},
        "indexed_value": {"memory_read": r"\*\s*\(|->|\[[^]]+\]", "return": r"\breturn\b"},
        "absolute_value": {"selection": r"\?|\bif\b|abs", "return": r"\breturn\b"},
        "count_positive": {"loop": r"\b(for|while|do)\b", "return": r"\breturn\b"},
    }
    results = []
    with tempfile.TemporaryDirectory(prefix="lens-quality-") as directory:
        for optimization in ("-O0", "-O2"):
            binary = str(Path(directory) / "fixture")
            arch_flags = ["-arch", args.arch] if args.arch else []
            subprocess.run([args.cc, *arch_flags, optimization, "-g0", str(source), "-o", binary], check=True)
            analysis = json.loads(run(lens, binary, "--json"))
            functions = {
                f["name"].lstrip("_"): f["start"]
                for f in analysis["function_records"] if "start" in f
            }
            for name, patterns in checks.items():
                address = functions.get(name)
                output = run(lens, binary, "--decompile", hex(address)) if address is not None else ""
                body = output.partition("{")[2]
                # Ignore the function signature when detecting calls.
                signature = output.splitlines()[0] if output else ""
                return_pattern = (r"^(?:unsigned(?: int)?|uint32_t)\s+" if name == "mask_value"
                                  else r"^(?:int|int32_t)\s+")
                type_checks = {"source_return_type": bool(re.match(return_pattern, signature))}
                if name in ("item_value", "direct_value", "sum_values", "indexed_value", "count_positive"):
                    type_checks["pointer_parameter"] = "*" in signature.partition("(")[2]
                if name in ("direct_value", "indexed_value", "sum_values", "count_positive"):
                    type_checks["scalar_pointee"] = bool(re.search(r"\b(?:int|int32_t)\s*\*", signature))
                if name == "apply_value":
                    type_checks["callback_parameter"] = bool(re.search(r"\(\s*\*", signature))
                if name in ("choose_value", "clamp_value"):
                    type_checks["int_parameters"] = len(re.findall(r"\b(?:int|int32_t)\s+a\d+\b", signature)) >= 3
                results.append({
                    "architecture": args.arch or "host",
                    "optimization": optimization,
                    "function": name,
                    "found": address is not None,
                    "checks": {key: bool(re.search(pattern, body)) for key, pattern in patterns.items()},
                    "type_checks": type_checks,
                    "pseudocode": output,
                })
    passed = sum(sum(row["checks"].values()) for row in results)
    total = sum(len(row["checks"]) for row in results)
    type_passed = sum(sum(row["type_checks"].values()) for row in results)
    type_total = sum(len(row["type_checks"]) for row in results)
    print(json.dumps({"structural_checks_passed": passed, "structural_checks_total": total,
                      "type_checks_passed": type_passed, "type_checks_total": type_total,
                      "results": results}, indent=2))


if __name__ == "__main__":
    main()
