"""Compare source-known scalar and pointer signature categories with licensed Hex-Rays."""
import argparse
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from fixture_binary import fixture_symbols, strip_fixture

# Categories describe source types in discovery.c. Pointer targets retain width.
EXPECTED = {
    "sum": ["i32", "ptr:i32", "i32"], "max": ["i32", "i32", "i32"],
    "min": ["i32", "i32", "i32"], "clamp": ["i32", "i32", "i32", "i32"],
    "rotate": ["u32", "u32"], "count": ["i32", "ptr:i32", "i32"],
    "abs": ["i32", "i32"], "index": ["i32", "ptr:i32", "i32"],
    "pair": ["i32", "i32"], "mix": ["u32", "u32"],
    "switch": ["i32", "i32"], "byte": ["i32", "ptr:i8"],
    "half": ["i32", "ptr:i16"], "mask": ["u32", "u32"],
    "choose": ["i32", "i32", "i32", "i32"], "apply": ["i32", "callback", "i32", "i32"],
    "float_add": ["f32", "f32", "f32"], "double_mul": ["f64", "f64", "f64"],
    "float_load": ["f32", "ptr:f32"], "double_load": ["f64", "ptr:f64"],
    "nested": ["i32", "ptr:ptr:i32"], "unsigned_load": ["u32", "ptr:u32"],
}

# Source-level qualifiers on the base pointee, including the nested pointer.
CONST_BASE = {"sum", "count", "index", "byte", "half", "float_load",
              "double_load", "nested", "unsigned_load"}


def category(text):
    if not text:
        return None
    text = text.lower().strip()
    if re.search(r"\([^()]*\*[^)]*\)\s*\(", text):
        return "callback"
    depth = text.count("*") + text.count("[")
    floating = "f32" if re.search(r"\bfloat\b", text) else "f64" if re.search(r"\bdouble\b", text) else None
    if floating:
        return "ptr:" * depth + floating
    unsigned = bool(re.search(r"\bunsigned\b|\buint\d+_t\b|\buint\d+\b|\buchar\b", text))
    if re.search(r"\b(?:u?int8_t|__int8|char|uchar)\b", text):
        width = 8
    elif re.search(r"\b(?:u?int16_t|__int16|short|ushort)\b", text):
        width = 16
    elif re.search(r"\b(?:u?int64_t|__int64|long long)\b", text):
        width = 64
    elif re.search(r"\b(?:u?int32_t|__int32|int|uint|signed|unsigned)\b", text):
        width = 32
    else:
        return "unknown"
    return "ptr:" * depth + ("u" if unsigned else "i") + str(width)


def split_arguments(text):
    result, start, depth = [], 0, 0
    for index, char in enumerate(text):
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        elif char == "," and depth == 0:
            result.append(text[start:index].strip())
            start = index + 1
    last = text[start:].strip()
    if last and last != "void":
        result.append(last)
    return result


def lens_signature_types(output, name):
    # Helpers and inferred record declarations can precede the function.
    # Require a definition so calls and forward declarations cannot match.
    pattern = r"(?m)^([^\n{};]+?)\b_?" + re.escape(name) + r"\s*\("
    for match in re.finditer(pattern, output or ""):
        depth, start = 1, match.end()
        for index in range(start, len(output)):
            depth += (output[index] == "(") - (output[index] == ")")
            if depth == 0:
                if re.match(r"\s*\{", output[index + 1:]):
                    return [match.group(1).strip(), *split_arguments(output[start:index])]
                break
    return None


def lens_signature(output, name):
    types = lens_signature_types(output, name)
    return list(map(category, types)) if types is not None else None


def qualified_category(text):
    """Preserve pointee qualifiers at each level and callback signatures."""
    kind = category(text)
    if kind == "callback":
        match = re.search(r"\([^()]*\*[^()]*\)\s*\((.*)\)", text)
        if not match:
            return "callback:unknown"
        result = qualified_category(text[:match.start()])
        args = [qualified_category(arg) for arg in split_arguments(match.group(1))]
        return "callback:" + str(result) + "(" + ",".join(str(arg) for arg in args) + ")"
    if text.strip() == "...":
        return "..."
    if kind == "unknown" and re.fullmatch(r"\s*void\s*", text, re.I):
        return "void"
    if kind and kind.startswith("ptr:") and "[" not in text:
        parts = text.lower().split("*")
        base_kind = category(parts[0])
        if base_kind == "unknown" and re.search(r"\bvoid\b", parts[0]):
            base_kind = "void"
        qualifiers = ("const", "volatile", "restrict")
        result = base_kind
        for index in range(len(parts) - 1):
            part = parts[index]
            for qualifier in reversed(qualifiers):
                if re.search(r"\b" + qualifier + r"\b", part):
                    result = qualifier + ":" + result
            result = "ptr:" + result
        return result
    return kind


def source_qualified(suffix, expected):
    result = list(expected)
    if suffix in CONST_BASE:
        result[1] = result[1].rsplit(":", 1)[0] + ":const:" + result[1].split(":")[-1]
    if suffix == "apply":
        result[1] = "callback:i32(i32,i32)"
    return result


def measure(expected, actual):
    actual = actual or []
    return {"correct": sum(i < len(actual) and actual[i] == value for i, value in enumerate(expected)),
            "total": len(expected), "arity_correct": len(actual) == len(expected),
            "exact_signature": actual == expected, "expected": expected, "actual": actual}


def paired_summary(pairs):
    """Compare the same source signatures. Missing product results count as misses."""
    pairs = list(pairs)
    if not pairs or any(lens is None or ida is None for lens, ida in pairs):
        return None
    counts = {"both_exact": 0, "lens_only_exact": 0, "ida_only_exact": 0, "neither_exact": 0}
    for lens, ida in pairs:
        key = ("both_exact" if lens["exact_signature"] and ida["exact_signature"]
               else "lens_only_exact" if lens["exact_signature"]
               else "ida_only_exact" if ida["exact_signature"] else "neither_exact")
        counts[key] += 1
    return {"signatures": len(pairs), **counts,
            "lens_correct_slots": sum(lens["correct"] for lens, _ in pairs),
            "ida_correct_slots": sum(ida["correct"] for _, ida in pairs),
            "total_slots": sum(lens["total"] for lens, _ in pairs)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--ida", type=Path, help="Licensed IDA executable with Hex-Rays and IDAPython")
    mode.add_argument("--lens-only", action="store_true", help="Run the source-grounded Lens baseline")
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--arch")
    parser.add_argument("--stripped", action="store_true", help="Analyze a stripped copy using the original symbol map as ground truth")
    args = parser.parse_args()
    reports = []
    with tempfile.TemporaryDirectory(prefix="lens-ida-types-") as tmp:
        for opt in ("-O0", "-O2"):
            directory = Path(tmp) / opt[1:]
            directory.mkdir()
            binary, exported = directory / "fixture", directory / "types.json"
            arch = ["-arch", args.arch] if args.arch else []
            subprocess.run([args.cc, *arch, opt, "-g0", str(Path(__file__).with_name("discovery.c")),
                            "-o", str(binary)], check=True)
            targets = None
            if args.stripped:
                targets = fixture_symbols(binary, len(EXPECTED))
                stripped = directory / "fixture-stripped"
                strip_fixture(binary, stripped)
                binary = stripped
            ida_rows = {}
            if not args.lens_only:
                env = dict(os.environ, LENS_IDA_TYPE_EXPORT=str(exported))
                env.pop("LENS_IDA_TYPE_TARGETS", None)
                if targets is not None:
                    target_file = directory / "targets.json"
                    target_file.write_text(json.dumps(targets))
                    env["LENS_IDA_TYPE_TARGETS"] = str(target_file)
                script = Path(__file__).with_name("ida_export_types.py").resolve()
                log_path = directory / "ida.log"
                try:
                    proc = subprocess.run([str(args.ida.resolve()), "-A", "-L" + str(log_path),
                                           "-o" + str(directory / "analysis.i64"), "-S" + str(script), str(binary)],
                                          env=env, capture_output=True, text=True, timeout=180)
                except subprocess.TimeoutExpired as error:
                    raise RuntimeError("IDA type export did not finish within 180 seconds.") from error
                if proc.returncode or not exported.exists():
                    log = log_path.read_text(errors="replace") if log_path.exists() else ""
                    diagnostic = (proc.stdout + proc.stderr + log)[-2000:].strip()
                    raise RuntimeError(f"IDA type export failed (exit {proc.returncode}): "
                                       f"{diagnostic or 'no diagnostic output'}")
                ida = json.loads(exported.read_text())
                if not ida["hexrays_available"]:
                    raise RuntimeError("Hex-Rays decompiler is unavailable. No comparison was made.")
                ida_rows = {row["name"]: row for row in ida["functions"]}
            analysis = json.loads(subprocess.check_output([str(args.lens.resolve()), str(binary), "--json"], text=True))
            lens_rows = {row["name"].lstrip("_"): row["start"] for row in analysis["function_records"]}
            lens_names = {row["start"]: row["name"].lstrip("_") for row in analysis["function_records"]}
            rows = {}
            for suffix, expected in EXPECTED.items():
                name = "lens_corpus_" + suffix
                address = (next((addr for addr, target in targets.items() if target == name), None)
                           if targets is not None else lens_rows.get(name))
                lens_types = None
                lens_raw = None
                if address is not None and address in lens_names:
                    text = subprocess.check_output([str(args.lens.resolve()), str(binary), "--decompile",
                                                    hex(address)], text=True)
                    lens_raw = lens_signature_types(text, lens_names[address])
                    lens_types = list(map(category, lens_raw)) if lens_raw is not None else None
                row = ida_rows.get(name, {})
                ida_types = None
                if row.get("return") is not None and row.get("parameters") is not None:
                    ida_types = [category(row["return"]), *map(category, row["parameters"])]
                qualified = source_qualified(suffix, expected)
                ida_raw = [row["return"], *row["parameters"]] if ida_types is not None else None
                rows[name] = {"lens": measure(expected, lens_types),
                              "ida": None if args.lens_only else measure(expected, ida_types),
                              "qualified_lens": measure(qualified, list(map(qualified_category, lens_raw)) if lens_raw else None),
                              "qualified_ida": None if args.lens_only else measure(qualified, list(map(qualified_category, ida_raw)) if ida_raw else None)}
            summary = {}
            for product in ("lens", "ida", "qualified_lens", "qualified_ida"):
                measurements = [row[product] for row in rows.values() if row[product] is not None]
                summary[product] = None if not measurements else {
                    "correct_slots": sum(item["correct"] for item in measurements),
                    "total_slots": sum(item["total"] for item in measurements),
                    "exact_signatures": sum(item["exact_signature"] for item in measurements),
                    "total_signatures": len(measurements),
                }
            summary["paired"] = paired_summary((row["lens"], row["ida"]) for row in rows.values())
            summary["qualified_paired"] = paired_summary(
                (row["qualified_lens"], row["qualified_ida"]) for row in rows.values())
            reports.append({"optimization": opt, "architecture": args.arch or "host",
                            "symbols": "stripped" if args.stripped else "retained",
                            "summary": summary, "functions": rows})
    aggregate = {
        "paired": paired_summary((row["lens"], row["ida"]) for report in reports for row in report["functions"].values()),
        "qualified_paired": paired_summary((row["qualified_lens"], row["qualified_ida"])
                                           for report in reports for row in report["functions"].values()),
    }
    print(json.dumps({"scope": "source-known signature categories, not overall parity",
                      "aggregate": aggregate, "results": reports}, indent=2))


if __name__ == "__main__":
    main()
