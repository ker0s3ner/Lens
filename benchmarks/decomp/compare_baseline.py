"""Check a strict corpus report against a saved report for regressions."""
import argparse
from collections import Counter
import json
from pathlib import Path


def regressions(baseline, candidate):
    errors = []
    if baseline.get("failures") or candidate.get("failures"):
        errors.append("baseline or candidate contains suite failures")
    for report, label in ((baseline, "baseline"), (candidate, "candidate")):
        if not report.get("results") or not report.get("checks"):
            errors.append(f"{label} lacks results or checks")

    def index(rows, keys, label):
        indexed = {}
        for row in rows:
            key = tuple(row.get(k) for k in keys)
            if key in indexed:
                errors.append(f"{label}: duplicate {key}")
            indexed[key] = row
        return indexed

    old = index(baseline.get("results", []), ("architecture",), "baseline")
    new = index(candidate.get("results", []), ("architecture",), "candidate")
    for arch, previous in old.items():
        current = new.get(arch)
        if current is None:
            errors.append(f"missing architecture {arch}")
            continue
        for metric in ("structural_checks", "source_type_checks"):
            a, b = previous[metric], current[metric]
            if b[1] != a[1] or b[0] < a[0]:
                errors.append(f"{arch} {metric}: {a} -> {b}")
        for metric, keys, higher in (
            ("qualified_signature_baseline", ("optimization",), ("correct_slots", "exact_signatures")),
            ("stripped_signature_baseline", ("optimization",), ("correct_slots", "exact_signatures")),
            ("stripped_discovery_baseline", ("optimization",), ("recovered",)),
            ("discovery_precision", ("optimization", "mode"), ("precision", "recall", "f1")),
        ):
            before = index(previous.get(metric, []), keys, f"baseline {metric}")
            after = index(current.get(metric, []), keys, f"candidate {metric}")
            for key, row in before.items():
                other = after.get(key)
                if other is None:
                    errors.append(f"{arch} missing {metric} {key}")
                    continue
                for field in higher:
                    if other[field] < row[field]:
                        errors.append(f"{arch} {metric} {key} {field}: {row[field]} -> {other[field]}")
                for field in ("total_slots", "total_signatures", "expected"):
                    if field in row and other.get(field) != row[field]:
                        errors.append(f"{arch} {metric} {key} changed denominator {field}")
        if current.get("source_type_mismatches"):
            errors.append(f"{arch} has source type mismatches")
    # Preserve the multiplicity of checks when a script is run more than once.
    def checks(report):
        return Counter((row.get("script"), row.get("architecture")) for row in report.get("checks", [])
                       if row.get("status") == "passed")
    missing = checks(baseline) - checks(candidate)
    if missing:
        errors.append(f"missing successful checks: {dict(missing)}")
    if any(row.get("status") != "passed" for row in candidate.get("checks", [])):
        errors.append("candidate has unsuccessful checks")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    errors = regressions(json.loads(args.baseline.read_text()), json.loads(args.candidate.read_text()))
    if errors:
        print("\n".join(errors))
        return 1
    print("Corpus baseline comparison passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
