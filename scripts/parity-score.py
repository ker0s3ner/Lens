"""Calculate the weighted estimate from the current parity audit table."""
import argparse
from decimal import Decimal
from pathlib import Path
import re


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit", type=Path, default=Path(__file__).resolve().parents[1] / "docs/parity-audit.md")
    parser.add_argument("--target", type=Decimal, default=Decimal("65"))
    parser.add_argument("--check-readme", action="store_true", help="verify the README table matches the audit")
    parser.add_argument("--sync-readme", action="store_true", help="replace the README table from the audit")
    args = parser.parse_args()
    section = args.audit.read_text().split("## Previous audit", 1)[0]
    pattern = r"^\|\s*([^|]+?)\s*\|\s*([\d.]+)%\s*\|\s*([\d.]+)%\s*\|\s*([\d.]+)%\s*\|\s*([\d.]+)\s*\|$"
    rows = re.findall(pattern, section, re.MULTILINE)
    ratings = [(name, Decimal(weight), Decimal(current)) for name, weight, _, current, _ in rows
               if name != "Total"]
    if not ratings or sum(weight for _, weight, _ in ratings) != 100:
        parser.error("capability weights must sum to 100%")
    if any(not 0 <= rating <= 100 or weight <= 0 for _, weight, rating in ratings):
        parser.error("ratings and weights must be valid percentages")
    for name, weight, _, current, contribution in rows:
        expected = (Decimal(weight) * Decimal(current) / 100).quantize(Decimal("0.01"))
        if expected != Decimal(contribution):
            parser.error(f"{name}: contribution should be {expected}")
    score = sum(weight * rating / 100 for _, weight, rating in ratings)
    total = next((Decimal(current) for name, _, _, current, _ in rows if name == "Total"), None)
    if total is None or total != score:
        parser.error(f"table total should be {score}")
    if args.check_readme or args.sync_readme:
        readme = Path(__file__).resolve().parents[1] / "README.md"
        text = readme.read_text()
        start_marker, end_marker = "<!-- parity-table:start -->", "<!-- parity-table:end -->"
        if text.count(start_marker) != 1 or text.count(end_marker) != 1:
            parser.error("README parity table markers are missing or duplicated")
        start = text.index(start_marker) + len(start_marker)
        end = text.index(end_marker)
        if end < start:
            parser.error("README parity table markers are out of order")
        lines = ["", "| Capability | Weight | Rating | Contribution |",
                 "| --- | ---: | ---: | ---: |"]
        lines.extend(f"| {name} | {weight}% | {rating}% | {weight * rating / 100:.2f} |"
                     for name, weight, rating in ratings)
        lines.append(f"| Total | 100% | {score:.2f}% | {score:.2f} |")
        table = "\n".join(lines) + "\n"
        if args.sync_readme:
            readme.write_text(text[:start] + table + text[end:])
        elif text[start:end] != table:
            parser.error("README parity table differs from audit; run with --sync-readme")
    for name, weight, rating in ratings:
        print(f"{name}: {weight * rating / 100:.2f} points")
    print(f"Estimated coverage: {score:.2f}%")
    print(f"Gap to target: {max(Decimal(0), args.target - score):.2f} points")
    print("Ratings are subjective source assessments.")


if __name__ == "__main__":
    main()
