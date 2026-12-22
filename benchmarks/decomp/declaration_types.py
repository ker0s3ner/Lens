"""Verify optimized C++ declaration signatures and concrete parameter names."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang++")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-declaration-") as tmp:
        root = Path(tmp)
        source, obj, binary = root / "fixture.cpp", root / "fixture.o", root / "fixture"
        source.write_text("""
struct Widget { int compute(int value, const long *unused, ...) const; };
__attribute__((noinline, used))
int Widget::compute(int value, const long *unused, ...) const { return value + 1; }
struct Overloaded { int calc(int value) const; long calc(long value, int extra) const; };
__attribute__((noinline, used)) int Overloaded::calc(int value) const { return value + 2; }
__attribute__((noinline, used)) long Overloaded::calc(long value, int extra) const { return value + extra; }
int main() { Widget w; Overloaded o; return w.compute(3, nullptr, 4) + o.calc(2) + o.calc(3L, 4); }
""")
        for opt in ("-O0", "-O2"):
            subprocess.run([args.cc, opt, "-g", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, "-g", str(obj), "-o", str(binary)], check=True)
            if sys.platform == "darwin":
                subprocess.run(["dsymutil", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            prototypes = [row["text"] for row in report["debug_prototype_records"]]
            assert any(re.search(r"int Widget::compute\(const (?:struct )?Widget \*this, int value, const long \*unused, \.\.\.\)", p)
                       for p in prototypes), prototypes
            overloads = [row for row in report["function_records"] if "Overloaded::calc" in row["name"]]
            assert len(overloads) == 2, overloads
            signatures = [subprocess.check_output([lens, str(binary), "--decompile", hex(row["start"])],
                          text=True).splitlines()[0] for row in overloads]
            assert any(re.match(r"int Overloaded::calc\(", s) and "int value" in s for s in signatures), signatures
            assert any(re.match(r"long Overloaded::calc\(", s) and "int extra" in s for s in signatures), signatures
            print(opt, "declaration and concrete names passed")


if __name__ == "__main__":
    main()
