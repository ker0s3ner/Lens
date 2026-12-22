"""Check address-based debug signatures for same-named local tail callees."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-debug-tail-") as directory:
        root = Path(directory)
        sources = {
            "integer": """
__attribute__((noinline,used)) static int helper(int a) { return a + 3; }
__attribute__((noinline,used)) int wrap_int(int a) { return helper(a); }
__attribute__((noinline,used)) int wrap_int_call(int a) { return helper(a) + 1; }
""",
            "floating": """
__attribute__((noinline,used)) static double helper(double a) { return a * 2; }
__attribute__((noinline,used)) double wrap_double(double a) { return helper(a); }
__attribute__((noinline,used)) double wrap_double_call(double a) { return helper(a) + 1.0; }
int main(void) { return 0; }
""",
        }
        objects = []
        for name, contents in sources.items():
            source, obj = root / (name + ".c"), root / (name + ".o")
            source.write_text(contents)
            subprocess.run([args.cc, "-arch", "x86_64", "-O2", "-g", "-c", str(source), "-o", str(obj)], check=True)
            objects.append(str(obj))
        for order in (objects, objects[::-1]):
            binary = root / "probe"
            subprocess.run([args.cc, "-arch", "x86_64", "-g", *order, "-o", str(binary)], check=True)
            subprocess.run(["dsymutil", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            for name in ("wrap_int", "wrap_double", "wrap_int_call", "wrap_double_call"):
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
                assert "helper(a)" in code, (name, code)
    print("Address-based debug tail-call signatures passed")


if __name__ == "__main__":
    main()
