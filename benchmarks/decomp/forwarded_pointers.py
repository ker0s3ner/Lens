"""Check declared pointer types through direct calls and tail calls."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-forwarded-pointers-") as tmp:
        binary = Path(tmp) / "fixture"
        for arch in ("arm64", "x86_64"):
            for opt in ("-O0", "-O2"):
                subprocess.run([args.cc, "-arch", arch, opt, "-g0", "-fno-builtin",
                                str(Path(__file__).with_suffix(".c")), "-o", str(binary)], check=True)
                analysis = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                functions = {f["name"].lstrip("_"): f["start"] for f in analysis["function_records"]}
                for name, patterns in {
                    "lens_length": [r"const char\s*\*\s*a1"],
                    "lens_compare": [r"const char\s*\*\s*a1", r"const char\s*\*\s*a2"],
                    "lens_copy": [r"void\s*\*\s*a1", r"const void\s*\*\s*a2", r"uint64_t\s+a3"],
                    "lens_checked_copy": [r"void\s*\*\s*a1", r"const void\s*\*\s*a2",
                                          r"uint64_t\s+a3", r"uint64_t\s+a4"],
                }.items():
                    output = subprocess.check_output(
                        [lens, str(binary), "--decompile", hex(functions[name])], text=True)
                    signature = output.splitlines()[0]
                    assert all(re.search(pattern, signature) for pattern in patterns), (arch, opt, output)
                    if arch == "arm64" and opt == "-O2":
                        assert "()" not in output, output
                print(arch, opt, "forwarded pointers passed")


if __name__ == "__main__":
    main()
