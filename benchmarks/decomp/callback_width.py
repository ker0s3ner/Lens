"""Verify callback result widths inferred from the caller's return path."""
import argparse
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
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-callback-width-") as tmp:
        root = Path(tmp)
        for opt in ("-O0", "-O2"):
            binary = root / "fixture"
            arch = ["-arch", args.arch] if args.arch else []
            subprocess.run([args.cc, *arch, opt, "-g0",
                            str(Path(__file__).with_suffix(".c")), "-o", str(binary)], check=True)
            analysis = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            functions = {f["name"].lstrip("_"): f["start"] for f in analysis["function_records"]}
            for width in (32, 64):
                name = f"forward_cb{width}"
                body = subprocess.check_output(
                    [lens, str(binary), "--decompile", hex(functions[name])], text=True)
                signature = body.splitlines()[0]
                assert re.match(rf"int{width}_t\s+_?{name}\(", signature), body
                assert re.search(rf"int{width}_t\s*\(\*a1\)", signature), body
            code = []
            argument_types = {}
            for width in (32, 64):
                name = f"callback_add{width}"
                body = subprocess.check_output(
                    [lens, str(binary), "--decompile", hex(functions[name])], text=True)
                assert re.search(rf"int{width}_t\s*\(\*a1\)", body.splitlines()[0]), body
                signature = re.search(rf"int{width}_t\s*\(\*a1\)\((int(?:32|64)_t)\)", body.splitlines()[0])
                assert signature, body
                argument_types[width] = signature.group(1)
                code.append(body)
            harness = root / "check.c"
            callbacks = (f"static int32_t cb32({argument_types[32]} x) {{ return x * 3; }}\n"
                         f"static int64_t cb64({argument_types[64]} x) {{ return x * 3; }}\n")
            harness.write_text("#include <stdint.h>\n" + "\n".join(code) + callbacks + """
int main(void) {
    for (int32_t x = -100; x <= 100; ++x)
        if (_callback_add32(cb32, x) != cb32(x) + 1) return 1;
    for (int64_t x = -100; x <= 100; ++x) {
        int64_t y = x * ((int64_t)1 << 32);
        if (_callback_add64(cb64, y) != cb64(y) + 1) return 2;
    }
    return 0;
}
""")
            executable = root / "check"
            subprocess.run([args.cc, "-O0", "-fwrapv", str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
            print(opt, "callback widths and behavior passed")


if __name__ == "__main__":
    main()
