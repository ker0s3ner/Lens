"""Check mixed floating/integer record inference in stripped code."""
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
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-float-record-") as directory:
        root = Path(directory)
        source = root / "probe.c"
        source.write_text("""
struct Record { float x; int count; double scale; };
__attribute__((noinline, used)) double read_record(struct Record *p) {
    return p->x + p->count + p->scale;
}
int main(void) { struct Record r = {1.5f, 4, 2.25}; return read_record(&r); }
""")
        for arch in (["arm64", "x86_64"] if sys.platform == "darwin" else [None]):
            for opt in ("-O0", "-O2"):
                binary = root / f"probe_{arch or 'host'}_{opt[1:]}"
                subprocess.run([args.cc, *(["-arch", arch] if arch else []), opt, "-g0",
                                str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                address = next(f["start"] for f in report["function_records"]
                               if f["name"].lstrip("_") == "read_record")
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                layout = re.search(r"struct (lens_record_\w+) \{([^}]+)\}", code)
                assert layout, (arch, opt, code)
                assert re.search(r"float field_0;.*(?:int32_t|uint32_t) field_4;.*double field_8;",
                                 layout.group(2)), (arch, opt, code)
                name = re.search(r"double\s+(\w*read_record)\(", code).group(1)
                candidate = root / "candidate.c"
                candidate.write_text("#include <stdint.h>\n" + code + f"""
int main(void) {{
    struct {layout.group(1)} r = {{ .field_0 = 1.5f, .field_4 = 4, .field_8 = 2.25 }};
    return {name}(&r) != 7.75;
}}
""")
                executable = root / "candidate"
                subprocess.run([args.cc, "-O0", str(candidate), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
    print("Floating record inference and sampled behavior passed")


if __name__ == "__main__":
    main()
