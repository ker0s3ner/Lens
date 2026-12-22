"""Check conservative read-only pointer qualification on compiled fixtures."""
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
    with tempfile.TemporaryDirectory(prefix="lens-readonly-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("""
__attribute__((noinline, used)) int read_only(int *p) { return *p + 2; }
__attribute__((noinline, used)) int read_loop(int *p, int n) {
    int total = 0;
    for (int i = 0; i < n; ++i) total += p[i];
    return total;
}
__attribute__((noinline, used)) int count_nonzero(int *p, int n) {
    int total = 0;
    for (int i = 0; i < n; ++i) total += p[i] != 0;
    return total;
}
__attribute__((noinline, used)) int conditional_write(int *p, int n) {
    if (n > 0) *p = n;
    return *p;
}
__attribute__((noinline, used)) int write_loop(int *p, int n) {
    int total = 0;
    for (int i = 0; i < n; ++i) { total += *p; *p++ = i; }
    return total;
}
void mutate(int *);
__attribute__((noinline, used)) int escape_loop(int *p, int n) {
    int total = 0;
    for (int i = 0; i < n; ++i) { mutate(p); total += *p++; }
    return total;
}
__attribute__((noinline, used)) int alias_write(int *p, int n) {
    int *q = p + (n & 3);
    if (n > 0) *q = n;
    return *p;
}
__attribute__((noinline, used)) int straight_alias_write(int *p, int n) {
    int value = *p;
    int *q = p + (n & 3);
    *q = n;
    return value;
}
__attribute__((noinline, used)) int escape_alias(int *p, int n) {
    int *q = p + (n & 3);
    mutate(q);
    return *p;
}
__attribute__((noinline, used)) int write_value(int *p) { *p = 7; return *p; }
__attribute__((noinline, used)) int escape(int *p) { mutate(p); return *p; }
__attribute__((noinline, used)) int nested_read(const int **p) { return **p; }
__attribute__((noinline, used)) int nested_write(int **p) { **p = 7; return **p; }
__attribute__((noinline, used)) int nested_escape(int **p) { mutate(*p); return **p; }
void mutate(int *p) { *p += 1; }
int main(void) { int x = 1; return read_only(&x) + write_value(&x) + escape(&x); }
""")
        arches = ["arm64", "x86_64"] if sys.platform == "darwin" else [None]
        for arch in arches:
            for opt, extra in (("-O0", []), ("-O2", []), ("-O2", ["-fno-vectorize", "-fno-slp-vectorize", "-fno-unroll-loops"])):
                flags = ["-arch", arch] if arch else []
                subprocess.run([args.cc, *flags, opt, *extra, "-g0", str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
                for name in ("read_only", "read_loop", "count_nonzero", "write_loop", "escape_loop", "conditional_write", "alias_write", "straight_alias_write", "escape_alias", "write_value", "escape"):
                    output = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                    signature = output.splitlines()[0]
                    if name == "read_only":
                        assert re.search(r"const\s+int32_t\s*\*", signature), signature
                    elif name in ("read_loop", "count_nonzero"):
                        if opt == "-O0" or extra:
                            assert re.search(r"const\s+int32_t\s*\*", signature), signature
                    elif "*" in signature:
                        assert "const " not in signature, signature
                for name in ("nested_read", "nested_write", "nested_escape"):
                    output = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                    signature = output.splitlines()[0]
                    assert re.search(r"int32_t\s*\*\s*\*", signature), signature
                    if name == "nested_read":
                        assert re.search(r"const\s+int32_t\s*\*\s*\*", signature), signature
                    else:
                        assert "const " not in signature, signature
                print(arch or "host", opt, *extra, "read-only pointer qualification passed")


if __name__ == "__main__":
    main()
