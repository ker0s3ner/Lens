"""Cross-compile Linux AArch64 variadic calls and recompile recovered C on the host."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from darwin_variadic import SOURCE


def linker_path():
    linker = shutil.which("ld.lld")
    if linker:
        return linker
    root = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    host = next(line.split(": ", 1)[1] for line in subprocess.check_output(
        ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
    return str(Path(root) / "lib/rustlib" / host / "bin/gcc-ld/ld.lld")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-linux-a64-var-") as tmp:
        root = Path(tmp)
        source, stub, binary = root / "probe.c", root / "stub.c", root / "probe"
        source.write_text(SOURCE)
        stub.write_text("""
int printf(const char *s, ...) { return 0; }
int sscanf(const char *s, const char *f, ...) { return 0; }
int swprintf(int *s, unsigned long n, const int *f, ...) { return 0; }
int snprintf(char *s, unsigned long n, const char *f, ...) { return 0; }
void _start(void) {}
""")
        for opt in ("-O0", "-O2"):
            subprocess.run([args.cc, "--target=aarch64-linux-gnu", "-fuse-ld=" + linker_path(),
                            "-nostdlib", "-static", "-fno-builtin", opt, "-g",
                            str(source), str(stub), "-o", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            addresses = {f["name"]: f["start"] for f in report["function_records"]}
            bodies = [subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
                      for name in ("print_arm", "scan_arm", "wide_arm", "buffer_arm")]
            candidate = root / "candidate.c"
            candidate.write_text("#include <stdint.h>\n#include <stdio.h>\n#include <wchar.h>\n#include <string.h>\n"
                + "\n".join(bodies) + r"""
int main(void) {
    int a = 0; double b = 0;
    wchar_t buffer[32] = {0}; char narrow[80] = {0};
    if (print_arm(1, 2.25, 3, 4.5) != 14) return 1;
    if (scan_arm("-9 4.5", &a, &b) != 3 || a != -9 || b != 4.5) return 2;
    if (wide_arm((void *)buffer, 32, 7, 2.5) != 5 || wcscmp(buffer, L"7 2.5")) return 3;
    if (buffer_arm(narrow, sizeof(narrow), 6, 2, 3.25) != 24 ||
        strcmp(narrow, "  3.25 1 2 3 4 5 6 7 8 9")) return 4;
    return 0;
}
""")
            exe = root / "check"
            subprocess.run([args.cc, str(candidate), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)], capture_output=True, text=True)
            assert result.returncode == 0 and result.stdout == "1 2.25 3 4.5\n", (opt, result, bodies)
            print(opt, "Linux AArch64 recovered C behavior passed on host")


if __name__ == "__main__":
    main()
