"""Check recovery of debug-described rectangular stack arrays."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-matrix-stack-") as directory:
        root = Path(directory)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("""
__attribute__((noinline, used)) int matrix_probe(int x, unsigned row, unsigned col) {
    int a[2][3] = {{x, x+1, x+2}, {x+3, x+4, x+5}};
    return a[row & 1][col % 3];
}
__attribute__((noinline, used)) int matrix_update(int x, unsigned row, unsigned col) {
    int a[2][3] = {{x, x+1, x+2}, {x+3, x+4, x+5}};
    a[row & 1][col % 3] = x + 20;
    return a[(row + 1) & 1][col % 3] + a[row & 1][col % 3];
}
__attribute__((noinline, used)) int matrix_later_row(int x, unsigned row, unsigned col) {
    int a[2][3] = {{x, x+1, x+2}, {x+3, x+4, x+5}};
    return a[1][col % 3] + a[row & 1][2];
}
__attribute__((noinline, used)) unsigned char byte_matrix(unsigned char x, unsigned row, unsigned col) {
    unsigned char a[2][3] = {{x, x+1, x+2}, {x+3, x+4, x+5}};
    return a[row & 1][col % 3];
}
int main(void) { return matrix_probe(1, 0, 0); }
""")
        for arch in (["arm64", "x86_64"] if sys.platform == "darwin" else [None]):
            flags = ["-arch", arch] if arch else []
            obj = root / "probe.o"
            subprocess.run([args.cc, *flags, "-O0", "-g", "-fno-stack-protector", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, *flags, "-g", str(obj), "-o", str(binary)], check=True)
            if sys.platform == "darwin":
                subprocess.run(["dsymutil", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            codes = [subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
                     for name in ("matrix_probe", "matrix_update", "matrix_later_row", "byte_matrix")]
            assert all("a[2][3]" in code for code in codes), (arch, codes)
            harness = root / "check.c"
            harness.write_text("#include <stdint.h>\n" + "\n".join(codes) + """
int main(void) {
    for (int x = -30; x <= 30; ++x)
        for (unsigned r = 0; r < 8; ++r)
            for (unsigned c = 0; c < 12; ++c)
                if (_matrix_probe(x, r, c) != x + (int)(r & 1) * 3 + (int)(c % 3)) return 1;
                else if (_matrix_update(x, r, c) != 2*x + 20 + (int)((r+1)&1)*3 + (int)(c%3)) return 2;
                else if (_matrix_later_row(x, r, c) != 2*x + 5 + (int)(c%3) + (int)(r&1)*3) return 3;
                else if (_byte_matrix((unsigned char)x, r, c) != (unsigned char)(x + (r&1)*3 + c%3)) return 4;
    return 0;
}
""")
            executable = root / "check"
            subprocess.run([args.cc, *flags, "-O0", str(harness), "-o", str(executable)], check=True)
            result = subprocess.run([str(executable)])
            assert result.returncode == 0, (arch, codes)
            address = hex(addresses["matrix_probe"])
            calls = [
                ("lens_set_variable_type", {"address": address, "variable": "a", "type": "uint32_t[2][3]"}),
                ("lens_decompile_function", {"address": address}),
                ("lens_set_variable_type", {"address": address, "variable": "a", "type": "uint32_t[3][2]"}),
                ("lens_set_variable_type", {"address": address, "variable": "a", "type": ""}),
            ]
            requests = [{"jsonrpc": "2.0", "id": 0, "method": "initialize",
                         "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                    "clientInfo": {"name": "matrix-test", "version": "1"}}}]
            requests += [{"jsonrpc": "2.0", "id": i + 1, "method": "tools/call",
                          "params": {"name": name, "arguments": arguments}}
                         for i, (name, arguments) in enumerate(calls)]
            env = dict(os.environ, HOME=directory, USERPROFILE=directory,
                       XDG_CONFIG_HOME=directory, APPDATA=directory)
            proc = subprocess.run([lens, "mcp", str(binary), "--headless"], env=env,
                                  input="".join(json.dumps(r) + "\n" for r in requests),
                                  capture_output=True, text=True, check=True, timeout=120)
            results = [json.loads(line)["result"] for line in proc.stdout.splitlines()][1:]
            assert [r["isError"] for r in results] == [False, False, True, False], results
            assert "uint32_t a[2][3]" in results[1]["content"][0]["text"], results[1]
            print(arch or "host", "multidimensional stack arrays passed")


if __name__ == "__main__":
    main()
