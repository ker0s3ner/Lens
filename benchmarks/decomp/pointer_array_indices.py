"""Recompile pointer-to-array indexing from debug-described functions."""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-array-pointers-") as directory:
        root = Path(directory)
        source, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        source.write_text("""
typedef int Row[3];
typedef Row Matrix[2];
struct Holder { int before; Matrix cells; int after; };
struct RowHolder { int before; Row values; };
struct GridRecord { int cells[2][3]; int end; };
__attribute__((noinline, used)) int record_cell(struct GridRecord *p, unsigned i, unsigned j, unsigned k) { return p[i].cells[j][k]; }
__attribute__((noinline, used)) void record_cell_write(struct GridRecord *p, unsigned i, unsigned j, unsigned k, int x) { p[i].cells[j][k] = x; }
__attribute__((noinline, used)) int row_member(struct RowHolder *p, unsigned i) { return p->values[i]; }
struct ByteHolder { int before; unsigned char cells[2][3]; };
__attribute__((noinline, used)) unsigned char member_bytes(struct ByteHolder *p, unsigned i, unsigned j) { return p->cells[i][j]; }
__attribute__((noinline, used)) int member_cube(struct Holder *p, unsigned i, unsigned j) { return p->cells[i][j]; }
__attribute__((noinline, used)) int alias_cube(Matrix *p, unsigned i, unsigned j, unsigned k) { return p[i][j][k]; }
__attribute__((noinline, used)) int grid(int (*p)[3], unsigned i, unsigned j) { return p[i][j]; }
__attribute__((noinline, used)) int cube(int (*p)[2][3], unsigned i, unsigned j, unsigned k) { return p[i][j][k]; }
__attribute__((noinline, used)) void grid_write(int (*p)[3], unsigned i, unsigned j, int x) { p[i][j] = x; }
__attribute__((noinline, used)) unsigned char byte_grid(unsigned char (*p)[5], unsigned i, unsigned j) { return p[i][j]; }
__attribute__((noinline, used)) void byte_write(unsigned char (*p)[5], unsigned i, unsigned j, unsigned char x) { p[i][j] = x; }
__attribute__((noinline, used)) unsigned char low_byte(const unsigned int *p, unsigned i) { return ((const unsigned char *)p)[i * 4]; }
int main(void) { return 0; }
""")
        for arch in (["arm64", "x86_64"] if sys.platform == "darwin" else [None]):
            flags = ["-arch", arch] if arch else []
            for opt in ("-O0", "-O2"):
                subprocess.run([args.cc, *flags, opt, "-g", "-fno-stack-protector", "-c", str(source), "-o", str(obj)], check=True)
                subprocess.run([args.cc, *flags, "-g", str(obj), "-o", str(binary)], check=True)
                if sys.platform == "darwin":
                    subprocess.run(["dsymutil", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
                codes = [subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
                         for name in ("grid", "cube", "grid_write", "byte_grid", "byte_write", "alias_cube", "member_cube", "member_bytes", "row_member", "low_byte", "record_cell", "record_cell_write")]
                assert "(*p)[3]" in codes[0] and "(*p)[2][3]" in codes[1], codes
                if opt == "-O2":
                    assert "p[" in codes[0] and "p[" in codes[2], codes
                harness = root / "check.c"
                harness.write_text("""
#include <stdint.h>
typedef int Row[3]; typedef Row Matrix[2];
struct Holder { int before; Matrix cells; int after; };
struct RowHolder { int before; Row values; };
struct GridRecord { int cells[2][3]; int end; };
struct ByteHolder { int before; unsigned char cells[2][3]; };
""" + "\n".join(codes) + """
int main(void) {
    struct GridRecord records[3] = {0};
    for (unsigned i = 0; i < 3; ++i)
        for (unsigned j = 0; j < 2; ++j)
            for (unsigned k = 0; k < 3; ++k) {
                int value = (int)(100*i + 10*j + k) - 50;
                _record_cell_write(records, i, j, k, value);
                if (_record_cell(records, i, j, k) != value || records[i].cells[j][k] != value) return 10;
            }
    struct Holder holder = {0, {{1,2,3},{4,5,6}}, 0};
    struct ByteHolder bh = {0, {{10,11,12},{13,14,15}}};
    struct RowHolder rh = {0, {7,8,9}};
    unsigned int words[] = {0x12345678u, 0xabcdef01u, 0x11223344u};
    for (unsigned i = 0; i < 3; ++i) if (_low_byte(words, i) != (words[i] & 255)) return 9;
    for (unsigned i = 0; i < 3; ++i) if (_row_member(&rh, i) != rh.values[i]) return 8;
    for (unsigned i = 0; i < 2; ++i)
        for (unsigned j = 0; j < 3; ++j)
            if (_member_cube(&holder, i, j) != holder.cells[i][j]) return 6;
            else if (_member_bytes(&bh, i, j) != bh.cells[i][j]) return 7;
    unsigned char bytes[4][5] = {{0}};
    for (unsigned i = 0; i < 4; ++i)
        for (unsigned j = 0; j < 5; ++j) {
            _byte_write(bytes, i, j, (unsigned char)(i*5+j+100));
            if (_byte_grid(bytes, i, j) != i*5+j+100) return 4;
        }
    int grid[4][3], cube[4][2][3];
    for (unsigned i = 0; i < 4; ++i)
        for (unsigned j = 0; j < 3; ++j) grid[i][j] = (int)(i * 3 + j) - 9;
    for (unsigned i = 0; i < 4; ++i)
        for (unsigned j = 0; j < 2; ++j)
            for (unsigned k = 0; k < 3; ++k) cube[i][j][k] = (int)(i * 6 + j * 3 + k) - 17;
    for (unsigned i = 0; i < 4; ++i) {
        for (unsigned j = 0; j < 3; ++j) {
            if (_grid(grid, i, j) != grid[i][j]) return 1;
            _grid_write(grid, i, j, -100 - (int)(i * 3 + j));
            if (grid[i][j] != -100 - (int)(i * 3 + j)) return 2;
        }
        for (unsigned j = 0; j < 2; ++j)
            for (unsigned k = 0; k < 3; ++k)
                if (_cube(cube, i, j, k) != cube[i][j][k]) return 3;
                else if (_alias_cube(cube, i, j, k) != cube[i][j][k]) return 5;
    }
    return 0;
}
""")
                executable = root / "check"
                subprocess.run([args.cc, *flags, "-O0", str(harness), "-o", str(executable)], check=True)
                result = subprocess.run([str(executable)])
                assert result.returncode == 0, (arch, opt, codes)
                print(arch or "host", opt, "pointer arrays passed")


if __name__ == "__main__":
    main()
