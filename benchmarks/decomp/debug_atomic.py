"""Check C11 atomic debug layouts against compiler-generated DWARF."""
import argparse
import json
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
    with tempfile.TemporaryDirectory(prefix="lens-debug-atomic-") as directory:
        root = Path(directory)
        source, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        source.write_text("""
#include <stdatomic.h>
struct AtomicRecord { _Atomic(int) count; _Atomic(int *) pointer; _Atomic(unsigned short) flags; };
struct AtomicRecord record;
__attribute__((noinline, used)) int read_count(struct AtomicRecord *p) { return atomic_load(&p->count); }
__attribute__((noinline, used)) int read_pointer(struct AtomicRecord *p) { return *atomic_load(&p->pointer); }
int main(void) { return read_count(&record); }
""")
        subprocess.run([args.cc, "-g", "-O0", "-c", str(source), "-o", str(obj)], check=True)
        subprocess.run([args.cc, "-g", str(obj), "-o", str(binary)], check=True)
        if sys.platform == "darwin":
            subprocess.run(["dsymutil", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        record = next(row for row in report["debug_type_records"] if row["name"] == "AtomicRecord")
        fields = [(f["name"], f["ty"], f["off"], f["size"]) for f in record["fields"]]
        pointer_size = report["bits"] // 8
        assert fields == [("count", "_Atomic(int)", 0, 4),
                          ("pointer", "_Atomic(int *)", pointer_size, pointer_size),
                          ("flags", "_Atomic(unsigned short)", 2 * pointer_size, 2)], fields
        assert record["size"] == 3 * pointer_size, record
    print("C11 atomic debug layouts passed")


if __name__ == "__main__":
    main()
