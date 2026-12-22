"""Check inferred record field signedness and recovered arithmetic."""
import argparse
import ctypes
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
    with tempfile.TemporaryDirectory(prefix="lens-signed-record-") as tmp:
        root = Path(tmp)
        source = root / "probe.c"
        source.write_text("""
#include <stdint.h>
struct Record { int32_t count; int16_t delta; uint16_t flags; };
__attribute__((noinline, used)) int32_t record_div(struct Record *p, int32_t d) {
    return p->count / d + p->delta + p->flags;
}
int main(void) { struct Record r = {12, -3, 5}; return record_div(&r, 2); }
""")
        class Record(ctypes.Structure):
            _fields_ = [("count", ctypes.c_int32), ("delta", ctypes.c_int16), ("flags", ctypes.c_uint16)]
        for arch in ("arm64", "x86_64"):
            for opt in ("-O0", "-O2"):
                binary = root / f"probe_{arch}_{opt[1:]}"
                subprocess.run([args.cc, "-arch", arch, opt, "-g0", str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "record_div")
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                if opt == "-O2":
                    assert re.search(r"\bint32_t field_0", code) and re.search(r"\bint16_t field_4", code), (arch, code)
                candidate, library = root / "candidate.c", root / f"candidate_{arch}_{opt[1:]}.dylib"
                candidate.write_text("#include <stdint.h>\n" + code)
                subprocess.run([args.cc, "-dynamiclib", "-fno-strict-overflow", str(candidate), "-o", str(library)], check=True)
                # Recovered C is compiled for the host, irrespective of the input architecture.
                fn = getattr(ctypes.CDLL(str(library)), "_record_div")
                fn.argtypes, fn.restype = [ctypes.POINTER(Record), ctypes.c_int32], ctypes.c_int32
                for count in (-100000, -13, -1, 0, 1, 13, 100000):
                    for d in (-17, -2, 1, 3, 19):
                        for delta, flags in ((-32768, 0), (-3, 65535), (32767, 1)):
                            record = Record(count, delta, flags)
                            quotient = abs(count) // abs(d) * (-1 if (count < 0) != (d < 0) else 1)
                            assert fn(ctypes.byref(record), d) == quotient + delta + flags, (arch, opt, code)
    print("Signed record arithmetic passed")


if __name__ == "__main__":
    main()
