"""Recompile recovered AArch64 calls with unchanged incoming arguments."""
import argparse
import ctypes
import json
import re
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
    arch = ["-arch", "arm64"] if sys.platform == "darwin" else []
    with tempfile.TemporaryDirectory(prefix="lens-arm-forwarded-") as tmp:
        root = Path(tmp)
        binary = root / "fixture"
        subprocess.run([args.cc, *arch, "-O2", "-g0", str(Path(__file__).with_name("discovery.c")),
                        "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        bodies = []
        for suffix in ("max", "min", "rotate", "pair", "mix"):
            name = "lens_corpus_" + suffix
            body = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
            bodies.append(re.sub(r"\b_lens_corpus_", "lens_corpus_", body))
        source, library = root / "recovered.c", root / "recovered.so"
        source.write_text("#include <stdint.h>\n" + "\n".join(bodies))
        subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
        lib = ctypes.CDLL(str(library))
        lib.lens_corpus_pair.argtypes = [ctypes.c_int32]
        lib.lens_corpus_pair.restype = ctypes.c_int32
        lib.lens_corpus_mix.argtypes = [ctypes.c_uint32]
        lib.lens_corpus_mix.restype = ctypes.c_uint32
        for value in (0, 1, 7, 42, -50, 0x12345678):
            assert lib.lens_corpus_pair(value) == max(value, 2) + min(value, 7), bodies
            unsigned = value & 0xFFFFFFFF
            rotated = ((unsigned << 7) | (unsigned >> 25)) & 0xFFFFFFFF
            assert lib.lens_corpus_mix(unsigned) == rotated ^ 0x12345678, bodies
    print("AArch64 forwarded call behavior passed")


if __name__ == "__main__":
    main()
