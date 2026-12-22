"""Check recovered Thumb-2 logical-immediate carry behavior."""
import argparse
import ctypes
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    literals = (7, 0x00ab00ab, 0xab00ab00, 0xabababab,
                0x80000000, 0x40000000, 0x01000000, 0xff000000)
    with tempfile.TemporaryDirectory(prefix="lens-thumb-immediates-") as directory:
        root = Path(directory)
        assembly, obj = root / "probe.s", root / "probe.o"
        parts = [".syntax unified\n.thumb\n.text\n"]
        for index, value in enumerate(literals):
            name = f"thumb_probe_{index}"
            parts.append(f""".global {name}
.type {name},%function
.thumb_func
{name}:
 cmp r2,#1
 ands.w r12,r0,#{value:#x}
 bcs 1f
 movs r0,#0
 bx lr
1:
 movs r0,#1
 bx lr
.size {name},.-{name}
""")
        assembly.write_text("".join(parts))
        subprocess.run([args.cc, "--target=armv7-linux-gnueabi", "-c", str(assembly), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        addresses = {f["name"]: f["start"] for f in report["function_records"]}
        recovered = []
        for index in range(len(literals)):
            name = f"thumb_probe_{index}"
            recovered.append(subprocess.check_output([lens, str(obj), "--decompile", hex(addresses[name])], text=True))
        source, library = root / "check.c", root / "check.so"
        source.write_text("#include <stdint.h>\n" + "\n".join(recovered))
        subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
        lib = ctypes.CDLL(str(library))
        for index, value in enumerate(literals):
            fn = getattr(lib, f"thumb_probe_{index}")
            fn.argtypes, fn.restype = [ctypes.c_uint32] * 3, ctypes.c_uint32
            for prior in (0, 1, 0x80000000, 0xffffffff):
                expected = int(prior >= 1) if index < 4 else value >> 31
                assert fn(0xffffffff, 0, prior) == expected, (hex(value), prior, recovered[index])
    print("Thumb-2 immediate carry passed")


if __name__ == "__main__":
    main()
