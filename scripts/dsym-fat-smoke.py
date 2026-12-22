"""Verify CPU selection in 32-bit and 64-bit universal dSYM containers."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile


def fat_image(slices, wide):
    stride = 32 if wide else 20
    image = bytearray(struct.pack(">II", 0xCAFEBABF if wide else 0xCAFEBABE, len(slices)))
    image.extend(bytes(stride * len(slices)))
    for index, data in enumerate(slices):
        cpu, subtype = struct.unpack_from("<II", data, 4)
        image.extend(bytes((-len(image)) % 4096))
        offset = len(image)
        image.extend(data)
        fields = (cpu, subtype, offset, len(data), 12, 0) if wide else (cpu, subtype, offset, len(data), 12)
        struct.pack_into(">IIQQII" if wide else ">IIIII", image, 8 + index * stride, *fields)
    return image


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-fat-dsym-") as tmp:
        root = Path(tmp)
        source = root / "probe.c"
        source.write_text("""
#if defined(__aarch64__)
__attribute__((noinline,used)) int slice_probe(int value) { return value+1; }
#else
__attribute__((noinline,used)) long slice_probe(long value) { return value+2; }
#endif
int main(void) { return slice_probe(3); }
""")
        binaries, debug = [], []
        for arch in ("arm64", "x86_64"):
            obj, binary = root / (arch + ".o"), root / arch
            subprocess.run([args.cc, "-arch", arch, "-g", "-O0", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, "-arch", arch, "-g", str(obj), "-o", str(binary)], check=True)
            subprocess.run(["dsymutil", str(binary)], check=True)
            binaries.append(str(binary))
            debug.append((root / (arch + ".dSYM/Contents/Resources/DWARF") / arch).read_bytes())
        binary = root / "fixture"
        subprocess.run(["lipo", "-create", *binaries, "-output", str(binary)], check=True)
        target = root / "fixture.dSYM/Contents/Resources/DWARF/fixture"
        target.parent.mkdir(parents=True)
        for wide in (False, True):
            target.write_bytes(fat_image(debug, wide))
            for arch, expected in (("arm64", "int slice_probe(int value);"),
                                   ("x86_64", "long slice_probe(long value);")):
                report = json.loads(subprocess.check_output([lens, str(binary), "--slice", arch, "--json"], text=True))
                prototypes = [row["text"] for row in report["debug_prototype_records"]]
                assert expected in prototypes, (wide, arch, prototypes)
    print("Universal dSYM CPU selection passed for fat32 and fat64")


if __name__ == "__main__":
    main()
