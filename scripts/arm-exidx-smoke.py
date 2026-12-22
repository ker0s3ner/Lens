"""Verify ARM EHABI function starts in sectioned and sectionless ELF images."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--linker")
    args = parser.parse_args()
    linker = args.linker or shutil.which("ld.lld")
    if not linker:
        sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        host = next(line.split(": ", 1)[1] for line in subprocess.check_output(
            ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
        linker = str(Path(sysroot) / "lib/rustlib" / host / "bin/gcc-ld/ld.lld")
    if not Path(linker).is_file():
        parser.error("ld.lld was not found")
    lens = str(args.lens.resolve())

    def report(path):
        return json.loads(subprocess.check_output([lens, str(path), "--json"], text=True))

    with tempfile.TemporaryDirectory(prefix="lens-arm-exidx-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("""
__attribute__((used,noinline)) static int hidden_leaf(int x) { return x + 17; }
__attribute__((noinline)) int entry(int x) { return x + 1; }
""")
        subprocess.run([args.cc, "--target=armv7-linux-gnueabi", "-marm", "-O2",
                        "-funwind-tables", "-nostdlib", "-fuse-ld=" + linker,
                        "-Wl,-e,entry,--unresolved-symbols=ignore-all", str(source), "-o", str(binary)], check=True)
        functions = {row["name"]: row["start"] for row in report(binary)["function_records"]}
        hidden = functions["hidden_leaf"]
        image = bytearray(binary.read_bytes())
        assert image[:6] == b"\x7fELF\x01\x01"
        phoff = struct.unpack_from("<I", image, 28)[0]
        phsize, phnum = struct.unpack_from("<HH", image, 42)
        exidx = [phoff + i * phsize for i in range(phnum)
                 if struct.unpack_from("<I", image, phoff + i * phsize)[0] == 0x70000001]
        assert exidx, "linker did not emit PT_ARM_EXIDX"
        sectioned_image = bytearray(image)
        shoff = struct.unpack_from("<I", sectioned_image, 32)[0]
        shsize, shnum = struct.unpack_from("<HH", sectioned_image, 46)
        for i in range(shnum):
            offset = shoff + i * shsize + 4
            if struct.unpack_from("<I", sectioned_image, offset)[0] in (2, 11):
                struct.pack_into("<I", sectioned_image, offset, 0)
        for offset in exidx:
            struct.pack_into("<I", sectioned_image, offset, 0)
        sectioned = root / "sectioned-no-symbols"
        sectioned.write_bytes(sectioned_image)
        assert hidden in {row["start"] for row in report(sectioned)["function_records"]}
        struct.pack_into("<I", image, 32, 0)
        struct.pack_into("<HHH", image, 46, 0, 0, 0)
        stripped = root / "sectionless"
        stripped.write_bytes(image)
        found = {row["start"] for row in report(stripped)["function_records"]}
        assert hidden in found, (hex(hidden), found)
        for offset in exidx:
            struct.pack_into("<I", image, offset, 0)
        stripped.write_bytes(image)
        without = {row["start"] for row in report(stripped)["function_records"]}
        assert hidden not in without, "fixture should require exidx for discovery"
    print("ARM EHABI function discovery passed")


if __name__ == "__main__":
    main()
