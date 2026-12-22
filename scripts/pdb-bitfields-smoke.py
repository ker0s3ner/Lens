"""Check packed CodeView bitfields in linked Windows PDBs."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--linker")
    args = parser.parse_args()
    linker = args.linker
    if not linker:
        root = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        host = next(line.split(": ", 1)[1] for line in subprocess.check_output(
            ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
        linker = str(Path(root) / "lib/rustlib" / host / "bin/rust-lld")
    with tempfile.TemporaryDirectory(prefix="lens-pdb-bits-") as tmp:
        root = Path(tmp)
        source = root / "probe.c"
        source.write_text("""
#pragma pack(push,1)
struct PackedBits { unsigned char prefix; unsigned int a:3; signed int b:9; unsigned int c:4; };
struct MixedBits { unsigned char a:2; unsigned int b:3; unsigned short c:4; };
#pragma pack(pop)
struct PackedBits packed;
struct MixedBits mixed;
int main(void) { return packed.b + mixed.c; }
""")
        for arch in ("x86_64", "i686"):
            obj, exe, pdb = (root / (arch + ext) for ext in (".obj", ".exe", ".pdb"))
            subprocess.run([args.cc, f"--target={arch}-pc-windows-msvc", "-g", "-gcodeview",
                            "-O0", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([linker, "-flavor", "link", "/debug", "/entry:main", "/subsystem:console",
                            "/nodefaultlib", f"/out:{exe}", f"/pdb:{pdb}", str(obj)], check=True)
            report = json.loads(subprocess.check_output([str(args.lens.resolve()), str(exe), "--json"], text=True))
            records = {row["name"]: row for row in report["debug_type_records"]}
            packed = records["PackedBits"]
            fields = [(f["name"], f["off"], f["size"], f["bit_offset"], f["bit_width"]) for f in packed["fields"]]
            assert packed["size"] == 5 and fields == [
                ("prefix", 0, 1, None, None), ("a", 1, 1, 0, 3),
                ("b", 1, 2, 3, 9), ("c", 1, 2, 12, 4)], packed
            mixed = records["MixedBits"]
            fields = [(f["name"], f["off"], f["size"], f["bit_offset"], f["bit_width"]) for f in mixed["fields"]]
            assert mixed["size"] == 7 and fields == [
                ("a", 0, 1, 0, 2), ("b", 1, 1, 0, 3), ("c", 5, 1, 0, 4)], mixed
    print("Packed CodeView bitfields passed on x86 and x64")


if __name__ == "__main__":
    main()
