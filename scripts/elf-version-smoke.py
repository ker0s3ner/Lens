"""Verify GNU ELF versioned imports from two independent shared libraries."""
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
    parser.add_argument("--linker", help="Path to ld.lld")
    args = parser.parse_args()
    linker = args.linker or shutil.which("ld.lld")
    if not linker:
        sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        host = next(line.split(": ", 1)[1] for line in subprocess.check_output(
            ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
        linker = str(Path(sysroot) / "lib/rustlib" / host / "bin/gcc-ld/ld.lld")
    if not Path(linker).is_file():
        parser.error("ld.lld was not found")
    with tempfile.TemporaryDirectory(prefix="lens-elf-versions-") as tmp:
        root = Path(tmp)
        common = [args.cc, "--target=x86_64-linux-gnu", "-fuse-ld=" + linker, "-nostdlib"]
        for name, version in (("alpha", "ALPHA_2"), ("beta", "BETA_2")):
            if name == "alpha":
                source = ('int alpha_old(void) { return 1; } int alpha_new(void) { return 2; }\n'
                          '__asm__(".symver alpha_old,alpha@ALPHA_1");\n'
                          '__asm__(".symver alpha_new,alpha@@ALPHA_2");\n')
                versions = "ALPHA_1 { global: alpha; local: *; }; ALPHA_2 { global: alpha; } ALPHA_1;\n"
            else:
                source = f"int {name}(void) {{ return 1; }}\n"
                versions = f"{version} {{ global: {name}; local: *; }};\n"
            (root / f"{name}.c").write_text(source)
            (root / f"{name}.map").write_text(versions)
            subprocess.run([*common, "-shared", "-fPIC", str(root / f"{name}.c"),
                            "-Wl,--version-script=" + str(root / f"{name}.map"),
                            "-Wl,-soname,lib" + name + ".so", "-o", str(root / f"lib{name}.so")], check=True)
        (root / "main.c").write_text(
            "extern int alpha(void), beta(void); int _start(void) { return alpha()+beta(); }\n"
            "__attribute__((noinline, used)) int orphan(void) { return 73; }\n")
        binary = root / "fixture"
        subprocess.run([*common, "-funwind-tables", "-Wl,--eh-frame-hdr", str(root / "main.c"), "-L" + tmp, "-lalpha", "-lbeta",
                        "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([str(args.lens.resolve()), str(binary), "--json"], text=True))
        imports = {row["name"]: (row["library"], row["version"]) for row in report["import_records"]}
        assert imports["alpha"] == ("libalpha.so", "ALPHA_2"), imports
        assert imports["beta"] == ("libbeta.so", "BETA_2"), imports
        library = json.loads(subprocess.check_output([str(args.lens.resolve()), str(root / "libalpha.so"), "--json"], text=True))
        exports = {(row["version"], row["default_version"]) for row in library["export_records"] if row["name"] == "alpha"}
        assert exports == {("ALPHA_1", False), ("ALPHA_2", True)}, exports
        # Remove the section header table references while retaining PT_LOAD
        # and PT_DYNAMIC. The loader must recover versions from dynamic tags.
        def without_sections(path):
            image = bytearray(path.read_bytes())
            assert image[:6] == b"\x7fELF\x02\x01"
            struct.pack_into("<Q", image, 40, 0)
            struct.pack_into("<HHH", image, 58, 0, 0, 0)
            target = path.with_suffix(".sectionless")
            target.write_bytes(image)
            return json.loads(subprocess.check_output([str(args.lens.resolve()), str(target), "--json"], text=True))

        stripped = without_sections(binary)
        orphan = next(f["start"] for f in report["function_records"] if f["name"] == "orphan")
        assert orphan in stripped["entry_records"], (hex(orphan), stripped["entry_records"])
        imports = {row["name"]: (row["library"], row["version"]) for row in stripped["import_records"]}
        assert imports["alpha"] == ("libalpha.so", "ALPHA_2"), imports
        assert imports["beta"] == ("libbeta.so", "BETA_2"), imports
        stripped_library = without_sections(root / "libalpha.so")
        exports = {(row["version"], row["default_version"]) for row in stripped_library["export_records"] if row["name"] == "alpha"}
        assert exports == {("ALPHA_1", False), ("ALPHA_2", True)}, exports
    print("ELF symbol versions and dependency attribution passed")


if __name__ == "__main__":
    main()
