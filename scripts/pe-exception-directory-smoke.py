"""Verify PE function discovery with a renamed exception-table section."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--linker")
    args = parser.parse_args()
    linker = args.linker or shutil.which("lld-link")
    if not linker:
        sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        host = next(line.split(": ", 1)[1] for line in subprocess.check_output(
            ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
        linker = str(Path(sysroot) / "lib/rustlib" / host / "bin/gcc-ld/lld-link")
    with tempfile.TemporaryDirectory(prefix="lens-pe-exceptions-") as directory:
        root = Path(directory)
        source, obj, image = root / "probe.c", root / "probe.obj", root / "probe.exe"
        source.write_text("""
__declspec(noinline) int helper(int n) { volatile int x = n + 3; return x * 2; }
__declspec(noinline) int caller(int n) { volatile int x = n; return helper(x) + x; }
__declspec(noinline) int orphan(int n) { volatile int x = n; return helper(x) + 1; }
int entry(void) { return caller(7); }
""")
        for arch in ("x86_64", "aarch64"):
            subprocess.run([args.cc, f"--target={arch}-pc-windows-msvc", "-O0", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([linker, "/entry:entry", "/subsystem:console", "/nodefaultlib",
                            "/opt:noref", f"/out:{image}", str(obj)], check=True)
            data = bytearray(image.read_bytes())
            pe = struct.unpack_from("<I", data, 0x3c)[0]
            count = struct.unpack_from("<H", data, pe + 6)[0]
            optional_size = struct.unpack_from("<H", data, pe + 20)[0]
            optional = pe + 24
            assert struct.unpack_from("<H", data, optional)[0] == 0x20b
            exception_rva, exception_size = struct.unpack_from("<II", data, optional + 112 + 3 * 8)
            assert exception_rva and exception_size
            section = optional + optional_size
            found = False
            for index in range(count):
                at = section + 40 * index
                if data[at:at + 8].rstrip(b"\0") == b".pdata":
                    data[at:at + 8] = b".renamed"
                    found = True
            assert found
            renamed = root / "renamed.exe"
            renamed.write_bytes(data)
            def starts(path):
                report = json.loads(subprocess.check_output([str(args.lens.resolve()), str(path), "--json"], text=True))
                return {row["start"] for row in report["function_records"]}
            original, changed = starts(image), starts(renamed)
            image_base = struct.unpack_from("<Q", data, optional + 24)[0]
            stride = 12 if arch == "x86_64" else 8
            def rva_to_file(rva):
                for index in range(count):
                    at = section + 40 * index
                    virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", data, at + 8)
                    if virtual_address <= rva < virtual_address + raw_size:
                        return raw_offset + rva - virtual_address
                raise AssertionError("unmapped RVA")
            table = rva_to_file(exception_rva)
            expected = {image_base + struct.unpack_from("<I", data, table + n)[0]
                        for n in range(0, exception_size, stride)}
            assert len(expected) >= 3 and expected <= changed, (arch, expected, changed)
            assert original == changed, (arch, original, changed)
            print(arch, "renamed exception directory passed")


if __name__ == "__main__":
    main()
