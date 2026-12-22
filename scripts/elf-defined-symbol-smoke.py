"""Check static ELF defined-symbol relocations and unresolved imports."""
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

    def read(binary, address, length):
        requests = [
            {"jsonrpc": "2.0", "id": 0, "method": "initialize",
             "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                        "clientInfo": {"name": "defined-symbol-smoke", "version": "1"}}},
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "lens_read_memory", "arguments": {"address": hex(address), "length": length}}},
        ]
        output = subprocess.check_output([lens, "mcp", str(binary), "--headless"], text=True,
                                          input="".join(json.dumps(r) + "\n" for r in requests))
        result = json.loads(output.splitlines()[1])["result"]
        assert not result["isError"], result
        return bytes.fromhex(json.loads(result["content"][0]["text"])["hex"])

    with tempfile.TemporaryDirectory(prefix="lens-elf-symbols-") as directory:
        root = Path(directory)
        source = root / "probe.c"
        source.write_text("""
int first(int x) { return x + 1; }
int second(int x) { return x + 2; }
extern int external(int);
char data[8];
int (*slots[3])(int) = { first, second, external };
char *offset_data = data + 3;
""")
        for arch in ("x86_64", "aarch64"):
            binary = root / (arch + ".so")
            subprocess.run([args.cc, f"--target={arch}-linux-gnu", "-fuse-ld=" + linker,
                            "-nostdlib", "-shared", "-fPIC", "-O2", str(source), "-o", str(binary)], check=True)
            data = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            exports = {r["name"]: r["address"] for r in data["export_records"]}
            expected = struct.pack("<QQ", exports["first"], exports["second"])
            assert read(binary, exports["slots"], 16) == expected
            assert read(binary, exports["offset_data"], 8) == struct.pack("<Q", exports["data"] + 3)
            assert any(r["name"] == "external" for r in data["import_records"]), data["import_records"]
            assert any("potentially interposed" in note for note in data["notes"]), data["notes"]
            print(arch, "defined symbols and unresolved imports passed")


if __name__ == "__main__":
    main()
