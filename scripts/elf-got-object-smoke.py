"""Verify x86-64 PIC object GOT references and unresolved imports."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-elf-got-") as directory:
        root = Path(directory)
        source, obj = root / "probe.c", root / "probe.o"
        source.write_text("int global = 42; extern int external; int probe(void) { return global + external; }\n")
        for optimization, flags in (("-O0", []), ("-O2", []), ("-O2", ["-Wa,-mrelax-relocations=no"])):
            subprocess.run([args.cc, "--target=x86_64-linux-gnu", "-fPIC", optimization, *flags,
                            "-c", str(source), "-o", str(obj)], check=True)
            report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
            names = {row["name"]: row["address"] for row in report["name_records"]}
            imports = {row["name"]: row["slot"] for row in report["import_records"]}
            assert "__got_global" in names and "global" in names and "external" in imports, report["notes"]
            address = next(f["start"] for f in report["function_records"] if f["name"] == "probe")

            def read(address, length):
                request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "lens_read_memory",
                                      "arguments": {"address": hex(address), "length": length}}}
                output = subprocess.check_output([lens, "mcp", str(obj), "--headless"],
                    input=json.dumps(request) + "\n", text=True)
                response = json.loads(output)["result"]
                assert not response["isError"], response
                return bytes.fromhex(json.loads(response["content"][0]["text"])["hex"])

            code = read(address, 64)
            targets = []
            for i in range(len(code) - 6):
                if code[i] == 0x48 and code[i + 1] == 0x8b and code[i + 2] & 0xc7 == 0x05:
                    displacement, = struct.unpack_from("<i", code, i + 3)
                    targets.append(address + i + 7 + displacement)
            assert names["__got_global"] in targets and imports["external"] in targets, targets
            assert int.from_bytes(read(names["__got_global"], 8), "little") == names["global"]
            assert read(imports["external"], 8) == bytes(8)
    print("ELF PIC object GOT references passed")


if __name__ == "__main__":
    main()
