"""Verify AArch64 PIC object GOT page and load relocations."""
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
    with tempfile.TemporaryDirectory(prefix="lens-aarch64-got-") as directory:
        root = Path(directory)
        source, obj = root / "probe.c", root / "probe.o"
        source.write_text("int global = 42; extern int external; int probe(void) { return global + external; }\n")
        for optimization in ("-O0", "-O2"):
            subprocess.run([args.cc, "--target=aarch64-linux-gnu", "-fPIC", optimization,
                            "-c", str(source), "-o", str(obj)], check=True)
            report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
            names = {row["name"]: row["address"] for row in report["name_records"]}
            imports = {row["name"]: row["slot"] for row in report["import_records"]}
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
            pages, targets = {}, []
            for offset in range(0, len(code) - 3, 4):
                word, = struct.unpack_from("<I", code, offset)
                reg = word & 31
                if word & 0x9f000000 == 0x90000000:
                    imm = ((word >> 29) & 3) | (((word >> 5) & 0x7ffff) << 2)
                    if imm & (1 << 20):
                        imm -= 1 << 21
                    pages[reg] = ((address + offset) & ~4095) + (imm << 12)
                elif word & 0xffc00000 == 0xf9400000:
                    base = (word >> 5) & 31
                    if base in pages:
                        targets.append(pages[base] + (((word >> 10) & 0xfff) << 3))
            assert names["__got_global"] in targets and imports["external"] in targets, targets
            assert int.from_bytes(read(names["__got_global"], 8), "little") == names["global"]
            assert read(imports["external"], 8) == bytes(8)
    print("AArch64 PIC object GOT references passed")


if __name__ == "__main__":
    main()
