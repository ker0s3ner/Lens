"""Verify Mach-O chained rebases in the mapped image and pointer analysis."""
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

    def read(binary, address, length):
        requests = [
            {"jsonrpc": "2.0", "id": 0, "method": "initialize",
             "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                        "clientInfo": {"name": "chain-smoke", "version": "1"}}},
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "lens_read_memory", "arguments": {"address": hex(address), "length": length}}},
        ]
        output = subprocess.check_output([lens, "mcp", str(binary), "--headless"], text=True,
                                          input="".join(json.dumps(r) + "\n" for r in requests))
        result = json.loads(output.splitlines()[1])["result"]
        assert not result["isError"], result
        return bytes.fromhex(json.loads(result["content"][0]["text"])["hex"])

    with tempfile.TemporaryDirectory(prefix="lens-macho-chains-") as directory:
        root = Path(directory)
        source = root / "probe.c"
        source.write_text("""
#include <stdio.h>
__attribute__((noinline,used)) static int first(int x) { return x+1; }
__attribute__((noinline,used)) static int second(int x) { return x+2; }
int (*slots[3])(int) = { first, second, first };
int main(int argc, char **argv) {
    if (argc > 10) puts(argv[0]);
    return slots[0](argc);
}
""")
        for arch in ("arm64", "x86_64"):
            binary = root / arch
            subprocess.run([args.cc, "-arch", arch, "-O2", "-Wl,-fixup_chains",
                            str(source), "-o", str(binary)], check=True)
            data = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            functions = {f["name"]: f["start"] for f in data["function_records"]}
            slots = next(r["address"] for r in data["symbol_records"] if r["name"] == "_slots")
            targets = [functions["_first"], functions["_second"], functions["_first"]]
            assert read(binary, slots, 24) == struct.pack("<QQQ", *targets)
            table = next(r for r in data["pointer_table_records"] if r["address"] == slots)
            assert table["targets"] == targets, table
            assert any(r["name"].lstrip("_") == "puts" for r in data["import_records"]), data["import_records"]
            print(arch, "chained rebases and imports passed")

            # Re-encode one page of a zero-based dylib as a 32-bit pointer
            # chain. Modern linkers do not emit this legacy pointer format.
            dylib = root / (arch + ".dylib")
            subprocess.run([args.cc, "-arch", arch, "-O2", "-dynamiclib", "-Wl,-fixup_chains",
                            str(source), "-o", str(dylib)], check=True)
            info = json.loads(subprocess.check_output([lens, str(dylib), "--json"], text=True))
            funcs = {f["name"]: f["start"] for f in info["function_records"]}
            slot = next(r["address"] for r in info["symbol_records"] if r["name"] == "_slots")
            image = bytearray(dylib.read_bytes())
            ncmds = struct.unpack_from("<I", image, 16)[0]
            cursor, segments, fixups = 32, [], None
            for _ in range(ncmds):
                cmd, size = struct.unpack_from("<II", image, cursor)
                if cmd == 0x19:
                    vm, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", image, cursor + 24)
                    segments.append((vm, vmsize, fileoff, filesize))
                elif cmd == 0x80000034:
                    fixups = struct.unpack_from("<I", image, cursor + 8)[0]
                cursor += size
            assert fixups is not None
            segment_index = next(i for i, (vm, _, _, size) in enumerate(segments) if vm <= slot < vm + size)
            vm, _, fileoff, _ = segments[segment_index]
            starts = fixups + struct.unpack_from("<I", image, fixups + 4)[0]
            seg = starts + struct.unpack_from("<I", image, starts + 4 + 4 * segment_index)[0]
            page_size = struct.unpack_from("<H", image, seg + 4)[0]
            pages = struct.unpack_from("<H", image, seg + 20)[0]
            page, within = divmod(slot - vm, page_size)
            assert page < pages and funcs["_first"] < 0x02000000
            struct.pack_into("<H", image, seg + 6, 3)
            struct.pack_into("<I", image, seg + 16, 0x02000000)
            for index in range(pages):
                struct.pack_into("<H", image, seg + 22 + index * 2, within if index == page else 0xFFFF)
            struct.pack_into("<III", image, fileoff + slot - vm,
                             funcs["_first"] | (1 << 26), funcs["_second"] | (1 << 26), 0x03000000)
            legacy = root / (arch + "-legacy.dylib")
            legacy.write_bytes(image)
            assert read(legacy, slot, 12) == struct.pack("<III", funcs["_first"], funcs["_second"], 0)
            print(arch, "32-bit chained pointers and non-pointers passed")


if __name__ == "__main__":
    main()
