"""Verify ELF relative pointers in the mapped image, including sectionless files."""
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

    def report(binary):
        return json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))

    def read(binary, address, length):
        messages = [
            {"jsonrpc": "2.0", "id": 0, "method": "initialize",
             "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                        "clientInfo": {"name": "relative-smoke", "version": "1"}}},
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "lens_read_memory", "arguments": {"address": hex(address), "length": length}}},
        ]
        output = subprocess.check_output([lens, "mcp", str(binary)], text=True,
                                         input="".join(json.dumps(m) + "\n" for m in messages))
        result = json.loads(output.splitlines()[1])["result"]
        assert not result["isError"], result
        return bytes.fromhex(json.loads(result["content"][0]["text"])["hex"])

    with tempfile.TemporaryDirectory(prefix="lens-elf-relative-") as tmp:
        root = Path(tmp)
        source = root / "probe.c"
        source.write_text("static int first(int x) { return x+1; }\n"
                          "static int second(int x) { return x+2; }\n"
                          "static volatile int state;\n"
                          "__attribute__((constructor,noinline)) static void hidden_init(void) { state = 17; }\n"
                          "__attribute__((destructor,noinline)) static void hidden_fini(void) { state = 23; }\n"
                          "int (*slots[3])(int) = { first, second, first };\n")
        for arch in ("x86_64", "aarch64"):
            for packed in (False, True):
                binary = root / f"{arch}-{packed}.so"
                subprocess.run([args.cc, f"--target={arch}-linux-gnu", "-fuse-ld=" + linker,
                                "-nostdlib", "-shared", "-fPIC", "-O2",
                                *(["-Wl,-z,pack-relative-relocs"] if packed else []),
                                str(source), "-o", str(binary)], check=True)
                data = report(binary)
                slots = next(row["address"] for row in data["export_records"] if row["name"] == "slots")
                functions = {row["name"]: row["start"] for row in data["function_records"]}
                expected = struct.pack("<QQQ", functions["first"], functions["second"], functions["first"])
                assert read(binary, slots, 24) == expected
                assert any(row["address"] == slots and row["targets"] ==
                           [functions["first"], functions["second"], functions["first"]]
                           for row in data["pointer_table_records"]), data["pointer_table_records"]
                image = bytearray(binary.read_bytes())
                assert image[:6] == b"\x7fELF\x02\x01"
                phoff = struct.unpack_from("<Q", image, 32)[0]
                phsize, phcount = struct.unpack_from("<HH", image, 54)
                headers = [struct.unpack_from("<IIQQQQQQ", image, phoff + i * phsize)
                           for i in range(phcount)]
                dynamic = next(h for h in headers if h[0] == 2)
                tags = {struct.unpack_from("<qQ", image, offset)[0]
                        for offset in range(dynamic[2], dynamic[2] + dynamic[5], 16)}
                assert (36 if packed else 7) in tags, tags
                load = next(h for h in headers if h[0] == 1 and h[3] <= slots < h[3] + h[5])
                file_offset = load[2] + slots - load[3]
                raw = bytes(image[file_offset:file_offset + 24])
                assert raw == (expected if packed else bytes(24)), raw.hex()
                struct.pack_into("<Q", image, 40, 0)
                struct.pack_into("<HHH", image, 58, 0, 0, 0)
                sectionless = binary.with_suffix(".sectionless")
                sectionless.write_bytes(image)
                assert read(sectionless, slots, 24) == expected
                recovered = {row["start"] for row in report(sectionless)["function_records"]}
                assert {functions["hidden_init"], functions["hidden_fini"]} <= recovered, recovered
                print(arch, "packed" if packed else "RELA", "relative pointers passed")


if __name__ == "__main__":
    main()
