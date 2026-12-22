"""Verify that DWARF entry values are exposed as historical register values."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


ASSEMBLY = """
.text
.globl probe
.type probe,@function
probe:
    mov %edi, %eax
    ret
.Lend:
.size probe, .Lend-probe
.section .debug_abbrev,"",@progbits
.uleb128 1
.uleb128 0x11
.byte 1
.byte 0,0
.uleb128 2
.uleb128 0x2e
.byte 1
.uleb128 3
.uleb128 8
.uleb128 0x11
.uleb128 1
.uleb128 0x12
.uleb128 6
.byte 0,0
.uleb128 3
.uleb128 5
.byte 0
.uleb128 3
.uleb128 8
.uleb128 0x49
.uleb128 0x13
.uleb128 2
.uleb128 0x18
.byte 0,0
.uleb128 4
.uleb128 0x24
.byte 0
.uleb128 3
.uleb128 8
.uleb128 0x0b
.uleb128 0x0b
.uleb128 0x3e
.uleb128 0x0b
.byte 0,0
.byte 0
.section .debug_info,"",@progbits
.Lunit:
.long .Lfinish-.Lheader
.Lheader:
.short 4
.long 0
.byte 8
.uleb128 1
.uleb128 2
.asciz "probe"
.quad probe
.long .Lend-probe
.uleb128 3
.asciz "original"
.long .Lint-.Lunit
# DW_OP_entry_value(DW_OP_reg5), DW_OP_stack_value
.uleb128 4
.byte 0xa3,1,0x55,0x9f
.byte 0
.Lint:
.uleb128 4
.asciz "int"
.byte 4,5
.byte 0
.Lfinish:
"""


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
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-entry-value-") as directory:
        root = Path(directory)
        source, binary = root / "probe.S", root / "probe"
        source.write_text(ASSEMBLY)
        subprocess.run([args.cc, "--target=x86_64-linux-gnu", "-fuse-ld=" + linker,
                        "-nostdlib", "-Wl,-e,probe", str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        address = next(f["start"] for f in report["function_records"] if f["name"] == "probe")
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "lens_get_debug_variables",
                              "arguments": {"address": hex(address)}}}
        output = subprocess.check_output([lens, "mcp", str(binary), "--headless"],
                                         input=json.dumps(request) + "\n", text=True)
        response = json.loads(output)["result"]
        assert not response["isError"], response
        variables = json.loads(response["content"][0]["text"])["variables"]
        original = next(v for v in variables if v["name"] == "original")
        storage = original["locations"][0]["storage"]
        assert original["parameter"] and storage["kind"] == "entry_register" and storage["register"] == 5, original
    print("DWARF entry-register value passed")


if __name__ == "__main__":
    main()
