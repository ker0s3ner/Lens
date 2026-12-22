"""Verify ELF mapping symbols select ARM and Thumb decoding per address."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-mixed-arm-") as tmp:
        root = Path(tmp)
        source, obj = root / "probe.s", root / "probe.o"
        source.write_text("""
.syntax unified
.text
.arm
.global arm_fn
.type arm_fn, %function
arm_fn:
 add r0, r0, #1
 bx lr
.size arm_fn, .-arm_fn
.thumb
.thumb_func
.global thumb_fn
.type thumb_fn, %function
thumb_fn:
 adds r0, #2
 bx lr
.size thumb_fn, .-thumb_fn
.balign 4
.global literal
.type literal, %object
literal:
 .word 0xe12fff1e
.size literal, .-literal
.arm
.global arm_after
.type arm_after, %function
arm_after:
 sub r0, r0, #3
 bx lr
.size arm_after, .-arm_after
.global arm_literal
.type arm_literal, %function
arm_literal:
 ldr r0, [pc, #0]
 bx lr
 .global arm_value
 .type arm_value, %object
arm_value:
 .word 0x12345678
.size arm_literal, .-arm_literal
.thumb
.balign 4
.thumb_func
.global thumb_literal
.type thumb_literal, %function
thumb_literal:
 nop
 ldr r0, [pc, #4]
 bx lr
 .balign 4
 .global thumb_value
 .type thumb_value, %object
thumb_value:
 .word 0x12345678
.size thumb_literal, .-thumb_literal
""")
        subprocess.run([args.cc, "--target=armv7-linux-gnueabi", "-c", str(source), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        symbols = {row["name"]: row["address"] for row in report["symbol_records"]}
        def call(name, arguments):
            request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": name, "arguments": arguments}}
            raw = subprocess.check_output([lens, "mcp", str(obj), "--headless"], text=True,
                                          input=json.dumps(request) + "\n")
            return json.loads(raw)["result"]
        for name, mnemonic, size in (("arm_fn", "add", 4), ("thumb_fn", "adds", 2), ("arm_after", "sub", 4)):
            address = symbols[name]
            assert address % 2 == 0
            result = call("lens_disassemble", {"address": hex(address), "limit": 1})
            assert not result["isError"], result
            row = json.loads(result["content"][0]["text"])[0]
            assert row["mnemonic"] == mnemonic and len(bytes.fromhex(row["bytes"])) == size, row
            code = subprocess.check_output([lens, str(obj), "--decompile", hex(address)], text=True)
            assert "return" in code, code
        assert call("lens_disassemble", {"address": hex(symbols["literal"]), "limit": 1})["isError"]
        for name, value in (("arm_literal", "arm_value"), ("thumb_literal", "thumb_value")):
            code = subprocess.check_output([lens, str(obj), "--decompile", hex(symbols[name])], text=True)
            assert "pc" not in code.lower() and "return" in code and (value in code or "0x12345678" in code), code
    print("Mixed ARM/Thumb mapping symbols passed")


if __name__ == "__main__":
    main()
