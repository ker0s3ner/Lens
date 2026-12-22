"""Check Thumb-2 branch and MOVW/MOVT object relocations."""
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
    with tempfile.TemporaryDirectory(prefix="lens-thumb-reloc-") as tmp:
        root = Path(tmp)
        source, obj = root / "probe.s", root / "probe.o"
        source.write_text("""
.syntax unified
.thumb
.text
.global entry
.type entry, %function
.thumb_func
entry:
 movw r0, #:lower16:datum
 movt r0, #:upper16:datum
 bl target
 bx lr
.size entry, .-entry
.global entry_addend
.type entry_addend, %function
.thumb_func
entry_addend:
 movw r0, #:lower16:datum+0x1234
 movt r0, #:upper16:datum+0x1234
 bx lr
.size entry_addend, .-entry_addend
.global branch_probe
.type branch_probe, %function
.thumb_func
branch_probe:
 bne.w target
.Lshort:
 .inst.n 0xe7fe
 .reloc .Lshort, R_ARM_THM_JUMP11, short_target
.Lcond:
 .inst.n 0xd1fe
 .reloc .Lcond, R_ARM_THM_JUMP8, short_target
.global out_of_range
.type out_of_range, %function
.thumb_func
out_of_range:
 .inst.n 0xe7fe
 .reloc out_of_range, R_ARM_THM_JUMP11, target
 bx lr
.size out_of_range, .-out_of_range
.global short_target
.type short_target, %function
.thumb_func
short_target:
 bx lr
.size branch_probe, .-branch_probe
.section .text.target,"ax",%progbits
.global target
.type target, %function
.thumb_func
target:
 b.w entry
.size target, .-target
.data
.global datum
.type datum, %object
datum: .word 123
.size datum, .-datum
""")
        subprocess.run([args.cc, "--target=armv7-linux-gnueabi", "-c", str(source), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        assert "Thumb" in report["architecture"], report["architecture"]
        symbols = {row["name"]: row["address"] for row in report["symbol_records"]}
        def read(address, size):
            request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "lens_read_memory", "arguments": {"address": hex(address), "length": size}}}
            raw = subprocess.check_output([lens, "mcp", str(obj), "--headless"], text=True,
                                          input=json.dumps(request) + "\n")
            result = json.loads(raw)["result"]
            assert not result["isError"], result
            return bytes.fromhex(json.loads(result["content"][0]["text"])["hex"])
        entry, target, datum = (symbols[name] for name in ("entry", "target", "datum"))
        code = read(entry, 12)
        halves = [int.from_bytes(code[i:i+2], "little") for i in range(0, 12, 2)]
        def immediate(a, b):
            return ((a & 15) << 12) | ((a & 0x400) << 1) | ((b & 0x7000) >> 4) | (b & 255)
        assert immediate(*halves[:2]) | (immediate(*halves[2:4]) << 16) == datum, halves
        addend_code = read(symbols["entry_addend"], 8)
        addend_halves = [int.from_bytes(addend_code[i:i+2], "little") for i in range(0, 8, 2)]
        assert immediate(*addend_halves[:2]) | (immediate(*addend_halves[2:]) << 16) == datum + 0x1234, addend_halves
        def branch_delta(a, b):
            sign = (a >> 10) & 1
            i1, i2 = (~((b >> 13) ^ sign)) & 1, (~((b >> 11) ^ sign)) & 1
            delta = (sign << 24) | (i1 << 23) | (i2 << 22) | ((a & 1023) << 12) | ((b & 2047) << 1)
            return delta - (1 << 25) if sign else delta
        assert entry + 8 + 4 + branch_delta(*halves[4:]) == target, (halves, hex(target))
        jump = read(target, 4)
        assert target + 4 + branch_delta(int.from_bytes(jump[:2], "little"),
                                          int.from_bytes(jump[2:], "little")) == entry
        probe = symbols["branch_probe"]
        branch = read(probe, 8)
        a, b, short, cond = [int.from_bytes(branch[i:i+2], "little") for i in range(0, 8, 2)]
        sign = (a >> 10) & 1
        wide_delta = (sign << 20) | (((b >> 11) & 1) << 19) | (((b >> 13) & 1) << 18) \
            | ((a & 63) << 12) | ((b & 2047) << 1)
        if sign:
            wide_delta -= 1 << 21
        def signed(value, bits):
            return value - (1 << bits) if value & (1 << (bits - 1)) else value
        assert probe + 4 + wide_delta == target
        assert probe + 4 + 4 + signed((short & 0x7ff) << 1, 12) == symbols["short_target"]
        assert probe + 6 + 4 + signed((cond & 0xff) << 1, 9) == symbols["short_target"]
        # A short branch cannot reach the separately mapped target section.
        assert read(symbols["out_of_range"], 2) == bytes.fromhex("fee7")
        assert any(row["start"] == entry for row in report["function_records"]), report["function_records"]
    print("Thumb object relocations passed")


if __name__ == "__main__":
    main()
