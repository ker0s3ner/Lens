"""Check ARM-state branch, MOVW/MOVT and PREL31 object relocations."""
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
    with tempfile.TemporaryDirectory(prefix="lens-arm-reloc-") as tmp:
        root = Path(tmp)
        source, obj = root / "probe.s", root / "probe.o"
        source.write_text("""
.syntax unified
.arm
.text
.global entry
.type entry, %function
entry:
.fnstart
.cantunwind
 movw r0, #:lower16:datum
 movt r0, #:upper16:datum
 bl target
 bx lr
.fnend
.size entry, .-entry
.global target
.type target, %function
target:
.fnstart
.cantunwind
 bx lr
.fnend
.size target, .-target
.data
.global datum
.type datum, %object
datum: .word 123
.size datum, .-datum
""")
        subprocess.run([args.cc, "--target=armv7-linux-gnueabi", "-c", str(source), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        symbols = {row["name"]: row["address"] for row in report["symbol_records"]}
        segments = {row["name"]: row for row in report["segment_records"]}
        requests = []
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
        words = [int.from_bytes(code[i:i+4], "little") for i in range(0, 12, 4)]
        literal = lambda word: ((word >> 4) & 0xf000) | (word & 0xfff)
        assert literal(words[0]) | (literal(words[1]) << 16) == datum, (words, hex(datum))
        displacement = ((words[2] & 0xffffff) << 8) >> 6
        if displacement & (1 << 25):
            displacement -= 1 << 26
        assert entry + 8 + 8 + displacement == target, (words, hex(target))
        exidx = segments[".ARM.exidx"]["start"]
        first = int.from_bytes(read(exidx, 4), "little") & 0x7fffffff
        if first & (1 << 30):
            first -= 1 << 31
        assert exidx + first == entry, (hex(exidx), first, hex(entry))
    print("ARM object relocations passed")


if __name__ == "__main__":
    main()
