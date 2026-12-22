"""Compare Lens record layouts with Clang's target ABI constants."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def llvm_bytes(line):
    value = re.search(r'c"([^"]*)"', line).group(1)
    result = []
    i = 0
    while i < len(value):
        if value[i] == "\\":
            result.append(int(value[i + 1:i + 3], 16))
            i += 3
        else:
            result.append(ord(value[i]))
            i += 1
    return result


def record_layouts(dump, names):
    layouts = {}
    for block in dump.split("*** Dumping AST Record Layout"):
        header = re.search(r"^\s*0 \| (?:struct|union) (\w+)\s*$", block, re.M)
        if not header or header.group(1) not in names:
            continue
        size = re.search(r"\[sizeof=(\d+), align=(\d+)\]", block)
        if not size:
            continue
        fields = {}
        for line in block[header.end():].splitlines():
            bit = re.match(r"^\s*(\d+):(\d+)-(\d+) \|   \S.* (\w+)$", line)
            scalar = re.match(r"^\s*(\d+) \|   \S.* (\w+)$", line)
            if bit:
                fields[bit.group(4)] = int(bit.group(1)) * 8 + int(bit.group(2))
            elif scalar:
                fields[scalar.group(2)] = int(scalar.group(1)) * 8
        layouts[header.group(1)] = (int(size.group(1)), int(size.group(2)), fields)
    return layouts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-abi-") as tmp:
        root = Path(tmp)
        source = root / "probe.c"
        source.write_text("""
struct Reviewed { unsigned int first; unsigned long long second; unsigned short last; };
struct Outer { unsigned char prefix; struct Reviewed inner; };
const unsigned char layout_info[] = { sizeof(struct Reviewed), _Alignof(struct Reviewed),
    __builtin_offsetof(struct Reviewed, first), __builtin_offsetof(struct Reviewed, second),
    __builtin_offsetof(struct Reviewed, last), sizeof(struct Outer), _Alignof(struct Outer),
    __builtin_offsetof(struct Outer, inner) };
unsigned long long get(struct Reviewed *p) { return p->second; }
#pragma pack(2)
#pragma pack(push, outer, 1)
#pragma pack(push, inner, 4)
#pragma pack(pop, outer)
struct PackedRestored { char tag; int value; };
#pragma pack(push, 1)
#pragma pack(pop, 4)
struct PackedOverride { char tag; int value; };
#pragma pack()
const unsigned char pack_info[] = {
    sizeof(struct PackedRestored), _Alignof(struct PackedRestored),
    __builtin_offsetof(struct PackedRestored, value),
    sizeof(struct PackedOverride), _Alignof(struct PackedOverride),
    __builtin_offsetof(struct PackedOverride, value)
};
struct ZeroWidth { char tag; int :0; char value; };
struct ZeroTail { char tag; int :0; };
struct ZeroAfterBits { char tag:1; int :0; char value; };
#pragma pack(push, 1)
struct ZeroPacked { char tag:1; int :0; char value; };
union BitsPacked { unsigned int value:9; char tag; };
#pragma pack(pop)
union BitsNatural { unsigned int value:1; char tag; };
const unsigned char union_info[] = {
    sizeof(union BitsNatural), _Alignof(union BitsNatural),
    sizeof(union BitsPacked), _Alignof(union BitsPacked)
};
const unsigned char zero_info[] = {
    sizeof(struct ZeroWidth), _Alignof(struct ZeroWidth), __builtin_offsetof(struct ZeroWidth, value),
    sizeof(struct ZeroTail), _Alignof(struct ZeroTail),
    sizeof(struct ZeroAfterBits), _Alignof(struct ZeroAfterBits), __builtin_offsetof(struct ZeroAfterBits, value),
    sizeof(struct ZeroPacked), _Alignof(struct ZeroPacked), __builtin_offsetof(struct ZeroPacked, value)
};
""")
        bit_cases = {
            "MixedBits": "struct MixedBits { unsigned char a:4; unsigned int b:4; char c; };",
            "LeadingBits": "struct LeadingBits { char a; unsigned int b:4; char c; };",
            "BoundaryBits": "struct BoundaryBits { unsigned int a:25; unsigned int b:12; char c; };",
            "PaddingBits": "struct PaddingBits { unsigned int :1; char c; };",
            "PackedBits": "#pragma pack(push, 1)\nstruct PackedBits { char a; unsigned int b:25; unsigned int c:12; char d; };\n#pragma pack(pop)",
            "CappedBits": "#pragma pack(push, 2)\nstruct CappedBits { char a; unsigned int b:25; unsigned int c:12; char d; };\n#pragma pack(pop)",
            "SharedDecl": "struct SharedDecl { int *first, second[2], **third; unsigned flags:3, mode:2; char last; };",
        }
        with source.open("a") as out:
            for name, declaration in bit_cases.items():
                out.write(declaration + f"\nstruct {name} instance_{name};\n")
        env = dict(os.environ, HOME=tmp, USERPROFILE=tmp, XDG_CONFIG_HOME=tmp, APPDATA=tmp)
        for target in ("i386-unknown-linux-gnu", "i386-apple-darwin", "i686-pc-windows-msvc",
                       "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu",
                       "armv7-unknown-linux-gnueabihf", "arm64-apple-darwin",
                       "aarch64_be-unknown-linux-gnu"):
            obj = root / (target + ".o")
            subprocess.run([args.cc, "-target", target, "-c", str(source), "-o", str(obj)], check=True)
            dump = subprocess.check_output([args.cc, "-target", target, "-Xclang", "-fdump-record-layouts",
                                            "-c", str(source), "-o", str(obj)], text=True)
            layouts = record_layouts(dump, bit_cases)
            assert layouts.keys() == bit_cases.keys(), (target, layouts.keys())
            ir = subprocess.check_output([args.cc, "-target", target, "-S", "-emit-llvm", str(source), "-o", "-"], text=True)
            values = llvm_bytes(next(line for line in ir.splitlines() if line.startswith("@layout_info =")))
            pack_values = llvm_bytes(next(line for line in ir.splitlines() if line.startswith("@pack_info =")))
            zero_values = llvm_bytes(next(line for line in ir.splitlines() if line.startswith("@zero_info =")))
            union_values = llvm_bytes(next(line for line in ir.splitlines() if line.startswith("@union_info =")))
            calls = [
                ("lens_add_type", {"declaration": "struct Reviewed { unsigned int first; unsigned long long second; unsigned short last; };"}),
                ("lens_add_type", {"declaration": "struct Outer { unsigned char prefix; struct Reviewed inner; };"}),
                ("lens_add_type", {"declaration": "#pragma pack(2)\n#pragma pack(push, outer, 1)\n#pragma pack(push, inner, 4)\n#pragma pack(pop, outer)\nstruct PackedRestored { char tag; int value; };"}),
                ("lens_add_type", {"declaration": "#pragma pack(2)\n#pragma pack(push, 1)\n#pragma pack(pop, 4)\nstruct PackedOverride { char tag; int value; };"}),
                ("lens_add_type", {"declaration": "struct ZeroWidth { char tag; int :0; char value; };"}),
                ("lens_add_type", {"declaration": "struct ZeroTail { char tag; int :0; };"}),
                ("lens_add_type", {"declaration": "struct ZeroAfterBits { char tag:1; int :0; char value; };"}),
                ("lens_add_type", {"declaration": "#pragma pack(push, 1)\nstruct ZeroPacked { char tag:1; int :0; char value; };"}),
                ("lens_add_type", {"declaration": "union BitsNatural { unsigned int value:1; char tag; };"}),
                ("lens_add_type", {"declaration": "#pragma pack(1)\nunion BitsPacked { unsigned int value:9; char tag; };"}),
                *[("lens_add_type", {"declaration": declaration}) for declaration in bit_cases.values()],
                ("lens_list_types", {}),
            ]
            messages = [{"jsonrpc": "2.0", "id": i + 1, "method": "tools/call",
                         "params": {"name": name, "arguments": arguments}}
                        for i, (name, arguments) in enumerate(calls)]
            proc = subprocess.run([lens, "mcp", str(obj), "--headless"], env=env,
                                  input="".join(json.dumps(m) + "\n" for m in messages),
                                  capture_output=True, text=True, check=True)
            responses = [json.loads(line)["result"] for line in proc.stdout.splitlines()]
            assert all(not r["isError"] for r in responses), responses
            types = {t["name"]: t for t in json.loads(responses[-1]["content"][0]["text"])["types"]}
            inner, outer = types["Reviewed"], types["Outer"]
            actual = [inner["size"], inner["alignment"], *[f["offset"] for f in inner["fields"]],
                      outer["size"], outer["alignment"], outer["fields"][1]["offset"]]
            assert actual == values, (target, actual, values)
            actual_pack = []
            for name in ("PackedRestored", "PackedOverride"):
                record = types[name]
                actual_pack.extend((record["size"], record["alignment"], record["fields"][1]["offset"]))
            assert actual_pack == pack_values, (target, actual_pack, pack_values)
            actual_zero = []
            for name in ("ZeroWidth", "ZeroTail", "ZeroAfterBits", "ZeroPacked"):
                record = types[name]
                actual_zero.extend((record["size"], record["alignment"]))
                if name != "ZeroTail":
                    actual_zero.append(record["fields"][1]["offset"])
            assert actual_zero == zero_values, (target, actual_zero, zero_values)
            actual_union = []
            for name in ("BitsNatural", "BitsPacked"):
                record = types[name]
                actual_union.extend((record["size"], record["alignment"]))
            assert actual_union == union_values, (target, actual_union, union_values)
            for name, (size, alignment, offsets) in layouts.items():
                record = types[name]
                actual_offsets = {field["name"]: field["offset"] * 8 + (field["bit_offset"] or 0)
                                  for field in record["fields"] if field["name"]}
                assert (record["size"], record["alignment"], actual_offsets) == (size, alignment, offsets), (
                    target, name, record, (size, alignment, offsets))
            print(target, "record ABI passed")


if __name__ == "__main__":
    main()
