"""Check COFF object mapping and local relocations using compiler-generated files."""
import argparse
import json
from pathlib import Path
import subprocess
import struct
import tempfile


def hide_function_symbols(data):
    """Keep relocation indices intact while hiding function symbol classes."""
    data = bytearray(data)
    offset, count = struct.unpack_from("<II", data, 8)
    index = 0
    while index < count:
        position = offset + index * 18
        symbol_type = struct.unpack_from("<H", data, position + 14)[0]
        auxiliary = data[position + 17]
        if symbol_type & 0x30 == 0x20:
            data[position + 16] = 0
        index += 1 + auxiliary
    return data


def as_bigobj(data):
    """Convert the small compiler fixture to the 32-bit-section COFF header."""
    machine, sections, stamp, symbols, count, optional, _ = struct.unpack_from("<HHIIIHH", data)
    assert optional == 0 and symbols >= 20 + sections * 40
    class_id = bytes.fromhex("c7a1bad1eebaa94baf20faf66aa4dcb8")
    header = struct.pack("<HHHHI16sIIIIIII", 0, 0xffff, 2, machine, stamp, class_id,
                         0, 0, 0, 0, sections, symbols + 36, count)
    body = bytearray(data[20:symbols])
    for index in range(sections):
        for field in (20, 24, 28):
            position = index * 40 + field
            value = struct.unpack_from("<I", body, position)[0]
            if value:
                struct.pack_into("<I", body, position, value + 36)
    table = bytearray()
    index = 0
    while index < count:
        position = symbols + index * 18
        name, value, section, typ, storage, auxiliary = struct.unpack_from("<8sIhHBB", data, position)
        table.extend(struct.pack("<8sIiHBB", name, value, section, typ, storage, auxiliary))
        for number in range(auxiliary):
            start = position + (number + 1) * 18
            table.extend(data[start:start + 18] + b"\0\0")
        index += 1 + auxiliary
    return header + body + table + data[symbols + count * 18:]


def high_section_bigobj():
    """Make a bigobj whose only code symbol uses a 32-bit section index."""
    count = 65537
    raw = 56 + count * 40
    header = struct.pack("<HHHHI16sIIIIIII", 0, 0xffff, 2, 0x8664, 0,
                         bytes.fromhex("c7a1bad1eebaa94baf20faf66aa4dcb8"),
                         0, 0, 0, 0, count, raw + 1, 1)
    sections = bytearray(count * 40)
    struct.pack_into("<8sIIIIIIHHI", sections, (count - 1) * 40,
                     b".text", 0, 0, 1, raw, 0, 0, 0, 0, 0x60000020)
    symbol = struct.pack("<8sIiHBB", b"high_fn", 0, count, 0x20, 2, 0)
    return header + sections + b"\xc3" + symbol + struct.pack("<I", 4)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", required=True, type=Path)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    fixture = Path(__file__).resolve().parents[1] / "benchmarks/decomp/coff_object.c"
    with tempfile.TemporaryDirectory(prefix="lens-coff-") as directory:
        obj = Path(directory) / "fixture.obj"
        for arch in ("x86_64", "aarch64", "i686"):
            for opt in ("-O0", "-O2"):
                subprocess.run([args.cc, "-target", f"{arch}-pc-windows-msvc", opt,
                                "-c", str(fixture), "-o", str(obj)], check=True)
                report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
                assert report["format"] == "COFF object", report["format"]
                names = {row["name"].lstrip("_"): row["address"] for row in report["name_records"]}
                add, call, get = (names[name] for name in ("local_add", "local_call", "local_get"))
                value, pointer = (names[name] for name in ("local_value", "local_pointer"))
                functions = {row["start"]: row for row in report["function_records"]}
                assert add in functions[call]["callees"], (arch, opt, functions[call])
                refs = report["xref_records"]
                assert any(r["to"] == value and r["from"] == pointer for r in refs), (arch, opt, refs)
                get_end = functions[get]["end"]
                assert any(r["to"] == value and get <= r["from"] < get_end for r in refs), (arch, opt, refs)
                zero, get_zero = (names[name] for name in ("local_zero", "local_get_zero"))
                zero_end = functions[get_zero]["end"]
                assert any(s["start"] <= zero < s["end"] and s["file_bytes"] == 0
                           for s in report["segment_records"]), (arch, opt)
                assert any(r["to"] == zero and get_zero <= r["from"] < zero_end for r in refs), (arch, opt, refs)
                imports = {row["name"]: row for row in report["import_records"]}
                assert {"external_call", "imported_call"} <= imports.keys(), imports
                assert imports["imported_call"]["references"], imports
                external = next(row for row in functions.values() if row["name"] == "external_call")
                assert external["kind"] == "Import", external
                address = names["local_external"]
                code = subprocess.check_output([lens, str(obj), "--decompile", hex(address)], text=True)
                assert "external_call(" in code and "imported_call(" in code, code
                if arch == "x86_64" and opt == "-O2":
                    assert "local_external(int32_t a1)" in code, code
                big = Path(directory) / "big.obj"
                big.write_bytes(as_bigobj(obj.read_bytes()))
                big_report = json.loads(subprocess.check_output([lens, str(big), "--json"], text=True))
                big_names = {row["name"].lstrip("_"): row["address"] for row in big_report["name_records"]}
                assert big_report["format"] == "COFF bigobj", big_report["format"]
                assert big_names["local_call"] == call and big_names["local_value"] == value, big_names
                assert any(r["to"] == add and r["kind"] == "call" for r in big_report["xref_records"]), big_report["xref_records"]
                if arch != "i686":
                    hidden = Path(directory) / "hidden.obj"
                    hidden.write_bytes(hide_function_symbols(obj.read_bytes()))
                    stripped = json.loads(subprocess.check_output([lens, str(hidden), "--json"], text=True))
                    recovered = {row["start"]: row for row in stripped["function_records"]}
                    assert call in recovered and not recovered[call]["has_symbol"], (arch, opt, recovered)
                print(arch, opt, "COFF local relocations passed")
        big = Path(directory) / "high-section.obj"
        big.write_bytes(high_section_bigobj())
        report = json.loads(subprocess.check_output([lens, str(big), "--json"], text=True))
        assert report["format"] == "COFF bigobj"
        assert any(row["name"] == "high_fn" and row["has_symbol"] for row in report["function_records"])
        print("COFF bigobj section 65537 passed")


if __name__ == "__main__":
    main()
