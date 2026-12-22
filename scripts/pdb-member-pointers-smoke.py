"""Verify CodeView C++ member pointer and reference types in linked PDBs."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang++")
    parser.add_argument("--linker")
    args = parser.parse_args()
    linker = args.linker
    if not linker:
        sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        host = next(line.split(": ", 1)[1] for line in subprocess.check_output(
            ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
        linker = str(Path(sysroot) / "lib/rustlib" / host / "bin/rust-lld")
    with tempfile.TemporaryDirectory(prefix="lens-pdb-members-") as tmp:
        root = Path(tmp)
        source = root / "probe.cpp"
        source.write_text("""
enum class Mode : unsigned short { Off = 0, On = 513 };
enum class Wide : unsigned long long { High = 0x8000000000000000ULL, Max = 0xffffffffffffffffULL };
enum class Signed : int { Negative = -7, Positive = 9 };
enum class Byte : unsigned char { Low = 1, High = 255 };
enum class Small : signed char { Negative = -128, Positive = 127 };
Mode mode = Mode::On;
Byte byte = Byte::High;
Small small = Small::Negative;
Wide wide = Wide::Max;
Signed signed_mode = Signed::Negative;
extern "C" __declspec(noinline) int compare_mode(Mode m) { return m == Mode::On; }
extern "C" __declspec(noinline) unsigned shift_mode(Mode m, unsigned n) { return n << static_cast<unsigned>(m); }
struct Widget { int value; int method(int) const; int mutable_method(int); };
int Widget::method(int n) const { return value+n; }
int Widget::mutable_method(int n) { return value-n; }
int Widget::* data = &Widget::value;
int (Widget::* method)(int) const = &Widget::method;
int (Widget::* mutable_method)(int) = &Widget::mutable_method;
int storage; int &reference = storage;
struct Holder { int Widget::* field; int (Widget::* callback)(int) const; };
Holder holder = {&Widget::value, &Widget::method};
struct Base { int inherited; };
struct Derived : Base { short own; };
Derived derived;
namespace first {
    struct Base { int first_member; };
    struct Derived : Base { int own_first; };
    Derived instance;
}
namespace second {
    struct Base { long long second_member; };
    struct Derived : Base { int own_second; };
    Derived instance;
}
int main() { return 0; }
""")
        for arch in ("x86_64", "i686"):
            obj, exe, pdb = (root / (arch + ext) for ext in (".obj", ".exe", ".pdb"))
            subprocess.run([args.cc, f"--target={arch}-pc-windows-msvc", "-g", "-gcodeview",
                            "-O0", "-fno-rtti", "-fno-exceptions", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([linker, "-flavor", "link", "/debug", "/entry:main", "/subsystem:console",
                            "/nodefaultlib", f"/out:{exe}", f"/pdb:{pdb}", str(obj)], check=True)
            report = json.loads(subprocess.check_output([str(args.lens.resolve()), str(exe), "--json"], text=True))
            globals_ = {r["name"]: r["type"] for r in report["pdb_global_data_types"]}
            assert globals_["data"] == "int32_t Widget::*", globals_
            assert globals_["method"] == "int32_t (Widget::*)(int32_t) const", globals_
            assert globals_["mutable_method"] == "int32_t (Widget::*)(int32_t)", globals_
            assert globals_["reference"] == "int32_t &", globals_
            holder = next(t for t in report["debug_type_records"] if t["name"] == "Holder")
            fields = {f["name"]: f for f in holder["fields"]}
            assert fields["field"]["ty"] == globals_["data"], fields
            assert fields["callback"]["ty"] == globals_["method"], fields
            assert fields["field"]["size"] == 4, fields
            assert fields["callback"]["size"] == (8 if arch == "x86_64" else 4), fields
            derived = next(t for t in report["debug_type_records"] if t["name"] == "Derived")
            derived_fields = {f["name"]: f for f in derived["fields"]}
            assert derived_fields["inherited"]["off"] == 0 and derived_fields["own"]["off"] == 4, derived
            for name, inherited, own, offset in (("first::Derived", "first_member", "own_first", 4),
                                                  ("second::Derived", "second_member", "own_second", 8)):
                record = next(t for t in report["debug_type_records"] if t["name"] == name)
                members = {f["name"]: f for f in record["fields"]}
                assert members[inherited]["off"] == 0 and members[own]["off"] == offset, record
            types = {t["name"]: t for t in report["debug_type_records"]}
            for name, size, expected in (
                ("Mode", 2, {"Off": 0, "On": 513}),
                ("Wide", 8, {"High": 1 << 63, "Max": (1 << 64) - 1}),
                ("Signed", 4, {"Negative": -7, "Positive": 9}),
                ("Byte", 1, {"Low": 1, "High": 255}),
                ("Small", 1, {"Negative": -128, "Positive": 127}),
            ):
                record = types[name]
                assert record["is_enum"] and record["size"] == size, record
                assert {v["name"]: v["value"] for v in record["enum_values"]} == expected, record
            functions = {f["name"]: f["start"] for f in report["function_records"]}
            for name in ("compare_mode", "shift_mode"):
                symbol = name if name in functions else "_" + name
                assert symbol in functions, functions
                code = subprocess.check_output([str(args.lens.resolve()), str(exe), "--decompile",
                                                hex(functions[symbol])], text=True)
                if name == "shift_mode":
                    assert "<<" in code and "Mode::" not in code, code
                else:
                    assert "Mode::On" in code, code
            print(arch, "PDB member pointers and enums passed")


if __name__ == "__main__":
    main()
