"""Check DWARF C++ member-pointer layouts against Clang's Itanium ABI."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang++")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    source_text = """
struct MemberOwner { int value; int method(int) const; };
using DataMember = int MemberOwner::*;
using MethodMember = int (MemberOwner::*)(int) const;
struct MemberSet {
    DataMember data;
    MethodMember method;
    int MemberOwner::*direct;
    int (MemberOwner::*direct_method)(int) const;
};
static_assert(sizeof(DataMember) == sizeof(void *));
static_assert(sizeof(MethodMember) == 2 * sizeof(void *));
static_assert(__builtin_offsetof(MemberSet, direct_method) == 4 * sizeof(void *));
MemberSet global_members;
extern "C" int read_member(MemberSet *s, MemberOwner *o) { return o->*(s->data); }
int main() { return 0; }
"""
    with tempfile.TemporaryDirectory(prefix="lens-member-ptr-") as directory:
        root = Path(directory)
        source = root / "probe.cpp"
        source.write_text(source_text)
        # A linked native image supplies resolved DWARF references.
        binary = root / "probe"
        obj = root / "probe.o"
        subprocess.run([args.cc, "-std=c++17", "-g", "-O0", "-c", str(source), "-o", str(obj)], check=True)
        subprocess.run([args.cc, "-g", str(obj), "-o", str(binary)], check=True)
        subprocess.run(["dsymutil", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        records = {record["name"]: record for record in report["debug_type_records"]}
        data, method, record = (records[name] for name in ("DataMember", "MethodMember", "MemberSet"))
        width = data["size"]
        assert width in (4, 8) and method["size"] == 2 * width, (data, method)
        assert data["alias_of"] == "int MemberOwner::*", data
        assert method["alias_of"] == "int (MemberOwner::*)(int) const", method
        assert record["size"] == 6 * width, record
        assert [(f["name"], f["off"], f["size"]) for f in record["fields"]] == [
            ("data", 0, width), ("method", width, 2 * width),
            ("direct", 3 * width, width), ("direct_method", 4 * width, 2 * width),
        ], record
    print("C++ member-pointer layouts passed")


if __name__ == "__main__":
    main()
