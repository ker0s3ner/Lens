"""Verify recovered pointee layouts and their persistence."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-nested-record-") as directory:
        root = Path(directory)
        source = root / "probe.c"
        source.write_text("""
struct Child { unsigned short tag; unsigned int count; };
struct Parent { struct Child *child; unsigned int flags; };
__attribute__((noinline, used)) unsigned int nested(struct Parent *p) {
    return p->child->tag + p->child->count + p->flags;
}
struct Leaf { unsigned short tag; unsigned count; };
struct Middle { struct Leaf *next; unsigned tag; };
struct LinkedParent { struct Middle *child; unsigned flags; };
__attribute__((noinline, used)) unsigned linked_nested(struct LinkedParent *p) {
    return p->child->next->count + p->child->next->tag + p->child->tag + p->flags;
}
struct DeepFloatLeaf { double value; int delta; };
struct DeepFloatMid { struct DeepFloatLeaf *next; int tag; };
struct DeepFloatParent { struct DeepFloatMid *child; int flags; };
__attribute__((noinline, used)) double deep_float(struct DeepFloatParent *p) {
    return p->child->next->value + p->child->next->delta + p->child->tag + p->flags;
}
struct FloatChild { double value; int tag; };
struct FloatParent { struct FloatChild *child; int flags; };
__attribute__((noinline, used)) double float_nested(struct FloatParent *p) {
    return p->child->value + p->child->tag + p->flags;
}
struct SignedChild { unsigned short tag; int delta; };
struct SignedParent { struct SignedChild *child; unsigned int flags; };
__attribute__((noinline, used)) long signed_nested(struct SignedParent *p) {
    return (long)p->child->delta + p->child->tag + p->flags;
}
__attribute__((noinline, used)) unsigned int write_parent(struct Parent *p, unsigned int value) {
    p->flags = value;
    return p->child->count + p->flags;
}
__attribute__((noinline)) void mutate(struct Parent *p) { p->flags++; }
__attribute__((noinline, used)) unsigned int escape_parent(struct Parent *p) {
    mutate(p);
    return p->flags + p->child->count;
}
int main(void) {
    struct Child c = {3, 7};
    struct Parent p = {&c, 5};
    return nested(&p) != 15;
}
""")
        for arch in (["arm64", "x86_64"] if sys.platform == "darwin" else [None]):
            for opt in ("-O0", "-O2"):
                binary = root / f"probe_{arch or 'host'}_{opt[1:]}"
                subprocess.run([args.cc, *(["-arch", arch] if arch else []), opt, "-g0",
                                str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                address = next(f["start"] for f in report["function_records"]
                               if f["name"].lstrip("_") == "nested")
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                child = re.search(r"struct (lens_record_\w+_field_0) \{([^}]+)\}", code)
                assert child and "field_0;" in child.group(2) and "field_4;" in child.group(2), (arch, opt, code)
                assert f"struct {child.group(1)} * field_0;" in code, code
                assert re.search(r"\bconst struct lens_record_\w+ \*a1", code), (arch, opt, code)
                for function in ("write_parent", "escape_parent"):
                    function_address = next(f["start"] for f in report["function_records"]
                                            if f["name"].lstrip("_") == function)
                    writable = subprocess.check_output(
                        [lens, str(binary), "--decompile", hex(function_address)], text=True)
                    assert "struct lens_record_" in writable, (arch, opt, writable)
                    assert not re.search(r"\bconst struct lens_record_\w+ \*a1", writable), (arch, opt, writable)
                env = dict(os.environ, HOME=directory, USERPROFILE=directory,
                           XDG_CONFIG_HOME=directory, APPDATA=directory)

                def call(tool, arguments):
                    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": tool, "arguments": arguments}}
                    process = subprocess.run([lens, "mcp", str(binary), "--headless"], env=env,
                                             input=json.dumps(request) + "\n", capture_output=True,
                                             text=True, check=True)
                    result = json.loads(process.stdout)["result"]
                    assert not result["isError"], result
                    return json.loads(result["content"][0]["text"])

                saved = call("lens_save_record_layout", {"address": hex(address), "parameter_index": 0,
                                                          "name": "ReviewedParent"})
                assert saved["saved"], saved
                types = call("lens_list_types", {"query": "ReviewedParent"})["types"]
                assert any(t["name"] == "ReviewedParent_field_0" for t in types), types
                parent = next(t for t in types if t["name"] == "ReviewedParent")
                assert "ReviewedParent_field_0" in parent["fields"][0]["type"], parent
                linked_address = next(f["start"] for f in report["function_records"]
                                      if f["name"].lstrip("_") == "linked_nested")
                linked_code = subprocess.check_output(
                    [lens, str(binary), "--decompile", hex(linked_address)], text=True)
                linked_child = re.search(r"struct (lens_record_[0-9A-F]+_1_field_0) \{([^}]+)\}", linked_code)
                assert linked_child and re.search(r"struct lens_record_\w+_field_0 \* field_0;", linked_child.group(2)), (arch, opt, linked_code)
                linked_leaf = re.search(r"struct (lens_record_[0-9A-F]+_1_field_0_field_0) \{([^}]+)\}", linked_code)
                assert linked_leaf and "field_0;" in linked_leaf.group(2) and "field_4;" in linked_leaf.group(2), (arch, opt, linked_code)
                deep_float_address = next(f["start"] for f in report["function_records"]
                                          if f["name"].lstrip("_") == "deep_float")
                deep_float_code = subprocess.check_output(
                    [lens, str(binary), "--decompile", hex(deep_float_address)], text=True)
                deep_float_leaf = re.search(r"struct (lens_record_[0-9A-F]+_1_field_0_field_0) \{([^}]+)\}", deep_float_code)
                assert deep_float_leaf and "double field_0;" in deep_float_leaf.group(2), (arch, opt, deep_float_code)
                assert "int32_t field_8;" in deep_float_leaf.group(2), (arch, opt, deep_float_code)
                float_address = next(f["start"] for f in report["function_records"]
                                     if f["name"].lstrip("_") == "float_nested")
                float_code = subprocess.check_output(
                    [lens, str(binary), "--decompile", hex(float_address)], text=True)
                float_child = re.search(r"struct (lens_record_\w+_field_0) \{([^}]+)\}", float_code)
                assert float_child and "double field_0;" in float_child.group(2), (arch, opt, float_code)
                signed_address = next(f["start"] for f in report["function_records"]
                                      if f["name"].lstrip("_") == "signed_nested")
                signed_code = subprocess.check_output(
                    [lens, str(binary), "--decompile", hex(signed_address)], text=True)
                signed_child = re.search(r"struct lens_record_\w+_field_0 \{([^}]+)\}", signed_code)
                assert signed_child and "int32_t field_4;" in signed_child.group(1), (arch, opt, signed_code)
                assert "uint32_t field_4;" not in signed_child.group(1), (arch, opt, signed_code)
                linked_saved = call("lens_save_record_layout", {"address": hex(linked_address),
                    "parameter_index": 0, "name": "ReviewedLinked"})
                assert linked_saved["saved"], linked_saved
                linked_types = call("lens_list_types", {"query": "ReviewedLinked"})["types"]
                linked_layout = next(t for t in linked_types if t["name"] == "ReviewedLinked_field_0")
                assert "ReviewedLinked_field_0_field_0" in linked_layout["fields"][0]["type"], linked_layout
                linked_deep = next(t for t in linked_types if t["name"] == "ReviewedLinked_field_0_field_0")
                assert linked_deep["fields"][1]["offset"] == 4, linked_deep
                candidate = root / "candidate.c"
                name = re.search(r"\b(\w*nested)\(", code).group(1)
                candidate.write_text("#include <stdint.h>\n" + code + f"""
int main(void) {{
    struct {child.group(1)} c = {{ .field_0 = 3, .field_4 = 7 }};
    struct {child.group(1).removesuffix('_field_0')} p = {{ .field_0 = &c, .field_8 = 5 }};
    return {name}(&p) != 15;
}}
""")
                executable = root / "candidate"
                subprocess.run([args.cc, "-O0", str(candidate), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
                linked_name = re.search(r"\b(\w*linked_nested)\(", linked_code).group(1)
                candidate.write_text("#include <stdint.h>\n" + linked_code + f"""
int main(void) {{
    struct {linked_leaf.group(1)} leaf = {{ .field_0 = 2, .field_4 = 7 }};
    struct {linked_child.group(1)} c = {{ .field_0 = &leaf, .field_8 = 3 }};
    struct {linked_child.group(1).removesuffix('_field_0')} p = {{ .field_0 = &c, .field_8 = 5 }};
    return {linked_name}(&p) != 17;
}}
""")
                subprocess.run([args.cc, "-O0", str(candidate), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
                deep_float_name = re.search(r"\b(\w*deep_float)\(", deep_float_code).group(1)
                candidate.write_text("#include <stdint.h>\n" + deep_float_code + f"""
int main(void) {{
    struct {deep_float_leaf.group(1)} leaf = {{ .field_0 = -1.5, .field_8 = -17 }};
    struct {deep_float_leaf.group(1).removesuffix('_field_0_field_0')}_field_0 mid = {{ .field_0 = &leaf, .field_8 = 3 }};
    struct {deep_float_leaf.group(1).removesuffix('_field_0_field_0')} p = {{ .field_0 = &mid, .field_8 = 5 }};
    return {deep_float_name}(&p) != -10.5;
}}
""")
                subprocess.run([args.cc, "-O0", str(candidate), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
                float_name = re.search(r"\b(\w*float_nested)\(", float_code).group(1)
                candidate.write_text("#include <stdint.h>\n" + float_code + f"""
int main(void) {{
    struct {float_child.group(1)} c = {{0}};
    struct {float_child.group(1).removesuffix('_field_0')} p = {{ .field_0 = &c }};
    const double values[] = {{ -1024.5, -0.125, 0.0, 1.5, 8192.25 }};
    const int tags[] = {{ -31, -1, 0, 2, 127 }};
    for (unsigned i = 0; i < 5; ++i) {{
        c.field_0 = values[i];
        c.field_8 = tags[i];
        p.field_8 = 3 - (int)i;
        if ({float_name}(&p) != values[i] + tags[i] + 3 - (int)i) return 1;
    }}
    return 0;
}}
""")
                subprocess.run([args.cc, "-O0", str(candidate), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
                signed_child_name = re.search(r"struct (lens_record_\w+_field_0) \{", signed_code).group(1)
                signed_name = re.search(r"\b(\w*signed_nested)\(", signed_code).group(1)
                candidate.write_text("#include <stdint.h>\n" + signed_code + f"""
int main(void) {{
    struct {signed_child_name} c = {{ .field_0 = 3, .field_4 = -17 }};
    struct {signed_child_name.removesuffix('_field_0')} p = {{ .field_0 = &c, .field_8 = 5 }};
    return {signed_name}(&p) != -9;
}}
""")
                subprocess.run([args.cc, "-O0", str(candidate), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
    print("Nested record inference and persistence passed")


if __name__ == "__main__":
    main()
