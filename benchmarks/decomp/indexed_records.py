"""Check inferred record array strides, including unobserved trailing padding."""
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
    with tempfile.TemporaryDirectory(prefix="lens-indexed-record-") as directory:
        root = Path(directory)
        source = root / "probe.c"
        source.write_text("""
struct Pair { unsigned short tag; unsigned count; unsigned char padding[4]; };
__attribute__((noinline, used)) unsigned indexed(struct Pair *p, unsigned i) {
    return p[i].tag + p[i].count;
}
__attribute__((noinline, used)) unsigned indexed_forward(struct Pair *p, unsigned i) {
    return indexed(p, i) + 1;
}
__attribute__((noinline, used)) void indexed_write(struct Pair *p, unsigned i, unsigned v) {
    p[i].count = v;
    p[i].tag = (unsigned short)(v + 1);
}
__attribute__((noinline, used)) unsigned indexed_signed(struct Pair *p, int i) {
    return p[i].tag + p[i].count;
}
__attribute__((noinline, used)) unsigned indexed_reverse(struct Pair *p, unsigned i) {
    return p[-(long)i].tag + p[-(long)i].count;
}
struct Mixed { double value; int delta; unsigned char padding[4]; };
__attribute__((noinline, used)) double indexed_mixed(struct Mixed *p, unsigned i) {
    return p[i].value + p[i].delta;
}
struct Linked { unsigned tag; int *value; };
__attribute__((noinline, used)) int indexed_link(struct Linked *p, unsigned i) {
    return *p[i].value + (int)p[i].tag;
}
struct Combined { unsigned short tag; unsigned count; double value; int delta; };
__attribute__((noinline, used)) double read_other(const struct Combined *p) {
    return p->value + p->delta;
}
__attribute__((noinline, used)) double combine_fields(const struct Combined *p) {
    return p->tag + p->count + read_other(p);
}
int main(void) { struct Pair p[2] = {{2,7,{0}},{3,8,{0}}}; return indexed(p, 1) != 11; }
""")
        for arch in (["arm64", "x86_64"] if sys.platform == "darwin" else [None]):
            for opt in ("-O0", "-O2"):
                binary = root / ("probe_" + (arch or "host") + opt)
                subprocess.run([args.cc, *(["-arch", arch] if arch else []), opt, "-g0",
                                str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
                codes = []
                for name in ("indexed", "indexed_write"):
                    code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
                    assert re.search(r"struct lens_record_", code), (arch, name, code)
                    codes.append(code)
                forward = subprocess.check_output(
                    [lens, str(binary), "--decompile", hex(addresses["indexed_forward"])], text=True)
                root_name = re.search(r"struct (lens_record_\w+) \{", codes[0]).group(1)
                assert root_name in forward, (arch, opt, forward)
                signed = subprocess.check_output(
                    [lens, str(binary), "--decompile", hex(addresses["indexed_signed"])], text=True)
                assert "struct lens_record_" in signed, (arch, signed)
                reverse = subprocess.check_output(
                    [lens, str(binary), "--decompile", hex(addresses["indexed_reverse"])], text=True)
                assert "struct lens_record_" in reverse, (arch, opt, reverse)
                mixed = subprocess.check_output(
                    [lens, str(binary), "--decompile", hex(addresses["indexed_mixed"])], text=True)
                assert "double field_0;" in mixed and "int32_t field_8;" in mixed, (arch, mixed)
                linked = subprocess.check_output(
                    [lens, str(binary), "--decompile", hex(addresses["indexed_link"])], text=True)
                assert "void * field_8;" in linked or "void *field_8;" in linked, (arch, opt, linked)
                combined = [subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
                            for name in ("read_other", "combine_fields")]
                assert all(field in combined[1] for field in ("field_0", "field_4", "field_8", "field_10")), (arch, opt, combined)
                env = dict(os.environ, HOME=directory, USERPROFILE=directory,
                           XDG_CONFIG_HOME=directory, APPDATA=directory)
                request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "lens_save_record_layout",
                                      "arguments": {"address": hex(addresses["indexed"]),
                                                    "parameter_index": 0, "name": "ReviewedPair"}}}
                result = subprocess.run([lens, "mcp", str(binary), "--headless"], env=env,
                                        input=json.dumps(request) + "\n", capture_output=True,
                                        text=True, check=True)
                response = json.loads(result.stdout)["result"]
                assert not response["isError"], response
                assert json.loads(response["content"][0]["text"])["saved"]
                request["params"] = {"name": "lens_list_types", "arguments": {"query": "ReviewedPair"}}
                result = subprocess.run([lens, "mcp", str(binary), "--headless"], env=env,
                                        input=json.dumps(request) + "\n", capture_output=True,
                                        text=True, check=True)
                saved = json.loads(json.loads(result.stdout)["result"]["content"][0]["text"])["types"][0]
                assert saved["size"] == 12, saved
                candidate = root / "candidate.c"
                names = [re.search(r"struct (lens_record_\w+) \{", code).group(1) for code in codes]
                read = re.search(r"\b(\w*indexed)\(", codes[0]).group(1)
                write = re.search(r"\b(\w*indexed_write)\(", codes[1]).group(1)
                mixed_type = re.search(r"struct (lens_record_\w+) \{", mixed).group(1)
                mixed_name = re.search(r"\b(\w*indexed_mixed)\(", mixed).group(1)
                signed_type = re.search(r"struct (lens_record_\w+) \{", signed).group(1)
                signed_name = re.search(r"\b(\w*indexed_signed)\(", signed).group(1)
                reverse_type = re.search(r"struct (lens_record_\w+) \{", reverse).group(1)
                reverse_name = re.search(r"\b(\w*indexed_reverse)\(", reverse).group(1)
                linked_type = re.search(r"struct (lens_record_\w+) \{", linked).group(1)
                linked_name = re.search(r"\b(\w*indexed_link)\(", linked).group(1)
                # Each decompilation uses a function-specific record name.
                forward_body = re.sub(r"(?m)^struct lens_record_\w+ \{[^\n]*\n", "", forward)
                combined_type = re.search(r"struct (lens_record_\w+) \{", combined[1]).group(1)
                combined_name = re.search(r"\b(\w*combine_fields)\(", combined[1]).group(1)
                candidate.write_text("#include <stdint.h>\n#include <string.h>\n#define indexed _indexed\n#define read_other _read_other\n" + "\n".join(codes + [mixed, signed, linked, reverse, forward_body] + combined) + f"""
    int main(void) {{
        struct {names[0]} r[4] = {{0}};
        struct {names[1]} w[4] = {{0}};
        struct {mixed_type} m[2] = {{0}};
        int32_t n = -7;
        struct {linked_type} l[2] = {{0}};
        l[1].field_0 = 3; l[1].field_8 = &n;
        if ({linked_name}(l, 1) != -4) return 5;
        struct {combined_type} c = {{0}};
        c.field_0 = 2; c.field_4 = 3; c.field_8 = 1.5; c.field_10 = -7;
        if ({combined_name}(&c) != -0.5) return 8;
        struct {reverse_type} rev[3] = {{0}};
        rev[0].field_0 = 5; rev[0].field_4 = 9;
        if ({reverse_name}(&rev[2], 2) != 14) return 6;
        m[1].field_0 = -1.5; m[1].field_8 = -17;
        if ({mixed_name}(m, 1) != -18.5) return 4;
        if (sizeof(r[0]) != 12 || sizeof(w[0]) != 12) return 1;
        struct {signed_type} s[4] = {{0}};
        for (unsigned i = 0; i < 4; ++i) {{ s[i].field_0 = i + 2; s[i].field_4 = 100 + i; }}
        for (int i = -2; i < 2; ++i)
            if ({signed_name}(&s[2], i) != 106 + 2*i) return 5;
        for (unsigned i = 0; i < 4; ++i) {{
            r[i].field_0 = i + 2; r[i].field_4 = 100 + i;
            if ({read}(r, i) != 102 + 2*i) return 2;
            if (_indexed_forward(r, i) != 103 + 2*i) return 7;
            {write}(w, i, 50+i);
            if (w[i].field_0 != 51+i || w[i].field_4 != 50+i) return 3;
        }}
        return 0;
    }}
    """)
                executable = root / "candidate"
                subprocess.run([args.cc, "-O0", str(candidate), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
    print("Indexed record strides and persistence passed")


if __name__ == "__main__":
    main()
