"""Recompile inferred fixed-offset record fields and check their behavior."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-records-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("""
#include <stdint.h>
struct Record { uint32_t count; uint64_t value; uint16_t flags; };
__attribute__((noinline, used)) uint64_t record_read(struct Record *p) {
    return p->count + p->value + p->flags;
}
__attribute__((noinline, used)) void record_write(struct Record *p, uint32_t x) {
    p->count = x;
    p->flags = 3;
}
int main(void) { struct Record r = {1, 2, 3}; return record_read(&r); }
""")
        arches = ["arm64", "x86_64"] if sys.platform == "darwin" else [None]
        for arch in arches:
            for opt in ("-O0", "-O2"):
                flags = ["-arch", arch] if arch else []
                binary = root / f"probe_{arch or 'host'}_{opt[1:]}"
                subprocess.run([args.cc, *flags, opt, "-g0", str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
                bodies = []
                for name in ("record_read", "record_write"):
                    body = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                    assert "inferred layout" in body and "->field_0" in body and "->field_10" in body, body
                    bodies.append(body)
                request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                    "name": "lens_get_function_signature", "arguments": {"address": hex(functions["record_read"])}}}
                response = subprocess.run([lens, "mcp", str(binary), "--headless"], input=json.dumps(request) + "\n",
                                          capture_output=True, text=True, check=True)
                result = json.loads(response.stdout)["result"]
                assert not result["isError"], result
                signature = json.loads(result["content"][0]["text"])
                layout = signature["record_layouts"][0]
                assert layout["parameter_index"] == 0 and layout["source"] == "inferred", layout
                assert [(f["offset"], f["size"]) for f in layout["fields"]] == [(0, 4), (8, 8), (16, 2)], layout
                env = dict(os.environ, HOME=tmp, USERPROFILE=tmp, XDG_CONFIG_HOME=tmp, APPDATA=tmp)

                def mcp_calls(calls):
                    messages = [{"jsonrpc": "2.0", "id": i + 1, "method": "tools/call",
                                 "params": {"name": name, "arguments": arguments}}
                                for i, (name, arguments) in enumerate(calls)]
                    process = subprocess.run([lens, "mcp", str(binary), "--headless"], env=env,
                                             input="".join(json.dumps(m) + "\n" for m in messages),
                                             capture_output=True, text=True, check=True)
                    return [json.loads(line)["result"] for line in process.stdout.splitlines()]

                save = {"address": hex(functions["record_read"]), "parameter_index": 0, "name": "ReviewedRecord"}
                results = mcp_calls([("lens_save_record_layout", save), ("lens_save_record_layout", save),
                                     ("lens_save_record_layout", dict(save, name="Bad name"))])
                assert not results[0]["isError"] and results[1]["isError"] and results[2]["isError"], results
                results = mcp_calls([("lens_list_types", {"query": "ReviewedRecord"})])
                assert not results[0]["isError"], results
                saved = json.loads(results[0]["content"][0]["text"])["types"][0]
                assert saved["size"] == layout["size"], saved
                assert [(f["offset"], f["size"]) for f in saved["fields"] if f["name"].startswith("field_")] == [
                    (0, 4), (8, 8), (16, 2)], saved
                apply = {"address": hex(functions["record_read"]), "parameter_index": 0, "type_name": "ReviewedRecord"}
                results = mcp_calls([("lens_apply_parameter_type", apply),
                                     ("lens_apply_parameter_type", dict(apply, parameter_index=999))])
                assert not results[0]["isError"] and results[1]["isError"], results
                results = mcp_calls([("lens_get_function_signature", {"address": apply["address"]}),
                                     ("lens_decompile_function", {"address": apply["address"]})])
                assert all(not result["isError"] for result in results), results
                applied = json.loads(results[0]["content"][0]["text"])
                assert applied["parameters"][0]["type"] == "struct ReviewedRecord *", applied
                assert not applied["record_layouts"], applied
                code = results[1]["content"][0]["text"]
                assert "struct ReviewedRecord *a1" in code and "->field_8" in code, code
                harness = root / "check.c"
                harness.write_text("""
#include <stdint.h>
struct Record { uint32_t count; uint64_t value; uint16_t flags; };
""" + "\n".join(bodies) + """
int main(void) {
    for (uint32_t i = 0; i < 1000; ++i) {
        struct Record r = {i, (uint64_t)i * 1000000007, (uint16_t)(i * 13)};
        uint64_t expected = r.count + r.value + r.flags;
        if ((uint64_t)_record_read((void *)&r) != expected) return 1;
        _record_write((void *)&r, i + 5);
        if (r.count != i + 5 || r.flags != 3 || r.value != (uint64_t)i * 1000000007) return 2;
    }
    return 0;
}
""")
                executable = root / "check"
                subprocess.run([args.cc, "-O0", "-fno-strict-aliasing", "-Werror=incompatible-pointer-types",
                                str(harness), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
                print(arch or "host", opt, "record layout behavior passed")


if __name__ == "__main__":
    main()
