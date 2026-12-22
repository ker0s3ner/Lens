"""Check pointer-valued fields in stripped record inference."""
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
    with tempfile.TemporaryDirectory(prefix="lens-pointer-record-") as directory:
        root = Path(directory)
        source = root / "probe.c"
        source.write_text("""
struct Node { struct Node *next; int value; };
__attribute__((noinline, used)) int read_node(struct Node *p) {
    return p->next->value + p->value;
}
int main(void) { struct Node b = {0, 7}, a = {&b, 3}; return read_node(&a); }
""")
        for arch in (["arm64", "x86_64"] if sys.platform == "darwin" else [None]):
            for opt in ("-O0", "-O2"):
                binary = root / f"probe_{arch or 'host'}_{opt[1:]}"
                subprocess.run([args.cc, *(["-arch", arch] if arch else []), opt, "-g0",
                                str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                address = next(f["start"] for f in report["function_records"]
                               if f["name"].lstrip("_") == "read_node")
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                layout = re.search(r"struct (lens_record_\w+) \{([^}]+)\}", code)
                assert layout and re.search(r"void\s*\*\s*field_0;", layout.group(2)), (arch, opt, code)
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
                                                          "name": "ReviewedNode"})
                assert saved["saved"], saved
                fields = call("lens_list_types", {"query": "ReviewedNode"})["types"][0]["fields"]
                assert fields[0]["name"] == "field_0" and "*" in fields[0]["type"], fields
                name = re.search(r"\b(\w*read_node)\(", code).group(1)
                candidate = root / "candidate.c"
                candidate.write_text("#include <stdint.h>\n" + code + f"""
int main(void) {{
    struct {layout.group(1)} b = {{ .field_0 = 0, .field_8 = 7 }};
    struct {layout.group(1)} a = {{ .field_0 = &b, .field_8 = 3 }};
    return {name}(&a) != 10;
}}
""")
                executable = root / "candidate"
                subprocess.run([args.cc, "-O0", str(candidate), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
    print("Pointer record inference and sampled behavior passed")


if __name__ == "__main__":
    main()
