"""Check packed record inference and agent persistence without debug types."""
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
    with tempfile.TemporaryDirectory(prefix="lens-packed-record-") as directory:
        root = Path(directory)
        source = root / "probe.c"
        source.write_text("""
#include <stdint.h>
struct __attribute__((packed)) Packet { uint8_t tag; uint32_t value; uint16_t flags; };
__attribute__((noinline, used)) uint32_t read_packet(struct Packet *p) {
    return p->tag + p->value + p->flags;
}
__attribute__((noinline, used)) void write_packet(struct Packet *p, uint32_t value) {
    p->value = value;
    p->flags = 7;
}
int main(void) { struct Packet p = {1, 2, 3}; return read_packet(&p); }
""")
        arches = ["arm64", "x86_64"] if sys.platform == "darwin" else [None]
        for arch in arches:
            for opt in ("-O0", "-O2"):
                binary = root / f"probe_{arch or 'host'}_{opt[1:]}"
                subprocess.run([args.cc, *(["-arch", arch] if arch else []), opt, "-g0",
                                str(source), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                address = next(f["start"] for f in report["function_records"]
                               if f["name"].lstrip("_") == "read_packet")
                env = dict(os.environ, HOME=directory, USERPROFILE=directory,
                           XDG_CONFIG_HOME=directory, APPDATA=directory)

                def call(name, arguments):
                    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": name, "arguments": arguments}}
                    process = subprocess.run([lens, "mcp", str(binary), "--headless"], env=env,
                                             input=json.dumps(request) + "\n", capture_output=True,
                                             text=True, check=True)
                    result = json.loads(process.stdout)["result"]
                    assert not result["isError"], result
                    return json.loads(result["content"][0]["text"])

                signature = call("lens_get_function_signature", {"address": hex(address)})
                layout = next((r for r in signature["record_layouts"] if r["parameter_index"] == 0), None)
                assert layout is not None, (arch, opt, signature)
                assert layout["alignment"] == 1 and layout["size"] == 7, layout
                assert [(f["offset"], f["size"]) for f in layout["fields"]] == [(0, 1), (1, 4), (5, 2)], layout
                saved = call("lens_save_record_layout", {"address": hex(address), "parameter_index": 0,
                                                       "name": "ReviewedPacket"})
                assert saved["saved"] and saved["size"] == 7, saved
                saved_type = call("lens_list_types", {"query": "ReviewedPacket"})["types"][0]
                assert [(f["offset"], f["size"]) for f in saved_type["fields"]] == [(0, 1), (1, 4), (5, 2)], saved_type
                # Each run shares the temporary annotation store.
                binary.with_suffix(binary.suffix + ".lens.json").unlink(missing_ok=True)
    print("Packed record inference and persistence passed")


if __name__ == "__main__":
    main()
