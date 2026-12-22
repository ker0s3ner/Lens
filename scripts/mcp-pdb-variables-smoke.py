"""Check optimized CodeView variable locations in linked Windows PDBs."""
import argparse
import ctypes
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--linker")
    args = parser.parse_args()
    linker = args.linker
    if not linker:
        root = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        host = next(line.split(": ", 1)[1] for line in subprocess.check_output(
            ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
        linker = str(Path(root) / "lib/rustlib" / host / "bin/rust-lld")
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-pdb-vars-") as tmp:
        root = Path(tmp)
        source = root / "probe.c"
        source.write_text("""
volatile int sink;
__declspec(noinline) int probe(int x) {
    volatile int value = x + 3;
    sink = value;
    if (x > 4) {
        sink = x;
        value += x;
    } else {
        sink = value * 2;
        value -= x;
    }
    return value * 3;
}
int main(void) { return probe(sink); }
""")
        for arch in ("x86_64", "i686"):
            obj, exe, pdb = (root / (arch + ext) for ext in (".obj", ".exe", ".pdb"))
            subprocess.run([args.cc, f"--target={arch}-pc-windows-msvc", "-O2", "-g",
                            "-gcodeview", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([linker, "-flavor", "link", "/debug", "/entry:main", "/subsystem:console",
                            "/nodefaultlib", f"/out:{exe}", f"/pdb:{pdb}", str(obj)], check=True)
            report = json.loads(subprocess.check_output([lens, str(exe), "--json"], text=True))
            address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "probe")
            request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "lens_get_debug_variables", "arguments": {"address": hex(address)}}}
            output = subprocess.check_output([lens, "mcp", str(exe), "--headless"],
                                             input=json.dumps(request) + "\n", text=True)
            response = json.loads(output)["result"]
            assert not response["isError"], response
            data = json.loads(response["content"][0]["text"])
            assert data["source"] == "PDB", (arch, data)
            variables = {v["name"]: v for v in data["variables"]}
            assert variables["x"]["parameter"] and not variables["value"]["parameter"], (arch, data)
            assert all(v["locations"] for v in variables.values()), (arch, data)
            assert all(loc["range"] for v in variables.values() for loc in v["locations"]), (arch, data)
            kinds = {loc["storage"]["kind"] for loc in variables["value"]["locations"]}
            assert "register" in kinds and ("frame" if arch == "x86_64" else "codeview_virtual_frame") in kinds, data
            for loc in variables["value"]["locations"]:
                pc = int(loc["range"]["start"], 16)
                request["params"]["arguments"]["at"] = hex(pc)
                output = subprocess.check_output([lens, "mcp", str(exe), "--headless"],
                                                 input=json.dumps(request) + "\n", text=True)
                filtered = json.loads(json.loads(output)["result"]["content"][0]["text"])
                for variable in filtered["variables"]:
                    for location in variable["locations"]:
                        assert int(location["range"]["start"], 16) <= pc < int(location["range"]["end"], 16), filtered
                assert any(v["name"] == "value" for v in filtered["variables"]), filtered
            # Force a frame pointer and check that the decompiler uses the
            # source name and type for the verified stack accesses.
            subprocess.run([args.cc, f"--target={arch}-pc-windows-msvc", "-O2",
                            "-fno-omit-frame-pointer", "-g", "-gcodeview", "-c",
                            str(source), "-o", str(obj)], check=True)
            subprocess.run([linker, "-flavor", "link", "/debug", "/entry:main", "/subsystem:console",
                            "/nodefaultlib", f"/out:{exe}", f"/pdb:{pdb}", str(obj)], check=True)
            report = json.loads(subprocess.check_output([lens, str(exe), "--json"], text=True))
            address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "probe")
            recovered = subprocess.check_output([lens, str(exe), "--decompile", hex(address)], text=True)
            assert "volatile int32_t value" in recovered, (arch, recovered)
            c, library = root / "recovered.c", root / (arch + ".so")
            c.write_text("#include <stdint.h>\nvolatile int32_t sink;\n" + recovered)
            subprocess.run([args.cc, "-shared", "-fPIC", str(c), "-o", str(library)], check=True)
            lib = ctypes.CDLL(str(library))
            fn = getattr(lib, "probe" if arch == "x86_64" else "_probe")
            fn.argtypes, fn.restype = [ctypes.c_int32], ctypes.c_int32
            sink = ctypes.c_int32.in_dll(lib, "sink")
            for x in (-10, 0, 4, 5, 100):
                assert fn(x) == (2 * x + 3 if x > 4 else 3) * 3, (arch, x, recovered)
                assert sink.value == (x if x > 4 else (x + 3) * 2), (arch, x, recovered)
    print("Optimized CodeView variable locations passed on x86 and x64")


if __name__ == "__main__":
    main()
