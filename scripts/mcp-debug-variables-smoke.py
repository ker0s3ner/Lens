"""Check DWARF source variables and changing optimized locations through MCP."""
import argparse
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--linker")
    parser.add_argument("--window", action="store_true")
    parser.add_argument("--screenshot", type=Path)
    args = parser.parse_args()
    linker = args.linker or shutil.which("ld.lld")
    if not linker:
        root = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        host = next(line.split(": ", 1)[1] for line in subprocess.check_output(
            ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
        linker = str(Path(root) / "lib/rustlib" / host / "bin/gcc-ld/ld.lld")
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-debug-vars-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("""
volatile int sink;
__attribute__((noinline)) int probe(int x) {
    int value = x + 3;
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
void _start(void) { sink = probe(sink); }
__attribute__((noinline)) int scoped_probe(int x) {
    { volatile int first = x + 3; sink = first; }
    { volatile int second = x * 7; sink = second; }
    return sink;
}
""")
        subprocess.run([args.cc, "--target=x86_64-linux-gnu", "-O2", "-g", "-gdwarf-5",
                        "-fuse-ld=" + linker, "-nostdlib", str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        address = next(f["start"] for f in report["function_records"] if f["name"] == "probe")
        scoped_address = next(f["start"] for f in report["function_records"] if f["name"] == "scoped_probe")
        scoped_request = {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                          "params": {"name": "lens_get_debug_variables",
                                     "arguments": {"address": hex(scoped_address)}}}
        scoped_output = subprocess.check_output([lens, "mcp", str(binary), "--headless"],
            input=json.dumps(scoped_request) + "\n", text=True)
        scoped = json.loads(json.loads(scoped_output)["result"]["content"][0]["text"])["variables"]
        scoped = {v["name"]: v for v in scoped}
        first = scoped["first"]["locations"][0]["range"]
        second = scoped["second"]["locations"][0]["range"]
        assert first and second and int(first["end"], 16) <= int(second["start"], 16), scoped
        at_scope = {"jsonrpc": "2.0", "id": 10, "method": "tools/call",
                    "params": {"name": "lens_get_debug_variables",
                               "arguments": {"address": hex(scoped_address), "at": second["start"]}}}
        output = subprocess.check_output([lens, "mcp", str(binary), "--headless"],
            input=json.dumps(at_scope) + "\n", text=True)
        active = json.loads(json.loads(output)["result"]["content"][0]["text"])["variables"]
        assert "first" not in {v["name"] for v in active} and "second" in {v["name"] for v in active}, active
        requests = [
            {"jsonrpc": "2.0", "id": i, "method": "tools/call",
             "params": {"name": "lens_get_debug_variables", "arguments": arguments}}
            for i, arguments in enumerate([{"address": hex(address)},
                                           {"address": hex(address), "offset": 1, "limit": 1},
                                           {"address": hex(address), "at": "0x0"}], 1)
        ]
        output = subprocess.run([lens, "mcp", str(binary), "--headless"], check=True,
                                input="".join(json.dumps(r) + "\n" for r in requests),
                                capture_output=True, text=True)
        responses = [json.loads(line)["result"] for line in output.stdout.splitlines()]
        assert not responses[0]["isError"], responses
        data = json.loads(responses[0]["content"][0]["text"])
        assert data["source"] == "DWARF" and data["total"] >= 2, data
        variables = {v["name"]: v for v in data["variables"]}
        assert variables["x"]["parameter"] and not variables["value"]["parameter"], data
        assert all(v["locations"] for v in variables.values()), data
        assert any(len(v["locations"]) > 1 for v in variables.values()), data
        page = json.loads(responses[1]["content"][0]["text"])
        assert page["total"] == data["total"] and len(page["variables"]) == 1, page
        assert responses[2]["isError"], responses[2]
        ranged = next(loc["range"] for v in variables.values() for loc in v["locations"] if loc["range"])
        request = {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                   "params": {"name": "lens_get_debug_variables",
                              "arguments": {"address": hex(address), "at": ranged["start"]}}}
        output = subprocess.check_output([lens, "mcp", str(binary), "--headless"],
                                         input=json.dumps(request) + "\n", text=True)
        filtered = json.loads(json.loads(output)["result"]["content"][0]["text"])
        assert filtered["total"] >= 1, filtered
        for variable in filtered["variables"]:
            for location in variable["locations"]:
                bounds = location["range"]
                assert bounds is None or int(bounds["start"], 16) <= int(ranged["start"], 16) < int(bounds["end"], 16), location
        if args.window:
            bridge = root / "bridge"
            bridge.mkdir(mode=0o700)
            env = dict(os.environ, HOME=tmp, USERPROFILE=tmp, XDG_CONFIG_HOME=tmp, APPDATA=tmp)
            window = subprocess.Popen([lens, str(binary), "--ui-bridge", str(bridge), "--own-ui-bridge"], env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                deadline = time.monotonic() + 40
                while time.monotonic() < deadline:
                    try:
                        if json.loads((bridge / "state.json").read_text()).get("connected"):
                            break
                    except (OSError, ValueError):
                        pass
                    assert window.poll() is None, "Lens window exited"
                    time.sleep(0.1)
                else:
                    raise TimeoutError("Lens window did not connect")

                def call(name, arguments):
                    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": name, "arguments": arguments}}
                    proc = subprocess.run([lens, "mcp", str(binary), "--bridge", str(bridge)], env=env,
                                          input=json.dumps(request) + "\n", capture_output=True,
                                          text=True, timeout=60, check=True)
                    result = json.loads(proc.stdout.splitlines()[0])["result"]
                    assert not result["isError"], result
                    return result["content"][0]

                call("lens_goto", {"address": hex(address), "view": "pseudo"})
                call("lens_set_workspace", {"debug_variable_index": 0})
                for _ in range(30):
                    state = json.loads(call("lens_get_app_state", {})["text"])
                    if state["workspace"]["debug_variables"] and 0 in state["workspace"]["debug_variable_indices"]:
                        break
                    time.sleep(0.1)
                else:
                    raise AssertionError(state)
                assert state["workspace"]["outline"], state
                time.sleep(0.5)
                if args.screenshot:
                    image = call("lens_get_window_screenshot", {})
                    args.screenshot.write_bytes(base64.b64decode(image["data"]))
                call("lens_set_workspace", {"debug_variables": False})
            finally:
                window.terminate()
                window.wait(timeout=10)
        print("MCP optimized DWARF variable locations passed")


if __name__ == "__main__":
    main()
