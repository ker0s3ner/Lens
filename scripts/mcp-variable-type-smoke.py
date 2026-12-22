"""Verify variable type annotations through an isolated headless MCP session."""
import argparse
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-mcp-types-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("volatile int global_counter = 7;\n"
                          "__attribute__((noinline,used)) int read_global(void) { return global_counter; }\n"
                          "__attribute__((noinline,used)) int lens_probe(int x) { return x + 1; }\n"
                          "__attribute__((noinline,used)) int local_probe(int x) { volatile int tmp = x + 3; volatile int twice = tmp * 2; return twice; }\n"
                          "__attribute__((noinline,used)) int array_probe(int x, unsigned i) { int a[4] = {x,x+1,x+2,x+3}; return a[i & 3]; }\n"
                          "int main(void) { return lens_probe(2); }\n")
        subprocess.run([args.cc, "-O0", str(source), "-o", str(binary)], check=True)
        env = dict(os.environ, HOME=tmp, USERPROFILE=tmp, XDG_CONFIG_HOME=tmp, APPDATA=tmp)
        analysis = json.loads(subprocess.check_output([lens, str(binary), "--json"], env=env, text=True))
        function = next(f for f in analysis["function_records"] if f["name"].lstrip("_") == "lens_probe")
        address = hex(function["start"])
        local_address = hex(next(f["start"] for f in analysis["function_records"]
                                 if f["name"].lstrip("_") == "local_probe"))
        global_address = hex(next(n["address"] for n in analysis["name_records"]
                                  if n["name"].lstrip("_") == "global_counter"))
        global_reader = hex(next(f["start"] for f in analysis["function_records"]
                                 if f["name"].lstrip("_") == "read_global"))

        def session(calls):
            requests = [{"jsonrpc": "2.0", "id": 0, "method": "initialize",
                         "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                    "clientInfo": {"name": "type-smoke", "version": "1"}}}]
            requests += [{"jsonrpc": "2.0", "id": i + 1, "method": "tools/call",
                          "params": {"name": name, "arguments": arguments}}
                         for i, (name, arguments) in enumerate(calls)]
            proc = subprocess.run([lens, "mcp", str(binary), "--headless"], env=env,
                                  input="".join(json.dumps(r) + "\n" for r in requests),
                                  capture_output=True, text=True, timeout=120, check=True)
            return [json.loads(line)["result"] for line in proc.stdout.splitlines()][1:]

        def call(tool, **arguments):
            return tool, arguments

        array_address = hex(next(f["start"] for f in analysis["function_records"]
                                 if f["name"].lstrip("_") == "array_probe"))
        array_vars = session([call("lens_get_function_variables", address=array_address)])[0]
        array_var = next(v["variable"] for v in json.loads(array_vars["content"][0]["text"])["variables"]
                         if v["variable"].startswith("stack_array_"))
        array_type = lambda ty: call("lens_set_variable_type", address=array_address, variable=array_var, type=ty)
        array_dec = call("lens_decompile_function", address=array_address)
        array_results = session([array_type("int32_t[4]"), array_dec, array_type("int32_t[8]"),
                                 array_type(""), array_dec])
        assert [r["isError"] for r in array_results] == [False, False, True, False, False], array_results
        assert f"int32_t {array_var}[4]" in array_results[1]["content"][0]["text"], array_results[1]
        assert f"uint32_t {array_var}[4]" in array_results[4]["content"][0]["text"], array_results[4]

        variables = call("lens_get_function_variables", address=local_address)
        initial = session([variables])[0]
        assert not initial["isError"], initial
        locals_ = json.loads(initial["content"][0]["text"])["variables"]
        assert locals_, locals_
        pages = session([call("lens_get_function_variables", address=local_address, offset=i, limit=1)
                         for i in range(len(locals_))])
        assert all(not page["isError"] for page in pages), pages
        decoded = [json.loads(page["content"][0]["text"]) for page in pages]
        assert [v for page in decoded for v in page["variables"]] == locals_, decoded
        assert not decoded[-1]["has_more"] and decoded[0]["total"] == len(locals_), decoded
        variable = locals_[0]["variable"]
        results = session([call("lens_rename_variable", address=local_address, variable=variable, name="reviewed_local"),
                           call("lens_set_variable_type", address=local_address, variable=variable, type="uint32_t"), variables])
        assert all(not r["isError"] for r in results), results
        updated = json.loads(results[2]["content"][0]["text"])["variables"]
        assert any(v["variable"] == variable and v["name"] == "reviewed_local" and
                   v["type"] == "uint32_t" and v["type_source"] == "annotation" for v in updated), updated

        set_name = lambda name: call("lens_set_address_name", address=global_address, name=name)
        read_global = call("lens_decompile_function", address=global_reader)
        results = session([set_name("reviewed_counter"), read_global])
        assert all(not r["isError"] for r in results), results
        assert "reviewed_counter" in results[1]["content"][0]["text"], results
        results = session([read_global, set_name(""), read_global,
                           call("lens_set_address_name", address="0x1", name="invalid")])
        assert not results[0]["isError"] and not results[1]["isError"] and not results[2]["isError"] and results[3]["isError"], results
        assert "reviewed_counter" in results[0]["content"][0]["text"], results[0]
        assert "reviewed_counter" not in results[2]["content"][0]["text"], results[2]

        rename = lambda name: call("lens_rename_variable", address=address, variable="a1", name=name)
        decompile = call("lens_decompile_function", address=address)
        results = session([rename("input_value"), rename("invalid name"), decompile])
        assert not results[0]["isError"] and results[1]["isError"] and not results[2]["isError"], results
        assert "input_value" in results[2]["content"][0]["text"], results[2]
        results = session([decompile, rename(""), decompile])
        assert all(not r["isError"] for r in results), results
        assert "input_value" in results[0]["content"][0]["text"], results[0]
        assert "input_value" not in results[2]["content"][0]["text"], results[2]

        set_type = lambda ty: call("lens_set_variable_type", address=address, variable="a1", type=ty)
        decompile = call("lens_decompile_function", address=address)
        results = session([set_type("uint32_t"), set_type("not a valid type !"), decompile])
        assert not results[0]["isError"] and results[1]["isError"] and not results[2]["isError"], results
        assert "uint32_t a1" in results[2]["content"][0]["text"], results[2]
        results = session([decompile, set_type(""), decompile])
        assert all(not r["isError"] for r in results), results
        assert "uint32_t a1" in results[0]["content"][0]["text"], results[0]
        assert "uint32_t a1" not in results[2]["content"][0]["text"], results[2]
        prototype = lambda declaration: call("lens_set_function_prototype", address=address,
                                              declaration=declaration)
        results = session([prototype("unsigned int lens_probe(unsigned int value);"),
                           prototype("int other(int x);"), decompile])
        assert not results[0]["isError"] and results[1]["isError"] and not results[2]["isError"], results
        signature = r"unsigned int _?lens_probe\(unsigned int value\)"
        assert re.search(signature, results[2]["content"][0]["text"]), results[2]
        results = session([decompile, prototype(""), decompile])
        assert all(not r["isError"] for r in results), results
        assert re.search(signature, results[0]["content"][0]["text"]), results[0]
        assert not re.search(signature, results[2]["content"][0]["text"]), results[2]
        get_signature = call("lens_get_function_signature", address=address)
        results = session([prototype("unsigned int lens_probe(unsigned int value);"), get_signature, prototype(""), get_signature])
        assert all(not r["isError"] for r in results), results
        declared = json.loads(results[1]["content"][0]["text"])
        inferred = json.loads(results[3]["content"][0]["text"])
        assert declared["return_type"] == "unsigned int" and declared["parameters"] == [
            {"type": "unsigned int", "name": "value"}], declared
        assert inferred["source"] == "inferred" and inferred["parameters"], inferred
        assert inferred["parameter_variables"][0]["variable"] == "a1", inferred
        results = session([rename("reviewed_parameter"), get_signature])
        assert all(not r["isError"] for r in results), results
        signature = json.loads(results[1]["content"][0]["text"])
        assert signature["parameter_variables"][0] == {"index": 0, "variable": "a1", "name": "reviewed_parameter"}, signature
    print("MCP variable names, types and prototypes passed validation and persistence checks")


if __name__ == "__main__":
    main()
