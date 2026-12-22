"""Recompile mixed scalar x86-64 System V pseudocode and compare results."""
import argparse
import ctypes
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    arch = ["-arch", "x86_64"] if sys.platform == "darwin" else []
    fixture = Path(__file__).with_suffix(".c")
    with tempfile.TemporaryDirectory(prefix="lens-sysv-float-") as tmp:
        root = Path(tmp)
        for optimization in ("-O0", "-O2"):
            obj, binary = root / "probe.o", root / "probe"
            subprocess.run([args.cc, *arch, optimization, "-g", "-c", str(fixture), "-o", str(obj)], check=True)
            subprocess.run([args.cc, *arch, "-g", str(obj), "-o", str(binary)], check=True)
            if sys.platform == "darwin":
                subprocess.run(["dsymutil", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            body = subprocess.check_output(
                [lens, str(binary), "--decompile", hex(functions["lens_callback_branch"])], text=True)
            symbol = re.search(r"(_?lens_callback_branch)\(", body).group(1)
            harness = root / "branch_callback.c"
            harness.write_text(
                "#include <stdint.h>\nstatic int cb(int n, float x) { return n * 3 + (int)x; }\n" + body +
                f"\nint main(void) {{ return {symbol}(cb, 0, 2.0f) != 7"
                f" || {symbol}(cb, -4, 2.0f) != -9"
                f" || {symbol}(cb, 5, 2.0f) != 18; }}\n")
            executable = root / "branch_callback"
            subprocess.run([args.cc, str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
            body = subprocess.check_output(
                [lens, str(binary), "--decompile", hex(functions["lens_callback_mutated"])], text=True)
            symbol = re.search(r"(_?lens_callback_mutated)\(", body).group(1)
            harness.write_text(
                "#include <stdint.h>\n"
                "static void lens_callback_replace(int (**slot)(int, float), int (*other)(int, float)) { *slot = other; }\n"
                "static int first(int n, float x) { return n * 3 + (int)x; }\n"
                "static int second(int n, float x) { return n * 5 + (int)x; }\n" + body +
                f"\nint main(void) {{ return {symbol}(first, second, 4, 2.0f) != 22"
                f" || {symbol}(second, first, -4, 2.0f) != -10; }}\n")
            subprocess.run([args.cc, str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
            body = subprocess.check_output(
                [lens, str(binary), "--decompile", hex(functions["lens_callback_spill_tail"])], text=True)
            symbol = re.search(r"(_?lens_callback_spill_tail)\(", body).group(1)
            harness.write_text(
                "#include <stdint.h>\n"
                "static int sink;\n"
                "static void lens_callback_touch(int n) { sink = n; }\n"
                "static int cb(int n, float x) { return n * 3 + (int)x; }\n" + body +
                f"\nint main(void) {{ return {symbol}(cb, -4, 2.0f) != -10 || sink != -4"
                f" || {symbol}(cb, 5, 2.0f) != 17 || sink != 5; }}\n")
            subprocess.run([args.cc, str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
            body = subprocess.check_output(
                [lens, str(binary), "--decompile", hex(functions["lens_callback_after_call"])], text=True)
            symbol = re.search(r"(_?lens_callback_after_call)\(", body).group(1)
            harness = root / "saved_callback.c"
            harness.write_text(
                "#include <stdint.h>\n"
                "static int sink;\n"
                "static void lens_callback_touch(int n) { sink = n; }\n"
                "static int cb(int n, float x) { return n * 3 + (int)x; }\n" + body +
                f"\nint main(void) {{ return {symbol}(cb, 0, 2.0f) != 7 || sink != 0"
                f" || {symbol}(cb, -4, 2.0f) != -9 || sink != -4"
                f" || {symbol}(cb, 5, 2.0f) != 18 || sink != 5; }}\n")
            executable = root / "saved_callback"
            subprocess.run([args.cc, str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
            body = subprocess.check_output(
                [lens, str(binary), "--decompile", hex(functions["lens_callback_same_block"])], text=True)
            symbol = re.search(r"(_?lens_callback_same_block)\(", body).group(1)
            harness.write_text(
                "#include <stdint.h>\n"
                "static int sink;\n"
                "static void lens_callback_touch(int n) { sink = n; }\n"
                "static int cb(int n, float x) { return n * 3 + (int)x; }\n" + body +
                f"\nint main(void) {{ return {symbol}(cb, -4, 2.0f) != -9 || sink != -4"
                f" || {symbol}(cb, 5, 2.0f) != 18 || sink != 5; }}\n")
            subprocess.run([args.cc, str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
            bodies = [subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                      for name in ("lens_mixed", "lens_forward", "lens_stack", "lens_stack_forward")]
            # Mach-O's displayed function names can retain the leading underscore
            # while references use the source name.
            if sys.platform == "darwin":
                bodies = [re.sub(r"(?<![\w])(lens_mixed|lens_stack)\(", r"_\1(", body) for body in bodies]
            source, library = root / "recompiled.c", root / f"recompiled{optimization}.so"
            source.write_text("#include <stdint.h>\n" + "\n".join(bodies))
            subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
            compiled = ctypes.CDLL(str(library))
            for name in ("lens_mixed", "lens_forward"):
                fn = getattr(compiled, "_" + name if sys.platform == "darwin" else name)
                fn.argtypes = [ctypes.c_int, ctypes.c_double, ctypes.c_float, ctypes.c_int]
                fn.restype = ctypes.c_double
                for n, x, y, m in ((3, 1.5, 2.25, 4), (-7, -2.0, 0.5, 9), (0, 0.0, -1.0, 0)):
                    assert fn(n, x, y, m) == x + y + n - m, (optimization, name, bodies)
            for name in ("lens_stack", "lens_stack_forward"):
                fn = getattr(compiled, "_" + name if sys.platform == "darwin" else name)
                fn.argtypes = [ctypes.c_int, ctypes.c_double] + [ctypes.c_int] * 7 + [ctypes.c_float]
                fn.restype = ctypes.c_double
                assert fn(1, 2.5, 3, 4, 5, 6, 7, 8, 9, 0.5) == 46.0, (optimization, name, bodies)
            for name, stub, invocation in (
                ("lens_callback_int", "static int cb(int n, float x) { return n * 2 + (int)x; }",
                 "return FN(cb, 7, 3.0f) != 18;"),
                ("lens_callback_double", "static double cb(double x, int n) { return x * n; }",
                 "return FN(cb, 2.5, 4) != 11.0;"),
                ("lens_callback_tail", "static int cb(int n, float x) { return n * 2 + (int)x; }",
                 "return FN(cb, 7, 3.0f) != 17;"),
                ("lens_callback_tail_double", "static double cb(double x, int n) { return x * n; }",
                 "return FN(cb, 2.5, 4) != 10.0;"),
            ):
                body = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                symbol = re.search(r"(_?" + name + r")\(", body).group(1)
                harness = root / "callback.c"
                harness.write_text(stub + "\n" + body + "\nint main(void) { " +
                                   invocation.replace("FN", symbol) + " }\n")
                executable = root / "callback"
                subprocess.run([args.cc, str(harness), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
    print("System V mixed scalar behavior passed")


if __name__ == "__main__":
    main()
