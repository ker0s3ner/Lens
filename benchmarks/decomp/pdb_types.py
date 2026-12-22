"""Check Windows CodeView types using a locally compiled PE/PDB fixture."""
import argparse
import ctypes
import json
import subprocess
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--link", required=True, help="Path to lld-link")
    parser.add_argument("--optimization", choices=("-O0", "-O2"), default="-O0")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="lens-pdb-types-") as tmp:
        root = Path(tmp)
        obj, exe, pdb = (root / f"fixture.{ext}" for ext in ("obj", "exe", "pdb"))
        subprocess.run([args.cc, "--target=x86_64-pc-windows-msvc", "-g", "-gcodeview",
                        args.optimization, "-c", str(Path(__file__).with_suffix(".c")), "-o", str(obj)], check=True)
        subprocess.run([args.link, "/entry:main", "/subsystem:console", "/nodefaultlib",
                        "/debug", f"/pdb:{pdb}", f"/out:{exe}", str(obj)], check=True)
        report = json.loads(subprocess.check_output([str(args.lens.resolve()), str(exe), "--json"], text=True))
        types = {row["name"]: row for row in report["debug_type_records"]}
        fields = {field["name"]: field for field in types["Item"]["fields"]}
        assert fields["count"]["ty"] == "int32_t", fields
        assert fields["values"]["ty"] == "int32_t[4]", fields
        assert fields["callback"]["ty"] == "int32_t (*)(int32_t)", fields
        globals_ = {row["name"]: row["type"] for row in report["debug_global_data_types"]}
        assert globals_["matrix"] == "int32_t[3][5]", globals_
        assert globals_["rows"] == "const int32_t (*)[4]", globals_
        prototypes = [row["text"] for row in report["debug_prototype_records"]]
        assert any("row_at(const int32_t (*p)[4], int32_t i)" in p for p in prototypes), prototypes
        assert any("invoke(int32_t (*f)(int32_t), int32_t x)" in p for p in prototypes), prototypes
        functions = {row["name"]: row["start"] for row in report["function_records"]}
        for name, signature in (("row_at", "(*p)[4]"), ("invoke", "(*f)(int32_t)")):
            code = subprocess.check_output([str(args.lens.resolve()), str(exe), "--decompile",
                                            hex(functions[name])], text=True)
            assert signature in code.splitlines()[0], code
        code = subprocess.check_output([str(args.lens.resolve()), str(exe), "--decompile",
                                        hex(functions["mixed_fp"])], text=True)
        assert "double mixed_fp(int32_t n, double x, float y)" in code, code
        caller = subprocess.check_output([str(args.lens.resolve()), str(exe), "--decompile",
                                          hex(functions["call_fp"])], text=True)
        source = root / "recompiled.c"
        stack_code = [subprocess.check_output([str(args.lens.resolve()), str(exe), "--decompile",
                                               hex(functions[name])], text=True)
                      for name in ("stack_fp", "call_stack_fp")]
        source.write_text("#include <stdint.h>\n" + "\n".join([code, caller, *stack_code]))
        library = root / "recompiled.so"
        subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
        compiled = ctypes.CDLL(str(library))
        mixed = compiled.mixed_fp
        mixed.argtypes = [ctypes.c_int32, ctypes.c_double, ctypes.c_float]
        mixed.restype = ctypes.c_double
        for n, x, y in ((7, 1.5, 2.25), (-4, -2.0, 0.5), (0, 0.0, -1.0)):
            assert mixed(n, x, y) == x + y + n, code
        compiled.call_fp.argtypes = [ctypes.c_double]
        compiled.call_fp.restype = ctypes.c_double
        for x in (-5.0, 0.0, 3.5):
            assert compiled.call_fp(x) == x + 9.0, caller
        for name in ("stack_fp", "call_stack_fp"):
            fn = getattr(compiled, name)
            fn.argtypes = [ctypes.c_int, ctypes.c_double, ctypes.c_int,
                           ctypes.c_float, ctypes.c_int, ctypes.c_double]
            fn.restype = ctypes.c_double
            assert fn(1, 2.5, 3, 0.5, 4, -2.0) == 9.0, stack_code
    print("Windows PDB types passed")


if __name__ == "__main__":
    main()
