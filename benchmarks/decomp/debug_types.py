"""Verify DWARF signatures and array access in a real binary."""
import argparse
import json
import platform
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang++")
    parser.add_argument("--arch")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-debug-types-") as tmp:
        root = Path(tmp)
        obj, binary = root / "fixture.o", root / "fixture"
        arch = ["-arch", args.arch] if args.arch else []
        subprocess.run([args.cc, *arch, "-O0", "-g", "-c",
                        str(Path(__file__).with_name("debug_types.cpp")), "-o", str(obj)], check=True)
        subprocess.run([args.cc, *arch, "-g", str(obj), "-o", str(binary)], check=True)
        if sys.platform == "darwin":
            subprocess.run(["dsymutil", str(binary)], check=True)
        analysis = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        prototypes = [row["text"] for row in analysis["debug_prototype_records"]]
        globals_ = analysis["debug_global_data_types"]
        record = next(row for row in analysis["debug_type_records"] if row["name"] == "LensDeclarators")
        fields = {field["name"]: field for field in record["fields"]}
        null_record = next(row for row in analysis["debug_type_records"] if row["name"] == "LensNullRecord")
        null_fields = {field["name"]: field for field in null_record["fields"]}
        assert null_fields["value"]["ty"] in ("decltype(nullptr)", "std::nullptr_t", "nullptr_t"), null_record
        assert null_fields["value"]["size"] == null_fields["number"]["off"] == analysis["bits"] // 8, null_record
        assert fields["values"]["ty"] == "int[3]", fields
        assert fields["callback"]["ty"] == "int (*)(int)", fields
        assert fields["callbacks"]["ty"] == "int (*[3])(int)", fields
        assert fields["flags"]["bit_width"] == 3, fields
        wide = next(row for row in analysis["debug_type_records"] if row["name"] == "LensWide")
        assert {item["name"]: item["value"] for item in wide["enum_values"]} == {
            "Low": 1, "High": 1 << 63, "Max": (1 << 64) - 1}, wide
        for suffix, expected in (("lens_volatile_value", "volatile int"),
                                 ("lens_const_pointer", "int * const"),
                                 ("lens_cv_pointee", "const volatile int *"),
                                 ("lens_const_callback", "int (* const)(int)"),
                                 ("lens_callback_slot", "int (**)(int)"),
                                 ("lens_row_slot", "const int (**)[4]"),
                                 ("lens_const_callback_slot", "int (* const *)(int)"),
                                 ("lens_callbacks", "int (*[2][3])(int)"),
                                 ("lens_const_callbacks", "int (* const[2])(int)")):
            assert any(row["name"].endswith(suffix) and row["type"] == expected
                       for row in globals_), globals_
        assert any(re.search(r"int lens_callback\(int \(\*fn\)\(int\), int value\)", p)
                   for p in prototypes), prototypes
        assert any(re.search(r"int lens_callback_multi\(int \(\*fn\)\(int, const char \*, long\), int value\)", p)
                   for p in prototypes), prototypes
        assert any(row["name"].endswith("lens_matrix") and row["type"] == "int[2][3]"
                   for row in globals_), globals_
        assert any(re.search(r"int lens_ref\(int &&value\)", p) for p in prototypes), prototypes
        assert any("int lens_lref(const int &value)" in p for p in prototypes), prototypes
        assert any("int lens_array_ref(int (&values)[4], int index)" in p for p in prototypes), prototypes
        assert any("int lens_callback_ref(int (&callback)(int), int value)" in p for p in prototypes), prototypes
        assert any("const int & lens_return_ref(const int &value)" in p for p in prototypes), prototypes
        assert any(re.search(r"int lens_row\(const int \(\*rows\)\[4\], int index\)", p)
                   for p in prototypes), prototypes
        assert any(re.search(r"int lens_nested_callback\(int \(\*outer\)\(int \(\*\)\(int\)\), int \(\*inner\)\(int\)\)", p)
                   for p in prototypes), prototypes
        assert any("int (*lens_return_callback(int (*callback)(int)))(int)" in p
                   for p in prototypes), prototypes
        functions = {f["name"].lstrip("_"): f["start"] for f in analysis["function_records"]}
        callback_code = subprocess.check_output(
            [lens, str(binary), "--decompile", hex(functions["lens_return_callback"])], text=True)
        assert re.search(r"int \(\*_*lens_return_callback\(int \(\*callback\)\(int\)\)\)\(int\)",
                         callback_code), callback_code
        callback_harness = root / "callback.c"
        callback_name = "_lens_return_callback" if sys.platform == "darwin" else "lens_return_callback"
        callback_harness.write_text(callback_code + """
static int plus_one(int x) { return x + 1; }
int main(void) {
    return CALLBACK_NAME(plus_one)(41) != 42;
}
""".replace("CALLBACK_NAME", callback_name))
        callback_executable = root / "callback"
        subprocess.run([args.cc, "-x", "c", str(callback_harness), "-o", str(callback_executable)], check=True)
        subprocess.run([str(callback_executable)], check=True)
        for name, signature in (("lens_callback", r"int \(\*fn\)\(int\)"),
                                ("lens_ref", r"int \*value"),
                                ("lens_row", r"const int \(\*rows\)\[4\]")):
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
            assert re.search(signature, code.splitlines()[0]), code
            if name == "lens_row":
                harness = root / "recompiled.cpp"
                harness.write_text("""#include <cstdint>
""" + code + """
int main() {
    const int rows[3][4] = {{1, 2, 31, 4}, {5, 6, -72, 8}, {9, 10, 93, 12}};
    for (int i = 0; i < 3; ++i)
        if (_lens_row(rows, i) != rows[i][2]) return 1;
    return 0;
}
""")
                executable = root / "recompiled"
                subprocess.run([args.cc, "-O0", str(harness), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
        for name, declaration, call in (
            ("lens_ref", "", "int x = 40; return FN(&x) != 41;"),
            ("lens_lref", "", "const int x = 40; return FN(&x) != 42;"),
            ("lens_array_ref", "", "int x[4] = {3, 5, 7, 11}; return FN(&x, 2) != 7;"),
            ("lens_callback_ref", "static int cb(int x) { return x * 3; }", "return FN(cb, 7) != 21;"),
            ("lens_return_ref", "", "const int x = 19; return FN(&x) != &x;"),
        ):
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
            emitted = re.search(r"(_?" + name + r")\(", code).group(1)
            harness = root / "reference.cpp"
            harness.write_text("#include <cstdint>\n" + declaration + "\n" + code +
                               "\nint main() { " + call.replace("FN", emitted) + " }\n")
            executable = root / "reference-check"
            subprocess.run([args.cc, "-O0", str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
        if (args.arch or platform.machine()).lower() in ("arm64", "aarch64"):
            optimized_obj, optimized = root / "optimized.o", root / "optimized"
            subprocess.run([args.cc, *arch, "-O2", "-g", "-c",
                            str(Path(__file__).with_name("debug_types.cpp")), "-o", str(optimized_obj)], check=True)
            subprocess.run([args.cc, *arch, "-g", str(optimized_obj), "-o", str(optimized)], check=True)
            if sys.platform == "darwin":
                subprocess.run(["dsymutil", str(optimized)], check=True)
            report = json.loads(subprocess.check_output([lens, str(optimized), "--json"], text=True))
            function = next(f for f in report["function_records"] if f["name"].lstrip("_") == "lens_after_pair")
            code = subprocess.check_output([lens, str(optimized), "--decompile", hex(function["start"])], text=True)
            assert "return tail + 3;" in code, code
            name = re.search(r"(_?lens_after_pair)\(", code).group(1)
            harness = root / "pair.c"
            harness.write_text("#include <stdint.h>\nstruct LensPair { uint64_t first, second; };\n" + code +
                               f"int main(void) {{ struct LensPair p = {{11, 22}}; return {name}(p, 39) != 42; }}\n")
            executable = root / "pair-check"
            subprocess.run([args.cc, "-x", "c", str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
            for function_name, declaration, stub, call in (
                ("lens_callback_record", "struct LensFloatPair { float first, second; };",
                 "static float cb(struct LensFloatPair p, float x) { return p.first + 2*p.second + x; }",
                 "struct LensFloatPair p = {2, 3}; return FN(cb, p, 4) != 13;"),
                ("lens_callback_tail_record", "struct LensFloatPair { float first, second; };",
                 "static float cb(struct LensFloatPair p, float x) { return p.first + 2*p.second + x; }",
                 "struct LensFloatPair p = {2, 3}; return FN(cb, p, 4) != 12;"),
                ("lens_callback_tail_stack_record", "struct LensFloatPair { float first, second; };",
                 "static float cb(float a, float b, float c, float d, float e, float f, float g, float h, "
                 "struct LensFloatPair p) { return a+2*b+3*c+4*d+5*e+6*f+7*g+8*h+9*p.first+10*p.second; }",
                 "struct LensFloatPair p = {9, 10}; return FN(cb, 1,2,3,4,5,6,7,8,p) != 385;"),
                ("lens_callback_pair", "#include <stdint.h>\nstruct LensPair { uint64_t first, second; };",
                 "static struct LensPair cb(uint64_t a, uint64_t b) { return (struct LensPair){a*2, b*2}; }",
                 "struct LensPair r = FN(cb, 7, 9); return r.first != 14 || r.second != 21;"),
            ):
                function = next(f for f in report["function_records"] if f["name"].lstrip("_") == function_name)
                code = subprocess.check_output([lens, str(optimized), "--decompile", hex(function["start"])], text=True)
                name = re.search(r"(_?" + function_name + r")\(", code).group(1)
                harness.write_text(declaration + "\n" + stub + "\n" + code + "\nint main(void) { " + call.replace("FN", name) + " }\n")
                subprocess.run([args.cc, "-x", "c", str(harness), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
            for function_name, stub, call in (
                ("lens_invoke_callback",
                 "static int cb(int x, float y) { return x * 2 + (int)y; }",
                 "return FN(cb, 7, 3.0f) != 18;"),
                ("lens_invoke_float_callback",
                 "static float cb(float x, int n) { return x * n; }",
                 "return FN(cb, 2.5f, 4) != 11.0f;"),
                ("lens_callback_tail",
                 "static int cb(int x, float y) { return x * 2 + (int)y; }",
                 "return FN(cb, 7, 3.0f) != 17;"),
                ("lens_callback_tail_float",
                 "static float cb(float x, int n) { return x * n; }",
                 "return FN(cb, 2.5f, 4) != 10.0f;"),
                ("lens_callback_tail_stack_float",
                 "static float cb(float a, float b, float c, float d, float e, float f, float g, float h, float i) "
                 "{ return a+2*b+3*c+4*d+5*e+6*f+7*g+8*h+9*i; }",
                 "return FN(cb, 1,2,3,4,5,6,7,8,9) != 285;"),
                ("lens_callback_tail_stack_int",
                 "static int64_t cb(int64_t a, int64_t b, int64_t c, int64_t d, int64_t e, "
                 "int64_t f, int64_t g, int64_t h, int64_t i) { return a+2*b+3*c+4*d+5*e+6*f+7*g+8*h+9*i; }",
                 "return FN(cb, 1,2,3,4,5,6,7,8,9) != 285;"),
            ):
                function = next(f for f in report["function_records"] if f["name"].lstrip("_") == function_name)
                code = subprocess.check_output([lens, str(optimized), "--decompile", hex(function["start"])], text=True)
                name = re.search(r"(_?" + function_name + r")\(", code).group(1)
                harness.write_text("#include <stdint.h>\n" + stub + "\n" + code + "\nint main(void) { " + call.replace("FN", name) + " }\n")
                subprocess.run([args.cc, "-x", "c", str(harness), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
            for function_name, declaration, expression, call in (
                ("lens_float_pair", "struct LensFloatPair { float first, second; };",
                 ("pair.first", "pair.second"), "struct LensFloatPair p = {2, 3}; return FN(p, 4) != 9;"),
                ("lens_double_quad", "struct LensDoubleQuad { double a, b, c, d; };",
                 ("quad.a", "quad.d"), "struct LensDoubleQuad p = {2, 3, 4, 5}; return FN(p, 4) != 11;"),
                ("lens_nested_float", "struct LensFloatPair { float first, second; }; "
                 "struct LensNestedFloat { struct LensFloatPair left, right; };",
                 ("value.left.second", "value.right.first"),
                 "struct LensNestedFloat p = {{1, 2}, {3, 4}}; return FN(p, 5) != 10;"),
                ("lens_float_array", "struct LensFloatArray { float values[2][2]; };",
                 ("value.values[0][1]", "value.values[1][0]"),
                 "struct LensFloatArray p = {{{1, 2}, {3, 4}}}; return FN(p, 5) != 10;"),
                ("lens_pair_array", "struct LensFloatPair { float first, second; }; "
                 "struct LensPairArray { struct LensFloatPair pairs[2]; };",
                 ("value.pairs[0].second", "value.pairs[1].first"),
                 "struct LensPairArray p = {{ {1, 2}, {3, 4} }}; return FN(p, 5) != 10;"),
            ):
                function = next(f for f in report["function_records"] if f["name"].lstrip("_") == function_name)
                code = subprocess.check_output([lens, str(optimized), "--decompile", hex(function["start"])], text=True)
                assert all(field in code for field in expression), code
                name = re.search(r"(_?" + function_name + r")\(", code).group(1)
                harness.write_text("#include <stdint.h>\n" + declaration + "\n" + code + "\nint main(void) { " + call.replace("FN", name) + " }\n")
                subprocess.run([args.cc, "-x", "c", str(harness), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
            for function_name, declaration, call in (
                ("lens_stack_float", "struct LensFloatPair { float first, second; };",
                 "struct LensFloatPair p = {2, 3}; return FN(1,2,3,4,5,6,7,8,p,4) != 45;"),
                ("lens_stack_record", "#include <stdint.h>\nstruct LensSmallRecord { int16_t a; uint8_t b, c; }; "
                 "struct LensNestedReturn { struct LensSmallRecord items[2]; uint64_t tail; };",
                 "struct LensNestedReturn p = {{{-10, 20, 30}, {-40, 50, 60}}, 700}; "
                 "return FN(1,2,3,4,5,6,7,8,p,9) != 795;"),
                ("lens_sum_record_array", "#include <stdint.h>\nstruct LensSmallRecord { int16_t a; uint8_t b, c; }; "
                 "struct LensNestedReturn { struct LensSmallRecord items[2]; uint64_t tail; };",
                 "struct LensNestedReturn p = {{{-10, 20, 30}, {-40, 50, 60}}, 700}; "
                 "return FN(p, 9) != 739;"),
                ("lens_make_record_array", "#include <stdint.h>\nstruct LensSmallRecord { int16_t a; uint8_t b, c; }; "
                 "struct LensNestedReturn { struct LensSmallRecord items[2]; uint64_t tail; };",
                 "struct LensNestedReturn r = FN(-10, 20, 30, -40, 50, 60, 700); "
                 "return r.items[0].a != -10 || r.items[0].b != 20 || r.items[0].c != 30 || "
                 "r.items[1].a != -40 || r.items[1].b != 50 || r.items[1].c != 60 || r.tail != 700;"),
                ("lens_make_mixed", "#include <stdint.h>\nstruct LensMixedReturn { int8_t a; uint8_t b; int16_t c; uint32_t d; uint64_t e; };",
                 "struct LensMixedReturn r = FN(-3, 250, -1234, 4000000000U, 123); "
                 "return r.a != -3 || r.b != 250 || r.c != -1234 || r.d != 4000000000U || r.e != 123;"),
                ("lens_make_words", "#include <stdint.h>\nstruct LensPair { uint64_t first, second; };",
                 "struct LensPair r = FN(10, 20); return r.first != 11 || r.second != 22;"),
                ("lens_make_doubles", "struct LensDoubleQuad { double a, b, c, d; };",
                 "struct LensDoubleQuad r = FN(1, 2, 3, 4); return r.a != 1 || r.b != 2 || r.c != 3 || r.d != 4;"),
                ("lens_make_float_pair", "struct LensFloatPair { float first, second; };",
                 "struct LensFloatPair r = FN(2, 3); return r.first != 3 || r.second != 5;"),
                ("lens_make_nested", "struct LensFloatPair { float first, second; }; "
                 "struct LensNestedFloat { struct LensFloatPair left, right; };",
                 "struct LensNestedFloat r = FN(1, 2, 3, 4); "
                 "return r.left.first != 1 || r.left.second != 2 || r.right.first != 3 || r.right.second != 4;"),
            ):
                function = next(f for f in report["function_records"] if f["name"].lstrip("_") == function_name)
                code = subprocess.check_output([lens, str(optimized), "--decompile", hex(function["start"])], text=True)
                name = re.search(r"(_?" + function_name + r")\(", code).group(1)
                harness.write_text("#include <stdint.h>\n" + declaration + "\n" + code + "\nint main(void) { " + call.replace("FN", name) + " }\n")
                subprocess.run([args.cc, "-x", "c", str(harness), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
            for function_name, declaration, stub, call in (
                ("lens_tail_stack_forward", "struct LensFloatPair { float first, second; };",
                 "float lens_stack_float(float a, float b, float c, float d, float e, float f, "
                 "float g, float h, struct LensFloatPair p, float x) "
                 "{ return a+2*b+3*c+4*d+5*e+6*f+7*g+8*h+9*p.first+10*p.second+11*x; }",
                 "struct LensFloatPair p = {9, 10}; return FN(1,2,3,4,5,6,7,8,p,11) != 506;"),
                ("lens_tail_record_forward",
                 "struct LensSmallRecord { int16_t a; uint8_t b, c; }; "
                 "struct LensNestedReturn { struct LensSmallRecord items[2]; uint64_t tail; };",
                 "int64_t lens_stack_record(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, "
                 "uint64_t f, uint64_t g, uint64_t h, struct LensNestedReturn v, int64_t x) "
                 "{ return a+2*b+3*c+4*d+5*e+6*f+7*g+8*h + v.items[0].a + v.items[1].c + (int64_t)v.tail + x; }",
                 "struct LensNestedReturn p = {{{-10,20,30},{-40,50,60}},700}; "
                 "return FN(1,2,3,4,5,6,7,8,p,9) != 963;"),
                ("lens_send_stack_float", "struct LensFloatPair { float first, second; };",
                 "float lens_stack_float(float a, float b, float c, float d, float e, float f, "
                 "float g, float h, struct LensFloatPair p, float x) { return a+b+c+d+e+f+g+h+p.first+p.second+x; }",
                 "struct LensFloatPair p = {2.25f, 3.5f}; return FN(p, 4.5f) != 47.25f;"),
                ("lens_send_stack_record",
                 "#include <stdint.h>\nstruct LensSmallRecord { int16_t a; uint8_t b, c; }; "
                 "struct LensNestedReturn { struct LensSmallRecord items[2]; uint64_t tail; };",
                 "int64_t lens_stack_record(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, "
                 "uint64_t f, uint64_t g, uint64_t h, struct LensNestedReturn v, int64_t x) "
                 "{ return a+b+c+d+e+f+g+h + v.items[0].a + v.items[1].c + (int64_t)v.tail + x; }",
                 "struct LensNestedReturn p = {{{-10, 20, 30}, {-40, 50, 60}}, 700}; return FN(p, 9) != 796;"),
                ("lens_adjust_record_result",
                 "#include <stdint.h>\nstruct LensSmallRecord { int16_t a; uint8_t b, c; }; "
                 "struct LensNestedReturn { struct LensSmallRecord items[2]; uint64_t tail; };",
                 "struct LensNestedReturn lens_make_record_array(int16_t a, uint8_t b, uint8_t c, "
                 "int16_t d, uint8_t e, uint8_t f, uint64_t tail) { "
                 "struct LensNestedReturn r = {{{a,b,c},{d,e,f}},tail}; return r; }",
                 "struct LensNestedReturn r = FN(-10, 20, 30, -40, 50, 60, 700); "
                 "return r.items[0].a != -10 || r.items[1].c != 60 || r.tail != 701;"),
                ("lens_adjust_float_result", "struct LensFloatPair { float first, second; };",
                 "struct LensFloatPair lens_make_float_pair(float a, float b) { "
                 "struct LensFloatPair r = {a + 1, b + 2}; return r; }",
                 "struct LensFloatPair r = FN(2, 3); return r.first != 6 || r.second != 5;"),
                ("lens_forward_record_array",
                 "#include <stdint.h>\nstruct LensSmallRecord { int16_t a; uint8_t b, c; }; "
                 "struct LensNestedReturn { struct LensSmallRecord items[2]; uint64_t tail; };",
                 "int64_t lens_sum_record_array(struct LensNestedReturn v, int64_t x) { "
                 "return v.items[0].a + v.items[0].b + v.items[1].a + v.items[1].c + (int64_t)v.tail + x; }",
                 "struct LensNestedReturn p = {{{-10, 20, 30}, {-40, 50, 60}}, 700}; return FN(p, 9) != 740;"),
                ("lens_forward_float_pair", "struct LensFloatPair { float first, second; };",
                 "float lens_float_pair(struct LensFloatPair p, float x) { return p.first + p.second + x; }",
                 "struct LensFloatPair p = {2, 3}; return FN(p, 4) != 10;"),
            ):
                function = next(f for f in report["function_records"] if f["name"].lstrip("_") == function_name)
                code = subprocess.check_output([lens, str(optimized), "--decompile", hex(function["start"])], text=True)
                name = re.search(r"(_?" + function_name + r")\(", code).group(1)
                harness.write_text("#include <stdint.h>\n" + declaration + "\n" + stub + "\n" + code + "\nint main(void) { " + call.replace("FN", name) + " }\n")
                subprocess.run([args.cc, "-x", "c", str(harness), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
            function = next(f for f in report["function_records"] if f["name"].lstrip("_") == "lens_pair_sum")
            code = subprocess.check_output([lens, str(optimized), "--decompile", hex(function["start"])], text=True)
            assert "pair.first" in code and "pair.second" in code, code
            name = re.search(r"(_?lens_pair_sum)\(", code).group(1)
            harness.write_text("#include <stdint.h>\nstruct LensPair { uint64_t first, second; };\n" + code +
                               f"int main(void) {{ struct LensPair p = {{11, 22}}; return {name}(p, 9) != 42; }}\n")
            subprocess.run([args.cc, "-x", "c", str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
    print("DWARF signatures and recompiled array access passed")


if __name__ == "__main__":
    main()
