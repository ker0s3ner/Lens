"""Recompile x86 flags consumed on both sides of a branch."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", required=True, type=Path)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="lens-cross-flags-") as tmp:
        root = Path(tmp)
        source, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        source.write_text('''
__attribute__((noinline,used)) int chained_flags(int a, int b) {
    int result;
    __asm__ volatile ("cmpl %%esi, %%edi; jle 1f; setg %%al; movzbl %%al, %%eax; jmp 2f; "
                      "1: setl %%al; movzbl %%al, %%eax; 2:"
                      : "=a"(result) : "D"(a), "S"(b) : "cc");
    return result;
}
__attribute__((noinline,used)) int merged_flags(int a, int b) {
    int result;
    __asm__ volatile ("cmpl %%esi, %%edi; jl 1f; jmp 2f; 1: nop; 2: setl %%al; movzbl %%al, %%eax"
                      : "=a"(result) : "D"(a), "S"(b) : "cc");
    return result;
}
__attribute__((noinline,used)) int clobbered_operand(int a, int b) {
    int result;
    __asm__ volatile ("cmpl %%esi, %%edi; jl 1f; movl $0, %%edi; jmp 2f; 1: nop; 2: setl %%al; movzbl %%al, %%eax"
                      : "=a"(result), "+D"(a) : "S"(b) : "cc");
    return result;
}
__attribute__((noinline,used)) int changed_flags(int a, int b) {
    int result;
    __asm__ volatile ("cmpl %%esi, %%edi; jl 1f; addl $1, %%edi; jmp 2f; 1: nop; 2: setl %%al; movzbl %%al, %%eax"
                      : "=a"(result), "+D"(a) : "S"(b) : "cc");
    return result;
}
__attribute__((noinline,used)) int memory_flags(int *a, int b) {
    int result;
    __asm__ volatile ("cmpl %%esi, (%%rdi); jl 1f; movl $0, (%%rdi); jmp 2f; 1: nop; 2: setl %%al; movzbl %%al, %%eax"
                      : "=a"(result) : "D"(a), "S"(b) : "cc", "memory");
    return result;
}
int main(void) { return 0; }
''')
        for opt in ("-O0", "-O2"):
            subprocess.run([args.cc, "-arch", "x86_64", opt, "-g", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, "-arch", "x86_64", "-g", str(obj), "-o", str(binary)], check=True)
            subprocess.run(["dsymutil", str(binary)], check=True)
            report = json.loads(subprocess.check_output([str(args.lens.resolve()), str(binary), "--json"], text=True))
            clobbered = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "changed_flags")
            unknown = subprocess.check_output([str(args.lens.resolve()), str(binary), "--decompile", hex(clobbered)], text=True)
            assert "/* flags" in unknown, unknown
            for function, expected in (("chained_flags", "values[i] != values[j]"),
                                       ("merged_flags", "values[i] < values[j]"),
                                       ("clobbered_operand", "values[i] < values[j]")):
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == function)
                code = subprocess.check_output([str(args.lens.resolve()), str(binary), "--decompile", hex(address)], text=True)
                assert "/* flags" not in code, code
                name = re.search(r"(_?" + function + r")\(", code).group(1)
                harness = root / "check.c"
                harness.write_text("#include <stdint.h>\n" + code + f'''
int main(void) {{
    int values[] = {{-2147483647-1, -3, -1, 0, 1, 7, 2147483647}};
    for (unsigned i=0; i<7; ++i) for (unsigned j=0; j<7; ++j)
        if ({name}(values[i], values[j]) != ({expected})) return 1;
    return 0;
}}
''')
                executable = root / "check"
                subprocess.run([args.cc, "-O0", str(harness), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
            address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "memory_flags")
            code = subprocess.check_output([str(args.lens.resolve()), str(binary), "--decompile", hex(address)], text=True)
            assert "/* flags" not in code, code
            name = re.search(r"(_?memory_flags)\(", code).group(1)
            harness.write_text("#include <stdint.h>\n" + code + f'''
int main(void) {{
    int values[] = {{-2147483647-1, -3, 0, 1, 7, 2147483647}};
    for (unsigned i=0; i<6; ++i) for (unsigned j=0; j<6; ++j) {{
        int x = values[i], result = {name}(&x, values[j]);
        if (result != (values[i] < values[j]) || x != (values[i] < values[j] ? values[i] : 0)) return 1;
    }}
    return 0;
}}
''')
            subprocess.run([args.cc, "-O0", str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
    print("Cross-block x86 comparison flags passed")


if __name__ == "__main__":
    main()
