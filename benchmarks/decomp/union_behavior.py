"""Recompile union reads recovered from exact-width unsigned members."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

DECL = """
#include <stdint.h>
union Word { uint32_t word; uint16_t half; uint8_t byte; };
struct Wrapper { uint32_t tag; union Word value; };
struct Node { uint32_t value; };
union Pointer { struct Node *node; uint32_t small; };
union Signed { int8_t byte; uint8_t raw_byte; int32_t word; uint32_t raw_word; };
union Floating { float f; uint32_t raw32; double d; uint64_t raw64; };
"""
SOURCE = DECL + """
__attribute__((noinline,used)) uint32_t read_word(union Word *p) { return p->word; }
__attribute__((noinline,used)) uint16_t read_half(union Word *p) { return p->half; }
__attribute__((noinline,used)) uint8_t read_byte(union Word *p) { return p->byte; }
__attribute__((noinline,used)) uint16_t nested_half(struct Wrapper *p) { return p->value.half; }
__attribute__((noinline,used)) struct Node *read_pointer(union Pointer *p) { return p->node; }
__attribute__((noinline,used)) uint32_t pointer_value(union Pointer *p) { return p->node->value; }
__attribute__((noinline,used)) int32_t signed_byte(union Signed *p) { return p->byte; }
__attribute__((noinline,used)) int64_t signed_word(union Signed *p) { return p->word; }
__attribute__((noinline,used)) float read_float(union Floating *p) { return p->f; }
__attribute__((noinline,used)) double read_double(union Floating *p) { return p->d; }
int main(void) { return 0; }
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    names = ("read_word", "read_half", "read_byte", "nested_half", "read_pointer", "pointer_value",
             "signed_byte", "signed_word", "read_float", "read_double")
    with tempfile.TemporaryDirectory(prefix="lens-union-") as tmp:
        root = Path(tmp)
        src, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        src.write_text(SOURCE)
        for arch in ("arm64", "x86_64"):
            for opt in ("-O0", "-O2"):
                subprocess.run([args.cc, "-arch", arch, opt, "-g", "-c", str(src), "-o", str(obj)], check=True)
                subprocess.run([args.cc, "-arch", arch, "-g", str(obj), "-o", str(binary)], check=True)
                subprocess.run(["dsymutil", str(binary)], check=True, stdout=subprocess.DEVNULL)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
                bodies = [subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
                          for name in names]
                if opt == "-O2":
                    for body, member in zip(bodies, ("word", "half", "byte", "half", "node")):
                        assert member in body and "->" in body, body
                    assert "->node->value" in bodies[5], bodies[5]
                    assert "->byte" in bodies[6], bodies[6]
                    assert "->word" in bodies[7], bodies[7]
                    assert "->f" in bodies[8], bodies[8]
                    assert "->d" in bodies[9], bodies[9]
                harness = root / "check.c"
                harness.write_text(DECL + "\n".join(bodies) + """
int main(void) {
    struct Node node = {.value = 123456};
    union Pointer pointer = {.node = &node};
    if (_read_pointer(&pointer) != &node || _pointer_value(&pointer) != node.value) return 2;
    for (unsigned i = 0; i < 256; ++i) {
        union Signed s = {.raw_word = i * 0x01010101u};
        if (_signed_byte(&s) != s.byte || _signed_word(&s) != s.word) return 3;
    }
    union Floating floating = {.raw64 = 0x3ff123456789abcdull};
    if (__builtin_bit_cast(uint64_t, _read_double(&floating)) != floating.raw64) return 4;
    floating.raw32 = 0x3f123456u;
    if (__builtin_bit_cast(uint32_t, _read_float(&floating)) != floating.raw32) return 5;
    for (uint32_t i = 0; i < 65536; ++i) {
        union Word u = {.word = i * 65537u};
        struct Wrapper w = {.value = u};
        if (_read_word(&u) != u.word || _read_half(&u) != u.half ||
            _read_byte(&u) != u.byte || _nested_half(&w) != w.value.half) return 1;
    }
    return 0;
}
""")
                exe = root / "check"
                subprocess.run([args.cc, str(harness), "-o", str(exe)], check=True)
                subprocess.run([str(exe)], check=True)
                print(arch, opt, "union behavior passed")


if __name__ == "__main__":
    main()
