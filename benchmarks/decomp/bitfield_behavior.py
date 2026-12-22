"""Recompile bitfield loads and check that raw storage remains a scalar."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-bit-behavior-") as tmp:
        root = Path(tmp)
        source, obj, binary = root / "fixture.c", root / "fixture.o", root / "fixture"
        definition = ("struct __attribute__((packed)) Bits { unsigned a:3; signed b:5; };\n"
                      "struct __attribute__((packed)) Cross { unsigned a:3; signed b:9; unsigned c:4; };\n"
                      "struct __attribute__((packed)) Nested { struct Bits first; struct Bits items[2]; };\n")
        source.write_text(definition + """
__attribute__((noinline,used)) int raw_bits(struct Bits *p) { return *(unsigned char *)p; }
__attribute__((noinline,used)) int field_bits(struct Bits *p) { return p->a; }
__attribute__((noinline,used)) int signed_bits(struct Bits *p) { return p->b; }
__attribute__((noinline,used)) void set_bits(struct Bits *p, unsigned value) { p->a = value; }
__attribute__((noinline,used)) void set_signed_bits(struct Bits *p, int value) { p->b = value; }
__attribute__((noinline,used)) int cross_signed(struct Cross *p) { return p->b; }
__attribute__((noinline,used)) unsigned cross_last(struct Cross *p) { return p->c; }
__attribute__((noinline,used)) void cross_set(struct Cross *p, int value) { p->b = value; }
__attribute__((noinline,used)) int nested_bits(struct Nested *p) { return p->first.a; }
__attribute__((noinline,used)) void nested_set(struct Nested *p, unsigned value) { p->first.a = value; }
__attribute__((noinline,used)) int nested_index(struct Nested *p) { return p->items[1].b; }
__attribute__((noinline,used)) void nested_index_set(struct Nested *p, int value) { p->items[1].b = value; }
__attribute__((noinline,used)) int indexed_bits(struct Nested *p, unsigned i) { return p[i].items[1].b; }
__attribute__((noinline,used)) unsigned indexed_unsigned(struct Nested *p, unsigned i) { return p[i].items[1].a; }
__attribute__((noinline,used)) void indexed_set(struct Nested *p, unsigned i, int v) { p[i].items[1].b = v; }
int main(void) { struct Bits b = {5}; return raw_bits(&b) + field_bits(&b); }
""")
        for arch in ("arm64", "x86_64"):
            for opt in ("-O0", "-O2"):
                subprocess.run([args.cc, "-arch", arch, opt, "-g", "-c", str(source), "-o", str(obj)], check=True)
                subprocess.run([args.cc, "-arch", arch, "-g", str(obj), "-o", str(binary)], check=True)
                subprocess.run(["dsymutil", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
                bodies = [subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                          for name in ("raw_bits", "field_bits", "signed_bits", "set_bits", "set_signed_bits",
                                       "cross_signed", "cross_last", "cross_set", "nested_bits", "nested_set",
                                       "nested_index", "nested_index_set", "indexed_bits", "indexed_set",
                                       "indexed_unsigned")]
                if opt == "-O2":
                    assert "p->b" in bodies[2], bodies[2]
                if opt == "-O2":
                    assert "p->b" in bodies[5], bodies[5]
                if arch == "x86_64" and opt == "-O2":
                    assert ".items[1].a" in bodies[-1], bodies[-1]
                harness = root / "check.c"
                harness.write_text("#include <stdint.h>\n" + definition + "\n".join(bodies) + """
int main(void) {
    for (unsigned i = 0; i < 256; ++i) {
        unsigned char byte = i;
        struct Bits *p = (struct Bits *)&byte;
        if (_raw_bits(p) != (int)i || _field_bits(p) != (int)(i & 7)) return 1;
        int signed_value = (int)(i >> 3);
        if (signed_value & 16) signed_value -= 32;
        if (_signed_bits(p) != signed_value) return 2;
        for (unsigned v = 0; v < 16; ++v) {
            unsigned char updated = byte;
            _set_bits((struct Bits *)&updated, v);
            if (updated != ((i & 0xf8) | (v & 7))) return 3;
        }
        for (int v = -16; v < 16; ++v) {
            unsigned char updated = byte;
            _set_signed_bits((struct Bits *)&updated, v);
            if (updated != ((i & 7) | (((unsigned)v & 31) << 3))) return 4;
        }
        struct Nested nested = {0};
        *(unsigned char *)&nested.first = byte;
        if (_nested_bits(&nested) != (int)(i & 7)) return 7;
        _nested_set(&nested, 3);
        if (*(unsigned char *)&nested.first != ((i & 0xf8) | 3)) return 8;
        *(unsigned char *)&nested.items[1] = byte;
        if (_nested_index(&nested) != signed_value) return 9;
        _nested_index_set(&nested, -3);
        if (*(unsigned char *)&nested.items[1] != ((i & 7) | (29 << 3))) return 10;
        struct Nested records[2] = {0};
        *(unsigned char *)&records[1].items[1] = byte;
        if (_indexed_bits(records, 1) != signed_value) return 11;
        if (_indexed_unsigned(records, 1) != (i & 7)) return 13;
        _indexed_set(records, 1, -3);
        if (*(unsigned char *)&records[1].items[1] != ((i & 7) | (29 << 3))) return 12;
    }
    for (unsigned i = 0; i < 65536; ++i) {
        uint16_t storage = i;
        struct Cross *p = (struct Cross *)&storage;
        int signed_value = (i >> 3) & 511;
        if (signed_value & 256) signed_value -= 512;
        if (_cross_signed(p) != signed_value || _cross_last(p) != (i >> 12)) return 5;
        int value = (int)(i % 512) - 256;
        _cross_set(p, value);
        if (storage != ((i & 0xf007) | (((unsigned)value & 511) << 3))) return 6;
    }
    return 0;
}
""")
                executable = root / "check"
                subprocess.run([args.cc, "-O0", str(harness), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
                print(arch, opt, "bitfield behavior passed")


if __name__ == "__main__":
    main()
