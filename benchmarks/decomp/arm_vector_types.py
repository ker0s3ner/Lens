"""Check ARM64 vector memory is not inferred as scalar floating point."""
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
    with tempfile.TemporaryDirectory(prefix="lens-vector-types-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("""
#include <arm_neon.h>
__attribute__((noinline,used)) void add4(unsigned *o, const unsigned *a, const unsigned *b) {
    vst1q_u32(o, vaddq_u32(vld1q_u32(a), vld1q_u32(b)));
}
__attribute__((noinline,used)) unsigned sum8(const unsigned char *p) {
    return vaddlv_u8(vld1_u8(p));
}
__attribute__((noinline,used)) int max4(const int *p) { return vmaxvq_s32(vld1q_s32(p)); }
int main(void) { return 0; }
""")
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for name, helper in (("add4", "__a64_vector_add_4s"),
                             ("sum8", "__a64_vector_uaddlv_8b"),
                             ("max4", "__a64_vector_smaxv_4s")):
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
            assert helper in code and "double" not in code and "float" not in code, (name, code)
    print("ARM64 vector memory types passed")


if __name__ == "__main__":
    main()
