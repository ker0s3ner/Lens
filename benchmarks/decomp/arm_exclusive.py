"""Check recovered ARM64 exclusive retry loops by recompiling them."""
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
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-exclusive-") as directory:
        root = Path(directory)
        cases, functions = [], []
        for width, narrow, reg in ((8, "b", "w"), (16, "h", "w"), (32, "", "w"), (64, "", "x")):
            for acquire in (False, True):
                for release in (False, True):
                    name = f"exclusive_{width}_{int(acquire)}_{int(release)}"
                    ty = f"uint{width}_t"
                    ld = ("ldaxr" if acquire else "ldxr") + narrow
                    st = ("stlxr" if release else "stxr") + narrow
                    functions.append(
                        f'__attribute__((noinline,used)) {ty} {name}({ty} *p, {ty} v) {{ '
                        f'{ty} old; uint{width if width >= 32 else 32}_t next, status; '
                        f'__asm__ volatile("1: {ld} %{reg}0, [%3]\\n add %{reg}1, %{reg}0, %{reg}4\\n '
                        f'{st} %w2, %{reg}1, [%3]\\n cbnz %w2, 1b" '
                        f': "=&r"(old), "=&r"(next), "=&r"(status) : "r"(p), "r"(v) : "memory"); return old; }}')
                    cases.append((name, width, False))
        name = "exclusive_branch"
        functions.append(
            '__attribute__((noinline,used)) uint32_t exclusive_branch(uint32_t *p, uint32_t v) { '
            'uint32_t old, next, status; '
            '__asm__ volatile("1: ldxr %w0, [%3]\\n tbz %w4, #0, 2f\\n '
            'add %w1, %w0, %w4\\n b 3f\\n 2: eor %w1, %w0, %w4\\n '
            '3: stxr %w2, %w1, [%3]\\n cbnz %w2, 1b" '
            ': "=&r"(old), "=&r"(next), "=&r"(status) : "r"(p), "r"(v) : "memory"); return old; }')
        cases.append((name, 32, True))
        functions.append(
            '__attribute__((noinline,used)) uint32_t exclusive_clear(uint32_t *p, uint32_t v) { '
            'uint32_t old, status; __asm__ volatile("ldxr %w0, [%2]\\n clrex\\n stxr %w1, %w3, [%2]" '
            ': "=&r"(old), "=&r"(status) : "r"(p), "r"(v) : "memory"); return status; }')
        functions.append(
            '__attribute__((noinline,used)) uint32_t exclusive_clear_branch(uint32_t *p, uint32_t v) { '
            'uint32_t old, status; __asm__ volatile("ldxr %w0, [%2]\\n clrex\\n '
            'cbz %w3, 1f\\n nop\\n 1: stxr %w1, %w3, [%2]" '
            ': "=&r"(old), "=&r"(status) : "r"(p), "r"(v) : "memory"); return status; }')
        functions.append(
            '__attribute__((noinline,used)) uint32_t exclusive_merge(uint32_t *p, uint32_t v) { '
            'uint32_t old, status; __asm__ volatile("tbz %w3, #0, 1f\\n ldxr %w0, [%2]\\n b 2f\\n '
            '1: ldxr %w0, [%2]\\n 2: stxr %w1, %w3, [%2]" '
            ': "=&r"(old), "=&r"(status) : "r"(p), "r"(v) : "memory"); return status; }')
        source, binary = root / "probe.c", root / "probe"
        source.write_text("#include <stdint.h>\n" + "\n".join(functions) + "\nint main(void) { return 0; }\n")
        subprocess.run([args.cc, "-arch", "arm64", "-O2", "-g0", str(source), "-o", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        addresses = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
        for name in ("exclusive_clear", "exclusive_clear_branch"):
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            assert "__aarch64_store_exclusive" not in code and "__atomic_compare_exchange_n" not in code, (name, code)
            candidate, library = root / f"{name}.c", root / f"{name}.dylib"
            candidate.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-O2", "-dynamiclib", str(candidate), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            fn.argtypes, fn.restype = [ctypes.c_void_p, ctypes.c_uint32], ctypes.c_uint32
            for value in (0, 7):
                cell = ctypes.c_uint32(42)
                assert fn(ctypes.byref(cell), value) != 0 and cell.value == 42, (name, code)
        name = "exclusive_merge"
        code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
        assert "__aarch64_store_exclusive" in code and "__atomic_compare_exchange_n" not in code, (name, code)
        for name, width, branch in cases:
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(addresses[name])], text=True)
            assert "__atomic_compare_exchange_n" in code and "__atomic_load_n" in code, (name, code)
            candidate, library = root / f"{name}.c", root / f"{name}.dylib"
            candidate.write_text("#include <stdint.h>\n" + code)
            subprocess.run([args.cc, "-O2", "-dynamiclib", str(candidate), "-o", str(library)], check=True)
            fn = getattr(ctypes.CDLL(str(library)), "_" + name)
            scalar = {8: ctypes.c_uint8, 16: ctypes.c_uint16, 32: ctypes.c_uint32, 64: ctypes.c_uint64}[width]
            fn.argtypes, fn.restype = [ctypes.c_void_p, scalar], scalar
            mask = (1 << width) - 1
            for old, value in ((0, 0), (7, 2), (0, 1), (7, 9), (mask, 1), (1, mask)):
                cell = scalar(old)
                expected = (old + value if value & 1 else old ^ value) if branch else old + value
                assert fn(ctypes.byref(cell), value) == old and cell.value == expected & mask, (name, code)
    print("ARM64 exclusive retry loops passed")


if __name__ == "__main__":
    main()
