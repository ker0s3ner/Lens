"""Recompile Thumb IT-block register operations and check both predicate paths."""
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
    bodies = {
        "choose": """cmp r0,#0
 ite eq
 moveq r0,#7
 movne r0,#9
 bx lr""",
        "chain": """cmp r0,#0
 ittt eq
 moveq r1,#3
 addeq r1,#4
 moveq r0,r1
 bx lr""",
        "preserve": """cmp r0,#0
 itt eq
 moveq r1,#3
 addeq r1,#4
 beq 1f
 movs r0,#9
 bx lr
1:
 mov r0,r1
 bx lr""",
        "inverse": """cmp r0,#0
 itte ne
 movne r1,#3
 addne r1,#4
 moveq r1,#11
 mov r0,r1
 bx lr""",
        "conditional_load": """cmp r0,#0
 it ne
 ldrne r0,[r1]
 bx lr""",
        "conditional_store": """cmp r0,#0
 it ne
 strne r2,[r1]
 bx lr""",
        "conditional_load_post": """cmp r0,#0
 it ne
 ldrne r0,[r1],#4
 bx lr""",
        "conditional_load_post_base": """cmp r0,#0
 it ne
 ldrne r2,[r1],#4
 ldr r0,[r1]
 bx lr""",
        "conditional_store_pre": """cmp r0,#0
 it ne
 strne r2,[r1,#4]!
 ldr r0,[r1]
 bx lr""",
        "conditional_shift": """cmp r0,#0
 it eq
 lsleq r0,r1,#3
 bx lr""",
        "shift_carry": """cmp r0,#1
 lsls r0,r1,#3
 bcs 1f
 movs r0,#0
 bx lr
1:
 movs r0,#1
 bx lr""",
        "conditional_branch": """cmp r0,#0
 it eq
 beq 1f
 movs r0,#9
 bx lr
1:
 movs r0,#7
 bx lr""",
        "conditional_return": """cmp r0,#0
 it eq
 bxeq lr
 movs r0,#9
 bx lr""",
        "return_input": """cmp r1,#0
 it eq
 bxeq lr
 movs r0,#9
 bx lr""",
        "conditional_call": """push {lr}
 cmp r0,#0
 it ne
 blne probe_helper
 pop {pc}""",
        "conditional_call_preserve": """push {lr}
 cmp r1,#0
 it ne
 blne probe_helper
 pop {pc}""",
        "conditional_noreturn": """push {lr}
 cmp r1,#0
 it ne
 blne panic_probe
 adds r0,r0,#1
 pop {pc}""",
    }
    with tempfile.TemporaryDirectory(prefix="lens-thumb-it-") as directory:
        root = Path(directory)
        assembly, obj = root / "probe.s", root / "probe.o"
        parts = [".syntax unified\n.thumb\n.text\n"]
        for name, body in bodies.items():
            parts.append(f".global {name}\n.type {name},%function\n.thumb_func\n{name}:\n {body}\n.size {name},.-{name}\n")
        parts.append(".global probe_helper\n.type probe_helper,%function\n.thumb_func\nprobe_helper:\n movs r0,#42\n bx lr\n.size probe_helper,.-probe_helper\n")
        parts.append(".global panic_probe\n.type panic_probe,%function\n.thumb_func\npanic_probe:\n udf #0\n.size panic_probe,.-panic_probe\n")
        assembly.write_text("".join(parts))
        subprocess.run([args.cc, "--target=armv7-linux-gnueabi", "-c", str(assembly), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        addresses = {f["name"]: f["start"] for f in report["function_records"]}
        records = {f["name"]: f for f in report["function_records"]}
        assert not records["conditional_noreturn"]["noreturn"], records["conditional_noreturn"]
        recovered = {}
        for name in bodies:
            recovered[name] = subprocess.check_output([lens, str(obj), "--decompile", hex(addresses[name])], text=True)
        source, library = root / "check.c", root / "check.so"
        source.write_text("#include <stdint.h>\nuint32_t helper_calls;\nuint32_t probe_helper() { ++helper_calls; return 42; }\nuint32_t panic_probe() { ++helper_calls; return 0; }\n" + "\n".join(recovered.values()))
        subprocess.run([args.cc, "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
        lib = ctypes.CDLL(str(library))
        for name in bodies:
            fn = getattr(lib, name)
            fn.argtypes, fn.restype = [ctypes.c_uint32, ctypes.c_uint32], ctypes.c_uint32
            if name in ("conditional_load_post", "conditional_load_post_base", "conditional_store_pre"):
                fn.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32]
                values = (ctypes.c_uint32 * 2)(11, 23)
                if name == "conditional_load_post":
                    assert fn(0, None, 0) == 0, recovered[name]
                    assert fn(1, values, 0) == 11, recovered[name]
                elif name == "conditional_load_post_base":
                    assert fn(0, values, 0) == 11, recovered[name]
                    assert fn(1, values, 0) == 23, recovered[name]
                else:
                    assert fn(0, values, 42) == 11, recovered[name]
                    assert fn(1, values, 42) == 42 and values[1] == 42, recovered[name]
                continue
            if name == "conditional_load":
                fn.argtypes, fn.restype = [ctypes.c_uint32, ctypes.c_void_p], ctypes.c_uint32
                value = ctypes.c_uint32(0x12345678)
                assert fn(0, None) == 0, recovered[name]
                assert fn(1, ctypes.byref(value)) == value.value, recovered[name]
                continue
            if name == "conditional_store":
                fn.argtypes, fn.restype = [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32], ctypes.c_uint32
                value = ctypes.c_uint32(0)
                fn(0, None, 123)
                fn(0, ctypes.byref(value), 123)
                assert value.value == 0, recovered[name]
                fn(1, ctypes.byref(value), 123)
                assert value.value == 123, recovered[name]
                continue
            if name == "shift_carry":
                for prior in (0, 1):
                    for operand in (0, 0x10000000, 0x20000000, 0xffffffff):
                        assert fn(prior, operand) == ((operand >> 29) & 1), recovered[name]
                continue
            if name == "return_input":
                for value in (0, 7, 0xffffffff):
                    for condition in (0, 1):
                        assert fn(value, condition) == (value if condition == 0 else 9), recovered[name]
                continue
            if name == "conditional_call":
                calls = ctypes.c_uint32.in_dll(lib, "helper_calls")
                calls.value = 0
                assert fn(0, 0) == 0 and calls.value == 0, recovered[name]
                assert fn(1, 0) == 42 and calls.value == 1, recovered[name]
                continue
            if name == "conditional_call_preserve":
                calls = ctypes.c_uint32.in_dll(lib, "helper_calls")
                calls.value = 0
                assert fn(77, 0) == 77 and calls.value == 0, recovered[name]
                assert fn(77, 1) == 42 and calls.value == 1, recovered[name]
                continue
            if name == "conditional_noreturn":
                calls = ctypes.c_uint32.in_dll(lib, "helper_calls")
                calls.value = 0
                assert fn(77, 0) == 78 and calls.value == 0, recovered[name]
                continue
            for value in (0, 1, 0x80000000, 0xffffffff):
                expected = {"choose": 7 if value == 0 else 9,
                            "chain": 7 if value == 0 else value,
                            "preserve": 7 if value == 0 else 9,
                            "inverse": 11 if value == 0 else 7,
                            "conditional_shift": 24 if value == 0 else value,
                            "conditional_branch": 7 if value == 0 else 9,
                            "conditional_return": 0 if value == 0 else 9}[name]
                assert fn(value, 3) == expected, (name, value, recovered[name])
    print("Thumb IT predicates, memory access and shifts passed")


if __name__ == "__main__":
    main()
