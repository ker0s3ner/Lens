"""Check x64 conditional-move pseudocode against integer boundary cases."""
import argparse
import ctypes
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--lens', required=True, type=Path)
    parser.add_argument('--cc', default='clang')
    args = parser.parse_args()
    predicates = {
        'e': lambda a, b: a == b, 'ne': lambda a, b: a != b,
        'b': lambda a, b: a < b, 'be': lambda a, b: a <= b,
        'a': lambda a, b: a > b, 'ae': lambda a, b: a >= b,
        'l': lambda a, b: signed(a) < signed(b), 'le': lambda a, b: signed(a) <= signed(b),
        'g': lambda a, b: signed(a) > signed(b), 'ge': lambda a, b: signed(a) >= signed(b),
    }
    with tempfile.TemporaryDirectory(prefix='lens-cmov-') as tmp:
        root = Path(tmp)
        asm, obj = root / 'probe.s', root / 'probe.obj'
        widths = {16: ('w', '%dx', '%ax'), 32: ('l', '%edx', '%eax'), 64: ('q', '%rdx', '%rax')}
        asm.write_text('.text\n' + ''.join(
            f'.globl probe_{cc}_{width}\nprobe_{cc}_{width}:\n movq %rcx, %rax\n cmpq %rdx, %rcx\n cmov{cc}{suffix} {src}, {dst}\n addq $1, %rax\n retq\n'
            for cc in predicates for width, (suffix, src, dst) in widths.items()))
        subprocess.run([args.cc, '-target', 'x86_64-pc-windows-msvc', '-c', str(asm), '-o', str(obj)], check=True)
        lens = str(args.lens.resolve())
        report = json.loads(subprocess.check_output([lens, str(obj), '--json'], text=True))
        functions = {f['name']: f['start'] for f in report['function_records']}
        values = (0, 1, 2, 0x7fffffffffffffff, 0x8000000000000000, 0xffffffffffffffff)
        for cc, width in ((cc, width) for cc in predicates for width in widths):
            predicate = predicates[cc]
            name = f'probe_{cc}_{width}'
            code = subprocess.check_output([lens, str(obj), '--decompile', hex(functions[name])], text=True)
            source, lib = root / (name + '.c'), root / (name + '.so')
            source.write_text('#include <stdint.h>\n' + code)
            subprocess.run([args.cc, '-O2', '-shared', '-fPIC', str(source), '-o', str(lib)], check=True)
            fn = getattr(ctypes.CDLL(str(lib)), name)
            fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            fn.restype = ctypes.c_uint64
            for a in values:
                for b in values:
                    mask = (1 << width) - 1
                    expected = ((a & ~mask) | (b & mask)) if predicate(a, b) else a
                    if width == 32:
                        expected &= mask
                    expected = (expected + 1) & ((1 << 64) - 1)
                    actual = fn(a, b)
                    assert actual == expected, (cc, a, b, expected, actual, code)
    print('Conditional-move boundary behavior passed')


def signed(value):
    return value - (1 << 64) if value & (1 << 63) else value


if __name__ == '__main__':
    main()
