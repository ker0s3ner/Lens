"""Check x64 32-bit writes followed by full-width arithmetic."""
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
    mask = (1 << 32) - 1
    cases = {
        'move': ('movl %ecx, %eax', lambda a, b: a & mask),
        'add': ('movl %ecx, %eax\n addl %edx, %eax', lambda a, b: (a + b) & mask),
        'subtract': ('movl %ecx, %eax\n subl %edx, %eax', lambda a, b: (a - b) & mask),
        'xor': ('movl %ecx, %eax\n xorl %edx, %eax', lambda a, b: (a ^ b) & mask),
        'multiply': ('movl %ecx, %eax\n imull %edx, %eax', lambda a, b: (a * b) & mask),
        'address_base': ('movl %ecx, %eax\n leaq 7(%rax), %rax', lambda a, b: (a & mask) + 7),
        'address_index': ('movl %ecx, %eax\n leaq 3(,%rax,4), %rax', lambda a, b: (a & mask) * 4 + 3),
        'join': ('testb $1, %dl\n jz 1f\n movl %ecx, %eax\n jmp 2f\n1: movl %edx, %eax\n2:',
                 lambda a, b: (a if b & 1 else b) & mask),
        'mixed_join': ('testb $1, %dl\n jz 1f\n movq %rcx, %rax\n jmp 2f\n1: movl %edx, %eax\n2:',
                       lambda a, b: a if b & 1 else b & mask),
    }
    with tempfile.TemporaryDirectory(prefix='lens-zext-') as tmp:
        root = Path(tmp)
        asm, obj = root / 'probe.s', root / 'probe.obj'
        asm.write_text('.text\n' + ''.join(
            f'.globl probe_{name}\nprobe_{name}:\n {ins}\n addq $1, %rax\n retq\n'
            for name, (ins, _) in cases.items()))
        subprocess.run([args.cc, '-target', 'x86_64-pc-windows-msvc', '-c', str(asm), '-o', str(obj)], check=True)
        lens = str(args.lens.resolve())
        report = json.loads(subprocess.check_output([lens, str(obj), '--json'], text=True))
        functions = {f['name']: f['start'] for f in report['function_records']}
        values = (0, 1, 0x7fffffff, 0x80000000, 0xffffffff, 0x1234567887654321, 0xffffffffffffffff)
        for name, (_, expected) in cases.items():
            symbol = 'probe_' + name
            code = subprocess.check_output([lens, str(obj), '--decompile', hex(functions[symbol])], text=True)
            source, lib = root / (name + '.c'), root / (name + '.so')
            source.write_text('#include <stdint.h>\n' + code)
            subprocess.run([args.cc, '-O2', '-shared', '-fPIC', '-fwrapv', str(source), '-o', str(lib)], check=True)
            fn = getattr(ctypes.CDLL(str(lib)), symbol)
            fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            fn.restype = ctypes.c_uint64
            for a in values:
                for b in values:
                    want = (expected(a, b) + 1) & ((1 << 64) - 1)
                    got = fn(a, b)
                    assert got == want, (name, a, b, want, got, code)
    print('x64 zero-extension behavior passed')


if __name__ == '__main__':
    main()
