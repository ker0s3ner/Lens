"""Compile recovered x87 arithmetic and compare its behavior on the host."""
import argparse
import ctypes
import json
import math
from pathlib import Path
import shutil
import subprocess
import tempfile


SOURCE = r"""
__attribute__((noinline)) long double lens_add(long double a, long double b) { return a+b; }
__attribute__((noinline)) long double lens_sub(long double a, long double b) { return a-b; }
__attribute__((noinline)) long double lens_div(long double a, long double b) { return a/b; }
__attribute__((noinline)) long double lens_calc(long double a, long double b, long double c) { return (a-b)*(b+c); }
__attribute__((noinline)) long double lens_branch(long double a, int flag) { return flag ? a+2 : a-3; }
__attribute__((noinline)) long double lens_neg(long double a) { return -a; }
__attribute__((noinline)) long double lens_abs(long double a) { return __builtin_fabsl(a); }
__attribute__((noinline)) long double lens_from_int(long long a) { return a; }
__attribute__((noinline)) long long lens_to_int(long double a) { return (long long)a; }
__attribute__((noinline)) long double lens_stack_branch(long double a, int flag) {
    long double out;
    __asm__ volatile ("fldt %1\n\ttest %2,%2\n\tjz 1f\n\tfld1\n\tfaddp\n\tjmp 2f\n"
                      "1:\n\tfld1\n\tfmulp\n2:\n\tfstpt %0"
                      : "=m"(out) : "m"(a), "r"(flag) : "cc", "st");
    return out;
}
int _start(void) { return 0; }
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--lens', required=True, type=Path)
    parser.add_argument('--cc', default='clang')
    args = parser.parse_args()
    linker = shutil.which('ld.lld')
    if not linker:
        root = subprocess.check_output(['rustc', '--print', 'sysroot'], text=True).strip()
        host = next(line.split(': ', 1)[1] for line in subprocess.check_output(
            ['rustc', '-vV'], text=True).splitlines() if line.startswith('host: '))
        linker = str(Path(root) / 'lib/rustlib' / host / 'bin/gcc-ld/ld.lld')
    lens = str(args.lens.resolve())
    ld = ctypes.c_longdouble
    cases = {
        'lens_add': ([ld, ld], ld, [(2, 3), (-7.5, 2), (0, -4)], lambda a, b: a+b),
        'lens_sub': ([ld, ld], ld, [(2, 3), (-7.5, 2), (0, -4)], lambda a, b: a-b),
        'lens_div': ([ld, ld], ld, [(6, 3), (-7.5, 2), (0, -4)], lambda a, b: a/b),
        'lens_calc': ([ld, ld, ld], ld, [(2, 3, 4), (-7.5, 2, 8)], lambda a, b, c: (a-b)*(b+c)),
        'lens_branch': ([ld, ctypes.c_int], ld, [(2, 0), (2, 1), (-4, 1)], lambda a, f: a+2 if f else a-3),
        'lens_stack_branch': ([ld, ctypes.c_int], ld, [(2, 0), (2, 1), (-4, 1)], lambda a, f: a+1 if f else a),
        'lens_neg': ([ld], ld, [(2,), (-7.5,), (0,)], lambda a: -a),
        'lens_abs': ([ld], ld, [(2,), (-7.5,), (0,)], abs),
        'lens_from_int': ([ctypes.c_longlong], ld, [(2,), (-700,), (0,)], lambda a: a),
        'lens_to_int': ([ld], ctypes.c_longlong, [(2.75,), (-7.5,), (0,)], int),
    }
    with tempfile.TemporaryDirectory(prefix='lens-x87-') as tmp:
        root = Path(tmp)
        source, binary = root / 'fixture.c', root / 'fixture'
        source.write_text(SOURCE)
        for opt in ('-O0', '-O2'):
            subprocess.run([args.cc, '--target=x86_64-linux-gnu', opt, '-g', '-fuse-ld=' + linker,
                            '-nostdlib', str(source), '-o', str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), '--json'], text=True))
            addresses = {f['name']: f['start'] for f in report['function_records']}
            for name, (argtypes, restype, inputs, expected) in cases.items():
                code = subprocess.check_output([lens, str(binary), '--decompile', hex(addresses[name])], text=True)
                recovered, library = root / (name + '.c'), root / (name + '-x64-' + opt + '.dylib')
                recovered.write_text('#include <stdint.h>\n#include <math.h>\n' + code)
                build = subprocess.run([args.cc, '-shared', '-fPIC', str(recovered), '-o', str(library)],
                                       capture_output=True, text=True)
                assert build.returncode == 0, (opt, name, build.stderr, code)
                function = getattr(ctypes.CDLL(str(library)), name)
                function.argtypes, function.restype = argtypes, restype
                for values in inputs:
                    actual, wanted = function(*values), expected(*values)
                    assert math.isclose(actual, wanted, rel_tol=1e-12, abs_tol=1e-12), (opt, name, values, actual, wanted, code)
            print(opt, 'x87 arithmetic passed')
        source.write_text("""
float lens_fadd(float a, float b) { return a+b; }
double lens_dsub(double a, double b) { return a-b; }
double lens_mixed(int a, double b, float c) { return a+b+c; }
int lens_to_int(double a) { return (int)a; }
int lens_lt(double a, double b) { return a < b; }
int lens_le(double a, double b) { return a <= b; }
int lens_eq(double a, double b) { return a == b; }
int lens_ne(double a, double b) { return a != b; }
int lens_gt(double a, double b) { return a > b; }
int lens_ge(double a, double b) { return a >= b; }
int lens_unordered(double a, double b) { return __builtin_isunordered(a,b); }
int lens_cmp_jump(double a, double b) {
    int result;
    __asm__ volatile ("fldl %1; fldl %2; fucomip %%st(1), %%st; fstp %%st(0); "
                      "jmp 1f; 1: setb %%al; movzbl %%al, %0"
                      : "=r"(result) : "m"(a), "m"(b) : "eax", "cc", "st");
    return result;
}
int _start(void) { return 0; }
""")
        f32, f64, integer = ctypes.c_float, ctypes.c_double, ctypes.c_int
        cases32 = {
            'lens_fadd': ([f32, f32], f32, [(2, 3), (-7.5, 2)], lambda a, b: a+b),
            'lens_dsub': ([f64, f64], f64, [(2, 3), (-7.5, 2)], lambda a, b: a-b),
            'lens_mixed': ([integer, f64, f32], f64, [(2, 3.5, 4), (-7, 2, 0.5)], lambda a, b, c: a+b+c),
            'lens_to_int': ([f64], integer, [(2.75,), (-7.5,), (0,)], int),
            **{name: ([f64, f64], integer,
                      [(2, 3), (3, 2), (0, -0.0), (float('inf'), 1),
                       (float('nan'), 1), (1, float('nan')), (float('nan'), float('nan'))], op)
               for name, op in {
                   'lens_lt': lambda a, b: int(a < b), 'lens_le': lambda a, b: int(a <= b),
                   'lens_eq': lambda a, b: int(a == b), 'lens_ne': lambda a, b: int(a != b),
                   'lens_gt': lambda a, b: int(a > b), 'lens_ge': lambda a, b: int(a >= b),
                   'lens_unordered': lambda a, b: int(math.isnan(a) or math.isnan(b)),
                   'lens_cmp_jump': lambda a, b: int(b < a or math.isnan(a) or math.isnan(b)),
               }.items()},
        }
        for opt, march in ((opt, march) for opt in ('-O0', '-O2') for march in ('i686', 'i386')):
            subprocess.run([args.cc, '--target=i386-linux-gnu', '-march=' + march, '-mfpmath=387', '-mno-sse', '-mno-sse2', opt, '-g', '-fuse-ld=' + linker,
                            '-nostdlib', str(source), '-o', str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), '--json'], text=True))
            addresses = {f['name']: f['start'] for f in report['function_records']}
            for name, (argtypes, restype, inputs, expected) in cases32.items():
                code = subprocess.check_output([lens, str(binary), '--decompile', hex(addresses[name])], text=True)
                recovered, library = root / (name + '.c'), root / (name + '-'+ march + '-' + opt + '.dylib')
                recovered.write_text('#include <stdint.h>\n#include <math.h>\n' + code)
                build = subprocess.run([args.cc, '-shared', '-fPIC', str(recovered), '-o', str(library)],
                                       capture_output=True, text=True)
                assert build.returncode == 0, (opt, name, build.stderr, code)
                function = getattr(ctypes.CDLL(str(library)), name)
                function.argtypes, function.restype = argtypes, restype
                for values in inputs:
                    actual, wanted = function(*values), expected(*values)
                    assert math.isclose(actual, wanted, rel_tol=1e-12, abs_tol=1e-12), (opt, name, values, actual, wanted, code)
            print(opt, march, 'x87 arithmetic and comparisons passed')



if __name__ == '__main__':
    main()
