"""Recompile self-comparisons and subtraction with IEEE floating-point inputs."""
import argparse
import ctypes
import json
import math
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--lens', type=Path, required=True)
    parser.add_argument('--cc', default='clang')
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    cases = {
        'same': ('int', 'x == x'), 'different': ('int', 'x != x'),
        'at_most': ('int', 'x <= x'), 'subtract': ('float', 'x - x'),
    }
    with tempfile.TemporaryDirectory(prefix='lens-float-self-') as tmp:
        root = Path(tmp)
        source, binary = root / 'fixture.c', root / 'fixture'
        source.write_text(''.join(f'__attribute__((noinline,used)) {ty} lens_{name}(float x) {{ return {expr}; }}\n'
                                  for name, (ty, expr) in cases.items()) + 'int main(void) { return 0; }\n')
        for opt in ('-O0', '-O2'):
            subprocess.run([args.cc, opt, '-g0', str(source), '-o', str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), '--json'], text=True))
            functions = {f['name'].lstrip('_'): f['start'] for f in report['function_records']}
            for name, (ty, _) in cases.items():
                code = subprocess.check_output([lens, str(binary), '--decompile', hex(functions['lens_' + name])], text=True)
                match = re.search(r'\b(\w+)\s*\(', code.splitlines()[0])
                assert match, code
                recovered, library = root / (name + '.c'), root / (name + '.dylib')
                recovered.write_text('#include <stdint.h>\n#include <math.h>\n' + code)
                subprocess.run([args.cc, '-shared', '-fPIC', str(recovered), '-o', str(library)], check=True)
                fn = getattr(ctypes.CDLL(str(library)), match.group(1))
                fn.argtypes = [ctypes.c_float]
                fn.restype = ctypes.c_float if ty == 'float' else ctypes.c_int
                for value in (0.0, -0.0, 3.5, float('inf'), float('-inf'), float('nan')):
                    actual = fn(value)
                    if name == 'subtract':
                        expected = value - value
                        assert actual == expected or (actual != actual and expected != expected), (name, value, actual, code)
                        if actual == expected == 0:
                            assert math.copysign(1, actual) == math.copysign(1, expected), (name, value, code)
                    else:
                        expected = {'same': value == value, 'different': value != value, 'at_most': value <= value}[name]
                        assert actual == int(expected), (name, value, actual, code)
            print(opt, 'floating self operations passed')


if __name__ == '__main__':
    main()
