"""Check compiler-generated split DWARF 4/5 and mismatched DWO IDs."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--lens', required=True, type=Path)
    parser.add_argument('--cc', default='clang')
    parser.add_argument('--linker')
    args = parser.parse_args()
    linker = args.linker or shutil.which('ld.lld')
    if not linker:
        sysroot = subprocess.check_output(['rustc', '--print', 'sysroot'], text=True).strip()
        host = next(line.split(': ', 1)[1] for line in subprocess.check_output(
            ['rustc', '-vV'], text=True).splitlines() if line.startswith('host: '))
        linker = str(Path(sysroot) / 'lib/rustlib' / host / 'bin/gcc-ld/ld.lld')
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix='lens-split-') as tmp:
        root = Path(tmp)
        for version in (4, 5):
            directory = root / str(version)
            directory.mkdir()
            source, obj, binary = directory / 'probe.c', directory / 'probe.o', directory / 'probe'
            other, other_obj = directory / 'other.c', directory / 'other.o'
            source.write_text('struct SplitRecord { int count; long value; };\n'
                              '__attribute__((noinline)) int get_count(struct SplitRecord *p) { return p->count; }\n'
                              'int _start(void) { struct SplitRecord p = {7, 9}; return get_count(&p); }\n')
            subprocess.run([args.cc, '--target=x86_64-linux-gnu', '-O0', f'-gdwarf-{version}',
                            '-gsplit-dwarf', '-c', str(source), '-o', str(obj)], check=True)
            other.write_text('struct SecondRecord { long value; };\n'
                             '__attribute__((noinline)) long second_value(struct SecondRecord *p) { return p->value; }\n')
            subprocess.run([args.cc, '--target=x86_64-linux-gnu', '-O0', f'-gdwarf-{version}',
                            '-gsplit-dwarf', '-c', str(other), '-o', str(other_obj)], check=True)
            subprocess.run([args.cc, '--target=x86_64-linux-gnu', '-fuse-ld=' + linker, '-nostdlib',
                            str(obj), str(other_obj), '-o', str(binary)], check=True)
            dwo = directory / 'probe.dwo'
            original = dwo.read_bytes()
            report = json.loads(subprocess.check_output([lens, str(binary), '--json'], text=True))
            address = next(f['start'] for f in report['function_records'] if f['name'] == 'get_count')
            second = next(f['start'] for f in report['function_records'] if f['name'] == 'second_value')
            def signature():
                return subprocess.check_output([lens, str(binary), '--decompile', hex(address)], text=True).splitlines()[0]
            def types():
                request = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                           'params': {'name': 'lens_list_types', 'arguments': {'query': 'SplitRecord'}}}
                result = subprocess.check_output([lens, 'mcp', str(binary), '--headless'],
                                                 input=json.dumps(request) + '\n', text=True)
                return json.loads(json.loads(result)['result']['content'][0]['text'])
            assert 'SplitRecord' in signature(), (version, signature())
            second_code = subprocess.check_output([lens, str(binary), '--decompile', hex(second)], text=True)
            assert 'SecondRecord' in second_code.splitlines()[0], (version, second_code)
            records = types()['types']
            assert len(records) == 1 and records[0]['size'] == 16, (version, records)
            assert [(f['name'], f['offset']) for f in records[0]['fields']] == [('count', 0), ('value', 8)], records
            source.write_text('struct DifferentRecord { double other; };\n'
                              'int other(struct DifferentRecord *p) { return p->other; }\n')
            subprocess.run([args.cc, '--target=x86_64-linux-gnu', '-O0', f'-gdwarf-{version}',
                            '-gsplit-dwarf', '-c', str(source), '-o', str(obj)], check=True)
            assert dwo.read_bytes() != original
            assert 'SplitRecord' not in signature() and types()['total'] == 0, version
            dwo.unlink()
            assert 'SplitRecord' not in signature(), version
    print('Split DWARF 4/5 types and DWO ID validation passed')


if __name__ == '__main__':
    main()
