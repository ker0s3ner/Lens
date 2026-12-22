"""Check DWARF type-unit signatures and layouts in linked ELF binaries."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--lens', required=True, type=Path)
    parser.add_argument('--cc', default='clang++')
    parser.add_argument('--linker')
    args = parser.parse_args()
    linker = args.linker or shutil.which('ld.lld')
    if not linker:
        root = subprocess.check_output(['rustc', '--print', 'sysroot'], text=True).strip()
        host = next(line.split(': ', 1)[1] for line in subprocess.check_output(
            ['rustc', '-vV'], text=True).splitlines() if line.startswith('host: '))
        linker = str(Path(root) / 'lib/rustlib' / host / 'bin/gcc-ld/ld.lld')
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix='lens-types-') as tmp:
        root = Path(tmp)
        source, obj, binary = root / 'probe.cpp', root / 'probe.o', root / 'probe'
        source.write_text('struct TypeRecord { int count; long value; };\n'
                          'extern "C" __attribute__((noinline)) int read_record(TypeRecord *p) { return p->count; }\n'
                          'extern "C" int _start() { TypeRecord p{7,9}; return read_record(&p); }\n')
        for version in (4, 5):
            subprocess.run([args.cc, '--target=x86_64-linux-gnu', '-O0', f'-gdwarf-{version}',
                            '-fdebug-types-section', '-c', str(source), '-o', str(obj)], check=True)
            subprocess.run([args.cc, '--target=x86_64-linux-gnu', '-fuse-ld=' + linker,
                            '-nostdlib', str(obj), '-o', str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), '--json'], text=True))
            address = next(f['start'] for f in report['function_records'] if f['name'] == 'read_record')
            signature = subprocess.check_output([lens, str(binary), '--decompile', hex(address)],
                                                text=True).splitlines()[0]
            assert 'struct TypeRecord *p' in signature, (version, signature)
            request = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                       'params': {'name': 'lens_list_types', 'arguments': {'query': 'TypeRecord'}}}
            result = subprocess.check_output([lens, 'mcp', str(binary), '--headless'],
                                             input=json.dumps(request) + '\n', text=True)
            types = json.loads(json.loads(result)['result']['content'][0]['text'])['types']
            assert len(types) == 1 and types[0]['size'] == 16, (version, types)
            assert [(f['name'], f['offset']) for f in types[0]['fields']] == [('count', 0), ('value', 8)]
    print('DWARF 4/5 type-unit signatures and layouts passed')


if __name__ == '__main__':
    main()
