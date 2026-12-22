"""Verify C++ namespace and nested-type names survive DWARF import."""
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
    with tempfile.TemporaryDirectory(prefix='lens-namespaces-') as tmp:
        root = Path(tmp)
        source, obj, binary = root / 'probe.cpp', root / 'probe.o', root / 'probe'
        source.write_text('namespace alpha { struct Record { int count; }; }\n'
                          'namespace beta { struct Record { long value; }; '
                          'struct Outer { struct Inner { int item; }; Inner inner; }; }\n'
                          'extern "C" int read_alpha(alpha::Record *p) { return p->count; }\n'
                          'extern "C" long read_beta(beta::Record *p) { return p->value; }\n'
                          'extern "C" int read_inner(beta::Outer::Inner *p) { return p->item; }\n'
                          'extern "C" int _start() { return 0; }\n')
        for version, type_units in ((4, False), (4, True), (5, False), (5, True)):
            flags = ['-fdebug-types-section'] if type_units else []
            subprocess.run([args.cc, '--target=x86_64-linux-gnu', '-O0', f'-gdwarf-{version}',
                            *flags, '-c', str(source), '-o', str(obj)], check=True)
            subprocess.run([args.cc, '--target=x86_64-linux-gnu', '-fuse-ld=' + linker,
                            '-nostdlib', str(obj), '-o', str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), '--json'], text=True))
            addresses = {f['name']: f['start'] for f in report['function_records']}
            for function, name in [('read_alpha', 'alpha::Record'), ('read_beta', 'beta::Record'),
                                   ('read_inner', 'beta::Outer::Inner')]:
                signature = subprocess.check_output([lens, str(binary), '--decompile', hex(addresses[function])],
                                                    text=True).splitlines()[0]
                assert name in signature, (version, function, signature)
            for name, size, field in [('alpha::Record', 4, 'count'), ('beta::Record', 8, 'value'),
                                      ('beta::Outer::Inner', 4, 'item')]:
                request = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                           'params': {'name': 'lens_list_types', 'arguments': {'query': name}}}
                result = subprocess.check_output([lens, 'mcp', str(binary), '--headless'],
                                                 input=json.dumps(request) + '\n', text=True)
                types = json.loads(json.loads(result)['result']['content'][0]['text'])['types']
                assert len(types) == 1 and types[0]['size'] == size, (version, name, types)
                assert types[0]['fields'][0]['name'] == field, types
    print('DWARF 4/5 namespace and nested type names passed')


if __name__ == '__main__':
    main()
