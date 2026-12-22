"""Verify GNU DWARF supplementary DIE resolution and build-ID checking."""
import argparse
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
    with tempfile.TemporaryDirectory(prefix='lens-altlink-') as tmp:
        root = Path(tmp)
        shared, primary = root / 'shared.debug', root / 'primary'
        shared_src, primary_src = root / 'shared.s', root / 'primary.s'
        shared_src.write_text('''
.text
.global _start
_start: ret
.section .debug_abbrev,"",@progbits
.byte 1, 0x3c, 1, 0, 0
.byte 2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0, 0
.byte 3, 0x13, 1, 3, 8, 0x0b, 0x0b, 0, 0
.byte 4, 0x0d, 0, 3, 8, 0x49, 0x13, 0x38, 0x0b, 0, 0
.byte 5, 0x3d, 0, 0x18, 0x13, 0, 0
.byte 0
.section .debug_info,"",@progbits
.long .Lend-.Lbody
.Lbody: .short 4
.long 0
.byte 8, 1, 2
.asciz "unsigned long"
.byte 8, 3
.asciz "SharedRecord"
.byte 8, 4
.asciz "count"
.long 12
.byte 0, 5
.long 11
.byte 0
.Lend:
''')
        primary_src.write_text('''
.text
.global _start, get_count
.type get_count,@function
get_count: mov $1, %eax
ret
.Lfnend:
.size get_count, .-get_count
_start: call get_count
ret
.section .debug_abbrev,"",@progbits
.byte 1, 0x11, 1, 0, 0
.byte 2, 0x2e, 0, 3, 8, 0x11, 1, 0x12, 6, 0x49, 0x1c, 0, 0
.byte 3, 0x3d, 0, 0x18, 0x1c, 0, 0
.byte 0
.section .debug_info,"",@progbits
.long .Lend-.Lbody
.Lbody: .short 4
.long 0
.byte 8, 1, 2
.asciz "get_count"
.quad get_count
.long .Lfnend-get_count
.long 12
.byte 3
.long 11
.byte 3
.long 11
.byte 0
.Lend:
.section .gnu_debugaltlink,"",@progbits
.asciz "shared.debug"
.byte 0x11,0x22,0x33,0x44
''')
        def compile(source, output, build_id):
            subprocess.run([args.cc, '--target=x86_64-linux-gnu', '-fuse-ld=' + linker,
                            '-nostdlib', '-Wl,--build-id=0x' + build_id, str(source), '-o', str(output)], check=True)
        compile(shared_src, shared, '11223344')
        compile(primary_src, primary, '55667788')
        lens = str(args.lens.resolve())
        import json
        report = json.loads(subprocess.check_output([lens, str(primary), '--json'], text=True))
        address = next(f['start'] for f in report['function_records'] if f['name'] == 'get_count')
        def signature():
            return subprocess.check_output([lens, str(primary), '--decompile', hex(address)], text=True).splitlines()[0]
        def shared_record():
            import json
            request = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                       'params': {'name': 'lens_list_types', 'arguments': {'query': 'SharedRecord'}}}
            result = subprocess.check_output([lens, 'mcp', str(primary), '--headless'],
                                             input=json.dumps(request) + '\n', text=True)
            return json.loads(json.loads(result)['result']['content'][0]['text'])
        def check_record(present):
            result = shared_record()
            assert result['total'] == int(present), result
            if present:
                record = result['types'][0]
                assert record['size'] == 8 and len(record['fields']) == 1, record
                field = record['fields'][0]
                assert field['name'] == 'count' and field['offset'] == 0 and field['size'] == 8, field
        good = signature()
        assert 'uint64_t' in good or 'unsigned long' in good, good
        check_record(True)
        compile(shared_src, shared, 'aabbccdd')
        bad = signature()
        assert 'uint64_t' not in bad and 'unsigned long' not in bad, bad
        check_record(False)
        # DWARF 5 uses a matching identifier in both .debug_sup sections.
        shared_src.write_text(shared_src.read_text() + '''
.section .debug_str,"MS",@progbits,1
.asciz "get_count"
.section .debug_sup,"",@progbits
.short 5
.byte 1, 0, 4, 0x11, 0x22, 0x33, 0x44
''')
        primary_text = primary_src.read_text().split('.section .gnu_debugaltlink')[0]
        primary_text = primary_text.replace('.byte 2, 0x2e, 0, 3, 8,', '.byte 2, 0x2e, 0, 3, 0x1d,')
        primary_text = primary_text.replace('.asciz "get_count"', '.long 0')
        primary_src.write_text(primary_text + '''
.section .debug_sup,"",@progbits
.short 5
.byte 0
.asciz "shared.debug"
.byte 4, 0x11, 0x22, 0x33, 0x44
''')
        compile(shared_src, shared, '11223344')
        compile(primary_src, primary, '55667788')
        report = json.loads(subprocess.check_output([lens, str(primary), '--json'], text=True))
        address = next(f['start'] for f in report['function_records'] if f['name'] == 'get_count')
        good = signature()
        assert 'uint64_t' in good or 'unsigned long' in good, good
        check_record(True)
        shared_src.write_text(shared_src.read_text().replace('0x44', '0x45'))
        compile(shared_src, shared, '11223344')
        bad = signature()
        assert 'uint64_t' not in bad and 'unsigned long' not in bad, bad
        check_record(False)
    print('GNU and DWARF 5 supplementary references and identity checks passed')


if __name__ == '__main__':
    main()
