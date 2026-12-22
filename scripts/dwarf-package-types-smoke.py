"""Check DWARF 4/5 package TU lookup against compiler-generated C++ types."""
import argparse
import json
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

helpers = runpy.run_path(str(Path(__file__).with_name('dwarf-package-smoke.py')))
sections, elf = helpers['sections'], helpers['elf']


def index_many(units, version=5):
    slots = 2
    while slots <= len(units):
        slots *= 2
    hashes, rows = [0] * slots, [0] * slots
    for row, (signature, _) in enumerate(units, 1):
        slot = signature & (slots - 1)
        step = ((signature >> 32) & (slots - 1)) | 1
        while rows[slot]:
            slot = (slot + step) & (slots - 1)
        hashes[slot], rows[slot] = signature, row
    count = len(units[0][1])
    result = struct.pack('<IIII', 5 if version == 5 else 2, count, len(units), slots)
    result += struct.pack('<' + 'Q' * slots, *hashes)
    numbers = rows + [c[0] for c in units[0][1]]
    numbers += [c[1] for _, contributions in units for c in contributions]
    numbers += [c[2] for _, contributions in units for c in contributions]
    return result + struct.pack('<' + 'I' * len(numbers), *numbers)


def index(signature, contributions, version=5):
    return index_many([(signature, contributions)], version)


def uleb(data, pos):
    value, shift = 0, 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if not byte & 128:
            return value, pos
        shift += 7
        assert shift < 64


def gnu_dwo_id(obj):
    data = sections(obj)
    abbrev, info = data['.debug_abbrev'], data['.debug_info']
    code, pos = uleb(info, 11)
    entry, cursor = uleb(abbrev, 0)
    assert code == entry
    _, cursor = uleb(abbrev, cursor)  # tag
    cursor += 1  # children
    while True:
        attr, cursor = uleb(abbrev, cursor)
        form, cursor = uleb(abbrev, cursor)
        assert attr and form
        if attr == 0x2131:  # DW_AT_GNU_dwo_id
            assert form == 7
            return struct.unpack_from('<Q', info, pos)[0]
        if form in (0x0f, 0x1f01, 0x1f02):
            _, pos = uleb(info, pos)
        else:
            pos += {1: 8, 5: 2, 6: 4, 7: 8, 0x0b: 1, 0x0e: 4, 0x17: 4, 0x19: 0}[form]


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
    with tempfile.TemporaryDirectory(prefix='lens-package-tu-') as tmp:
        root = Path(tmp)
        source, obj, binary = root / 'probe.cpp', root / 'probe.o', root / 'probe'
        source.write_text('namespace sample { struct NestedRecord { int count; };\n'
                          'struct TypeRecord { NestedRecord nested; long value; }; }\n'
                          'extern "C" __attribute__((noinline)) int read_record(sample::TypeRecord *p) { return p->nested.count; }\n'
                          'extern "C" int _start() { sample::TypeRecord p{{7},9}; return read_record(&p); }\n')
        for version in (4, 5):
            subprocess.run([args.cc, '--target=x86_64-linux-gnu', '-O0', f'-gdwarf-{version}', '-gsplit-dwarf',
                            '-fdebug-types-section', '-c', str(source), '-o', str(obj)], check=True)
            subprocess.run([args.cc, '--target=x86_64-linux-gnu', '-fuse-ld=' + linker, '-nostdlib',
                            str(obj), '-o', str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), '--json'], text=True))
            address = next(f['start'] for f in report['function_records'] if f['name'] == 'read_record')
            dwo = obj.with_suffix('.dwo')
            data = sections(dwo)
            mapping = {'.debug_abbrev.dwo': 3, '.debug_line.dwo': 4,
                       '.debug_loclists.dwo': 5, '.debug_str_offsets.dwo': 6, '.debug_rnglists.dwo': 8}
            shared = [(number, 0, len(data[name])) for name, number in mapping.items() if data.get(name)]
            if version == 5:
                info = data['.debug_info.dwo']
                units = {}
                pos = 0
                while pos < len(info):
                    length = struct.unpack_from('<I', info, pos)[0] + 4
                    assert info[pos + 4:pos + 6] == b'\x05\x00'
                    kind = info[pos + 6]
                    signature = struct.unpack_from('<Q', info, pos + 12)[0]
                    units.setdefault(kind, []).append((signature, pos, length))
                    pos += length
                assert 5 in units and 6 in units, units
                for kind, name in [(5, '.debug_cu_index'), (6, '.debug_tu_index')]:
                    data[name] = index_many([(signature, [(1, offset, size), *shared])
                                             for signature, offset, size in units[kind]])
            else:
                types = data['.debug_types.dwo']
                units, pos = [], 0
                while pos < len(types):
                    size = struct.unpack_from('<I', types, pos)[0] + 4
                    signature = struct.unpack_from('<Q', types, pos + 11)[0]
                    units.append((signature, [(2, pos, size), *shared]))
                    pos += size
                data['.debug_tu_index'] = index_many(units, 4)
                data['.debug_cu_index'] = index(gnu_dwo_id(obj),
                    [(1, 0, len(data['.debug_info.dwo'])), *shared], 4)
            elf(root / 'probe.dwp', data)
            dwo.unlink()
            signature = subprocess.check_output([lens, str(binary), '--decompile', hex(address)], text=True).splitlines()[0]
            assert 'struct sample::TypeRecord *p' in signature, (version, signature)
            request = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                       'params': {'name': 'lens_list_types', 'arguments': {'query': 'TypeRecord'}}}
            result = subprocess.check_output([lens, 'mcp', str(binary), '--headless'],
                                             input=json.dumps(request) + '\n', text=True)
            types = json.loads(json.loads(result)['result']['content'][0]['text'])['types']
            assert len(types) == 1 and types[0]['size'] == 16, (version, types)
            assert [(f['name'], f['offset']) for f in types[0]['fields']] == [('nested', 0), ('value', 8)], types
            assert 'NestedRecord' in types[0]['fields'][0]['type'], types
            request['params']['arguments']['query'] = 'NestedRecord'
            result = subprocess.check_output([lens, 'mcp', str(binary), '--headless'],
                                             input=json.dumps(request) + '\n', text=True)
            nested = json.loads(json.loads(result)['result']['content'][0]['text'])['types']
            assert len(nested) == 1 and nested[0]['size'] == 4, (version, nested)
            del data['.debug_tu_index']
            elf(root / 'probe.dwp', data)
            signature = subprocess.check_output([lens, str(binary), '--decompile', hex(address)], text=True).splitlines()[0]
            assert 'TypeRecord' not in signature, (version, signature)
    print('Packaged DWARF 4/5 type-unit signatures and layouts passed')


if __name__ == '__main__':
    main()
