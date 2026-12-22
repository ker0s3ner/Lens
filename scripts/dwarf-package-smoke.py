"""Exercise split DWARF package lookup with two compiler-generated DWARF 5 units."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


def sections(path):
    data = path.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, names = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]
    table = headers[names]
    strings = data[table[4]:table[4] + table[5]]
    return {strings[h[0]:].split(b'\0', 1)[0].decode(): data[h[4]:h[4] + h[5]]
            for h in headers if h[1] == 1}


def elf(path, entries):
    names = bytearray(b'\0')
    offsets = {}
    for name in [*entries, '.shstrtab']:
        offsets[name] = len(names)
        names.extend(name.encode() + b'\0')
    entries = dict(entries, **{'.shstrtab': bytes(names)})
    data = bytearray(64)
    headers = [bytes(64)]
    for name, content in entries.items():
        offset = len(data)
        data.extend(content)
        headers.append(struct.pack('<IIQQQQIIQQ', offsets[name], 3 if name == '.shstrtab' else 1,
                                   0, 0, offset, len(content), 0, 0, 1, 0))
    data.extend(bytes(-len(data) % 8))
    shoff = len(data)
    data.extend(b''.join(headers))
    struct.pack_into('<16sHHIQQQIHHHHHH', data, 0, b'\x7fELF\x02\x01\x01' + bytes(9),
                     1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(headers), len(headers) - 1)
    path.write_bytes(data)


def package(path, objects):
    mapping = {'.debug_info.dwo': 1, '.debug_abbrev.dwo': 3, '.debug_line.dwo': 4,
               '.debug_loclists.dwo': 5, '.debug_str_offsets.dwo': 6, '.debug_rnglists.dwo': 8}
    inputs = [sections(obj) for obj in objects]
    names = [name for name in mapping if any(x.get(name) for x in inputs)]
    merged = {name: bytearray() for name in names}
    merged['.debug_str.dwo'] = bytearray()
    ids, offsets, sizes = [], [], []
    for unit in inputs:
        info = unit['.debug_info.dwo']
        assert info[4:7] == b'\x05\x00\x05', info[:16]
        ids.append(struct.unpack_from('<Q', info, 12)[0])
        string_base = len(merged['.debug_str.dwo'])
        merged['.debug_str.dwo'].extend(unit.get('.debug_str.dwo', b''))
        row_offsets, row_sizes = [], []
        for name in names:
            content = bytearray(unit.get(name, b''))
            if name == '.debug_str_offsets.dwo' and content:
                assert content[4:6] == b'\x05\x00'
                for pos in range(8, len(content), 4):
                    value = struct.unpack_from('<I', content, pos)[0]
                    struct.pack_into('<I', content, pos, value + string_base)
            row_offsets.append(len(merged[name]) if content else 0)
            row_sizes.append(len(content))
            merged[name].extend(content)
        offsets.extend(row_offsets)
        sizes.extend(row_sizes)
    slots = 1
    while slots <= len(ids):
        slots *= 2
    hashes, rows = [0] * slots, [0] * slots
    for row, signature in enumerate(ids, 1):
        slot = signature & (slots - 1)
        step = ((signature >> 32) & (slots - 1)) | 1
        while rows[slot]:
            slot = (slot + step) & (slots - 1)
        hashes[slot], rows[slot] = signature, row
    index = struct.pack('<HHIII', 5, 0, len(names), len(ids), slots)
    index += struct.pack('<' + 'Q' * slots, *hashes)
    numbers = rows + [mapping[name] for name in names] + offsets + sizes
    index += struct.pack('<' + 'I' * len(numbers), *numbers)
    merged['.debug_cu_index'] = index
    elf(path, merged)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--lens', required=True, type=Path)
    parser.add_argument('--cc', default='clang')
    parser.add_argument('--linker')
    args = parser.parse_args()
    linker = args.linker or shutil.which('ld.lld')
    if not linker:
        root = subprocess.check_output(['rustc', '--print', 'sysroot'], text=True).strip()
        host = next(line.split(': ', 1)[1] for line in subprocess.check_output(['rustc', '-vV'], text=True).splitlines()
                    if line.startswith('host: '))
        linker = str(Path(root) / 'lib/rustlib' / host / 'bin/gcc-ld/ld.lld')
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix='lens-dwp-') as tmp:
        root = Path(tmp)
        objects, dwos = [], []
        for name, body in [('first', 'int _start(void) { struct First p = {7}; return first(&p); }'),
                           ('second', '')]:
            source, obj = root / (name + '.c'), root / (name + '.o')
            title = name.title()
            source.write_text(f'struct {title} {{ int value; }};\n'
                              f'__attribute__((noinline)) int {name}(struct {title} *p) {{ return p->value; }}\n' + body)
            subprocess.run([args.cc, '--target=x86_64-linux-gnu', '-O0', '-gdwarf-5', '-gsplit-dwarf',
                            '-c', str(source), '-o', str(obj)], check=True)
            objects.append(obj)
            dwos.append(obj.with_suffix('.dwo'))
        binary = root / 'probe'
        subprocess.run([args.cc, '--target=x86_64-linux-gnu', '-fuse-ld=' + linker, '-nostdlib',
                        *map(str, objects), '-o', str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), '--json'], text=True))
        addresses = {f['name']: f['start'] for f in report['function_records']}
        def signature(name):
            return subprocess.check_output([lens, str(binary), '--decompile', hex(addresses[name])],
                                           text=True).splitlines()[0]
        dwp = root / 'probe.dwp'
        package(dwp, dwos)
        for dwo in dwos:
            dwo.unlink()
        for name in ('first', 'second'):
            assert name.title() in signature(name), (name, signature(name))
        dwp.unlink()
        assert 'First' not in signature('first')
    print('Packaged DWARF 5 multi-unit lookup passed')


if __name__ == '__main__':
    main()
