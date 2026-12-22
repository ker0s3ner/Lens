"""Verify GNU debug-link lookup, CRC rejection and .debug directory lookup."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import zlib


def add_debuglink(image, debug_name, checksum):
    data = bytearray(image)
    assert data[:6] == b"\x7fELF\x02\x01"
    shoff = struct.unpack_from("<Q", data, 40)[0]
    stride, count, string_index = struct.unpack_from("<HHH", data, 58)
    assert stride == 64
    headers = [list(struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * stride)) for i in range(count)]
    strings = headers[string_index]
    names = bytearray(data[strings[4]:strings[4] + strings[5]])
    link_index = None
    for i, header in enumerate(headers):
        name = bytes(names[header[0]:names.index(0, header[0])])
        if name.startswith(b".debug_"):
            header[5] = 0
        if name == b".comment":
            link_index = i
        struct.pack_into("<IIQQQQIIQQ", data, shoff + i * stride, *header)
    assert link_index is not None
    header = headers[link_index]
    header[0] = len(names)
    names.extend(b".gnu_debuglink\0")
    while len(data) % 4:
        data.append(0)
    payload = bytearray(debug_name.encode() + b"\0")
    while len(payload) % 4:
        payload.append(0)
    payload.extend(struct.pack("<I", checksum))
    header[4], header[5], header[8] = len(data), len(payload), 4
    data.extend(payload)
    struct.pack_into("<IIQQQQIIQQ", data, shoff + link_index * stride, *header)
    strings[4], strings[5] = len(data), len(names)
    data.extend(names)
    struct.pack_into("<IIQQQQIIQQ", data, shoff + string_index * stride, *strings)
    return data


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--linker")
    args = parser.parse_args()
    linker = args.linker or shutil.which("ld.lld")
    if not linker:
        sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        host = next(line.split(": ", 1)[1] for line in subprocess.check_output(
            ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
        linker = str(Path(sysroot) / "lib/rustlib" / host / "bin/gcc-ld/ld.lld")
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-debuglink-") as tmp:
        root = Path(tmp)
        source, debug, binary = root / "fixture.c", root / "fixture.debug", root / "fixture"
        source.write_text("struct Widget { int count; long value; };\n"
                          "__attribute__((noinline)) int get_count(struct Widget *w) { return w->count; }\n"
                          "int _start(void) { struct Widget w = {7, 9}; return get_count(&w); }\n")
        subprocess.run([args.cc, "--target=x86_64-linux-gnu", "-fuse-ld=" + linker, "-nostdlib",
                        "-g", "-O0", str(source), "-o", str(debug)], check=True)
        image = debug.read_bytes()
        checksum = zlib.crc32(image)
        binary.write_bytes(add_debuglink(image, debug.name, checksum))
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        address = next(f["start"] for f in report["function_records"] if f["name"] == "get_count")

        def signature():
            return subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True).splitlines()[0]

        assert "struct Widget *" in signature()
        directory = root / ".debug"
        directory.mkdir()
        debug.rename(directory / debug.name)
        assert "struct Widget *" in signature()
        (directory / debug.name).write_bytes(image + b"corrupted")
        assert "struct Widget *" not in signature()
    print("GNU debug-link lookup and checksum validation passed")


if __name__ == "__main__":
    main()
