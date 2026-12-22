"""Verify DWARF type recovery from ELF SHF_COMPRESSED and GNU .zdebug sections."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import zlib


def compress_debug(image, mode):
    data = bytearray(image)
    assert data[:6] == b"\x7fELF\x02\x01"
    shoff = struct.unpack_from("<Q", data, 40)[0]
    stride, count, strings_index = struct.unpack_from("<HHH", data, 58)
    assert stride == 64 and strings_index < count
    headers = [list(struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * stride)) for i in range(count)]
    strings = headers[strings_index]
    names = bytearray(data[strings[4]:strings[4] + strings[5]])
    for i, header in enumerate(headers):
        end = names.index(0, header[0])
        name = bytes(names[header[0]:end])
        if not name.startswith(b".debug_") or not header[5]:
            continue
        original = bytes(data[header[4]:header[4] + header[5]])
        payload = (subprocess.check_output(["zstd", "-q", "-c"], input=original)
                   if mode == "elf-zstd" else zlib.compress(original))
        if mode == "gnu-zlib":
            payload = b"ZLIB" + len(original).to_bytes(8, "big") + payload
            header[0] = len(names)
            names.extend(b".zdebug_" + name[len(b".debug_"):] + b"\0")
        else:
            payload = struct.pack("<IIQQ", 2 if mode == "elf-zstd" else 1, 0, len(original), header[8]) + payload
            header[2] |= 0x800
            header[8] = 8
        while len(data) % 8:
            data.append(0)
        header[4], header[5] = len(data), len(payload)
        data.extend(payload)
        struct.pack_into("<IIQQQQIIQQ", data, shoff + i * stride, *header)
    strings[4], strings[5] = len(data), len(names)
    data.extend(names)
    struct.pack_into("<IIQQQQIIQQ", data, shoff + strings_index * stride, *strings)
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
    with tempfile.TemporaryDirectory(prefix="lens-dwarf-compression-") as tmp:
        root = Path(tmp)
        source, binary = root / "fixture.c", root / "fixture"
        source.write_text("struct Widget { int count; long value; };\n"
                          "__attribute__((noinline)) int get_count(struct Widget *w) { return w->count; }\n"
                          "int _start(void) { struct Widget w = {7, 9}; return get_count(&w); }\n")
        subprocess.run([args.cc, "--target=x86_64-linux-gnu", "-fuse-ld=" + linker, "-nostdlib",
                        "-g", "-O0", str(source), "-o", str(binary)], check=True)
        image = binary.read_bytes()
        modes = ["plain", "elf-zlib", "gnu-zlib"]
        if shutil.which("zstd"):
            modes.append("elf-zstd")
        for mode in modes:
            path = root / mode
            path.write_bytes(image if mode == "plain" else compress_debug(image, mode))
            report = json.loads(subprocess.check_output([str(args.lens.resolve()), str(path), "--json"], text=True))
            function = next(f for f in report["function_records"] if f["name"] == "get_count")
            code = subprocess.check_output([str(args.lens.resolve()), str(path), "--decompile",
                                            hex(function["start"])], text=True)
            assert "struct Widget *" in code.splitlines()[0], (mode, code)
            assert "count" in code, (mode, code)
    print("DWARF type recovery passed:", ", ".join(modes))


if __name__ == "__main__":
    main()
