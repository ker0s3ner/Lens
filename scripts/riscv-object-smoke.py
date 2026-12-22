"""Compare Lens RISC-V object patches with the unrelaxed LLVM linker."""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile


def elf_sections(path):
    data = path.read_bytes()
    assert data[:4] == b"\x7fELF" and data[5] == 1 and data[4] in (1, 2)
    wide = data[4] == 2
    header = struct.unpack_from("<16sHHIQQQIHHHHHH" if wide else "<16sHHIIIIIHHHHHH", data)
    sections = [struct.unpack_from("<IIQQQQIIQQ" if wide else "<IIIIIIIIII", data, header[6] + i * header[11])
                for i in range(header[12])]
    strings = sections[header[13]]
    names = data[strings[4]:strings[4] + strings[5]]
    return {names[s[0]:].split(b"\0", 1)[0].decode(): data[s[4]:s[4] + s[5]]
            for s in sections if s[1] != 8}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--rustc", default="rustc")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    sysroot = Path(subprocess.check_output([args.rustc, "--print", "sysroot"], text=True).strip())
    host = re.search(r"^host: (.+)$", subprocess.check_output([args.rustc, "-vV"], text=True), re.M).group(1)
    linker = sysroot / "lib/rustlib" / host / "bin/rust-lld"
    for bits in (32, 64):
        with tempfile.TemporaryDirectory(prefix="lens-riscv-object-") as directory:
            root = Path(directory)
            source, obj, script, linked = (root / n for n in ("probe.rs", "probe.o", "layout.ld", "linked"))
            source.write_text(r'''
    #![feature(no_core, rustc_attrs)]
    #![no_core]
    #![allow(internal_features)]
    #[rustc_builtin_macro]
    macro_rules! global_asm { () => {} }
    global_asm!(r#"
    .option norelax
    .option nopic
    .option norvc
    .text
    .globl probe
    .type probe,@function
    probe:
      lui a1, %hi(data_word)
      lw a2, %lo(data_word)(a1)
      sw a2, %lo(data_word)(a1)
      flw fa0, %lo(data_word)(a1)
      fsw fa0, %lo(data_word)(a1)
      la a0, data_word+2048
    .Lanchor:
      auipc a3, %pcrel_hi(data_word)
      sw a2, %pcrel_lo(.Lanchor)(a3)
      fsw fa0, %pcrel_lo(.Lanchor)(a3)
      .reloc ., R_RISCV_BRANCH, .Lnear
      .4byte 0x00a50063
      .reloc ., R_RISCV_JAL, .Lnear
      .4byte 0x0000006f
      .reloc ., R_RISCV_RVC_BRANCH, .Lnear
      .2byte 0xc101
      .reloc ., R_RISCV_RVC_JUMP, .Lnear
      .2byte 0xa001
    .Lback:
      .rept 24
      .4byte 0x00000013
      .endr
    .Lnear:
      .reloc ., R_RISCV_BRANCH, .Lback
      .4byte 0x00a50063
      .reloc ., R_RISCV_RVC_BRANCH, .Lback
      .2byte 0xc101
      call target
      ret
    .size probe, .-probe
    .section .text.target,"ax"
    .globl target
    .type target,@function
    target:
      ret
    .size target, .-target
    .data
    .balign 4
    .globl data_word
    data_word: .word 123
    "#);
    ''')
            subprocess.run([args.rustc, "--crate-type", "lib", "--target", f"riscv{bits}gc-unknown-linux-gnu",
                            "--emit=obj", str(source), "-o", str(obj)],
                           env=dict(os.environ, RUSTC_BOOTSTRAP="1"), check=True)
            report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
            assert "skipped 0 unresolved or unsupported relocations" in " ".join(report["notes"]), report["notes"]
            segments = {s["name"]: s for s in report["segment_records"]}
            assert set(segments) == {".text", ".text.target", ".data"}, segments
            target = segments[".text.target"]["start"]
            assert any(edge["to"] == target for edge in report["call_records"]), report["call_records"]
            assert any(site["target"] == target for site in report["call_site_records"]), report["call_site_records"]
            branches = [insn for insn in report["instruction_records"]
                        if insn["flow"] in ("conditional_jump", "jump")]
            assert branches and all(segments[".text"]["start"] <= insn["target"] < segments[".text"]["end"]
                                    for insn in branches), branches
            script.write_text("SECTIONS {\n" + "\n".join(
                f"{name} {seg['start']:#x} : {{ *({name}) }}" for name, seg in segments.items()) + "\n}")
            subprocess.run([str(linker), "-flavor", "gnu", "-m", f"elf{bits}lriscv", "--no-relax",
                            "-e", "probe", "-T", str(script), str(obj), "-o", str(linked)], check=True)
            expected = elf_sections(linked)
            for name, seg in segments.items():
                if not seg["executable"]:
                    continue
                listing = subprocess.check_output([lens, str(obj), "--disasm", hex(seg["start"]),
                                                   "--count", str(seg["size"] // 2)], text=True,
                                                  stderr=subprocess.DEVNULL)
                data = bytearray()
                for line in listing.splitlines():
                    match = re.match(r"^([0-9A-F]+)  ((?:[0-9A-F]{2} )+)", line)
                    if not match or int(match[1], 16) != seg["start"] + len(data):
                        break
                    data.extend(bytes.fromhex(match[2]))
                    if len(data) >= seg["size"]:
                        break
                assert bytes(data) == expected[name], (name, data.hex(), expected[name].hex(), report["notes"])
    print("RISC-V object relocations match the unrelaxed linker")


if __name__ == "__main__":
    main()
