//! Map Windows COFF object sections and apply supported local relocations.
use super::{read_elf_word, write_elf_word, Arch, Binary, Import, Segment};
use object::{Object, ObjectSection, ObjectSymbol, RelocationEncoding, RelocationKind,
    RelocationFlags, RelocationTarget, SectionFlags, SymbolKind};
use std::collections::HashMap;
use std::sync::Arc;

fn symbol_address<'data, S: ObjectSymbol<'data>>(
    symbol: &S, bases: &HashMap<object::SectionIndex, (u64, u64)>,
) -> Option<u64> {
    let (base, original) = *bases.get(&symbol.section_index()?)?;
    base.checked_add(symbol.address().checked_sub(original)?)
}

fn arm64_page_relocation(bin: &mut Binary, place: u64, target: u64, typ: u16) -> bool {
    use object::pe::*;
    let Some(raw) = read_elf_word(bin, place, 4) else { return false };
    let insn = raw as u32;
    let patched = match typ {
        IMAGE_REL_ARM64_PAGEBASE_REL21 if insn & 0x9f00_0000 == 0x9000_0000 => {
            let imm = ((insn >> 5) & 0x7ffff) << 2 | ((insn >> 29) & 3);
            let addend = ((imm << 11) as i32 >> 11) as i64;
            let pages = (target as i128 >> 12) + addend as i128 - (place as i128 >> 12);
            if !(-(1 << 20)..(1 << 20)).contains(&pages) { return false; }
            let imm = pages as u32 & 0x1f_ffff;
            (insn & !0x60ff_ffe0) | ((imm & 3) << 29) | ((imm >> 2) << 5)
        }
        IMAGE_REL_ARM64_PAGEOFFSET_12A if insn & 0x7f40_0000 == 0x1100_0000 => {
            let addend = (insn >> 10) & 0xfff;
            let imm = (target.wrapping_add(addend as u64) & 0xfff) as u32;
            (insn & !(0xfff << 10)) | (imm << 10)
        }
        IMAGE_REL_ARM64_PAGEOFFSET_12L if insn & 0x3f00_0000 == 0x3900_0000 => {
            let scale = 1u64 << (insn >> 30);
            let addend = u64::from((insn >> 10) & 0xfff) * scale;
            let low = target.wrapping_add(addend) & 0xfff;
            if low % scale != 0 { return false; }
            (insn & !(0xfff << 10)) | (((low / scale) as u32) << 10)
        }
        _ => return false,
    };
    write_elf_word(bin, place, 4, patched as i64)
}

/// Give unresolved branch and IAT references a named analysis-only slot.
/// The synthetic thunk jumps through that slot, whose runtime value is unknown.
fn external_targets(file: &object::File<'_>, bin: &mut Binary, next: u64,
    bases: &HashMap<object::SectionIndex, (u64, u64)>) -> HashMap<object::SymbolIndex, u64>
{
    let mut targets = HashMap::new();
    if !matches!(bin.arch, Arch::X86 | Arch::X64 | Arch::Arm64) { return targets; }
    let Some(base) = next.checked_add(15).map(|v| v & !15) else { return targets };
    let mut data = Vec::new();
    for section in file.sections() {
        let Some(&(section_base, _)) = bases.get(&section.index()) else { continue };
        for (offset, reloc) in section.relocations() {
            let RelocationTarget::Symbol(index) = reloc.target() else { continue };
            if targets.contains_key(&index) || targets.len() >= 4096 { continue; }
            let Ok(symbol) = file.symbol_by_index(index) else { continue };
            if !symbol.is_undefined() { continue; }
            let Ok(name) = symbol.name() else { continue };
            let iat = name.starts_with("__imp_");
            let branch = bin.is_exec(section_base) && if bin.arch == Arch::Arm64 {
                reloc.encoding() == RelocationEncoding::AArch64Call
            } else {
                reloc.kind() == RelocationKind::Relative && reloc.size() == 32
                    && section_base.checked_add(offset).and_then(|a| a.checked_sub(1))
                        .and_then(|a| bin.byte(a)).is_some_and(|op| matches!(op, 0xe8 | 0xe9))
            };
            if !iat && !branch { continue; }
            let Some(stub) = base.checked_add(data.len() as u64) else { continue };
            let Some(slot) = stub.checked_add(8) else { continue };
            if bin.arch == Arch::X86 && slot > u32::MAX as u64 { continue; }
            let mut thunk = [0u8; 16];
            if bin.arch == Arch::Arm64 {
                // LDR X16, literal at +8; BR X16. The literal is the slot.
                thunk[..4].copy_from_slice(&0x5800_0050u32.to_le_bytes());
                thunk[4..8].copy_from_slice(&0xd61f_0200u32.to_le_bytes());
            } else {
                thunk[..2].copy_from_slice(&[0xff, 0x25]);
                if bin.arch == Arch::X64 {
                    thunk[2..6].copy_from_slice(&2i32.to_le_bytes());
                } else {
                    thunk[2..6].copy_from_slice(&(slot as u32).to_le_bytes());
                }
                thunk[6..8].copy_from_slice(&[0x90, 0x90]);
            }
            data.extend_from_slice(&thunk);
            let name = name.strip_prefix("__imp_").unwrap_or(name);
            let name = if bin.arch == Arch::X86 { name.strip_prefix('_').unwrap_or(name) } else { name };
            bin.imports.push(Import { slot, name: name.to_string(), library: String::new(), version: None });
            bin.data_ranges.push((slot, stub + 16));
            targets.insert(index, if iat { slot } else { stub });
        }
    }
    if !data.is_empty() {
        let size = data.len() as u64;
        bin.segments.push(Segment { name: ".coff.extern".into(), start: base, size, file_len: 0,
            data: Arc::new(data), exec: true, write: false, file_offset: None });
    }
    targets
}

pub(super) fn load(bin: &mut Binary, bytes: &[u8]) -> Result<(), String> {
    let file = object::File::parse(bytes).map_err(|e| format!("Invalid COFF object: {e}"))?;
    bin.arch = match file.architecture() {
        object::Architecture::I386 => Arch::X86,
        object::Architecture::X86_64 => Arch::X64,
        object::Architecture::Aarch64 => Arch::Arm64,
        object::Architecture::Arm => Arch::Thumb,
        _ => Arch::Other,
    };
    bin.arch_name = bin.arch.name().into();
    bin.format = if matches!(&file, object::File::CoffBig(_)) {
        "COFF bigobj"
    } else { "COFF object" }.into();
    let mut bases = HashMap::new();
    let mut next = 0x1000_0000u64;
    for section in file.sections() {
        let SectionFlags::Coff { characteristics: flags } = section.flags() else { continue };
        // Map code, initialized data and zero-fill, excluding debug and
        // discardable metadata. Section names alone do not establish this.
        if flags & 0xE0 == 0 || flags & 0x0200_0000 != 0 || section.size() == 0 { continue; }
        let name = section.name().unwrap_or("?").to_string();
        if name.starts_with(".debug") || name == ".drectve" { continue; }
        let align = section.align().clamp(1, 1 << 20).next_power_of_two();
        let base = next.checked_add(align - 1).map(|v| v & !(align - 1)).ok_or("COFF address overflow")?;
        next = base.checked_add(section.size()).and_then(|v| v.checked_add(0x1000)).ok_or("COFF section size overflow")?;
        let (offset, length) = section.file_range().map_or((None, 0), |(offset, length)| (Some(offset), length));
        if length > 0 && super::checked_file_range(bytes, offset.unwrap_or(0), length).is_none() {
            return Err(format!("COFF section {name} extends past the file"));
        }
        bases.insert(section.index(), (base, section.address()));
        bin.segments.push(Segment {
            name, start: base, size: section.size(), file_len: length.min(section.size()),
            data: Arc::new(Vec::new()), exec: flags & 0x2000_0000 != 0,
            write: flags & 0x8000_0000 != 0, file_offset: offset,
        });
    }
    bin.segments.sort_by_key(|s| s.start);
    for symbol in file.symbols() {
        let Some(address) = symbol_address(&symbol, &bases) else { continue };
        let Ok(name) = symbol.name() else { continue };
        if name.is_empty() || matches!(symbol.kind(), SymbolKind::Section | SymbolKind::File | SymbolKind::Unknown) { continue; }
        if bin.is_exec(address) && (symbol.kind() == SymbolKind::Text || symbol.is_global()) {
            bin.symbols.push((address, name.to_string()));
        } else if symbol.kind() == SymbolKind::Data {
            bin.data_symbols.push((address, name.to_string()));
        }
    }
    let externals = external_targets(&file, bin, next, &bases);
    let mut applied = 0;
    let mut skipped = 0;
    for section in file.sections() {
        let Some(&(base, _)) = bases.get(&section.index()) else { continue };
        for (offset, reloc) in section.relocations() {
            let Some(place) = base.checked_add(offset) else { skipped += 1; continue };
            let target = match reloc.target() {
                RelocationTarget::Symbol(index) => file.symbol_by_index(index).ok()
                    .and_then(|s| symbol_address(&s, &bases)).or_else(|| externals.get(&index).copied()),
                RelocationTarget::Section(index) => bases.get(&index).map(|v| v.0),
                _ => None,
            };
            let Some(target) = target else { skipped += 1; continue };
            let width = usize::from(reloc.size() / 8);
            let page_type = match reloc.flags() {
                RelocationFlags::Coff { typ } if bin.arch == Arch::Arm64 && matches!(typ,
                    object::pe::IMAGE_REL_ARM64_PAGEBASE_REL21 |
                    object::pe::IMAGE_REL_ARM64_PAGEOFFSET_12A |
                    object::pe::IMAGE_REL_ARM64_PAGEOFFSET_12L) => Some(typ),
                _ => None,
            };
            let result = if let Some(typ) = page_type {
                arm64_page_relocation(bin, place, target, typ)
            } else if reloc.encoding() == RelocationEncoding::AArch64Call {
                let Some(raw) = read_elf_word(bin, place, 4) else { skipped += 1; continue };
                let insn = raw as u32;
                let addend = (((insn & 0x03ff_ffff) << 6) as i32 >> 4) as i64;
                let value = target as i128 + addend as i128 + reloc.addend() as i128 - place as i128;
                if value % 4 != 0 || !(-(1i128 << 27)..(1i128 << 27)).contains(&value) { false }
                else { write_elf_word(bin, place, 4, ((insn & 0xfc00_0000) | ((value >> 2) as u32 & 0x03ff_ffff)) as i64) }
            } else if matches!(width, 2 | 4 | 8)
                && matches!(reloc.kind(), RelocationKind::Absolute | RelocationKind::Relative | RelocationKind::ImageOffset)
            {
                let Some(implicit) = read_elf_word(bin, place, width) else { skipped += 1; continue };
                let mut value = target as i128 + reloc.addend() as i128 + implicit as i128;
                if reloc.kind() == RelocationKind::Relative { value -= place as i128; }
                let bits = width * 8;
                // The synthetic COFF image base is zero, so an image
                // offset is the mapped target address.
                if reloc.kind() == RelocationKind::Relative && !(-(1i128 << (bits - 1))..(1i128 << (bits - 1))).contains(&value) {
                    false
                } else if reloc.kind() == RelocationKind::ImageOffset && !(0..(1i128 << bits)).contains(&value) {
                    false
                } else { write_elf_word(bin, place, width, value as i64) }
            } else { false };
            if result { applied += 1; } else { skipped += 1; }
        }
    }
    // COFF runtime function tables contain relocated RVAs. They can provide
    // entry hints even when individual function symbols are absent.
    let stride = match bin.arch { Arch::X64 => 12, Arch::Arm64 => 8, _ => 0 };
    if stride != 0 {
        let tables: Vec<_> = bin.segments.iter().filter(|s| s.name == ".pdata")
            .map(|s| (s.start, s.size)).collect();
        let mut hints = Vec::new();
        for (start, size) in tables {
            for index in 0..(size / stride).min(1_000_000) {
                let Some(begin) = read_elf_word(bin, start + index * stride, 4) else { continue };
                let begin = begin as u32 as u64;
                if begin != 0 && bin.is_exec(begin) { hints.push(begin); }
            }
        }
        hints.sort_unstable();
        hints.dedup();
        bin.func_hints = hints;
    }
    bin.entry = bin.segments.iter().find(|s| s.exec).map(|s| s.start);
    let external_note = if externals.is_empty() { "" } else { " Synthetic import slots have unknown runtime values." };
    bin.notes.push(format!("COFF object: sections mapped at synthetic addresses; applied {applied} supported relocations and skipped {skipped} unresolved or unsupported relocations.{external_note}"));
    Ok(())
}
