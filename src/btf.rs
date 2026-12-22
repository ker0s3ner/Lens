//! Bounded reader for ELF `.BTF` type metadata used by eBPF objects.
//! CO-RE relocations and `.BTF.ext` are deliberately handled elsewhere.

use crate::loader::Binary;
use crate::types::{EnumValue, Field, StructDef};
use goblin::elf::Elf;
use std::collections::HashSet;

#[derive(Clone, Debug)]
struct Type {
    name: String,
    kind: u8,
    kind_flag: bool,
    size_or_type: u32,
    extra: Vec<u32>,
}

struct Btf<'a> {
    types: Vec<Type>,
    strings: &'a [u8],
}

fn u16_at(bytes: &[u8], offset: usize, big: bool) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(if big {
        u16::from_be_bytes(raw)
    } else {
        u16::from_le_bytes(raw)
    })
}

fn u32_at(bytes: &[u8], offset: usize, big: bool) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if big {
        u32::from_be_bytes(raw)
    } else {
        u32::from_le_bytes(raw)
    })
}

fn string_at(strings: &[u8], offset: u32) -> Option<String> {
    let start = usize::try_from(offset).ok()?;
    let tail = strings.get(start..)?;
    let end = tail.iter().position(|byte| *byte == 0)?;
    std::str::from_utf8(&tail[..end]).ok().map(str::to_owned)
}

fn valid_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|ch| ch == '_' || ch.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn read_enum_values(ty: &Type, strings: &[u8]) -> Vec<EnumValue> {
    let stride = if ty.kind == 19 { 3 } else { 2 };
    ty.extra.chunks_exact(stride).filter_map(|entry| {
        let name = string_at(strings, entry[0]).filter(|name| valid_identifier(name))?;
        let value = if ty.kind == 19 {
            let raw = (u64::from(entry[2]) << 32) | u64::from(entry[1]);
            if ty.kind_flag { i128::from(raw as i64) } else { i128::from(raw) }
        } else if ty.kind_flag {
            i128::from(entry[1] as i32)
        } else {
            i128::from(entry[1])
        };
        Some(EnumValue { name, value })
    }).collect()
}

impl<'a> Btf<'a> {
    fn parse(bytes: &'a [u8], big_endian: bool) -> Option<Self> {
        const MAX_BTF_SECTION_BYTES: usize = 128 * 1024 * 1024;
        const MAX_BTF_TYPES: usize = 250_000;
        if bytes.len() < 24
            || bytes.len() > MAX_BTF_SECTION_BYTES
            || u16_at(bytes, 0, big_endian)? != 0xeb9f
            || bytes[2] != 1
        {
            return None;
        }
        let header_len = usize::try_from(u32_at(bytes, 4, big_endian)?).ok()?;
        if header_len < 24 || header_len > bytes.len() {
            return None;
        }
        let type_offset =
            header_len.checked_add(usize::try_from(u32_at(bytes, 8, big_endian)?).ok()?)?;
        let type_len = usize::try_from(u32_at(bytes, 12, big_endian)?).ok()?;
        let string_offset =
            header_len.checked_add(usize::try_from(u32_at(bytes, 16, big_endian)?).ok()?)?;
        let string_len = usize::try_from(u32_at(bytes, 20, big_endian)?).ok()?;
        let type_end = type_offset.checked_add(type_len)?;
        let string_end = string_offset.checked_add(string_len)?;
        let type_bytes = bytes.get(type_offset..type_end)?;
        let strings = bytes.get(string_offset..string_end)?;
        if strings.first() != Some(&0) {
            return None;
        }

        let mut cursor = 0usize;
        let mut types = Vec::new();
        while cursor < type_bytes.len() && types.len() < MAX_BTF_TYPES {
            let record_start = cursor;
            let name_offset = u32_at(type_bytes, cursor, big_endian)?;
            let info = u32_at(type_bytes, cursor.checked_add(4)?, big_endian)?;
            let size_or_type = u32_at(type_bytes, cursor.checked_add(8)?, big_endian)?;
            cursor = cursor.checked_add(12)?;
            let kind = ((info >> 24) & 0x1f) as u8;
            let vlen = (info & 0xffff) as usize;
            let kind_flag = info >> 31 != 0;
            let words = match kind {
                1 | 17 => 1,
                2 | 7..=12 | 16 | 18 => 0,
                3 => 3,
                13 => vlen.checked_mul(2)?,
                19 => vlen.checked_mul(3)?,
                4..=6 => vlen.checked_mul(if kind == 6 { 2 } else { 3 })?,
                14 => 1,
                15 => vlen.checked_mul(3)?,
                // Unknown newer kinds stop parsing. Earlier complete records
                // remain usable; dangling references are rejected on lookup.
                _ => break,
            };
            let byte_count = words.checked_mul(4)?;
            let end = cursor.checked_add(byte_count)?;
            let raw = type_bytes.get(cursor..end)?;
            let mut extra = Vec::with_capacity(words);
            for index in 0..words {
                extra.push(u32_at(raw, index.checked_mul(4)?, big_endian)?);
            }
            cursor = end;
            let name = string_at(strings, name_offset)?;
            types.push(Type {
                name,
                kind,
                kind_flag,
                size_or_type,
                extra,
            });
            if cursor <= record_start {
                return None;
            }
        }
        if cursor < type_bytes.len() && types.len() == MAX_BTF_TYPES {
            return None;
        }
        if types.is_empty() {
            return None;
        }
        Some(Self { types, strings })
    }

    fn get(&self, id: u32) -> Option<&Type> {
        id.checked_sub(1)
            .and_then(|index| self.types.get(index as usize))
    }

    fn type_name(&self, id: u32, depth: usize, seen: &mut HashSet<u32>) -> Option<String> {
        if id == 0 {
            return Some("void".into());
        }
        if depth >= 32 || !seen.insert(id) {
            return None;
        }
        let ty = self.get(id)?;
        let result = match ty.kind {
            1 => {
                if valid_identifier(&ty.name)
                    && !matches!(
                        ty.name.as_str(),
                        "char" | "short" | "int" | "long" | "float" | "double" | "void"
                    )
                {
                    ty.name.clone()
                } else {
                    let bits = ty.extra.first().copied().unwrap_or(0) & 0xff;
                    let signed = ty
                        .extra
                        .first()
                        .is_some_and(|encoding| (encoding >> 24) & 1 != 0);
                    match (ty.size_or_type, signed, bits) {
                        (1, true, _) => "int8_t",
                        (1, false, _) => "uint8_t",
                        (2, true, _) => "int16_t",
                        (2, false, _) => "uint16_t",
                        (4, true, _) => "int32_t",
                        (4, false, _) => "uint32_t",
                        (8, true, _) => "int64_t",
                        (8, false, _) => "uint64_t",
                        _ => return None,
                    }
                    .to_string()
                }
            }
            2 if self
                .get(ty.size_or_type)
                .is_some_and(|target| target.kind == 13) =>
            {
                "void *".into()
            }
            2 => format!("{} *", self.type_name(ty.size_or_type, depth + 1, seen)?),
            3 => {
                let element = *ty.extra.first()?;
                let count = *ty.extra.get(2)?;
                if count == 0 {
                    return None;
                }
                format!("{}[{count}]", self.type_name(element, depth + 1, seen)?)
            }
            4 | 5 if valid_identifier(&ty.name) => format!(
                "{} {}",
                if ty.kind == 4 { "struct" } else { "union" },
                ty.name
            ),
            6 | 19 if valid_identifier(&ty.name) => format!("enum {}", ty.name),
            7 => return None,
            8 => {
                if valid_identifier(&ty.name) {
                    ty.name.clone()
                } else {
                    self.type_name(ty.size_or_type, depth + 1, seen)?
                }
            }
            9 | 10 | 11 | 18 => self.type_name(ty.size_or_type, depth + 1, seen)?,
            12 => self.type_name(ty.size_or_type, depth + 1, seen)?,
            13 => "void *".into(),
            14 => self.type_name(ty.size_or_type, depth + 1, seen)?,
            16 => match ty.size_or_type {
                4 => "float",
                8 => "double",
                _ => return None,
            }
            .into(),
            _ => return None,
        };
        seen.remove(&id);
        Some(result)
    }

    fn size(
        &self,
        id: u32,
        depth: usize,
        seen: &mut HashSet<u32>,
        pointer_size: u32,
    ) -> Option<u32> {
        if id == 0 || depth >= 32 || !seen.insert(id) {
            return None;
        }
        let ty = self.get(id)?;
        let size = match ty.kind {
            1 | 4 | 5 | 6 | 16 | 19 => ty.size_or_type,
            2 | 13 => pointer_size,
            3 => self
                .size(*ty.extra.first()?, depth + 1, seen, pointer_size)?
                .checked_mul(*ty.extra.get(2)?)?,
            8 | 9 | 10 | 11 | 14 | 18 => {
                self.size(ty.size_or_type, depth + 1, seen, pointer_size)?
            }
            _ => return None,
        };
        seen.remove(&id);
        (size > 0).then_some(size)
    }

    fn type_spelling(&self, id: u32) -> Option<String> {
        self.type_name(id, 0, &mut HashSet::new())
    }

    fn type_size(&self, id: u32, pointer_size: u32) -> Option<u32> {
        self.size(id, 0, &mut HashSet::new(), pointer_size)
    }

    fn layouts(&self, bin: &Binary) -> Vec<StructDef> {
        let mut out = Vec::new();
        for (index, ty) in self.types.iter().enumerate() {
            if !valid_identifier(&ty.name) {
                continue;
            }
            let id = index as u32 + 1;
            if ty.kind == 1 {
                let encoding = ty.extra.first().copied().unwrap_or(0);
                let signed = (encoding >> 24) & 1 != 0;
                let target = match (ty.size_or_type, signed) {
                    (1, true) => "int8_t",
                    (1, false) => "uint8_t",
                    (2, true) => "int16_t",
                    (2, false) => "uint16_t",
                    (4, true) => "int32_t",
                    (4, false) => "uint32_t",
                    (8, true) => "int64_t",
                    (8, false) => "uint64_t",
                    _ => continue,
                };
                if !matches!(
                    ty.name.as_str(),
                    "int8_t"
                        | "uint8_t"
                        | "int16_t"
                        | "uint16_t"
                        | "int32_t"
                        | "uint32_t"
                        | "int64_t"
                        | "uint64_t"
                ) {
                    out.push(StructDef {
                        name: ty.name.clone(),
                        fields: vec![],
                        size: ty.size_or_type,
                        alignment: 0,
                        long_size: if bin.format.starts_with("ELF32") {
                            4
                        } else {
                            8
                        },
                        wchar_size: 4,
                        is_union: false,
                        is_enum: false,
                        enum_values: vec![],
                        alias_of: Some(target.into()),
                    });
                }
                continue;
            }
            if ty.kind == 8 {
                if let Some(target) = self
                    .type_spelling(ty.size_or_type)
                    .filter(|target| target != &ty.name)
                {
                    if let Some(size) = self.type_size(id, (bin.bitness() / 8) as u32) {
                        out.push(StructDef {
                            name: ty.name.clone(),
                            fields: vec![],
                            size,
                            alignment: 0,
                            long_size: if bin.format.starts_with("ELF32") {
                                4
                            } else {
                                8
                            },
                            wchar_size: 4,
                            is_union: false,
                            is_enum: false,
                            enum_values: vec![],
                            alias_of: Some(target),
                        });
                    }
                }
                continue;
            }
            let (is_union, is_enum) = match ty.kind {
                4 => (false, false),
                5 => (true, false),
                6 | 19 => (false, true),
                _ => continue,
            };
            let Some(size) = u32::try_from(ty.size_or_type).ok().filter(|size| *size > 0) else {
                continue;
            };
            let mut fields = Vec::new();
            let mut enum_values = Vec::new();
            if is_enum {
                enum_values = read_enum_values(ty, self.strings);
            } else {
                for member in ty.extra.chunks_exact(3) {
                    let Some(name) = string_at(self.strings, member[0]) else {
                        continue;
                    };
                    if !valid_identifier(&name) {
                        continue;
                    }
                    let member_type = member[1];
                    let raw_offset = member[2];
                    let bit_width = if ty.kind_flag {
                        (raw_offset >> 24) as u8
                    } else {
                        0
                    };
                    let bit_offset = if ty.kind_flag {
                        raw_offset & 0x00ff_ffff
                    } else {
                        raw_offset
                    };
                    let Some(field_type) = self.type_spelling(member_type) else {
                        continue;
                    };
                    let Some(field_size) = self.type_size(member_type, (bin.bitness() / 8) as u32)
                    else {
                        continue;
                    };
                    let is_bitfield = bit_width > 0;
                    if is_bitfield
                        && (bit_width > 64
                            || field_size > 8
                            || u32::from(bit_width) > field_size.saturating_mul(8))
                    {
                        continue;
                    }
                    let (byte_offset, local_bit_offset) = if is_bitfield {
                        let storage_bits = field_size.saturating_mul(8);
                        let storage_start = (bit_offset / storage_bits).saturating_mul(field_size);
                        let local = bit_offset % storage_bits;
                        if local.saturating_add(u32::from(bit_width)) > storage_bits {
                            continue;
                        }
                        (storage_start, local)
                    } else {
                        (bit_offset / 8, bit_offset % 8)
                    };
                    let Some(byte_offset) = u32::try_from(byte_offset).ok() else {
                        continue;
                    };
                    if byte_offset
                        .checked_add(field_size)
                        .is_none_or(|end| end > size)
                    {
                        continue;
                    }
                    fields.push(Field {
                        off: byte_offset,
                        name,
                        ty: field_type,
                        size: field_size,
                        bit_offset: is_bitfield.then_some(local_bit_offset as u8),
                        bit_width: is_bitfield.then_some(bit_width),
                    });
                }
            }
            out.push(StructDef {
                name: ty.name.clone(),
                fields,
                size,
                alignment: 0,
                long_size: if bin.format.starts_with("ELF32") {
                    4
                } else {
                    8
                },
                wchar_size: 4,
                is_union,
                is_enum,
                enum_values,
                alias_of: None,
            });
        }
        out
    }

    fn global_records(&self) -> Vec<(String, u64, String, u32, u32)> {
        let mut globals = Vec::new();
        for section in &self.types {
            if section.kind != 15 || !section.name.starts_with('.') {
                continue;
            }
            for record in section.extra.chunks_exact(3) {
                let Some(variable) = self.get(record[0]) else {
                    continue;
                };
                if variable.kind != 14
                    || variable.extra.first().copied().unwrap_or(2) > 1
                    || !valid_identifier(&variable.name)
                {
                    continue;
                }
                if record[2] == 0 {
                    continue;
                }
                globals.push((
                    section.name.clone(),
                    u64::from(record[1]),
                    variable.name.clone(),
                    variable.size_or_type,
                    record[2],
                ));
            }
        }
        globals
    }

    fn function_prototypes(&self) -> Vec<String> {
        let mut prototypes = Vec::new();
        let mut names = HashSet::new();
        for function in &self.types {
            if function.kind != 12
                || !valid_identifier(&function.name)
                || !names.insert(function.name.clone())
            {
                continue;
            }
            let Some(signature) = self.get(function.size_or_type) else {
                continue;
            };
            if signature.kind != 13 {
                continue;
            }
            let Some(return_type) = self.type_spelling(signature.size_or_type) else {
                continue;
            };
            let mut parameters = Vec::new();
            let mut variadic = false;
            let mut valid = true;
            for (index, parameter) in signature.extra.chunks_exact(2).enumerate() {
                let name = string_at(self.strings, parameter[0]).unwrap_or_default();
                if parameter[1] == 0 {
                    if index + 1 == signature.extra.len() / 2 && name.is_empty() {
                        variadic = true;
                    } else {
                        valid = false;
                        break;
                    }
                    continue;
                }
                let Some(ty) = self.type_spelling(parameter[1]) else {
                    valid = false;
                    break;
                };
                let name = if valid_identifier(&name) {
                    name
                } else {
                    format!("arg{index}")
                };
                parameters.push(if ty.ends_with('*') {
                    format!("{ty}{name}")
                } else if ty.contains('[') {
                    format!(
                        "{} {name}{}",
                        ty.split('[').next().unwrap_or(&ty),
                        &ty[ty.find('[').unwrap_or(ty.len())..]
                    )
                } else {
                    format!("{ty} {name}")
                });
            }
            if !valid {
                continue;
            }
            if variadic {
                parameters.push("...".into());
            }
            let parameters = if parameters.is_empty() {
                "void".into()
            } else {
                parameters.join(", ")
            };
            prototypes.push(format!("{return_type} {}({parameters});", function.name));
        }
        prototypes
    }
}

/// Import validated named layouts and global-variable types from an ELF `.BTF` section.
pub fn apply(bin: &mut Binary, elf: &Elf, bytes: &[u8], section_bases: &[Option<u64>]) -> usize {
    let Some(section) = elf
        .section_headers
        .iter()
        .find(|section| elf.shdr_strtab.get_at(section.sh_name) == Some(".BTF"))
    else {
        return 0;
    };
    let (Ok(start), Ok(size)) = (
        usize::try_from(section.sh_offset),
        usize::try_from(section.sh_size),
    ) else {
        return 0;
    };
    let Some(end) = start.checked_add(size) else {
        return 0;
    };
    let Some(btf_bytes) = bytes.get(start..end) else {
        return 0;
    };
    let Some(btf) = Btf::parse(btf_bytes, bin.big_endian) else {
        return 0;
    };
    let mut added = 0usize;
    for prototype in btf.function_prototypes() {
        if !bin
            .debug_protos
            .lines()
            .any(|existing| existing == prototype)
        {
            if !bin.debug_protos.is_empty() {
                bin.debug_protos.push('\n');
            }
            bin.debug_protos.push_str(&prototype);
            added += 1;
        }
    }
    for definition in btf.layouts(bin) {
        if bin
            .debug_structs
            .iter()
            .any(|existing| existing.name == definition.name)
        {
            continue;
        }
        bin.debug_structs.push(definition);
        added += 1;
    }
    let pointer_size = (bin.bitness() / 8) as u32;
    for (section_name, offset, name, type_id, declared_size) in btf.global_records() {
        let base = elf
            .section_headers
            .iter()
            .enumerate()
            .find_map(|(index, header)| {
                (elf.shdr_strtab.get_at(header.sh_name) == Some(section_name.as_str()))
                    .then(|| {
                        section_bases.get(index).and_then(|base| *base).or_else(|| {
                            (!elf.is_64 || header.sh_addr != 0).then_some(header.sh_addr)
                        })
                    })
                    .flatten()
            })
            .or_else(|| {
                bin.segments
                    .iter()
                    .find(|segment| segment.name == section_name)
                    .map(|segment| segment.start)
            });
        let Some(base) = base else {
            continue;
        };
        let Some(address) = base.checked_add(offset) else {
            continue;
        };
        let Some(segment) = bin
            .segments
            .iter()
            .find(|segment| segment.contains(address))
        else {
            continue;
        };
        if segment.exec {
            continue;
        }
        let Some(size) = btf
            .type_size(type_id, pointer_size)
            .filter(|size| *size <= declared_size)
        else {
            continue;
        };
        if address
            .checked_add(u64::from(size))
            .is_none_or(|end| end > segment.end())
        {
            continue;
        }
        let Some(spelling) = btf.type_spelling(type_id) else {
            continue;
        };
        if !bin.data_symbols.iter().any(|(known, _)| *known == address) {
            bin.data_symbols.push((address, name));
        }
        if !bin
            .debug_data_types
            .iter()
            .any(|(known, _)| *known == address)
        {
            bin.debug_data_types.push((address, spelling));
            added += 1;
        }
    }
    if added > 0 {
        bin.notes.push(format!("BTF metadata: imported {added} function prototype, named layout, or global-variable type record(s) from ELF."));
    }
    added
}

#[cfg(test)]
mod tests {
    use super::{read_enum_values, Type};

    #[test]
    fn enum64_preserves_signed_and_unsigned_values() {
        let ty = Type {
            name: "Wide".into(), kind: 19, kind_flag: false, size_or_type: 8,
            extra: vec![1, u32::MAX, u32::MAX],
        };
        let strings = b"\0Max\0";
        assert_eq!(read_enum_values(&ty, strings)[0].value, u64::MAX as i128);
        let signed = Type { kind_flag: true, ..ty };
        assert_eq!(read_enum_values(&signed, strings)[0].value, -1);
    }
}
