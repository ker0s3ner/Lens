//! Minimal Microsoft PDB symbol ingestion for PE files.

use pdb::{FallibleIterator, SymbolData};
use std::collections::HashMap;
use std::path::Path;

/// Read typedef records that pdb-rs currently reports as unsupported type kinds.
/// TPI records are length-prefixed, so every offset is checked before slicing.
fn pdb_aliases(db: &mut pdb::PDB<std::fs::File>) -> Vec<(pdb::TypeIndex, pdb::TypeIndex, String)> {
    let Ok(Some(stream)) = db.raw_stream(pdb::StreamIndex(2)) else { return Vec::new() };
    let bytes = stream.as_slice();
    if bytes.len() < 56 { return Vec::new(); }
    let u16_at = |offset: usize| bytes.get(offset..offset + 2).map(|s| u16::from_le_bytes([s[0], s[1]]));
    let u32_at = |offset: usize| bytes.get(offset..offset + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
    let Some(header_size) = u32_at(4).map(|n| n as usize) else { return Vec::new() };
    let Some(first_index) = u32_at(8) else { return Vec::new() };
    let Some(record_bytes) = u32_at(16).map(|n| n as usize) else { return Vec::new() };
    if header_size < 56 || header_size > bytes.len() { return Vec::new(); }
    let Some(record_end) = header_size.checked_add(record_bytes).filter(|end| *end <= bytes.len()) else { return Vec::new() };
    let mut offset = header_size;
    let mut index = first_index;
    let mut aliases = Vec::new();
    while offset + 4 <= record_end {
        let Some(length) = u16_at(offset).map(usize::from) else { break };
        let end = match offset.checked_add(2).and_then(|n| n.checked_add(length)) {
            Some(end) if length >= 2 && end <= record_end => end,
            _ => break,
        };
        let kind = u16_at(offset + 2).unwrap_or(0);
        if matches!(kind, 0x150a | 0x1010) && offset + 8 <= end {
            let target = u32_at(offset + 4).unwrap_or(0);
            let name_bytes = &bytes[offset + 8..end];
            let name = if kind == 0x150a {
                let stop = name_bytes.iter().position(|b| *b == 0).unwrap_or(name_bytes.len());
                std::str::from_utf8(&name_bytes[..stop]).ok()
            } else if let Some((&size, rest)) = name_bytes.split_first() {
                (rest.len() >= size as usize).then(|| std::str::from_utf8(&rest[..size as usize]).ok()).flatten()
            } else { None };
            if let Some(name) = name.filter(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) {
                aliases.push((pdb::TypeIndex(index), pdb::TypeIndex(target), name.to_owned()));
            }
        }
        offset = end;
        index = index.saturating_add(1);
    }
    aliases
}

fn pdb_enum_declarations(db: &mut pdb::PDB<std::fs::File>, types: &HashMap<pdb::TypeIndex, String>) -> Vec<String> {
    let Ok(info) = db.type_information() else { return Vec::new() };
    let mut iter = info.iter();
    let mut lists: HashMap<pdb::TypeIndex, (Vec<(String, String)>, Option<pdb::TypeIndex>)> = HashMap::new();
    let mut enums = Vec::new();
    while let Ok(Some(item)) = iter.next() {
        let Ok(data) = item.parse() else { continue };
        match data {
            pdb::TypeData::FieldList(list) => {
                let values = list.fields.iter().filter_map(|field| match field {
                    // Keep the full unsigned CodeView numeric range. Parsing
                    // through i64 silently dropped U64 values above i64::MAX.
                    pdb::TypeData::Enumerate(e) => Some((e.name.to_string().into_owned(), e.value.to_string())),
                    _ => None,
                }).collect::<Vec<_>>();
                lists.insert(item.index(), (values, list.continuation));
            }
            pdb::TypeData::Enumeration(e) => enums.push((e.name.to_string().into_owned(), e.fields)),
            _ => {}
        }
    }
    let mut declarations = enums.into_iter().filter_map(|(name, fields)| {
        let mut values = Vec::new();
        let mut current = Some(fields);
        let mut seen = std::collections::HashSet::new();
        while let Some(index) = current {
            if !seen.insert(index) { return None; }
            let (part, next) = lists.get(&index)?;
            values.extend(part.iter().cloned());
            current = *next;
        }
        if name.is_empty() || values.is_empty() { return None; }
        let body = values.iter().map(|(n, v)| format!("{n} = {v}")).collect::<Vec<_>>().join(", ");
        Some(format!("enum {name} {{ {body} }};"))
    }).collect::<Vec<_>>();
    declarations.extend(pdb_aliases(db).into_iter().filter_map(|(_, target, name)| {
        let target_name = if target.0 < 0x1000 { type_name(target, types) } else { types.get(&target).cloned().unwrap_or_default() };
        if target_name.is_empty() { return None; }
        let declarator = crate::dwarf::named_type(&target_name, &name);
        Some(format!("typedef {declarator};"))
    }));
    declarations
}

fn pdb_structs(db: &mut pdb::PDB<std::fs::File>, types: &HashMap<pdb::TypeIndex, String>, type_sizes: &HashMap<pdb::TypeIndex, u32>, ptr: u32) -> Vec<crate::types::StructDef> {
    let Ok(info) = db.type_information() else { return Vec::new() };
    let mut iter = info.iter();
    let mut lists: HashMap<pdb::TypeIndex, (Vec<(String, pdb::TypeIndex, u64)>, Option<pdb::TypeIndex>, Vec<(pdb::TypeIndex, u64)>)> = HashMap::new();
    let mut class_fields: HashMap<pdb::TypeIndex, pdb::TypeIndex> = HashMap::new();
    let mut forward_classes: Vec<(pdb::TypeIndex, String)> = Vec::new();
    let mut complete_classes: HashMap<String, Option<pdb::TypeIndex>> = HashMap::new();
    let mut bitfields: HashMap<pdb::TypeIndex, (u8, u8)> = HashMap::new();
    let mut enum_sizes: HashMap<pdb::TypeIndex, u32> = HashMap::new();
    let mut enum_lists: HashMap<pdb::TypeIndex, (Vec<crate::types::EnumValue>, Option<pdb::TypeIndex>)> = HashMap::new();
    let mut enum_records = Vec::new();
    let mut layout_sizes: HashMap<String, u32> = HashMap::new();
    let mut records = Vec::new();
    while let Ok(Some(item)) = iter.next() {
        let Ok(data) = item.parse() else { continue };
        match data {
            pdb::TypeData::FieldList(list) => {
                let values = list.fields.iter().filter_map(|field| match field {
                    pdb::TypeData::Enumerate(value) => Some(crate::types::EnumValue {
                        name: value.name.to_string().into_owned(),
                        value: value.value.to_string().parse::<i128>().ok()?,
                    }),
                    _ => None,
                }).collect();
                enum_lists.insert(item.index(), (values, list.continuation));
                let mut fields = list.fields.iter().filter_map(|field| match field {
                    pdb::TypeData::Member(member) => Some((member.name.to_string().into_owned(), member.field_type, member.offset)),
                    _ => None,
                }).collect::<Vec<_>>();
                // Keep the statically placed vbptr visible even though the
                // virtual base object's address is loaded from its vbtable
                // and cannot be flattened into a fixed member offset.
                fields.extend(list.fields.iter().filter_map(|field| match field {
                    pdb::TypeData::VirtualBaseClass(base) => Some((
                        "__vbptr".to_string(),
                        base.base_pointer,
                        base.base_pointer_offset as u64,
                    )),
                    _ => None,
                }));
                let bases = list.fields.iter().filter_map(|field| match field {
                    pdb::TypeData::BaseClass(base) => Some((base.base_class, base.offset as u64)),
                    _ => None,
                }).collect();
                lists.insert(item.index(), (fields, list.continuation, bases));
            }
            pdb::TypeData::Class(class) if matches!(class.kind, pdb::ClassKind::Struct | pdb::ClassKind::Class | pdb::ClassKind::Interface) => {
                let identity = class.unique_name.map(|n| format!("unique:{}", n))
                    .unwrap_or_else(|| format!("name:{}", class.name));
                if class.properties.forward_reference() {
                    forward_classes.push((item.index(), identity));
                    continue;
                }
                if class.size <= u32::MAX as u64 { layout_sizes.insert(format!("struct {}", class.name), class.size as u32); }
                if let Some(fields) = class.fields {
                    complete_classes.entry(identity).and_modify(|previous| {
                        if *previous != Some(fields) { *previous = None; }
                    }).or_insert(Some(fields));
                    class_fields.insert(item.index(), fields);
                    records.push((class.name.to_string().into_owned(), fields, class.size, false));
                }
            }
            pdb::TypeData::Bitfield(bitfield) => {
                bitfields.insert(item.index(), (bitfield.position, bitfield.length));
            }
            pdb::TypeData::Enumeration(enumeration) => {
                if enumeration.properties.forward_reference() { continue; }
                let underlying = type_name(enumeration.underlying_type, types);
                let signed = matches!(underlying.as_str(), "char" | "signed char" | "short" | "signed short"
                    | "int" | "long" | "int8_t" | "int16_t" | "int32_t" | "int64_t");
                let integer = signed || matches!(underlying.as_str(), "unsigned char" | "unsigned short"
                    | "unsigned int" | "unsigned long" | "uint8_t" | "uint16_t" | "uint32_t" | "uint64_t" | "bool");
                let size = if integer { pdb_type_size(&underlying, ptr).unwrap_or(0) } else { 0 };
                if size != 0 {
                    enum_sizes.insert(item.index(), size);
                    layout_sizes.insert(format!("enum {}", enumeration.name), size);
                    enum_records.push((enumeration.name.to_string().into_owned(), enumeration.fields, size, signed));
                }
            }
            pdb::TypeData::Union(union) => {
                if union.properties.forward_reference() { continue; }
                if union.size <= u32::MAX as u64 { layout_sizes.insert(format!("union {}", union.name), union.size as u32); }
                records.push((union.name.to_string().into_owned(), union.fields, union.size, true));
            }
            _ => {}
        }
    }
    // Base-class records frequently reference a forward declaration. Resolve
    // it by CodeView's unique name when available, and reject ambiguous names.
    for (index, identity) in forward_classes {
        if let Some(Some(fields)) = complete_classes.get(&identity) {
            class_fields.insert(index, *fields);
        }
    }
    let mut definitions: Vec<_> = records.into_iter().filter_map(|(name, field_list, size, is_union)| {
        let mut fields = Vec::new();
        let mut seen = std::collections::HashSet::new();
        collect_pdb_fields(field_list, 0, &lists, &class_fields, &mut seen, &mut fields);
        let mut out = Vec::new();
        for (field_name, field_type, offset) in fields {
            let ty = if field_type.0 < 0x1000 {
                type_name(field_type, types)
            } else {
                types.get(&field_type)?.clone()
            };
            let underlying_size = if let Some(size) = type_sizes.get(&field_type) {
                *size
            } else if let Some(size) = enum_sizes.get(&field_type) {
                *size
            } else if let Some(size) = layout_sizes.get(&ty) {
                *size
            } else if let Some((base, count)) = ty.strip_suffix(']').and_then(|t| t.rsplit_once('[')) {
                let element = layout_sizes.get(base).copied().or_else(|| pdb_type_size(base, ptr))?;
                element.checked_mul(count.parse::<u32>().ok()?)?
            } else {
                pdb_type_size(&ty, ptr)?
            };
            let (field_size, bit_offset, bit_width) = if let Some(&(position, length)) = bitfields.get(&field_type) {
                if length == 0 { continue; }
                // CodeView positions are relative to the allocation unit.
                // Only the bytes containing the bits belong to this field.
                let span = pdb_bitfield_span(position, length, underlying_size)?;
                if field_name.is_empty() { continue; }
                (span, Some(position), Some(length))
            } else {
                (underlying_size, None, None)
            };
            if field_name.is_empty()
                || offset > u32::MAX as u64
                || offset.checked_add(field_size as u64).filter(|end| *end <= size).is_none()
            {
                return None;
            }
            out.push(crate::types::Field { off: offset as u32, name: field_name, ty, size: field_size, bit_offset, bit_width });
        }
        if name.is_empty() || out.is_empty() || size > u32::MAX as u64 { return None; }
        Some(crate::types::StructDef { name, fields: out, size: size as u32, alignment: 0, long_size: 4, wchar_size: 2, is_union, is_enum: false, enum_values: vec![], alias_of: None })
    }).collect();
    for (name, first, size, signed) in enum_records {
        if name.is_empty() { continue; }
        let mut current = Some(first);
        let mut seen = std::collections::HashSet::new();
        let mut values = Vec::new();
        let mut complete = true;
        while let Some(index) = current {
            if !seen.insert(index) { complete = false; break; }
            let Some((part, next)) = enum_lists.get(&index) else { complete = false; break; };
            values.extend(part.iter().cloned());
            current = *next;
        }
        if signed {
            let bits = size * 8;
            let sign = 1i128 << (bits - 1);
            let modulus = 1i128 << bits;
            for value in &mut values {
                if value.value >= sign && value.value < modulus {
                    value.value -= modulus;
                }
            }
        }
        if complete && !values.is_empty() {
            definitions.push(crate::types::StructDef {
                name, fields: vec![], size, alignment: size, long_size: 4, wchar_size: 2,
                is_union: false, is_enum: true, enum_values: values, alias_of: None,
            });
        }
    }
    definitions
}

fn pdb_bitfield_span(position: u8, length: u8, underlying_size: u32) -> Option<u32> {
    let end = u32::from(position).checked_add(u32::from(length))?;
    if length == 0 || end > underlying_size.checked_mul(8)? { return None; }
    Some(end.div_ceil(8))
}

fn collect_pdb_fields(
    index: pdb::TypeIndex,
    base_offset: u64,
    lists: &HashMap<pdb::TypeIndex, (Vec<(String, pdb::TypeIndex, u64)>, Option<pdb::TypeIndex>, Vec<(pdb::TypeIndex, u64)>)>,
    class_fields: &HashMap<pdb::TypeIndex, pdb::TypeIndex>,
    seen: &mut std::collections::HashSet<pdb::TypeIndex>,
    out: &mut Vec<(String, pdb::TypeIndex, u64)>,
) {
    if !seen.insert(index) { return; }
    let Some((part, next, bases)) = lists.get(&index) else { seen.remove(&index); return; };
    for (name, ty, offset) in part {
        let field_offset = base_offset.saturating_add(*offset);
        if name == "__vbptr" && out.iter().any(|(existing, _, offset)| existing == "__vbptr" && *offset == field_offset) {
            continue;
        }
        out.push((name.clone(), *ty, field_offset));
    }
    for (base, offset) in bases {
        if let Some(fields) = class_fields.get(base) {
            collect_pdb_fields(*fields, base_offset.saturating_add(*offset), lists, class_fields, seen, out);
        }
    }
    if let Some(next) = next {
        collect_pdb_fields(*next, base_offset, lists, class_fields, seen, out);
    }
    seen.remove(&index);
}

fn type_name(index: pdb::TypeIndex, types: &HashMap<pdb::TypeIndex, String>) -> String {
    if index.0 < 0x1000 {
        let base = match index.0 & 0xff {
            0x03 => "void", 0x10 | 0x70 => "char", 0x20 => "unsigned char",
            0x68 => "int8_t", 0x69 => "uint8_t", 0x11 | 0x72 => "int16_t", 0x21 | 0x73 => "uint16_t",
            0x12 | 0x74 => "int32_t", 0x22 | 0x75 => "uint32_t", 0x13 | 0x76 => "int64_t", 0x23 | 0x77 => "uint64_t",
            0x40 | 0x45 => "float", 0x41 => "double", 0x50 => "complex64", 0x51 => "complex128",
            0x08 => "HRESULT", _ => "void",
        };
        let indirect = (index.0 & 0xf00) != 0;
        return if indirect { format!("{base} *") } else { base.into() };
    }
    types.get(&index).cloned().unwrap_or_else(|| "void".into())
}

fn primitive_name(p: pdb::PrimitiveType) -> String {
    let base = match p.kind {
        pdb::PrimitiveKind::Void => "void",
        pdb::PrimitiveKind::Char | pdb::PrimitiveKind::RChar => "char",
        pdb::PrimitiveKind::WChar | pdb::PrimitiveKind::RChar16 | pdb::PrimitiveKind::RChar32 => "wchar_t",
        pdb::PrimitiveKind::I8 => "int8_t",
        pdb::PrimitiveKind::U8 => "uint8_t",
        pdb::PrimitiveKind::Short | pdb::PrimitiveKind::I16 => "int16_t",
        pdb::PrimitiveKind::UShort | pdb::PrimitiveKind::U16 => "uint16_t",
        pdb::PrimitiveKind::Long | pdb::PrimitiveKind::I32 => "int32_t",
        pdb::PrimitiveKind::ULong | pdb::PrimitiveKind::U32 => "uint32_t",
        pdb::PrimitiveKind::Quad | pdb::PrimitiveKind::I64 => "int64_t",
        pdb::PrimitiveKind::UQuad | pdb::PrimitiveKind::U64 => "uint64_t",
        pdb::PrimitiveKind::F32 | pdb::PrimitiveKind::F32PP => "float",
        pdb::PrimitiveKind::F64 => "double",
        pdb::PrimitiveKind::Bool8 | pdb::PrimitiveKind::Bool16 | pdb::PrimitiveKind::Bool32 | pdb::PrimitiveKind::Bool64 => "bool",
        pdb::PrimitiveKind::HRESULT => "HRESULT",
        _ => "void",
    };
    match p.indirection {
        Some(_) => format!("{base} *"),
        None => base.into(),
    }
}

fn split_pdb_function_type(ty: &str) -> Option<(&str, &str)> {
    let args = ty.strip_prefix("fn(")?;
    let mut nested = 0usize;
    for (index, ch) in args.char_indices() {
        match ch {
            '(' => nested += 1,
            ')' if nested > 0 => nested -= 1,
            ')' => return Some((&args[..index], args[index + 1..].strip_prefix(" -> ")?)),
            _ => {}
        }
    }
    None
}

fn split_pdb_arguments(args: &str) -> Vec<&str> {
    if args.trim().is_empty() { return Vec::new(); }
    let mut depth = 0i32;
    let mut start = 0;
    let mut result = Vec::new();
    for (index, ch) in args.char_indices() {
        match ch {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                result.push(args[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    result.push(args[start..].trim());
    result
}

fn pdb_pointer_type(underlying: &str) -> String {
    if let Some((args, ret)) = split_pdb_function_type(underlying) {
        return format!("{ret} (*)({args})");
    }
    if let Some(open) = underlying.find('[') {
        return format!("{} (*){}", underlying[..open].trim_end(), &underlying[open..]);
    }
    format!("{underlying} *")
}

fn pdb_codeview_pointer(
    pointer: &pdb::PointerType,
    types: &HashMap<pdb::TypeIndex, String>,
    method_qualifiers: &HashMap<pdb::TypeIndex, &'static str>,
) -> String {
    let target = type_name(pointer.underlying_type, types);
    let owner = pointer.containing_class.map(|i| type_name(i, types)).unwrap_or_default();
    let owner = owner.trim_start_matches("struct ").trim_start_matches("union ");
    let result = match pointer.attributes.pointer_mode() {
        pdb::PointerMode::MemberFunction if !owner.is_empty() => {
            if let Some((args, ret)) = split_pdb_function_type(&target) {
                let qualifier = method_qualifiers.get(&pointer.underlying_type).copied().unwrap_or("");
                format!("{ret} ({owner}::*)({args}){qualifier}")
            } else { return "void".into(); }
        }
        pdb::PointerMode::Member if !owner.is_empty() => format!("{target} {owner}::*"),
        pdb::PointerMode::LValueReference => format!("{target} &"),
        pdb::PointerMode::RValueReference => format!("{target} &&"),
        pdb::PointerMode::Pointer => pdb_pointer_type(&target),
        _ => return "void".into(),
    };
    if pointer.attributes.is_const() { crate::dwarf::qualified_type(&result, "const") } else { result }
}

fn pdb_type_size(ty: &str, ptr: u32) -> Option<u32> {
    let mut ty = ty.trim();
    loop {
        if let Some(rest) = ["const ", "volatile ", "restrict "]
            .iter()
            .find_map(|qualifier| ty.strip_prefix(qualifier))
        {
            ty = rest.trim_start();
            continue;
        }
        if let Some(qualifier) = [" const", " volatile", " restrict"]
            .iter()
            .find(|qualifier| ty.ends_with(**qualifier))
        {
            ty = ty[..ty.len() - qualifier.len()].trim_end();
            continue;
        }
        break;
    }
    if ty.ends_with('*') || ty.starts_with("fn(") || ty.contains("(*") { return Some(ptr); }
    Some(match ty {
        "char" | "signed char" | "unsigned char" | "int8_t" | "uint8_t" | "bool" => 1,
        "short" | "unsigned short" | "signed short" | "int16_t" | "uint16_t" | "wchar_t" | "char16_t" => 2,
        "int" | "unsigned int" | "long" | "unsigned long" | "int32_t" | "uint32_t" | "float" | "char32_t" | "HRESULT" => 4,
        "int64_t" | "uint64_t" | "double" => 8,
        _ => return None,
    })
}

/// Convert CodeView's cumulative byte extents into C array element counts.
/// For example, `float[4][4]` is encoded as extents `[16, 64]`.
fn pdb_array_dimensions(extents: &[u32], element_size: u32, element_stride: u32) -> Option<Vec<u32>> {
    if element_size == 0 || element_stride < element_size { return None; }
    let mut previous_extent = element_stride;
    let mut dimensions = Vec::with_capacity(extents.len());
    for extent in extents {
        if *extent == 0 { return None; }
        let count = extent.checked_div(previous_extent)?;
        if count == 0 || extent % previous_extent != 0 { return None; }
        dimensions.push(count);
        previous_extent = *extent;
    }
    // CodeView lists cumulative extents from the innermost array outward.
    dimensions.reverse();
    Some(dimensions)
}

fn pdb_types(db: &mut pdb::PDB<std::fs::File>, ptr: u32) -> (HashMap<pdb::TypeIndex, String>, HashMap<pdb::TypeIndex, u32>) {
    let aliases = pdb_aliases(db);
    let Ok(info) = db.type_information() else { return (HashMap::new(), HashMap::new()) };
    // Array records store their byte extent, while the element type may be a
    // struct, union, enum, or another array that has no scalar spelling size.
    let mut type_sizes = HashMap::new();
    let mut size_iter = info.iter();
    while let Ok(Some(item)) = size_iter.next() {
        let Ok(data) = item.parse() else { continue };
        let size = match data {
            pdb::TypeData::Primitive(primitive) => pdb_type_size(&primitive_name(primitive), ptr),
            pdb::TypeData::Pointer(pointer) => {
                let size = u32::from(pointer.attributes.size());
                if size != 0 { Some(size) } else if pointer.attributes.pointer_to_member() { None } else { Some(ptr) }
            }
            pdb::TypeData::Procedure(_) | pdb::TypeData::MemberFunction(_) => Some(ptr),
            pdb::TypeData::Modifier(modifier) => type_sizes.get(&modifier.underlying_type).copied(),
            pdb::TypeData::Bitfield(bitfield) => type_sizes.get(&bitfield.underlying_type).copied(),
            pdb::TypeData::Class(class) => u32::try_from(class.size).ok(),
            pdb::TypeData::Union(union) => u32::try_from(union.size).ok(),
            pdb::TypeData::Enumeration(enumeration) => {
                let underlying = type_name(enumeration.underlying_type, &HashMap::new());
                pdb_type_size(&underlying, ptr)
            }
            pdb::TypeData::Array(array) => array.dimensions.last().copied(),
            _ => None,
        };
        if let Some(size) = size.filter(|size| *size != 0) {
            type_sizes.insert(item.index(), size);
        }
    }
    let mut iter = info.iter();
    let mut out = HashMap::new();
    let mut method_qualifiers = HashMap::new();
    while let Ok(Some(item)) = iter.next() {
        let Ok(data) = item.parse() else { continue };
        let name = match data {
            pdb::TypeData::Primitive(p) => primitive_name(p),
            pdb::TypeData::Pointer(p) => pdb_codeview_pointer(&p, &out, &method_qualifiers),
            pdb::TypeData::Modifier(m) => {
                let mut ty = type_name(m.underlying_type, &out);
                if m.volatile { ty = crate::dwarf::qualified_type(&ty, "volatile"); }
                if m.constant { ty = crate::dwarf::qualified_type(&ty, "const"); }
                ty
            }
            pdb::TypeData::Bitfield(b) => type_name(b.underlying_type, &out),
            pdb::TypeData::Class(c) => format!("struct {}", c.name),
            pdb::TypeData::Union(u) => format!("union {}", u.name),
            pdb::TypeData::Enumeration(e) => format!("enum {}", e.name),
            pdb::TypeData::ArgumentList(a) => a.arguments.iter().map(|i| type_name(*i, &out)).collect::<Vec<_>>().join(", "),
            pdb::TypeData::Array(a) => {
                let element = type_name(a.element_type, &out);
                let element_size = type_sizes.get(&a.element_type).copied()
                    .or_else(|| pdb_type_size(&element, ptr)).unwrap_or(0);
                let stride = a.stride.filter(|stride| *stride != 0).unwrap_or(element_size);
                let Some(dimensions) = pdb_array_dimensions(&a.dimensions, element_size, stride) else { continue; };
                if element_size == 0 || dimensions.is_empty() { continue; }
                let suffix = dimensions.iter().map(|count| format!("[{count}]")).collect::<String>();
                // CodeView can also encode nested arrays as separate type
                // records. The outer dimension precedes the element's own
                // dimensions in a C declarator.
                if let Some(open) = element.find('[') {
                    format!("{}{suffix}{}", &element[..open], &element[open..])
                } else {
                    format!("{element}{suffix}")
                }
            }
            pdb::TypeData::Procedure(p) => {
                let ret = p.return_type.map(|i| type_name(i, &out)).unwrap_or_else(|| "void".into());
                let args = type_name(p.argument_list, &out);
                format!("fn({args}) -> {ret}")
            }
            pdb::TypeData::MemberFunction(p) => {
                let ret = type_name(p.return_type, &out);
                let args = type_name(p.argument_list, &out);
                if let Some(this) = p.this_pointer_type {
                    let this = type_name(this, &out);
                    // CodeView commonly marks the implicit this pointer
                    // itself const. Only qualifiers before its '*' apply
                    // to the object and therefore to the member function.
                    let pointee = this.rsplit_once('*').map_or("", |(pointee, _)| pointee.trim());
                    let constant = pointee.starts_with("const ") || pointee.ends_with(" const");
                    let volatile = pointee.starts_with("volatile ") || pointee.contains(" volatile");
                    method_qualifiers.insert(item.index(), match (constant, volatile) {
                        (true, true) => " const volatile", (true, false) => " const",
                        (false, true) => " volatile", _ => "",
                    });
                }
                format!("fn({args}) -> {ret}")
            }
            _ => continue,
        };
        out.insert(item.index(), name);
    }
    for (index, target, name) in aliases {
        let target_name = if target.0 < 0x1000 { type_name(target, &out) } else { out.get(&target).cloned().unwrap_or_default() };
        if !target_name.is_empty() { out.insert(index, name); }
        if let Some(size) = type_sizes.get(&target).copied().or_else(|| pdb_type_size(&target_name, ptr)) {
            type_sizes.insert(index, size);
        }
    }
    (out, type_sizes)
}

// CodeView S_DEFRANGE records follow S_LOCAL. Layouts follow LLVM's
// SymbolRecordMapping.cpp and the CodeView local address range format.
fn codeview_locations(bytes: &[u8], map: &pdb::AddressMap<'_>, ptr: u32, frame_flags: Option<u32>,
    parameter: bool) -> Vec<crate::dwarf::DebugVariableLocation> {
    use crate::dwarf::{DebugLocalLocation as L, DebugVariableLocation};
    let u16_at = |i: usize| Some(u16::from_le_bytes(bytes.get(i..i + 2)?.try_into().ok()?));
    let u32_at = |i: usize| Some(u32::from_le_bytes(bytes.get(i..i + 4)?.try_into().ok()?));
    let decode = || -> Option<Vec<DebugVariableLocation>> {
        let kind = u16_at(0)?;
        let frame_storage = |offset: i64| -> Option<L> {
            let flags = frame_flags?;
            let encoded = (flags >> if parameter { 16 } else { 14 }) & 3;
            match (ptr, encoded) {
                (4, 1) => Some(L::CodeViewVirtualFrame(offset)),
                (8, 1) => Some(L::FrameStack { register: 7, offset }),
                (8, 2) => Some(L::FrameStack { register: 6, offset }),
                (4, 2) => Some(L::FrameStack { register: 5, offset }),
                (8, 3) => Some(L::FrameStack { register: 13, offset }),
                (4, 3) => Some(L::FrameStack { register: 3, offset }),
                _ => None,
            }
        };
        let (storage, range_at) = match kind {
            0x1141 => (L::Register(codeview_dwarf_register(u16_at(2)?, ptr)?), 6),
            0x1142 => (frame_storage(i64::from(u32_at(2)? as i32))?, 6),
            0x1144 => return Some(vec![DebugVariableLocation { range: None, pieces: vec![],
                storage: frame_storage(i64::from(u32_at(2)? as i32))? }]),
            0x1145 if u16_at(4)? & 1 == 0 => (L::FrameStack {
                register: codeview_dwarf_register(u16_at(2)?, ptr)?, offset: i64::from(u32_at(6)? as i32) }, 10),
            _ => return None,
        };
        let offset = u32_at(range_at)?;
        let section = u16_at(range_at + 4)?;
        let length = u32::from(u16_at(range_at + 6)?);
        let end = offset.checked_add(length)?;
        let mut gaps = Vec::new();
        let tail = bytes.get(range_at + 8..)?;
        for gap in tail.chunks_exact(4) {
            let start = u32::from(u16::from_le_bytes([gap[0], gap[1]]));
            let len = u32::from(u16::from_le_bytes([gap[2], gap[3]]));
            if len == 0 || start.checked_add(len)? > length { return None; }
            gaps.push((start, start + len));
        }
        if !tail.chunks_exact(4).remainder().iter().all(|b| *b == 0 || *b >= 0xf0) { return None; }
        gaps.sort_unstable();
        let mut spans = Vec::new();
        let mut cursor = 0;
        for (start, stop) in gaps {
            if start < cursor { return None; }
            if start > cursor { spans.push((offset + cursor, offset + start)); }
            cursor = stop;
        }
        if cursor < length { spans.push((offset + cursor, end)); }
        let rva = |offset| pdb::PdbInternalSectionOffset { offset, section }.to_rva(map).map(|r| r.0);
        let mut result = Vec::new();
        for (start, end) in spans {
            let first = rva(start)?;
            let last = rva(end - 1)?;
            // OMAP can reorder code. Do not claim a contiguous range across
            // an address translation discontinuity.
            if last.checked_sub(first)? != end - start - 1 { continue; }
            result.push(DebugVariableLocation { range: Some((u64::from(first), u64::from(last) + 1)), storage, pieces: vec![] });
        }
        Some(result)
    };
    decode().unwrap_or_default()
}

fn collect<'a>(mut iter: pdb::SymbolIter<'a>, map: &pdb::AddressMap<'_>, types: &HashMap<pdb::TypeIndex, String>, out: &mut Vec<(u32, String)>, data_out: &mut Vec<(u32, String, String)>, protos: &mut Vec<String>, noreturn: &mut Vec<String>, locals: &mut Vec<crate::dwarf::DebugLocal>, variables: &mut Vec<crate::dwarf::DebugVariable>, ptr: u32) {
    let mut function_scope: Option<(u32, pdb::SymbolIndex)> = None;
    let mut signatures = Vec::new();
    let mut parameters: HashMap<u32, Vec<(String, String)>> = HashMap::new();
    let mut pending: Option<usize> = None;
    let mut frame_flags = None;
    while let Ok(Some(symbol)) = iter.next() {
        if function_scope.is_some_and(|(_, end)| end == symbol.index()) {
            function_scope = None;
        }
        let kind = symbol.raw_kind();
        if kind == 0x1012 {
            frame_flags = symbol.raw_bytes().get(24..28).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes);
        }
        if matches!(kind, 0x1141 | 0x1142 | 0x1144 | 0x1145) {
            if let Some(index) = pending {
                let variable: &mut crate::dwarf::DebugVariable = &mut variables[index];
                variable.locations.extend(codeview_locations(symbol.raw_bytes(), map, ptr, frame_flags, variable.parameter));
            }
            continue;
        }
        pending = None;
        let Ok(data) = symbol.parse() else { continue };
        let (offset, name) = match data {
            SymbolData::Public(data) => (data.offset, data.name),
            SymbolData::Data(data) => {
                if data.global {
                    if let Some(rva) = data.offset.to_rva(map) {
                        let name = data.name.to_string().into_owned();
                        // CodeView primitive types are encoded directly in the
                        // index and therefore do not appear in the TPI map.
                        let ty = if data.type_index.0 < 0x1000 {
                            type_name(data.type_index, types)
                        } else {
                            types.get(&data.type_index).cloned().unwrap_or_default()
                        };
                        if !name.is_empty() { data_out.push((rva.0, name, ty)); }
                    }
                }
                continue;
            }
            SymbolData::Procedure(data) => {
                frame_flags = None;
                function_scope = data.offset.to_rva(map).map(|rva| (rva.0, data.end));
                if data.flags.never { noreturn.push(data.name.to_string().into_owned()); }
                let signature = types.get(&data.type_index).cloned();
                let result = (data.offset, data.name);
                if let Some(sig) = signature {
                    if let Some((args, ret)) = split_pdb_function_type(&sig) {
                        signatures.push((data.offset.to_rva(map).map(|rva| rva.0), data.name.to_string().into_owned(), args.to_owned(), ret.to_owned()));
                    }
                }
                result
            }
            SymbolData::Local(data) => {
                if let Some((function, _)) = function_scope {
                    let name = data.name.to_string().into_owned();
                    let ty = type_name(data.type_index, types);
                    if !name.is_empty() && !ty.is_empty() && ty != "void" {
                        pending = Some(variables.len());
                        variables.push(crate::dwarf::DebugVariable { function: u64::from(function),
                            name, ty, source: "PDB", parameter: data.flags.isparam, locations: Vec::new() });
                    }
                }
                if data.flags.isparam && !data.flags.compgenx {
                    if let Some((function, _)) = function_scope {
                        let name = data.name.to_string().into_owned();
                        let ty = type_name(data.type_index, types);
                        if !name.is_empty() && ty != "void" {
                            parameters.entry(function).or_default().push((ty, name));
                        }
                    }
                }
                continue;
            }
            SymbolData::RegisterRelative(data) => {
                let frame_register = match ptr {
                    // CodeView CV_REG_EBP and CV_AMD64_RBP.
                    4 => data.register.0 == 22,
                    8 => data.register.0 == 334,
                    _ => false,
                };
                if frame_register {
                    if let Some((function, _)) = function_scope {
                        let ty = if data.type_index.0 < 0x1000 {
                            type_name(data.type_index, types)
                        } else {
                            types.get(&data.type_index).cloned().unwrap_or_default()
                        };
                        let name = data.name.to_string().into_owned();
                        if data.offset < 0 && !name.is_empty() && !ty.is_empty() {
                            locals.push(crate::dwarf::DebugLocal {
                                function: function as u64,
                                location: crate::dwarf::DebugLocalLocation::Stack(data.offset as i64),
                                name,
                                ty,
                            });
                        }
                    }
                }
                continue;
            }
            SymbolData::RegisterVariable(data) => {
                if let (Some((function, _)), Some(register)) = (function_scope, codeview_dwarf_register(data.register.0, ptr)) {
                    let ty = if data.type_index.0 < 0x1000 {
                        type_name(data.type_index, types)
                    } else {
                        types.get(&data.type_index).cloned().unwrap_or_default()
                    };
                    let name = data.name.to_string().into_owned();
                    if !name.is_empty() && !ty.is_empty() {
                        locals.push(crate::dwarf::DebugLocal {
                            function: function as u64,
                            location: crate::dwarf::DebugLocalLocation::Register(register),
                            name,
                            ty,
                        });
                    }
                }
                continue;
            }
            _ => continue,
        };
        let Some(rva) = offset.to_rva(map) else { continue };
        let name = name.to_string().into_owned();
        if !name.is_empty() { out.push((rva.0, name)); }
    }
    for (address, name, args, ret) in signatures {
        let types = split_pdb_arguments(&args);
        let names = address.and_then(|address| parameters.get(&address)).filter(|parameters| {
            parameters.len() == types.len()
                && parameters.iter().zip(&types).all(|((ty, _), expected)| ty == expected)
        });
        let args = if let Some(parameters) = names {
            parameters.iter().map(|(ty, name)| crate::dwarf::named_type(ty, name)).collect::<Vec<_>>().join(", ")
        } else { args };
        protos.push(format!("{ret} {name}({args});"));
    }
}

/// Convert the CodeView x86/x64 register numbers used by PDB symbols into
/// the DWARF register identities consumed by the shared pseudocode path.
fn codeview_dwarf_register(register: u16, ptr: u32) -> Option<u16> {
    match ptr {
        4 => match register {
            17 => Some(0), // EAX
            18 => Some(1), // ECX
            19 => Some(2), // EDX
            20 => Some(3), // EBX
            23 => Some(6), // ESI
            24 => Some(7), // EDI
            22 => Some(5), // EBP
            21 => Some(4), // ESP
            154..=161 => Some(21 + register - 154), // XMM0-XMM7
            _ => None,
        },
        8 => match register {
            17 => Some(0), // EAX
            18 => Some(2), // ECX
            19 => Some(1), // EDX
            20 => Some(3), // EBX
            21 => Some(7), // ESP
            22 => Some(6), // EBP
            23 => Some(4), // ESI
            24 => Some(5), // EDI
            328 => Some(0), // RAX
            331 => Some(1), // RDX
            330 => Some(2), // RCX
            329 => Some(3), // RBX
            332 => Some(4), // RSI
            333 => Some(5), // RDI
            334 => Some(6), // RBP
            335 => Some(7), // RSP
            336..=343 => Some(8 + register - 336), // R8-R15
            360..=367 => Some(8 + register - 360), // R8D-R15D
            154..=169 => Some(17 + register - 154), // XMM0-XMM15
            _ => None,
        },
        _ => None,
    }
}

/// Read procedure/public and global data symbols, prototypes, and recovered types from a PDB.
pub fn symbols(path: &Path, ptr: u32) -> Option<(Vec<(u32, String)>, Vec<(u32, String, String)>, String, Vec<String>, Vec<String>, Vec<crate::types::StructDef>, Vec<crate::dwarf::DebugLocal>, Vec<crate::dwarf::DebugVariable>)> {
    let file = std::fs::File::open(path).ok()?;
    let mut db = pdb::PDB::open(file).ok()?;
    let map = db.address_map().ok()?;
    let (types, type_sizes) = pdb_types(&mut db, ptr);
    let enum_decls = pdb_enum_declarations(&mut db, &types);
    let structs = pdb_structs(&mut db, &types, &type_sizes, ptr);
    let mut out = Vec::new();
    let mut data_out = Vec::new();
    let mut protos = Vec::new();
    let mut noreturn = Vec::new();
    let mut locals = Vec::new();
    let mut variables = Vec::new();
    if let Ok(table) = db.global_symbols() {
        collect(table.iter(), &map, &types, &mut out, &mut data_out, &mut protos, &mut noreturn, &mut locals, &mut variables, ptr);
    }
    if let Ok(info) = db.debug_information() {
        if let Ok(mut modules) = info.modules() {
            while let Ok(Some(module)) = modules.next() {
                if let Ok(Some(module_info)) = db.module_info(&module) {
                    if let Ok(symbols) = module_info.symbols() {
                        collect(symbols, &map, &types, &mut out, &mut data_out, &mut protos, &mut noreturn, &mut locals, &mut variables, ptr);
                    }
                }
            }
        }
    }
    out.sort_by_key(|(rva, _)| *rva);
    out.dedup_by_key(|(rva, _)| *rva);
    data_out.sort_by_key(|(rva, _, ty)| (*rva, ty.is_empty()));
    data_out.dedup_by_key(|(rva, _, _)| *rva);
    protos.sort();
    protos.dedup();
    noreturn.sort();
    noreturn.dedup();
    variables.retain(|variable| !variable.locations.is_empty());
    for variable in &mut variables {
        variable.locations.sort_by_key(|location| location.range);
    }
    Some((out, data_out, protos.join("\n"), noreturn, enum_decls, structs, locals, variables))
}

#[cfg(test)]
mod tests {
    use super::{symbols, type_name};
    use std::collections::HashMap;

    #[test]
    fn codeview_bitfield_spans_are_bounded_by_the_allocation_unit() {
        assert_eq!(super::pdb_bitfield_span(3, 9, 4), Some(2));
        assert_eq!(super::pdb_bitfield_span(12, 4, 4), Some(2));
        assert_eq!(super::pdb_bitfield_span(31, 2, 4), None);
        assert_eq!(super::pdb_bitfield_span(0, 0, 4), None);
    }

    #[test]
    fn codeview_array_extents_are_innermost_first() {
        assert_eq!(super::pdb_array_dimensions(&[20, 60], 4, 4), Some(vec![3, 5]));
        assert_eq!(super::pdb_array_dimensions(&[20, 61], 4, 4), None);
    }

    #[test]
    fn ignores_non_pdb_inputs() {
        let path = std::env::temp_dir().join("lens-not-a-pdb.bin");
        std::fs::write(&path, b"not a PDB").unwrap();
        assert!(symbols(&path, 8).is_none());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn decodes_inline_primitive_type_indices() {
        let types = HashMap::new();
        assert_eq!(type_name(pdb::TypeIndex(0x74), &types), "int32_t");
        assert_eq!(type_name(pdb::TypeIndex(0x474), &types), "int32_t *");
    }
}
