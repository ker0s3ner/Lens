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
        let declarator = if target_name.contains("(*)(") {
            target_name.replacen("(*)", &format!("(*{name})"), 1)
        } else {
            format!("{target_name} {name}")
        };
        Some(format!("typedef {declarator};"))
    }));
    declarations
}

fn pdb_structs(db: &mut pdb::PDB<std::fs::File>, types: &HashMap<pdb::TypeIndex, String>, type_sizes: &HashMap<pdb::TypeIndex, u32>, ptr: u32) -> Vec<crate::types::StructDef> {
    let Ok(info) = db.type_information() else { return Vec::new() };
    let mut iter = info.iter();
    let mut lists: HashMap<pdb::TypeIndex, (Vec<(String, pdb::TypeIndex, u64)>, Option<pdb::TypeIndex>, Vec<(pdb::TypeIndex, u64)>)> = HashMap::new();
    let mut class_fields: HashMap<pdb::TypeIndex, pdb::TypeIndex> = HashMap::new();
    let mut bitfields: HashMap<pdb::TypeIndex, (u8, u8)> = HashMap::new();
    let mut enum_sizes: HashMap<pdb::TypeIndex, u32> = HashMap::new();
    let mut layout_sizes: HashMap<String, u32> = HashMap::new();
    let mut records = Vec::new();
    while let Ok(Some(item)) = iter.next() {
        let Ok(data) = item.parse() else { continue };
        match data {
            pdb::TypeData::FieldList(list) => {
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
                if class.size <= u32::MAX as u64 { layout_sizes.insert(format!("struct {}", class.name), class.size as u32); }
                if let Some(fields) = class.fields {
                    class_fields.insert(item.index(), fields);
                    records.push((class.name.to_string().into_owned(), fields, class.size, false));
                }
            }
            pdb::TypeData::Bitfield(bitfield) => {
                bitfields.insert(item.index(), (bitfield.position, bitfield.length));
            }
            pdb::TypeData::Enumeration(enumeration) => {
                let underlying = type_name(enumeration.underlying_type, types);
                let size = match underlying.as_str() {
                    "char" | "int8_t" | "uint8_t" | "bool" => 1,
                    "short" | "int16_t" | "uint16_t" => 2,
                    "int" | "int32_t" | "uint32_t" | "float" => 4,
                    "long" | "int64_t" | "uint64_t" | "double" => 8,
                    _ => 0,
                };
                if size != 0 {
                    enum_sizes.insert(item.index(), size);
                    layout_sizes.insert(format!("enum {}", enumeration.name), size);
                }
            }
            pdb::TypeData::Union(union) => {
                if union.size <= u32::MAX as u64 { layout_sizes.insert(format!("union {}", union.name), union.size as u32); }
                records.push((union.name.to_string().into_owned(), union.fields, union.size, true));
            }
            _ => {}
        }
    }
    records.into_iter().filter_map(|(name, field_list, size, is_union)| {
        let mut fields = Vec::new();
        let mut seen = std::collections::HashSet::new();
        collect_pdb_fields(field_list, 0, &lists, &class_fields, &mut seen, &mut fields);
        let mut out = Vec::new();
        for (field_name, field_type, offset) in fields {
            let ty = types.get(&field_type)?.clone();
            let field_size = if let Some(size) = type_sizes.get(&field_type) {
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
            if field_name.is_empty()
                || offset > u32::MAX as u64
                || offset.checked_add(field_size as u64).filter(|end| *end <= size).is_none()
            {
                return None;
            }
            let (bit_offset, bit_width) = bitfields.get(&field_type).map(|(position, length)| (Some(*position), Some(*length))).unwrap_or((None, None));
            out.push(crate::types::Field { off: offset as u32, name: field_name, ty, size: field_size, bit_offset, bit_width });
        }
        if name.is_empty() || out.is_empty() || size > u32::MAX as u64 { return None; }
        Some(crate::types::StructDef { name, fields: out, size: size as u32, alignment: 0, long_size: 4, wchar_size: 2, is_union, is_enum: false, enum_values: vec![], alias_of: None })
    }).collect()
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

fn pdb_pointer_type(underlying: &str) -> String {
    if let Some((args, ret)) = split_pdb_function_type(underlying) {
        return format!("{ret} (*)({args})");
    }
    if let Some(open) = underlying.find('[') {
        return format!("{} (*){}", underlying[..open].trim_end(), &underlying[open..]);
    }
    format!("{underlying} *")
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
        "char" | "int8_t" | "uint8_t" | "bool" => 1,
        "short" | "int16_t" | "uint16_t" | "wchar_t" | "char16_t" => 2,
        "int" | "int32_t" | "uint32_t" | "float" | "char32_t" | "HRESULT" => 4,
        "long" | "int64_t" | "uint64_t" | "double" => 8,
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
            pdb::TypeData::Pointer(_) | pdb::TypeData::Procedure(_) => Some(ptr),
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
    while let Ok(Some(item)) = iter.next() {
        let Ok(data) = item.parse() else { continue };
        let name = match data {
            pdb::TypeData::Primitive(p) => primitive_name(p),
            pdb::TypeData::Pointer(p) => pdb_pointer_type(&type_name(p.underlying_type, &out)),
            pdb::TypeData::Modifier(m) => {
                let mut ty = type_name(m.underlying_type, &out);
                if m.volatile { ty = format!("volatile {ty}"); }
                if m.constant { ty = format!("const {ty}"); }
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
                format!("{element}{suffix}")
            }
            pdb::TypeData::Procedure(p) => {
                let ret = p.return_type.map(|i| type_name(i, &out)).unwrap_or_else(|| "void".into());
                let args = type_name(p.argument_list, &out);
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

fn collect<'a>(mut iter: pdb::SymbolIter<'a>, map: &pdb::AddressMap<'_>, types: &HashMap<pdb::TypeIndex, String>, out: &mut Vec<(u32, String)>, data_out: &mut Vec<(u32, String, String)>, protos: &mut Vec<String>, noreturn: &mut Vec<String>, locals: &mut Vec<crate::dwarf::DebugLocal>, ptr: u32) {
    let mut function_scope: Option<(u32, pdb::SymbolIndex)> = None;
    while let Ok(Some(symbol)) = iter.next() {
        if function_scope.is_some_and(|(_, end)| end == symbol.index()) {
            function_scope = None;
        }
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
                function_scope = data.offset.to_rva(map).map(|rva| (rva.0, data.end));
                if data.flags.never { noreturn.push(data.name.to_string().into_owned()); }
                let signature = types.get(&data.type_index).cloned();
                let result = (data.offset, data.name);
                if let Some(sig) = signature {
                    if let Some((args, ret)) = split_pdb_function_type(&sig) {
                        protos.push(format!("{ret} {}({args});", data.name));
                    }
                }
                result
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
            23 => Some(4), // ESI
            24 => Some(5), // EDI
            22 => Some(6), // EBP
            21 => Some(7), // ESP
            154..=161 => Some(21 + register - 154), // XMM0-XMM7
            _ => None,
        },
        8 => match register {
            328 => Some(0), // RAX
            331 => Some(1), // RDX
            330 => Some(2), // RCX
            329 => Some(3), // RBX
            332 => Some(4), // RSI
            333 => Some(5), // RDI
            334 => Some(6), // RBP
            335 => Some(7), // RSP
            336..=343 => Some(8 + register - 336), // R8-R15
            154..=169 => Some(17 + register - 154), // XMM0-XMM15
            _ => None,
        },
        _ => None,
    }
}

/// Read procedure/public and global data symbols, prototypes, and recovered types from a PDB.
pub fn symbols(path: &Path, ptr: u32) -> Option<(Vec<(u32, String)>, Vec<(u32, String, String)>, String, Vec<String>, Vec<String>, Vec<crate::types::StructDef>, Vec<crate::dwarf::DebugLocal>)> {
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
    if let Ok(table) = db.global_symbols() {
        collect(table.iter(), &map, &types, &mut out, &mut data_out, &mut protos, &mut noreturn, &mut locals, ptr);
    }
    if let Ok(info) = db.debug_information() {
        if let Ok(mut modules) = info.modules() {
            while let Ok(Some(module)) = modules.next() {
                if let Ok(Some(module_info)) = db.module_info(&module) {
                    if let Ok(symbols) = module_info.symbols() {
                        collect(symbols, &map, &types, &mut out, &mut data_out, &mut protos, &mut noreturn, &mut locals, ptr);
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
    Some((out, data_out, protos.join("\n"), noreturn, enum_decls, structs, locals))
}

#[cfg(test)]
mod tests {
    use super::{symbols, type_name};
    use std::collections::HashMap;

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
