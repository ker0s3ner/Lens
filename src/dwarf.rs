//! Reads DWARF debug information (inside the program, or in an adjacent .dSYM on macOS) and turns it into
//! function names and C prototypes with real types and parameter names.

use crate::loader::Binary;
use gimli::AttributeValue;
use object::{Object, ObjectSection};
use std::borrow::Cow;
use std::collections::HashMap;

pub struct DebugInfo {
    /// (address, function name)
    pub functions: Vec<(u64, String)>,
    /// C declarations, one per line
    pub protos: String,
    /// struct / union / enum definitions found, as C text
    pub types: String,
    /// Structs, unions and enums with member offsets taken directly from DWARF.
    pub parsed_types: Vec<crate::types::StructDef>,
    /// Unambiguous stack/register locals mapped to variables used by the x86
    /// decompiler.
    pub locals: Vec<DebugLocal>,
}

#[derive(Clone, Debug)]
pub struct DebugLocal {
    pub function: u64,
    pub location: DebugLocalLocation,
    pub name: String,
    pub ty: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebugLocalLocation {
    Stack(i64),
    /// Offset from a DWARF frame-base register. Generic decompilers normalize
    /// this against their observed frame-pointer position before matching it.
    FrameStack { register: u16, offset: i64 },
    Register(u16),
}

type R<'a> = gimli::EndianSlice<'a, gimli::RunTimeEndian>;

fn section<'a>(file: &'a object::File<'a>, name: &str) -> Cow<'a, [u8]> {
    // Mach-O calls them __debug_info, ELF .debug_info; the gimli id gives the ELF name
    let alt = format!("__{}", name.trim_start_matches('.'));
    file.section_by_name(name)
        .or_else(|| file.section_by_name(&alt))
        .and_then(|s| s.uncompressed_data().ok())
        .unwrap_or(Cow::Borrowed(&[]))
}

struct Ctx<'a> {
    dwarf: &'a gimli::Dwarf<R<'a>>,
    little_endian: bool,
    long_size: u32,
    wchar_size: u32,
}

fn attr_string<'a>(c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, v: AttributeValue<R<'a>>) -> Option<String> {
    let s = c.dwarf.attr_string(unit, v).ok()?;
    Some(s.to_string_lossy().to_string())
}

/// Resolve common same-compilation-unit DWARF declaration references used by
/// optimized concrete DIEs and their abstract declarations. Limit traversal so
/// malformed or cyclic reference chains cannot stall binary loading.
fn inherited_name<'a>(c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, offset: gimli::UnitOffset, depth: u8) -> Option<String> {
    if depth >= 8 { return None; }
    let entry = unit.entry(offset).ok()?;
    if let Some(name) = entry.attr_value(gimli::DW_AT_name).ok().flatten().and_then(|value| attr_string(c, unit, value)) {
        return Some(name);
    }
    for attribute in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Some(AttributeValue::UnitRef(target)) = entry.attr_value(attribute).ok().flatten() {
            if let Some(name) = inherited_name(c, unit, target, depth + 1) { return Some(name); }
        }
    }
    None
}

fn inherited_type<'a>(unit: &gimli::Unit<R<'a>>, offset: gimli::UnitOffset, depth: u8) -> Option<gimli::UnitOffset> {
    if depth >= 8 { return None; }
    let entry = unit.entry(offset).ok()?;
    if let Some(AttributeValue::UnitRef(target)) = entry.attr_value(gimli::DW_AT_type).ok().flatten() {
        return Some(target);
    }
    for attribute in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Some(AttributeValue::UnitRef(target)) = entry.attr_value(attribute).ok().flatten() {
            if let Some(ty) = inherited_type(unit, target, depth + 1) { return Some(ty); }
        }
    }
    None
}

fn array_dimensions(unit: &gimli::Unit<R<'_>>, off: gimli::UnitOffset) -> Vec<Option<u64>> {
    let Ok(mut tree) = unit.entries_at_offset(off) else {
        return Vec::new();
    };
    if tree.next_dfs().ok().flatten().is_none() {
        return Vec::new();
    }
    let mut dimensions = Vec::new();
    while let Ok(Some((depth, child))) = tree.next_dfs() {
        if depth < 1 {
            break;
        }
        if depth != 1 || child.tag() != gimli::DW_TAG_subrange_type {
            continue;
        }
        let integer = |attr| {
            child.attr_value(attr).ok().flatten().and_then(|value| {
                value
                    .sdata_value()
                    .map(i128::from)
                    .or_else(|| value.udata_value().map(i128::from))
            })
        };
        let count = integer(gimli::DW_AT_count)
            .and_then(|n| u64::try_from(n).ok())
            .or_else(|| {
                let upper = integer(gimli::DW_AT_upper_bound)?;
                let lower = integer(gimli::DW_AT_lower_bound).unwrap_or(0);
                u64::try_from(upper.checked_sub(lower)?.checked_add(1)?).ok()
            });
        dimensions.push(count);
    }
    dimensions
}

fn type_name<'a>(c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, off: Option<gimli::UnitOffset>, depth: u32) -> String {
    let Some(off) = off else { return "void".into() };
    if depth > 8 {
        return "void".into();
    }
    let Ok(e) = unit.entry(off) else { return "void".into() };
    let name = e.attr_value(gimli::DW_AT_name).ok().flatten().and_then(|v| attr_string(c, unit, v));
    let inner = || -> Option<gimli::UnitOffset> {
        match e.attr_value(gimli::DW_AT_type).ok().flatten() {
            Some(AttributeValue::UnitRef(o)) => Some(o),
            _ => None,
        }
    };
    match e.tag() {
        gimli::DW_TAG_base_type | gimli::DW_TAG_typedef => name.unwrap_or_else(|| "int".into()),
        gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type => {
            let t = type_name(c, unit, inner(), depth + 1);
            if t.ends_with('*') { format!("{t}*") } else { format!("{t} *") }
        }
        gimli::DW_TAG_const_type => format!("const {}", type_name(c, unit, inner(), depth + 1)),
        gimli::DW_TAG_volatile_type | gimli::DW_TAG_restrict_type | gimli::DW_TAG_atomic_type => type_name(c, unit, inner(), depth + 1),
        gimli::DW_TAG_structure_type => format!("struct {}", name.unwrap_or_else(|| "anon".into())),
        gimli::DW_TAG_union_type => format!("union {}", name.unwrap_or_else(|| "anon".into())),
        gimli::DW_TAG_class_type => format!("struct {}", name.unwrap_or_else(|| "anon".into())),
        gimli::DW_TAG_enumeration_type => format!("enum {}", name.unwrap_or_else(|| "anon".into())),
        gimli::DW_TAG_array_type => {
            let t = type_name(c, unit, inner(), depth + 1);
            let dimensions = array_dimensions(unit, e.offset());
            if dimensions.is_empty() {
                format!("{t}[]")
            } else {
                let suffix = dimensions
                    .iter()
                    .map(|count| count.map(|n| n.to_string()).unwrap_or_default())
                    .map(|count| format!("[{count}]"))
                    .collect::<String>();
                if let Some(existing_dimensions) = t.find('[') {
                    format!("{}{suffix}{}", &t[..existing_dimensions], &t[existing_dimensions..])
                } else {
                    format!("{t}{suffix}")
                }
            }
        }
        gimli::DW_TAG_subroutine_type => {
            let ret = type_name(c, unit, inner(), depth + 1);
            let mut params = Vec::new();
            if let Ok(mut tree) = unit.entries_at_offset(e.offset()) {
                let _ = tree.next_dfs();
                while let Ok(Some((level, child))) = tree.next_dfs() {
                    if level < 1 { break; }
                    if level == 1 && child.tag() == gimli::DW_TAG_formal_parameter {
                        let p = match child.attr_value(gimli::DW_AT_type).ok().flatten() {
                            Some(AttributeValue::UnitRef(o)) => type_name(c, unit, Some(o), depth + 1),
                            _ => "void".into(),
                        };
                        let pname = child.attr_value(gimli::DW_AT_name).ok().flatten().and_then(|v| attr_string(c, unit, v));
                        params.push(pname.map(|n| format!("{p} {n}")).unwrap_or(p));
                    } else if level == 1 && child.tag() == gimli::DW_TAG_unspecified_parameters {
                        params.push("...".into());
                    }
                }
            }
            format!("fn({}) -> {ret}", params.join(", "))
        }
        _ => "void".into(),
    }
}

fn type_size<'a>(unit: &gimli::Unit<R<'a>>, off: Option<gimli::UnitOffset>, depth: u32) -> Option<u32> {
    if depth > 12 { return None; }
    let off = off?;
    let e = unit.entry(off).ok()?;
    let number = |attr| e.attr_value(attr).ok().flatten().and_then(|v| v.udata_value().or_else(|| v.sdata_value().map(|n| n as u64)));
    if let Some(n) = number(gimli::DW_AT_byte_size) { return u32::try_from(n).ok(); }
    match e.tag() {
        gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type => Some(unit.header.address_size() as u32),
        gimli::DW_TAG_array_type => {
            let element_type = match e.attr_value(gimli::DW_AT_type).ok().flatten()? {
                AttributeValue::UnitRef(offset) => Some(offset),
                _ => None,
            };
            let element_size = type_size(unit, element_type, depth + 1)?;
            let dimensions = array_dimensions(unit, off);
            if dimensions.is_empty() {
                return None;
            }
            let count = dimensions
                .into_iter()
                .try_fold(1u32, |total, dimension| {
                    let dimension = u32::try_from(dimension?).ok()?;
                    total.checked_mul(dimension)
                })?;
            element_size.checked_mul(count)
        }
        gimli::DW_TAG_typedef | gimli::DW_TAG_const_type | gimli::DW_TAG_volatile_type | gimli::DW_TAG_restrict_type | gimli::DW_TAG_atomic_type => {
            let inner = match e.attr_value(gimli::DW_AT_type).ok().flatten()? { AttributeValue::UnitRef(o) => Some(o), _ => None };
            type_size(unit, inner, depth + 1)
        }
        _ => None,
    }
}

/// Recover fieldless Rust/Swift-style enums represented as DWARF variant parts.
/// Payload variants need an explicit tagged-union layout and are intentionally
/// left to the ordinary record importer until that representation is available.
fn fieldless_variant_values<'a>(
    c: &Ctx<'a>,
    unit: &gimli::Unit<R<'a>>,
    offset: gimli::UnitOffset,
) -> gimli::Result<Option<Vec<crate::types::EnumValue>>> {
    let mut tree = unit.entries_at_offset(offset)?;
    tree.next_dfs()?;
    let mut depth = 0isize;
    let mut values = Vec::new();
    let mut variants = 0usize;
    let mut explicit_values = true;
    while let Some((delta, child)) = tree.next_dfs()? {
        depth += delta;
        if depth < 1 { break; }
        if depth != 1 || child.tag() != gimli::DW_TAG_variant { continue; }
        variants += 1;
        let name = child.attr_value(gimli::DW_AT_name)?
            .and_then(|value| attr_string(c, unit, value));
        let value = child.attr_value(gimli::DW_AT_discr_value)?
            .and_then(|value| value.sdata_value().or_else(|| value.udata_value().and_then(|n| i64::try_from(n).ok())));
        let (Some(name), Some(value)) = (name.filter(|name| !name.is_empty()), value) else {
            explicit_values = false;
            continue;
        };
        let mut variant_tree = unit.entries_at_offset(child.offset())?;
        variant_tree.next_dfs()?;
        let mut variant_depth = 0isize;
        let mut has_payload = false;
        while let Some((variant_delta, member)) = variant_tree.next_dfs()? {
            variant_depth += variant_delta;
            if variant_depth < 1 { break; }
            if variant_depth == 1 && matches!(member.tag(), gimli::DW_TAG_member | gimli::DW_TAG_inheritance) {
                has_payload = true;
                break;
            }
        }
        if has_payload {
            return Ok(None);
        }
        values.push(crate::types::EnumValue { name, value });
    }
    if variants == 0 || !explicit_values || values.len() != variants {
        Ok(None)
    } else {
        Ok(Some(values))
    }
}

fn tidy(t: &str) -> String {
    let mut t = t.replace("* *", "**");
    while t.contains("* *") {
        t = t.replace("* *", "**");
    }
    t
}

fn member_byte_offset(location: AttributeValue<R<'_>>, encoding: gimli::Encoding) -> Option<u64> {
    if let AttributeValue::Exprloc(expr) = location {
        // A member expression starts with the object's address on the stack.
        let mut ops = expr.operations(encoding);
        return match ops.next().ok()?? {
            gimli::Operation::PlusConstant { value } => ops.next().ok()?.is_none().then_some(value),
            gimli::Operation::UnsignedConstant { value } => {
                if !matches!(ops.next().ok()??, gimli::Operation::Plus) { return None; }
                ops.next().ok()?.is_none().then_some(value)
            }
            gimli::Operation::SignedConstant { value } if value >= 0 => {
                if !matches!(ops.next().ok()??, gimli::Operation::Plus) { return None; }
                ops.next().ok()?.is_none().then_some(value as u64)
            }
            _ => None,
        };
    }
    location.udata_value().or_else(|| u64::try_from(location.sdata_value()?).ok())
}

#[derive(Clone, Copy)]
enum FrameBase {
    Register(u16),
    CallFrameCfa(i64),
}

fn frame_base(entry: &gimli::DebuggingInformationEntry<'_, '_, R<'_>>, encoding: gimli::Encoding, address_size: u8) -> Option<FrameBase> {
    let AttributeValue::Exprloc(expression) = entry.attr_value(gimli::DW_AT_frame_base).ok().flatten()? else { return None; };
    let mut operations = expression.operations(encoding);
    let base = match operations.next().ok()?? {
        gimli::Operation::Register { register } => FrameBase::Register(register.0),
        gimli::Operation::CallFrameCFA => FrameBase::CallFrameCfa(i64::from(address_size).checked_mul(2)?),
        _ => return None,
    };
    operations.next().ok()?.is_none().then_some(base)
}

fn frame_local_expression_location(
    expression: gimli::Expression<R<'_>>,
    encoding: gimli::Encoding,
    frame_base: Option<FrameBase>,
) -> Option<DebugLocalLocation> {
    let mut operations = expression.operations(encoding);
    let location = match operations.next().ok()?? {
        gimli::Operation::FrameOffset { offset } => match frame_base? {
            FrameBase::Register(register) => DebugLocalLocation::FrameStack { register, offset },
            FrameBase::CallFrameCfa(delta) => DebugLocalLocation::Stack(offset.checked_add(delta)?),
        },
        gimli::Operation::RegisterOffset { register, offset, .. }
            if frame_base.is_some_and(|base| matches!(base, FrameBase::Register(base) if register.0 == base)) =>
        {
            DebugLocalLocation::FrameStack { register: register.0, offset }
        }
        gimli::Operation::Register { register } => DebugLocalLocation::Register(register.0),
        _ => return None,
    };
    operations.next().ok()?.is_none().then_some(location)
}

fn frame_local_location(
    dwarf: &gimli::Dwarf<R<'_>>,
    unit: &gimli::Unit<R<'_>>,
    entry: &gimli::DebuggingInformationEntry<'_, '_, R<'_>>,
    encoding: gimli::Encoding,
    frame_base: Option<FrameBase>,
) -> Option<DebugLocalLocation> {
    let location = entry.attr_value(gimli::DW_AT_location).ok().flatten()?;
    match location {
        AttributeValue::Exprloc(expression) => frame_local_expression_location(expression, encoding, frame_base),
        location @ (AttributeValue::LocationListsRef(_) | AttributeValue::DebugLocListsIndex(_)) => {
            let mut locations = dwarf.attr_locations(unit, location).ok()??;
            let mut storage = None;
            let mut count = 0usize;
            loop {
                let Some(location) = locations.next().ok()? else { break; };
                count += 1;
                if count > 256 { return None; }
                let candidate = frame_local_expression_location(location.data, encoding, frame_base)?;
                if storage.as_ref().is_some_and(|existing| existing != &candidate) { return None; }
                storage = Some(candidate);
            }
            storage
        }
        _ => None,
    }
}

fn inherited_frame_base<'a>(
    unit: &gimli::Unit<R<'a>>,
    offset: gimli::UnitOffset,
    encoding: gimli::Encoding,
    address_size: u8,
    depth: u8,
) -> Option<FrameBase> {
    if depth >= 8 { return None; }
    let entry = unit.entry(offset).ok()?;
    if let Some(base) = frame_base(&entry, encoding, address_size) { return Some(base); }
    for attribute in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Some(AttributeValue::UnitRef(target)) = entry.attr_value(attribute).ok().flatten() {
            if let Some(base) = inherited_frame_base(unit, target, encoding, address_size, depth + 1) { return Some(base); }
        }
    }
    None
}

/// Full C text for struct / union / enum definitions.
fn type_defs<'a>(c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, out: &mut Vec<String>, parsed: &mut Vec<crate::types::StructDef>) -> gimli::Result<()> {
    let mut entries = unit.entries();
    while let Some((_, e)) = entries.next_dfs()? {
        let tag = e.tag();
        if tag == gimli::DW_TAG_typedef {
            let Some(name) = e.attr_value(gimli::DW_AT_name)?.and_then(|v| attr_string(c, unit, v)) else { continue };
            let type_off = match e.attr_value(gimli::DW_AT_type)? {
                Some(AttributeValue::UnitRef(offset)) => Some(offset),
                _ => None,
            };
            let Some(size) = type_size(unit, type_off, 0) else { continue };
            let target = tidy(&type_name(c, unit, type_off, 0));
            if target == "void" || target == name { continue; }
            out.push(format!("typedef {target} {name};"));
            parsed.push(crate::types::StructDef {
                name,
                fields: vec![],
                size,
                alignment: 0,
                long_size: c.long_size,
                wchar_size: c.wchar_size,
                is_union: false,
                is_enum: false,
                enum_values: vec![],
                alias_of: Some(target),
            });
            continue;
        }
        if !matches!(tag, gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type | gimli::DW_TAG_enumeration_type) {
            continue;
        }
        let Some(name) = e.attr_value(gimli::DW_AT_name)?.and_then(|v| attr_string(c, unit, v)) else { continue };
        let off = e.offset();
        let mut tree = unit.entries_at_offset(off)?;
        tree.next_dfs()?;
        let mut body = vec![];
        let mut fields = vec![];
        let mut enum_values = vec![];
        let mut layout_ok = true;
        let mut variant_values = None;
        let mut unsupported_variant_part = false;
        let mut saw_variant_part = false;
        let record_size = e.attr_value(gimli::DW_AT_byte_size)?.and_then(|v| v.udata_value()).and_then(|n| u32::try_from(n).ok());
        let mut depth = 0isize;
        while let Some((d, child)) = tree.next_dfs()? {
            depth += d;
            if depth < 1 {
                break;
            }
            if depth != 1 {
                continue;
            }
            match child.tag() {
                gimli::DW_TAG_variant_part => {
                    if saw_variant_part {
                        unsupported_variant_part = true;
                    } else {
                        saw_variant_part = true;
                        variant_values = fieldless_variant_values(c, unit, child.offset())?;
                        unsupported_variant_part = variant_values.is_none();
                    }
                }
                gimli::DW_TAG_inheritance => {
                    let type_off = match child.attr_value(gimli::DW_AT_type)? {
                        Some(AttributeValue::UnitRef(o)) => Some(o),
                        _ => None,
                    };
                    let base_type = type_name(c, unit, type_off, 0);
                    let Some(size) = type_size(unit, type_off, 0) else {
                        layout_ok = false;
                        continue;
                    };
                    let member_offset = child
                        .attr_value(gimli::DW_AT_data_member_location)?
                        .and_then(|v| member_byte_offset(v, unit.encoding()));
                    let Some(off) = member_offset.and_then(|n| u32::try_from(n).ok()) else {
                        layout_ok = false;
                        continue;
                    };
                    if record_size.is_some_and(|total| off.checked_add(size).is_none_or(|end| end > total)) {
                        layout_ok = false;
                        continue;
                    }
                    // Store a known base subobject as a nested field. This keeps
                    // its compiler-provided offset and size without guessing at
                    // virtual-base adjustments or flattening ambiguous members.
                    let base_name = format!("__base_{off:X}");
                    body.push(format!("  {} {};", tidy(&base_type), base_name).replace("* ", "*"));
                    fields.push(crate::types::Field {
                        off,
                        name: base_name,
                        ty: tidy(&base_type),
                        size,
                        bit_offset: None,
                        bit_width: None,
                    });
                }
                gimli::DW_TAG_member => {
                    let n = child.attr_value(gimli::DW_AT_name)?.and_then(|v| attr_string(c, unit, v)).unwrap_or_default();
                    let type_off = match child.attr_value(gimli::DW_AT_type)? { Some(AttributeValue::UnitRef(o)) => Some(o), _ => None };
                    let t = type_name(c, unit, type_off, 0);
                    let bit_width = child.attr_value(gimli::DW_AT_bit_size)?.and_then(|v| v.udata_value()).and_then(|n| u8::try_from(n).ok());
                    let data_bit_offset = child.attr_value(gimli::DW_AT_data_bit_offset)?.and_then(|v| v.udata_value());
                    let legacy_bit_offset = child.attr_value(gimli::DW_AT_bit_offset)?.and_then(|v| v.udata_value());
                    let member_offset = if tag == gimli::DW_TAG_union_type { Some(0) } else {
                        child.attr_value(gimli::DW_AT_data_member_location)?.and_then(|v| member_byte_offset(v, unit.encoding()))
                    };
                    let Some(size) = type_size(unit, type_off, 0) else { layout_ok = false; continue };
                    if n.is_empty() && bit_width == Some(0) { continue; }
                    if n.is_empty() { layout_ok = false; continue; }
                    body.push(format!("  {} {};", tidy(&t), n).replace("* ", "*"));
                    if let Some(width) = bit_width {
                        if width == 0 || (width as u32) > size.saturating_mul(8) { layout_ok = false; continue; }
                        let (off, bit) = if let Some(bits) = data_bit_offset {
                            (u32::try_from(bits / 8).ok(), u8::try_from(bits % 8).ok())
                        } else if let (Some(storage_off), Some(bits)) = (member_offset, legacy_bit_offset) {
                            // DWARF 2-4 count from the high-order end of the storage unit.
                            // Lens stores bit positions from the low-order end for little-endian values.
                            let storage_bits = size.saturating_mul(8) as u64;
                            let width = width as u64;
                            if bits.checked_add(width).is_none_or(|end| end > storage_bits) {
                                layout_ok = false;
                                continue;
                            }
                            // DWARF bit_offset has target-byte-order semantics; convert only for little endian.
                            let bit_position = if c.little_endian { storage_bits - bits - width } else { bits };
                            (u32::try_from(storage_off).ok(), u8::try_from(bit_position).ok())
                        } else {
                            layout_ok = false;
                            continue;
                        };
                        let (Some(off), Some(bit)) = (off, bit) else { layout_ok = false; continue };
                        if record_size.is_some_and(|total| off.checked_add(size).is_none_or(|end| end > total)) { layout_ok = false; continue; }
                        fields.push(crate::types::Field { off, name: n, ty: tidy(&t), size, bit_offset: Some(bit), bit_width: Some(width) });
                    } else {
                        let Some(off) = member_offset.and_then(|n| u32::try_from(n).ok()) else { layout_ok = false; continue };
                        if record_size.is_some_and(|total| off.checked_add(size).is_none_or(|end| end > total)) { layout_ok = false; continue; }
                        fields.push(crate::types::Field { off, name: n, ty: tidy(&t), size, bit_offset: None, bit_width: None });
                    }
                }
                gimli::DW_TAG_enumerator => {
                    let n = child.attr_value(gimli::DW_AT_name)?.and_then(|v| attr_string(c, unit, v)).unwrap_or_default();
                    let Some(v) = child.attr_value(gimli::DW_AT_const_value)?.and_then(|v| v.sdata_value().or_else(|| v.udata_value().and_then(|x| i64::try_from(x).ok()))) else { continue };
                    body.push(format!("  {n} = {v},"));
                    if !n.is_empty() { enum_values.push(crate::types::EnumValue { name: n, value: v }); }
                }
                _ => {}
            }
        }
        if unsupported_variant_part {
            continue;
        }
        if variant_values.is_some() && !body.is_empty() {
            continue;
        }
        if body.is_empty() {
            if let (Some(enum_values), Some(size)) = (variant_values, record_size) {
                if !enum_values.is_empty() && (1..=8).contains(&size) {
                    let body = enum_values.iter().map(|value| format!("  {} = {},", value.name, value.value)).collect::<Vec<_>>().join("\n");
                    out.push(format!("enum {name} {{\n{body}\n}};"));
                    parsed.push(crate::types::StructDef {
                        name,
                        fields: vec![],
                        size,
                        alignment: size.min(8).max(1),
                        long_size: c.long_size,
                        wchar_size: c.wchar_size,
                        is_union: false,
                        is_enum: true,
                        enum_values,
                        alias_of: None,
                    });
                    continue;
                }
            }
            continue;
        }
        let kw = match tag { gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type => "struct", gimli::DW_TAG_union_type => "union", _ => "enum" };
        out.push(format!("{kw} {name} {{\n{}\n}};", body.join("\n")));
        if tag == gimli::DW_TAG_enumeration_type {
            let size = e.attr_value(gimli::DW_AT_byte_size)?.and_then(|v| v.udata_value()).and_then(|n| u32::try_from(n).ok()).unwrap_or(4);
            if !enum_values.is_empty() && (1..=8).contains(&size) {
                parsed.push(crate::types::StructDef { name, fields: vec![], size, alignment: size.min(8).max(1), long_size: c.long_size, wchar_size: c.wchar_size, is_union: false, is_enum: true, enum_values, alias_of: None });
            }
        } else {
            let size = record_size;
            if layout_ok && !fields.is_empty() {
                if let Some(size) = size {
                    parsed.push(crate::types::StructDef { name, fields, size, alignment: 0, long_size: c.long_size, wchar_size: c.wchar_size, is_union: tag == gimli::DW_TAG_union_type, is_enum: false, enum_values: vec![], alias_of: None });
                }
            }
        }
    }
    Ok(())
}

fn read_all<'a>(file: &'a object::File<'a>, data: &'a HashMap<String, Cow<'a, [u8]>>) -> Option<gimli::Dwarf<R<'a>>> {
    let endian = if file.is_little_endian() { gimli::RunTimeEndian::Little } else { gimli::RunTimeEndian::Big };
    let get = |id: gimli::SectionId| -> Result<R<'a>, gimli::Error> {
        let n = id.name();
        let d: &[u8] = data.get(n).map(|c| &**c).unwrap_or(&[]);
        Ok(gimli::EndianSlice::new(d, endian))
    };
    gimli::Dwarf::load(get).ok()
}

pub fn extract(bytes: &[u8]) -> Option<DebugInfo> {
    let file = object::File::parse(bytes).ok()?;
    let ids = [
        gimli::SectionId::DebugAbbrev, gimli::SectionId::DebugInfo, gimli::SectionId::DebugStr, gimli::SectionId::DebugLine,
        gimli::SectionId::DebugLineStr, gimli::SectionId::DebugStrOffsets, gimli::SectionId::DebugAddr, gimli::SectionId::DebugRanges,
        gimli::SectionId::DebugRngLists, gimli::SectionId::DebugTypes, gimli::SectionId::DebugLoc, gimli::SectionId::DebugLocLists,
    ];
    let mut data: HashMap<String, Cow<[u8]>> = HashMap::new();
    for id in ids {
        data.insert(id.name().to_string(), section(&file, id.name()));
    }
    if std::env::var("LENS_TRACE3").is_ok() {
        eprintln!("dwarf sections: {:?}", data.iter().map(|(k, v)| (k.clone(), v.len())).collect::<Vec<_>>());
    }
    if data.get(".debug_info").map(|d| d.is_empty()).unwrap_or(true) {
        return None;
    }
    let dwarf = read_all(&file, &data)?;
    let is_windows = file.format() == object::BinaryFormat::Pe;
    let c = Ctx { dwarf: &dwarf, little_endian: file.is_little_endian(), long_size: if is_windows || !file.is_64() { 4 } else { 8 }, wchar_size: if is_windows { 2 } else { 4 } };
    let mut functions = vec![];
    let mut protos = vec![];
    let mut types = vec![];
    let mut parsed_types = vec![];
    let mut debug_locals = vec![];
    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else { continue };
        let _ = type_defs(&c, &unit, &mut types, &mut parsed_types);
        let mut entries = unit.entries();
        let mut cur: Option<(u64, String, String, Vec<(String, String)>, bool)> = None;
        let mut local_frame_base = None;
        let mut depth = 0isize;
        let mut fdepth = 0isize;
        while let Ok(Some((d, e))) = entries.next_dfs() {
            depth += d;
            if cur.is_some() {
                if depth <= fdepth {
                    let (a, n, r, ps, var) = cur.take().unwrap();
                    functions.push((a, n.clone()));
                    let plist: Vec<String> = ps.iter().map(|(t, nm)| if t.ends_with('*') { format!("{t}{nm}") } else { format!("{t} {nm}") }).collect();
                    let mut all = plist;
                    if var { all.push("...".into()); }
                    protos.push(format!("{} {}({});", tidy(&r), n, if all.is_empty() { "void".to_string() } else { all.join(", ") }));
                    local_frame_base = None;
                }
            }
            match e.tag() {
                gimli::DW_TAG_subprogram => {
                    if std::env::var("LENS_TRACE3").is_ok() {
                        eprintln!("subprogram attrs: {:?}", e.attr_value(gimli::DW_AT_low_pc).ok().flatten());
                    }
                    let low = match e.attr_value(gimli::DW_AT_low_pc).ok().flatten() {
                        Some(AttributeValue::Addr(a)) => Some(a),
                        Some(v @ AttributeValue::DebugAddrIndex(_)) => dwarf.attr_address(&unit, v).ok().flatten(),
                        _ => None,
                    };
                    let name = inherited_name(&c, &unit, e.offset(), 0);
                    if let (Some(low), Some(name)) = (low, name) {
                        if low != 0 {
                            let ret = inherited_type(&unit, e.offset(), 0)
                                .map(|offset| type_name(&c, &unit, Some(offset), 0))
                                .unwrap_or_else(|| "void".into());
                            cur = Some((low, name, ret, vec![], false));
                            fdepth = depth;
                            local_frame_base = inherited_frame_base(&unit, e.offset(), unit.encoding(), unit.header.address_size(), 0);
                        }
                    }
                }
                gimli::DW_TAG_formal_parameter if cur.is_some() && depth == fdepth + 1 => {
                    let n = inherited_name(&c, &unit, e.offset(), 0).unwrap_or_default();
                    let t = inherited_type(&unit, e.offset(), 0)
                        .map(|offset| type_name(&c, &unit, Some(offset), 0))
                        .unwrap_or_else(|| "void".into());
                    if let Some(f) = cur.as_mut() { f.3.push((tidy(&t), n)); }
                }
                gimli::DW_TAG_unspecified_parameters if cur.is_some() && depth == fdepth + 1 => {
                    if let Some(f) = cur.as_mut() { f.4 = true; }
                }
                gimli::DW_TAG_variable if cur.is_some() && depth > fdepth => {
                    if matches!(e.attr_value(gimli::DW_AT_artificial).ok().flatten(), Some(AttributeValue::Flag(true))) {
                        continue;
                    }
                    let Some(name) = inherited_name(&c, &unit, e.offset(), 0) else { continue; };
                    if name.is_empty() { continue; }
                    let Some(location) = frame_local_location(&dwarf, &unit, e, unit.encoding(), local_frame_base) else { continue; };
                    if matches!(location, DebugLocalLocation::Stack(offset) | DebugLocalLocation::FrameStack { offset, .. } if offset >= 0) { continue; }
                    let Some(type_offset) = inherited_type(&unit, e.offset(), 0) else { continue; };
                    let ty = tidy(&type_name(&c, &unit, Some(type_offset), 0));
                    if ty == "void" { continue; }
                    let function = cur.as_ref().unwrap().0;
                    debug_locals.push(DebugLocal { function, location, name, ty });
                }
                _ => {}
            }
        }
        if let Some((a, n, r, ps, var)) = cur.take() {
            functions.push((a, n.clone()));
            let mut all: Vec<String> = ps.iter().map(|(t, nm)| format!("{t} {nm}")).collect();
            if var { all.push("...".into()); }
            protos.push(format!("{} {}({});", tidy(&r), n, all.join(", ")));
        }
    }
    let _ = c.dwarf.units().next();
    if functions.is_empty() && types.is_empty() {
        return None;
    }
    types.sort();
    types.dedup();
    parsed_types.sort_by(|a, b| a.name.cmp(&b.name));
    parsed_types.dedup_by(|a, b| a.name == b.name);
    Some(DebugInfo { functions, protos: protos.join("\n"), types: types.join("\n"), parsed_types, locals: debug_locals })
}

/// Looks for DWARF in the program itself, then in a .dSYM bundle next to it.
pub fn load(bin: &Binary) -> Option<DebugInfo> {
    let bytes = std::fs::read(&bin.path).ok()?;
    let mine = bytes.get(bin.file_base as usize..).unwrap_or(&bytes);
    if let Some(d) = extract(mine) {
        return Some(d);
    }
    let p = std::path::Path::new(&bin.path);
    let name = p.file_name()?.to_string_lossy().to_string();
    let dsym = p.parent()?.join(format!("{name}.dSYM/Contents/Resources/DWARF/{name}"));
    let db = std::fs::read(dsym).ok()?;
    // a universal dSYM holds one DWARF file per CPU; take the one that matches
    if let Ok(f) = object::read::macho::MachOFatFile64::parse(&*db).map(|_| ()).or_else(|_| Err(())) {
        let _ = f;
    }
    extract(&db).or_else(|| {
        let fat = object::read::macho::MachOFatFile32::parse(&*db).ok()?;
        use object::read::macho::FatArch;
        let want_arm = bin.arch == crate::loader::Arch::Arm64;
        for a in fat.arches() {
            let is_arm = a.cputype() == object::macho::CPU_TYPE_ARM64;
            if is_arm == want_arm {
                return extract(a.data(&*db).ok()?);
            }
        }
        None
    })
}

/// Names the functions found in the debug info and keeps their prototypes for the decompiler.
pub fn apply(bin: &mut Binary) {
    if let Some(d) = load(bin) {
        let known: std::collections::HashSet<u64> = bin.symbols.iter().map(|s| s.0).collect();
        let mut n = 0;
        for (a, name) in &d.functions {
            if !known.contains(a) && bin.is_exec(*a) {
                bin.symbols.push((*a, name.clone()));
                n += 1;
            }
        }
        bin.notes.push(format!("Debug info (DWARF): {} functions, {} recoverable type layouts, {} frame-based locals ({} functions named from it).", d.functions.len(), d.parsed_types.len(), d.locals.len(), n));
        let btf_protos = std::mem::take(&mut bin.debug_protos);
        bin.debug_protos = d.protos;
        let prototype_name = |prototype: &str| {
            prototype.split_once('(')
                .and_then(|(declaration, _)| declaration.split_whitespace().last())
        };
        for prototype in btf_protos.lines() {
            let Some(name) = prototype_name(prototype) else { continue; };
            if bin.debug_protos.lines().any(|known| prototype_name(known) == Some(name)) {
                continue;
            }
            if !bin.debug_protos.is_empty() { bin.debug_protos.push('\n'); }
            bin.debug_protos.push_str(prototype);
        }
        bin.debug_types = d.types;
        let existing_types = std::mem::take(&mut bin.debug_structs);
        bin.debug_structs = d.parsed_types;
        for existing in existing_types {
            if !bin.debug_structs.iter().any(|known| known.name == existing.name) {
                bin.debug_structs.push(existing);
            }
        }
        bin.debug_locals = d.locals;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gcc_block_member_locations_recover_fixed_layouts() {
        // Reduced DWARF 2 unit using the block1 locations seen in MinGW GCC's _iobuf.
        let abbrev: &[u8] = &[
            1, 0x11, 1, 0, 0,                         // compile_unit
            2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0, 0,      // base_type: name, byte_size
            3, 0x13, 1, 3, 8, 0x0b, 0x0b, 0, 0,      // structure_type: name, byte_size
            4, 0x0d, 0, 3, 8, 0x49, 0x13, 0x38, 0x0a, 0, 0, // member: name, ref4 type, block1 location
            0,
        ];
        for trailing_op in [None, Some(gimli::DW_OP_deref.0)] {
            let mut info = vec![0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 4];
            info.extend_from_slice(b"\x01\x02int\0\x04\x03Pair\0\x08");
            info.extend_from_slice(b"\x04a\0\x0c\0\0\0\x02\x23\x00");
            info.extend_from_slice(b"\x04b\0\x0c\0\0\0");
            info.extend_from_slice(&[2 + u8::from(trailing_op.is_some()), gimli::DW_OP_plus_uconst.0, 4]);
            info.extend(trailing_op);
            info.extend_from_slice(&[0, 0]); // end of Pair and of the unit
            let length = (info.len() - 4) as u32;
            info[..4].copy_from_slice(&length.to_le_bytes());

            let dwarf = gimli::Dwarf::load(|id| {
                let bytes = match id {
                    gimli::SectionId::DebugInfo => info.as_slice(),
                    gimli::SectionId::DebugAbbrev => abbrev,
                    _ => &[],
                };
                Ok::<_, gimli::Error>(R::new(bytes, gimli::RunTimeEndian::Little))
            }).unwrap();
            let unit = dwarf.unit(dwarf.units().next().unwrap().unwrap()).unwrap();
            let mut layouts = Vec::new();
            type_defs(&Ctx { dwarf: &dwarf, little_endian: true, long_size: 8, wchar_size: 4 }, &unit, &mut Vec::new(), &mut layouts).unwrap();
            if trailing_op.is_some() {
                assert!(layouts.is_empty());
            } else {
                assert_eq!(layouts.len(), 1);
                let pair = &layouts[0];
                assert_eq!((pair.name.as_str(), pair.size), ("Pair", 8));
                let fields: Vec<_> = pair.fields.iter().map(|f| (f.name.as_str(), f.off, f.size)).collect();
                assert_eq!(fields, [("a", 0, 4), ("b", 4, 4)]);
            }
        }
    }

    #[test]
    fn no_dwarf_in_garbage() {
        assert!(extract(b"not an object file").is_none());
    }
}
