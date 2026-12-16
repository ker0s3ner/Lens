//! User-defined structs: paste a C declaration, lay it over data, and the fields get names.

use crate::loader::Binary;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct Field {
    pub off: u32,
    pub name: String,
    pub ty: String,
    pub size: u32,
    /// Bit position from the first allocated bit; interpretation follows target byte order.
    #[serde(default)]
    pub bit_offset: Option<u8>,
    #[serde(default)]
    pub bit_width: Option<u8>,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct StructDef {
    pub name: String,
    pub fields: Vec<Field>,
    pub size: u32,
    /// Effective record alignment in bytes; zero preserves inference for older saved types.
    #[serde(default)]
    pub alignment: u32,
    /// ABI width of C `long`, retained so typedefs and nested layouts stay target-correct.
    #[serde(default = "default_long_size")]
    pub long_size: u32,
    /// Target width of `wchar_t`; legacy and raw-binary types default to 2 bytes.
    #[serde(default = "default_wchar_size")]
    pub wchar_size: u32,
    /// Union members overlap at offset zero. Missing on older saved annotations.
    #[serde(default)]
    pub is_union: bool,
    /// Enum constants are stored separately because their values are not field offsets.
    #[serde(default)]
    pub is_enum: bool,
    #[serde(default)]
    pub enum_values: Vec<EnumValue>,
    /// Scalar or previously defined type used by a C typedef alias.
    #[serde(default)]
    pub alias_of: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct EnumValue {
    pub name: String,
    pub value: i64,
}

fn default_long_size() -> u32 { 8 }
fn default_wchar_size() -> u32 { 2 }

fn parse_array_extents(mut suffix: &str, declaration: &str) -> Result<Vec<u32>, String> {
    let mut extents = Vec::new();
    while let Some(after_open) = suffix.strip_prefix('[') {
        let Some((extent, after_close)) = after_open.split_once(']') else {
            return Err(format!("Missing closing bracket in array declaration `{declaration}`"));
        };
        let value = extent.trim();
        let count = value.parse::<u32>().ok()
            .or_else(|| u32::from_str_radix(value.trim_start_matches("0x").trim_start_matches("0X"), 16).ok())
            .filter(|n| *n > 0)
            .ok_or(format!("Unsupported array size in `{declaration}`"))?;
        extents.push(count);
        suffix = after_close.trim_start();
    }
    if !suffix.is_empty() {
        return Err(format!("Unsupported array declarator `{declaration}`"));
    }
    Ok(extents)
}

fn array_count(extents: &[u32], declaration: &str) -> Result<u32, String> {
    extents.iter().try_fold(1u32, |total, extent| total.checked_mul(*extent))
        .ok_or_else(|| format!("Array size overflows in `{declaration}`"))
}

fn resolve_array_typedef(ty: &str, structs: &[StructDef]) -> Option<(String, Vec<u32>)> {
    let mut name = ty.trim().trim_start_matches("const ").trim();
    for _ in 0..=structs.len() {
        if let Some(open) = name.find('[') {
            let extents = parse_array_extents(&name[open..], name).ok()?;
            if extents.is_empty() { return None; }
            array_count(&extents, name).ok()?;
            return Some((name[..open].trim().to_string(), extents));
        }
        let alias = structs.iter().find(|def| def.name == name)?.alias_of.as_deref()?;
        name = alias.trim();
    }
    None
}

pub fn is_pointer_type(ty: &str, structs: &[StructDef]) -> bool {
    let mut current = ty.trim();
    for _ in 0..=structs.len() {
        if current.ends_with('*') || is_pointer_to_array_declarator(current) { return true; }
        let name = current.trim_start_matches("struct ").trim_start_matches("union ").trim();
        let Some(def) = structs.iter().find(|d| d.name == name) else { return false };
        let Some(alias) = &def.alias_of else { return false };
        current = alias.trim();
    }
    false
}

fn is_pointer_to_array_declarator(ty: &str) -> bool {
    ty.split_once("(*")
        .and_then(|(_, tail)| tail.split_once(')'))
        .is_some_and(|(_, suffix)| suffix.trim_start().starts_with('['))
}

fn scalar(ty: &str, ptr: u32, long_size: u32, wchar_size: u32) -> Option<(u32, u32)> {
    let t = ty.trim();
    if t.ends_with('*') || matches!(t, "nullptr_t" | "std::nullptr_t") {
        return Some((ptr, ptr));
    }
    let t = t.split_whitespace().filter(|word| !matches!(*word, "const" | "volatile" | "restrict")).collect::<Vec<_>>().join(" ");
    let t = t.trim_start_matches("unsigned ").trim_start_matches("signed ").trim();
    Some(match t {
        "char" | "char8_t" | "bool" | "_Bool" | "int8_t" | "uint8_t" | "u8" | "i8" | "BYTE" | "byte" | "BOOLEAN" | "UCHAR" | "CHAR" | "" => (1, 1),
        "short" | "short int" | "char16_t" | "int16_t" | "uint16_t" | "u16" | "i16" | "WORD" | "USHORT" | "WCHAR" | "ATOM" => (2, 2),
        "wchar_t" => (wchar_size, wchar_size),
        "int" | "char32_t" | "int32_t" | "uint32_t" | "u32" | "i32" | "INT32" | "UINT32" | "float" | "DWORD" | "DWORD32" | "long32" | "LONG32" | "pid_t" | "socklen_t" | "mode_t" | "HRESULT" | "LSTATUS" | "NTSTATUS" | "ULONG" | "ULONG32" | "INT" | "UINT" | "LONG" | "BOOL" | "ACCESS_MASK" | "REGSAM" => (4, 4),
        "long" | "long int" => (long_size, long_size),
        "size_t" | "ssize_t" | "intptr_t" | "uintptr_t" | "ptrdiff_t" | "ULONG_PTR" | "DWORD_PTR" | "WPARAM" | "LPARAM" | "LRESULT" => (ptr, ptr),
        "long long" | "long long int" | "int64_t" | "uint64_t" | "INT64" | "UINT64" | "u64" | "i64" | "double" | "QWORD" | "off_t" | "time_t" | "LONGLONG" | "LONG64" | "ULONGLONG" | "DWORD64" | "ULONG64" => (8, 8),
        "__int128" | "__uint128" | "__int128_t" | "__uint128_t" | "int128_t" | "uint128_t" => (16, 16),
        _ => return None,
    })
}

fn size_align(ty: &str, ptr: u32, long_size: u32, wchar_size: u32, known: &[StructDef]) -> Option<(u32, u32)> {
    size_align_inner(ty, ptr, long_size, wchar_size, known, 0)
}

fn size_align_inner(ty: &str, ptr: u32, long_size: u32, wchar_size: u32, known: &[StructDef], depth: usize) -> Option<(u32, u32)> {
    // Alias traversal is bounded by the number of known types, but declarator
    // wrappers (arrays and qualifiers) also consume depth without indicating
    // a cycle. Leave a small fixed allowance for those wrappers.
    if depth > known.len().saturating_add(8) { return None; }
    if let Some(open) = ty.find('[') {
        let element = ty[..open].trim();
        let extents = parse_array_extents(&ty[open..], ty).ok()?;
        let count = array_count(&extents, ty).ok()?;
        let (element_size, element_align) = size_align_inner(element, ptr, long_size, wchar_size, known, depth + 1)?;
        return Some((element_size.checked_mul(count)?, element_align));
    }
    if let Some(s) = scalar(ty, ptr, long_size, wchar_size) {
        return Some(s);
    }
    let n = ty.trim().trim_start_matches("struct ").trim_start_matches("union ").trim_start_matches("enum ").trim();
    let s = known.iter().find(|s| s.name == n)?;
    if s.alignment > 0 { return Some((s.size, s.alignment.clamp(1, 8))); }
    let alias_long_size = if matches!(s.long_size, 4 | 8) { s.long_size } else { long_size };
    let alias_wchar_size = if matches!(s.wchar_size, 2 | 4) { s.wchar_size } else { wchar_size };
    let alignment = if let Some(alias) = &s.alias_of {
        size_align_inner(alias, ptr, alias_long_size, alias_wchar_size, known, depth + 1)
            .map(|(_, alignment)| alignment.min(s.size.max(1)))
            .unwrap_or(1)
    }
        else if s.is_enum { s.size.min(8).max(1) }
        else { s.fields.iter().map(|f| f.size.min(8)).max().unwrap_or(1).max(1) };
    Some((s.size, alignment))
}

/// Remove MSVC-style `#pragma pack` directives and return the active cap at
/// the declaration's opening brace. Keeping the stack local to one declaration
/// makes parsing deterministic when callers paste several declarations over
/// time, while still honoring nested push/pop directives in the pasted text.
fn apply_pack_pragmas(source: &str) -> Result<(String, Option<u32>), String> {
    let opening_brace = source.find('{').unwrap_or(usize::MAX);
    let closing_brace = (opening_brace != usize::MAX)
        .then(|| opening_brace + source[opening_brace..].find('}').unwrap_or(source.len() - opening_brace));
    let mut active = None;
    let mut stack: Vec<(Option<u32>, Option<String>)> = Vec::new();
    let mut offset = 0usize;
    let mut cleaned = String::with_capacity(source.len());
    for line in source.split_inclusive('\n') {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("#pragma") {
            let directive = rest.trim();
            if offset >= opening_brace && closing_brace.is_some_and(|close| offset <= close) && directive.starts_with("pack") {
                return Err("#pragma pack inside a record body is unsupported; place it before the declaration".into());
            }
            if offset < opening_brace && directive.starts_with("pack") {
                let args = directive.strip_prefix("pack").unwrap().trim();
                let args = args.strip_prefix('(').and_then(|s| s.strip_suffix(')'))
                    .ok_or_else(|| format!("Unsupported packing directive `{trimmed}`"))?;
                let parts: Vec<_> = args.split(',').map(str::trim).collect();
                let read_align = |value: &str| -> Result<Option<u32>, String> {
                    let n = value.parse::<u32>().map_err(|_| format!("Unsupported packing value `{value}`"))?;
                    if n == 0 { Ok(None) }
                    else if matches!(n, 1 | 2 | 4 | 8 | 16) { Ok(Some(n)) }
                    else { Err(format!("Packing alignment must be 0, 1, 2, 4, 8 or 16, got `{n}`")) }
                };
                match parts.as_slice() {
                    [""] => active = None,
                    ["push"] => stack.push((active, None)),
                    ["push", value] if value.parse::<u32>().is_ok() => {
                        stack.push((active, None)); active = read_align(value)?;
                    }
                    ["push", label] => stack.push((active, Some((*label).to_string()))),
                    ["push", label, value] => {
                        stack.push((active, Some((*label).to_string()))); active = read_align(value)?;
                    }
                    ["pop"] => {
                        active = stack.pop().ok_or("#pragma pack(pop) has no matching push")?.0;
                    }
                    ["pop", value] if value.parse::<u32>().is_ok() => {
                        active = stack.pop().ok_or("#pragma pack(pop) has no matching push")?.0;
                        active = read_align(value)?;
                    }
                    ["pop", label] => {
                        let idx = stack.iter().rposition(|(_, name)| name.as_deref() == Some(label))
                            .ok_or_else(|| format!("#pragma pack(pop, {label}) has no matching named push"))?;
                        active = stack[idx].0;
                        stack.truncate(idx);
                    }
                    ["pop", label, value] => {
                        let idx = stack.iter().rposition(|(_, name)| name.as_deref() == Some(label))
                            .ok_or_else(|| format!("#pragma pack(pop, {label}) has no matching named push"))?;
                        active = read_align(value)?;
                        stack.truncate(idx);
                    }
                    [value] => active = read_align(value)?,
                    _ => return Err(format!("Unsupported packing directive `{trimmed}`")),
                }
            }
            cleaned.push('\n');
        } else {
            cleaned.push_str(line);
        }
        offset += line.len();
    }
    Ok((cleaned, active))
}

/// Parse simple C-like struct, union, enum and typedef declarations.
pub fn parse_c(text: &str, ptr: u32, known: &[StructDef]) -> Result<StructDef, String> {
    parse_c_with_abi(text, ptr, if ptr == 8 { 8 } else { 4 }, 2, known)
}

/// Parse a declaration using the target's pointer, C `long`, and `wchar_t` widths.
pub fn parse_c_for_binary(text: &str, bin: &Binary, known: &[StructDef]) -> Result<StructDef, String> {
    let ptr = bin.bitness() / 8;
    let is_windows = bin.format.starts_with("PE");
    let long_size = if is_windows || ptr != 8 { 4 } else { 8 };
    let wchar_size = if is_windows || bin.format == "Raw binary" { 2 } else { 4 };
    parse_c_with_abi(text, ptr, long_size, wchar_size, known)
}

pub fn parse_c_with_abi(text: &str, ptr: u32, long_size: u32, wchar_size: u32, known: &[StructDef]) -> Result<StructDef, String> {
    if !matches!(ptr, 2 | 4 | 8) || !matches!(long_size, 4 | 8) || !matches!(wchar_size, 2 | 4) {
        return Err("Unsupported pointer, C long, or wchar_t width for this target ABI".into());
    }
    let mut clean = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '/' && chars.peek() == Some(&'/') {
            for d in chars.by_ref() { if d == '\n' { break } }
            clean.push('\n');
        } else if c == '/' && chars.peek() == Some(&'*') {
            chars.next();
            let mut prev = ' ';
            for d in chars.by_ref() { if prev == '*' && d == '/' { break } prev = d; }
        } else {
            clean.push(c);
        }
    }
    let (clean, pack_align) = apply_pack_pragmas(&clean)?;
    let Some(open) = clean.find('{') else {
        let decl = clean.trim().trim_end_matches(';').trim();
        let decl = decl.strip_prefix("typedef").ok_or("Expected a struct, union, enum or typedef declaration")?.trim();
        if let Some((ret, tail)) = decl.split_once("(*") {
            if let Some((alias, signature)) = tail.split_once(')') {
                let stars = 1 + alias.chars().take_while(|c| *c == '*').count();
                let alias = alias.trim_start_matches('*').trim();
                if signature.trim_start().starts_with('(') && valid_ident(alias) {
                    let params = signature.trim().trim_start_matches('(').trim_end_matches(')').trim();
                    let target = format!("fn({params}) -> {} {}", ret.trim(), "*".repeat(stars));
                    return Ok(StructDef { name: alias.to_string(), fields: vec![], size: ptr, alignment: ptr, long_size, wchar_size, is_union: false, is_enum: false, enum_values: vec![], alias_of: Some(target) });
                }
            }
        }
        if let Some(open_bracket) = decl.find('[') {
            let prefix = decl[..open_bracket].trim();
            let words: Vec<&str> = prefix.split_whitespace().collect();
            let raw_alias = words.last().copied().unwrap_or("");
            let alias_name = raw_alias.trim_start_matches('*');
            if words.len() < 2 || !valid_ident(alias_name) {
                return Err(format!("Can't read the array typedef `{decl}`"));
            }
            let pointer_depth = raw_alias.chars().take_while(|c| *c == '*').count();
            let mut element_type = words[..words.len() - 1].join(" ");
            element_type.push_str(&"*".repeat(pointer_depth));
            let extents = parse_array_extents(&decl[open_bracket..], decl)?;
            if extents.is_empty() {
                return Err(format!("Unsupported array declarator `{decl}`"));
            }
            let (element_size, element_align) = size_align(&element_type, ptr, long_size, wchar_size, known)
                .ok_or(format!("Unknown array element type `{element_type}`"))?;
            let count = array_count(&extents, decl)?;
            let size = element_size.checked_mul(count).ok_or(format!("Array typedef size overflows in `{decl}`"))?;
            let target = format!("{}{}", element_type, extents.iter().map(|n| format!("[{n}]")).collect::<String>());
            return Ok(StructDef { name: alias_name.to_string(), fields: vec![], size, alignment: element_align, long_size, wchar_size, is_union: false, is_enum: false, enum_values: vec![], alias_of: Some(target) });
        }
        let words: Vec<&str> = decl.split_whitespace().collect();
        if words.len() < 2 { return Err("A typedef needs a type and an alias name".into()); }
        let alias_name = words.last().unwrap().trim_matches('*');
        if !valid_ident(alias_name) { return Err(format!("Invalid typedef name `{alias_name}`")); }
        let mut target = words[..words.len() - 1].join(" ");
        let pointer_depth = decl.matches('*').count();
        target = target.replace('*', "").split_whitespace().collect::<Vec<_>>().join(" ");
        if !target.starts_with("struct ") && !target.starts_with("union ") && !target.starts_with("enum ") {
            target = target.trim_start_matches("const ").trim_start_matches("unsigned ").trim_start_matches("signed ").trim().to_string();
        }
        if let Some(callable) = known.iter().find(|def| def.name == target).and_then(|def| def.alias_of.as_deref()).filter(|alias| alias.starts_with("fn(")) {
            return Ok(StructDef { name: alias_name.to_string(), fields: vec![], size: ptr, alignment: ptr, long_size, wchar_size, is_union: false, is_enum: false, enum_values: vec![], alias_of: Some(callable.to_string()) });
        }
        let (size, alignment) = size_align(&target, ptr, long_size, wchar_size, known).ok_or(format!("Unknown typedef target `{target}`"))?;
        let alias_size = if pointer_depth > 0 { ptr } else { size };
        let aliased = if pointer_depth > 0 {
            format!("{} {}", target, "*".repeat(pointer_depth))
        } else {
            target
        };
        return Ok(StructDef { name: alias_name.to_string(), fields: vec![], size: alias_size, alignment: if pointer_depth > 0 { ptr } else { alignment }, long_size, wchar_size, is_union: false, is_enum: false, enum_values: vec![], alias_of: Some(aliased) });
    };
    let close = clean.rfind('}').ok_or("Missing closing brace")?;
    let packed_attributes = [
        "__attribute__((packed))",
        "__attribute__ ((packed))",
        "__attribute__((__packed__))",
        "__attribute__ ((__packed__))",
    ];
    let packed_attr = |text: &str| packed_attributes.iter().any(|attribute| text.contains(attribute));
    let strip_packed_attrs = |text: &str| packed_attributes.iter().fold(text.to_string(), |cleaned, attribute| cleaned.replace(attribute, ""));
    let packed = packed_attr(&clean[..open]) || packed_attr(&clean[close + 1..]) || pack_align.is_some_and(|n| n == 1);
    let head = strip_packed_attrs(&clean[..open]).replace("typedef", "");
    let is_union = head.split_whitespace().any(|w| w == "union");
    let is_enum = head.split_whitespace().any(|w| w == "enum");
    let mut name = head.split_whitespace().filter(|w| !matches!(*w, "struct" | "union" | "enum" | "typedef")).last().unwrap_or("").to_string();
    if name.is_empty() {
        let trailer = clean[close + 1..].trim().trim_end_matches(';').trim();
        if valid_ident(trailer) { name = trailer.to_string(); }
    }
    if name.is_empty() { return Err("The struct needs a name".into()); }
    if is_enum {
        let mut values = Vec::new();
        let mut names = HashMap::new();
        let mut next = 0i64;
        for item in clean[open + 1..close].split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let (n, value) = match item.split_once('=') {
                Some((name, value)) => {
                    let value = parse_enum_int(value.trim(), &names).ok_or(format!("Unsupported enum value in `{item}`"))?;
                    (name.trim(), value)
                }
                None => (item, next),
            };
            if n.is_empty() || !n.chars().all(|c| c == '_' || c.is_ascii_alphanumeric()) || n.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                return Err(format!("Can't read enum member `{n}`"));
            }
            values.push(EnumValue { name: n.to_string(), value });
            names.insert(n.to_string(), value);
            next = value.saturating_add(1);
        }
        if values.is_empty() { return Err("The enum has no values".into()); }
        return Ok(StructDef { name, fields: vec![], size: 4, alignment: 4, long_size, wchar_size, is_union: false, is_enum: true, enum_values: values, alias_of: None });
    }
    let mut fields = vec![];
    let mut off = 0u32;
    let mut max_align = 1u32;
    let mut bit_unit: Option<(u32, u32, u32, String)> = None; // address, bytes, used bits, type
    let declarations: Vec<&str> = clean[open + 1..close].split(';').collect();
    for (decl_index, decl) in declarations.iter().copied().enumerate() {
        let field_packed = packed_attr(decl);
        let cleaned_decl = strip_packed_attrs(decl);
        let d = cleaned_decl.trim();
        if d.is_empty() {
            continue;
        }
        let (d, bit_width) = match d.rsplit_once(':') {
            Some((left, right)) => {
                let width = right.trim().parse::<u8>().ok().filter(|n| *n <= 64).ok_or(format!("Unsupported bitfield width in `{decl}`"))?;
                (left.trim(), Some(width))
            }
            None => (d, None),
        };
        if bit_width.is_some() && d.contains(['[', ']']) {
            return Err(format!("Bitfield arrays are unsupported in `{decl}`"));
        }
        if bit_width == Some(0) {
            let ty = d.trim().to_string();
            let type_words = ty.split_whitespace().filter(|word| !word.is_empty()).count();
            if type_words > 2 {
                return Err(format!("Zero-width bitfield must be unnamed in `{decl}`"));
            }
            let (sz, al) = match size_align(&ty, ptr, long_size, wchar_size, known) {
                Some(layout) => layout,
                None if type_words > 1 => return Err(format!("Zero-width bitfield must be unnamed in `{decl}`")),
                None => return Err(format!("Unknown type `{ty}` in `{}`", decl.trim())),
            };
            let field_align = if packed || field_packed { 1 } else { pack_align.unwrap_or(al).min(al) };
            if is_union || !integer_bitfield_type(&ty, known) || !matches!(sz, 1 | 2 | 4 | 8) {
                return Err(format!("Zero-width bitfield must use an integer storage type in `{decl}`"));
            }
            max_align = max_align.max(field_align.min(8));
            off = off.div_ceil(field_align) * field_align;
            bit_unit = None;
            continue;
        }
        let array_start = d.find('[');
        let flexible_array = array_start.is_some_and(|start| d[start..].trim() == "[]");
        if flexible_array {
            let has_later_member = declarations.iter().skip(decl_index + 1).any(|later| !later.trim().is_empty());
            if is_union || has_later_member || !fields.iter().any(|field: &Field| !field.name.is_empty()) {
                return Err(format!("Flexible array member must be the final member of a nonempty struct in `{decl}`"));
            }
        }
        let extents = if flexible_array { Vec::new() }
            else { array_start.map(|start| parse_array_extents(&d[start..], decl)).transpose()?.unwrap_or_default() };
        let d = array_start.map(|start| d[..start].trim_end().to_string()).unwrap_or_else(|| d.to_string());
        let count = if flexible_array { 0 } else if extents.is_empty() { 1 } else { array_count(&extents, decl)? };
        let is_array = flexible_array || !extents.is_empty();
        let (fname, ty, stars) = if bit_width.is_some() && integer_bitfield_type(&d, known) && size_align(&d, ptr, long_size, wchar_size, known).is_some() {
            // C permits unnamed nonzero-width bitfields as explicit padding.
            (String::new(), d.trim().to_string(), 0)
        } else if let Some((ret, tail)) = d.split_once("(*") {
            // Common C function-pointer field: `int (*callback)(int, void *)`.
            let (name, params) = tail.split_once(')').ok_or(format!("Can't read the function-pointer field `{}`", decl.trim()))?;
            let stars = 1 + name.chars().take_while(|c| *c == '*').count();
            let name = name.trim_start_matches('*').trim();
            if !params.trim_start().starts_with('(') || !valid_ident(name) {
                return Err(format!("Can't read the function-pointer field `{}`", decl.trim()));
            }
            let signature = params.trim().trim_start_matches('(').trim_end_matches(')').trim();
            (name.to_string(), format!("fn({signature}) -> {} {}", ret.trim(), "*".repeat(stars)), stars)
        } else {
            let stars = d.matches('*').count();
            let words: Vec<&str> = d.split(|c: char| c.is_whitespace() || c == '*').filter(|w| !w.is_empty()).collect();
            if words.len() < 2 {
                return Err(format!("Can't read the field `{}`", decl.trim()));
            }
            let fname = words.last().unwrap().to_string();
            let mut ty = words[..words.len() - 1].join(" ");
            for _ in 0..stars { ty.push('*'); }
            (fname, ty, stars)
        };
        let (sz, al) = size_align(&ty, ptr, long_size, wchar_size, known).ok_or(format!("Unknown type `{ty}` in `{}`", decl.trim()))?;
        let field_align = if packed || field_packed { 1 } else { pack_align.unwrap_or(al).min(al) };
        if let Some(width) = bit_width {
            if stars != 0 || !integer_bitfield_type(&ty, known) || !matches!(sz, 1 | 2 | 4 | 8) || width as u32 > sz * 8 {
                return Err(format!("Bitfield `{}` must fit an integer storage type of at most 64 bits", fname));
            }
            if !fname.is_empty() && fields.iter().any(|field: &Field| field.name == fname) {
                return Err(format!("Duplicate field name `{fname}`"));
            }
            let share = bit_unit.as_ref().filter(|(_, unit_size, used, unit_ty)| *unit_size == sz && compatible_bitfield_storage(unit_ty, &ty) && *used + width as u32 <= sz * 8).cloned();
            let (unit_addr, bit_off, used) = if is_union {
                (0, 0, 0)
            } else if let Some((unit_addr, _, used, _)) = share {
                (unit_addr, used, used)
            } else {
                bit_unit = None;
                off = off.div_ceil(field_align) * field_align;
                let addr = off;
                off = off.checked_add(sz).ok_or("Struct size overflows")?;
                max_align = max_align.max(field_align.min(8));
                (addr, 0, 0)
            };
            fields.push(Field { off: unit_addr, name: fname, ty, size: sz, bit_offset: Some(bit_off as u8), bit_width: Some(width) });
            if !is_union {
                let next_used = used + width as u32;
                bit_unit = if next_used < sz * 8 { Some((unit_addr, sz, next_used, fields.last().unwrap().ty.clone())) } else { None };
            }
            continue;
        }
        bit_unit = None;
        if !is_union {
            off = off.div_ceil(field_align) * field_align;
        }
        max_align = max_align.max(field_align.min(8));
        if count == 0 && !flexible_array { return Err(format!("Array size must be greater than zero in `{decl}`")); }
        let total = sz.checked_mul(count).ok_or(format!("Field size overflows in `{decl}`"))?;
        if fields.iter().any(|field: &Field| field.name == fname) { return Err(format!("Duplicate field name `{fname}`")); }
        let shown_ty = if flexible_array { format!("{ty}[]") }
            else if is_array { format!("{ty}{}", extents.iter().map(|n| format!("[{n}]")).collect::<String>()) }
            else { ty };
        fields.push(Field { off: if is_union { 0 } else { off }, name: fname, ty: shown_ty, size: total, bit_offset: None, bit_width: None });
        if is_union {
            off = off.max(total);
        } else {
            off = off.checked_add(total).ok_or("Struct size overflows")?;
        }
    }
    if fields.is_empty() {
        return Err("The struct has no fields".into());
    }
    let size = off.checked_add(max_align - 1).ok_or("Struct size overflows")? / max_align * max_align;
    Ok(StructDef { name, fields, size, alignment: max_align, long_size, wchar_size, is_union, is_enum: false, enum_values: vec![], alias_of: None })
}

fn valid_ident(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric())
        && !name.chars().next().is_some_and(|c| c.is_ascii_digit())
}

fn integer_bitfield_type(ty: &str, known: &[StructDef]) -> bool {
    let t = ty.split_whitespace().filter(|word| !matches!(*word, "const" | "volatile" | "restrict")).collect::<Vec<_>>().join(" ");
    let t = t.trim_start_matches("unsigned ").trim_start_matches("signed ").trim();
    matches!(t, "char" | "short" | "int" | "long" | "long long" | "_Bool" | "bool"
        | "int8_t" | "uint8_t" | "int16_t" | "uint16_t" | "int32_t" | "uint32_t" | "int64_t" | "uint64_t"
        | "u8" | "i8" | "u16" | "i16" | "u32" | "i32" | "u64" | "i64" | "BYTE" | "BOOLEAN" | "UCHAR" | "CHAR"
        | "WORD" | "USHORT" | "WCHAR" | "ATOM" | "DWORD" | "DWORD32" | "LONG32" | "INT32" | "UINT32" | "QWORD"
        | "BOOL" | "HRESULT" | "LSTATUS" | "NTSTATUS" | "INT" | "UINT" | "LONG" | "ULONG" | "ULONG32"
        | "ACCESS_MASK" | "REGSAM" | "LONGLONG" | "ULONGLONG" | "LONG64" | "DWORD64" | "ULONG64" | "INT64" | "UINT64")
        || known.iter().any(|d| d.is_enum && d.name == t)
}

fn compatible_bitfield_storage(a: &str, b: &str) -> bool {
    let normalize = |ty: &str| ty.split_whitespace().filter(|word| !matches!(*word, "const" | "volatile" | "restrict")).collect::<Vec<_>>().join(" ");
    let a = normalize(a);
    let b = normalize(b);
    if a == b { return true; }
    let a = a.strip_prefix("signed ").unwrap_or(&a);
    let b = b.strip_prefix("signed ").unwrap_or(&b);
    a == b
}

fn parse_enum_int(s: &str, names: &HashMap<String, i64>) -> Option<i64> {
    fn atom(raw: &str, names: &HashMap<String, i64>) -> Option<i64> {
        let mut s = raw.trim();
        while s.starts_with('(') && s.ends_with(')') {
            let inner = &s[1..s.len() - 1];
            if inner.trim().is_empty() { break; }
            s = inner.trim();
        }
        let s = s.trim_end_matches(|c: char| matches!(c, 'u' | 'U' | 'l' | 'L'));
        if let Some(value) = names.get(s) { return Some(*value); }
        if let Some(ch) = s.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
            let bytes = ch.as_bytes();
            if bytes.len() == 1 && bytes[0] != b'\\' {
                return Some(bytes[0] as i64);
            }
            let value = match ch {
                "\\0" => 0,
                "\\a" => 7,
                "\\b" => 8,
                "\\t" => 9,
                "\\n" => 10,
                "\\v" => 11,
                "\\f" => 12,
                "\\r" => 13,
                "\\\\" => 92,
                "\\'" => 39,
                "\\\"" => 34,
                _ if ch.starts_with("\\x") => i64::from_str_radix(&ch[2..], 16).ok()?,
                _ if ch.starts_with('\\') && ch[1..].chars().all(|c| ('0'..='7').contains(&c)) => i64::from_str_radix(&ch[1..], 8).ok()?,
                _ => return None,
            };
            return Some(value);
        }
        let (neg, s) = s.strip_prefix('-').map(|v| (true, v)).unwrap_or((false, s));
        let (radix, digits) = if let Some(v) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            (16, v)
        } else if let Some(v) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
            (2, v)
        } else if s.len() > 1 && s.starts_with('0') {
            (8, &s[1..])
        } else {
            (10, s)
        };
        let v = i64::from_str_radix(digits, radix).ok()?;
        Some(if neg { v.wrapping_neg() } else { v })
    }
    fn eval(s: &str, names: &HashMap<String, i64>) -> Option<i64> {
        let s = s.trim();
        if s.starts_with('(') && s.ends_with(')') {
            return eval(&s[1..s.len() - 1], names);
        }
        if let Some(rest) = s.strip_prefix('~') {
            return Some(!eval(rest, names)?);
        }
        if let Some(rest) = s.strip_prefix('!') {
            return Some((eval(rest, names)? == 0) as i64);
        }
        if let Some(rest) = s.strip_prefix('+') {
            return eval(rest, names);
        }
        let mut depth = 0i32;
        let mut question = None;
        for (i, c) in s.char_indices() {
            match c { '(' => depth += 1, ')' => depth -= 1, '?' if depth == 0 => { question = Some(i); break; }, _ => {} }
        }
        if let Some(q) = question {
            depth = 0;
            for (i, c) in s[q + 1..].char_indices() {
                match c { '(' => depth += 1, ')' => depth -= 1, ':' if depth == 0 => {
                    let colon = q + 1 + i;
                    return if eval(&s[..q], names)? != 0 { eval(&s[q + 1..colon], names) } else { eval(&s[colon + 1..], names) };
                }, _ => {} }
            }
        }
        for op in ["||", "&&", "|", "^", "&", "==", "!=", "<=", ">=", "<", ">", "<<", ">>", "+", "-", "*", "/", "%"] {
            let mut depth = 0i32;
            for (i, c) in s.char_indices().rev() {
                match c { ')' => depth += 1, '(' => depth -= 1, _ => {} }
                let is_shift_token = matches!(op, "<" | ">") && (s[i..].starts_with(if op == "<" { "<<" } else { ">>" }) || (i > 0 && s.as_bytes()[i - 1] == op.as_bytes()[0]));
                if depth == 0 && s[i..].starts_with(op) && !is_shift_token && (op != "-" || i > 0) {
                    let a = eval(&s[..i], names)?;
                    let b = eval(&s[i + op.len()..], names)?;
                    return Some(match op {
                        "||" => (a != 0 || b != 0) as i64, "&&" => (a != 0 && b != 0) as i64,
                        "|" => a | b, "^" => a ^ b, "&" => a & b,
                        "==" => (a == b) as i64, "!=" => (a != b) as i64,
                        "<" => (a < b) as i64, "<=" => (a <= b) as i64,
                        ">" => (a > b) as i64, ">=" => (a >= b) as i64,
                        "<<" => a.wrapping_shl(b as u32), ">>" => a.wrapping_shr(b as u32),
                        "+" => a.wrapping_add(b), "-" => a.wrapping_sub(b),
                        "*" => a.checked_mul(b)?, "/" => a.checked_div(b)?, "%" => a.checked_rem(b)?, _ => unreachable!(),
                    });
                }
            }
        }
        atom(s, names)
    }
    eval(s, names)
}

/// Names for the fields of every applied struct.
pub fn field_names(structs: &[StructDef], applied: &[(u64, String)]) -> Vec<(u64, String)> {
    let mut out = vec![];
    for (addr, sname) in applied {
        if let Some(s) = structs.iter().find(|s| &s.name == sname) {
            if s.is_enum { continue; }
            out.extend(flatten_fields(structs, s).into_iter().filter(|f| !f.name.is_empty()).map(|f| (addr.saturating_add(f.off as u64), format!("{}.{}", s.name, f.name))));
        }
    }
    out
}

/// Flattens an applied record into displayable fields while preserving offsets from its base.
/// Embedded records and fixed arrays are expanded; scalar pointers and cyclic layouts stay opaque.
pub fn flatten_fields(structs: &[StructDef], def: &StructDef) -> Vec<Field> {
    let mut out = vec![];
    append_fields(structs, def, 0, "", 0, &mut vec![], &mut out);
    out
}

fn append_fields(
    structs: &[StructDef], def: &StructDef, base: u32, prefix: &str, depth: usize,
    stack: &mut Vec<String>, out: &mut Vec<Field>,
) {
    if depth >= 8 || stack.contains(&def.name) { return; }
    stack.push(def.name.clone());
    for field in &def.fields {
        let Some(offset) = base.checked_add(field.off) else { continue };
        let path = if field.name.is_empty() { String::new() }
            else if prefix.is_empty() { field.name.clone() }
            else { format!("{prefix}.{}", field.name) };
        let mut flat = field.clone();
        flat.off = offset;
        flat.name = path.clone();
        out.push(flat);
        let array_type = field.ty.find('[').and_then(|open| {
            parse_array_extents(&field.ty[open..], &field.ty).ok().map(|extents| (field.ty[..open].trim().to_string(), extents))
        }).or_else(|| resolve_array_typedef(&field.ty, structs));
        let (type_name, count, is_array) = match array_type {
            Some((ty, extents)) => (ty, array_count(&extents, &field.ty).unwrap_or(0).min(256) as usize, true),
            None => (field.ty.trim().to_string(), 1, false),
        };
        let enum_type = type_name.trim_start_matches("enum ").trim();
        let long_size = if matches!(def.long_size, 4 | 8) { def.long_size } else { 8 };
        let wchar_size = if matches!(def.wchar_size, 2 | 4) { def.wchar_size } else { 2 };
        let primitive = scalar(&type_name, 8, long_size, wchar_size).is_some() || is_pointer_type(&type_name, structs)
            || structs.iter().any(|d| d.is_enum && d.name == enum_type);
        let primitive_array = is_array && count > 0 && type_name != "char" && primitive;
        if primitive_array {
            out.pop(); // replace the opaque aggregate row with navigable elements
            let Some((element_size, _)) = size_align(&type_name, 8, long_size, wchar_size, structs) else { continue };
            for index in 0..count {
                let Some(delta) = element_size.checked_mul(index as u32) else { continue };
                let Some(element) = offset.checked_add(delta) else { continue };
                let mut item = field.clone();
                item.off = element;
                item.name = format!("{path}[{index}]");
                item.ty = type_name.clone();
                item.size = element_size;
                out.push(item);
            }
            continue;
        }
        if type_name.contains('*') { continue; }
        let type_name = type_name.trim_start_matches("const ").trim_start_matches("struct ").trim_start_matches("union ").trim();
        let Some(mut nested) = structs.iter().find(|s| s.name == type_name) else { continue };
        if nested.is_enum { continue; }
        for _ in 0..structs.len() {
            let Some(alias) = &nested.alias_of else { break };
            let alias_name = alias.trim().trim_start_matches("struct ").trim_start_matches("union ").trim();
            let Some(target) = structs.iter().find(|s| s.name == alias_name) else { break };
            nested = target;
        }
        if nested.alias_of.is_some() { continue; }
        let stride = if is_array { nested.size } else { 0 };
        for index in 0..count {
            let Some(element_delta) = stride.checked_mul(index as u32) else { continue };
            let Some(element) = offset.checked_add(element_delta) else { continue };
            let element_path = if is_array { format!("{path}[{index}]") } else { path.clone() };
            append_fields(structs, nested, element, &element_path, depth + 1, stack, out);
        }
    }
    stack.pop();
}

/// Read an applied enum at an address and resolve its raw integer to a named constant.
pub fn enum_value(bin: &Binary, addr: u64, def: &StructDef) -> Option<String> {
    if !def.is_enum { return None; }
    let bytes = bin.read_bytes(addr, def.size as usize);
    if bytes.len() < def.size as usize || def.size == 0 || def.size > 8 { return None; }
    let mut raw = 0u64;
    if bin.big_endian {
        for b in bytes { raw = (raw << 8) | b as u64; }
    } else {
        for b in bytes.iter().rev() { raw = (raw << 8) | *b as u64; }
    }
    let width = def.size * 8;
    let signed = if width < 64 && raw & (1u64 << (width - 1)) != 0 { (raw | (!0u64 << width)) as i64 } else { raw as i64 };
    let name = def.enum_values.iter().find(|v| v.value == signed).map(|v| v.name.as_str()).unwrap_or("unknown");
    Some(format!("{name} ({signed})"))
}

/// Build the enum namespace used by pseudocode constant propagation.
pub fn enum_constants(structs: &[StructDef]) -> HashMap<String, HashMap<i64, String>> {
    structs.iter().filter(|s| s.is_enum).map(|s| {
        (s.name.clone(), s.enum_values.iter().map(|v| (v.value, v.name.clone())).collect())
    }).collect()
}

/// A field's value as text, read from the program image.
pub fn value(bin: &Binary, addr: u64, f: &Field) -> String {
    let a = addr + f.off as u64;
    let char_array = f.ty.contains('[')
        && (f.ty.starts_with("char") || f.ty.starts_with("uint8_t") || f.ty.starts_with("u8"));
    let requested = f.size as usize;
    let read_len = if char_array { requested.min(1 << 20) } else { requested.min(16) };
    let bytes = bin.read_bytes(a, read_len);
    if bytes.len() < read_len || (!f.ty.contains('[') && f.size <= 8 && bytes.len() < requested) {
        return "?".into();
    }
    let be = bin.big_endian;
    let int = |b: &[u8]| -> u64 {
        let mut v = 0u64;
        if be { for x in b { v = (v << 8) | *x as u64 } } else { for x in b.iter().rev() { v = (v << 8) | *x as u64 } }
        v
    };
    if f.ty.contains('[') {
        if char_array {
            let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
            let text = crate::code::escape_str(&String::from_utf8_lossy(&bytes[..end]), 60);
            let truncated = end == bytes.len() && requested > bytes.len();
            return format!("\"{}{}\"", text, if truncated { "…" } else { "" });
        }
        return crate::code::hex_bytes(&bytes[..bytes.len().min(16)]);
    }
    if let (Some(bit_offset), Some(bit_width)) = (f.bit_offset, f.bit_width) {
        let raw = int(&bytes);
        let shift = if be { f.size.saturating_mul(8).saturating_sub(bit_offset as u32 + bit_width as u32) } else { bit_offset as u32 };
        let mask = if bit_width == 64 { u64::MAX } else { (1u64 << bit_width) - 1 };
        let extracted = (raw >> shift) & mask;
        let ty = f.ty.trim().trim_start_matches("const ");
        let unsigned = ty.starts_with("unsigned ") || ty.starts_with("uint") || ty.starts_with('u');
        let shown = if !unsigned && bit_width < 64 && extracted & (1u64 << (bit_width - 1)) != 0 {
            (extracted | (!0u64 << bit_width)) as i64
        } else {
            extracted as i64
        };
        let bit_order = if be { "MSB-first" } else { "LSB-first" };
        return format!("{shown} (bits {bit_offset}..{}, {bit_order})", bit_offset as u32 + bit_width as u32 - 1);
    }
    match f.size {
        1 | 2 | 4 | 8 => {
            let v = int(&bytes);
            if f.ty.ends_with('*') && v != 0 { format!("0x{v:X}") } else if v > 9 { format!("{v} (0x{v:X})") } else { v.to_string() }
        }
        _ => crate::code::hex_bytes(&bytes[..bytes.len().min(16)]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses() {
        let s = parse_c("struct Foo { int a; char tag[6]; void *next; /* x */ short n; }", 8, &[]).unwrap();
        assert_eq!(s.fields[0].off, 0);
        assert_eq!(s.fields[1].off, 4);
        assert_eq!(s.fields[2].off, 16);
        assert_eq!(s.fields[3].off, 24);
        assert_eq!(s.size, 32);
    }

    #[test]
    fn parses_function_pointer_fields() {
        let s = parse_c("struct Callbacks { int (*on_value)(int, void *); void (*destroy)(void); }", 8, &[]).unwrap();
        assert_eq!(s.fields.len(), 2);
        assert_eq!(s.fields[0].name, "on_value");
        assert_eq!(s.fields[0].ty, "fn(int, void *) -> int *");
        assert_eq!(s.fields[0].size, 8);
        assert_eq!(s.fields[1].off, 8);
        let alias = parse_c("typedef int (*callback_t)(int, void *);", 8, &[]).unwrap();
        assert_eq!(alias.alias_of.as_deref(), Some("fn(int, void *) -> int *"));
        assert!(is_pointer_type("callback_t", &[alias.clone()]));
        let nested = parse_c("struct Nested { int (**callback)(int); }", 8, &[]).unwrap();
        assert_eq!(nested.fields[0].ty, "fn(int) -> int **");
        assert_eq!(nested.fields[0].size, 8);
        let nested_alias = parse_c("typedef int (**callback_ptr_t)(int);", 8, &[]).unwrap();
        assert_eq!(nested_alias.alias_of.as_deref(), Some("fn(int) -> int **"));
        let chained_alias = parse_c("typedef callback_t callback_alias_t;", 8, &[alias.clone()]).unwrap();
        assert_eq!(chained_alias.alias_of.as_deref(), Some("fn(int, void *) -> int *"));
    }

    #[test]
    fn preserves_struct_pointer_typedef_targets() {
        let base = parse_c("struct Item { int value; }", 8, &[]).unwrap();
        let alias = parse_c("typedef struct Item *ItemPtr;", 8, &[base]).unwrap();
        assert_eq!(alias.alias_of.as_deref(), Some("struct Item *"));
        assert!(is_pointer_type("ItemPtr", &[alias]));
    }

    #[test]
    fn exports_enum_constants_for_pseudocode() {
        let color = parse_c("enum Color { Red = 1, Blue = 4 }", 8, &[]).unwrap();
        let constants = enum_constants(&[color]);
        assert_eq!(constants["Color"][&4], "Blue");
    }

    #[test]
    fn parses_enum_constant_expressions() {
        let flags = parse_c("enum Flags { None = 0, Read = 1u << 0, Write = 01 << 1, Both = Read | Write, All = ~0u, Letter = 'A', Newline = '\\n', Hex = '\\x41', Octal = '\\101' }", 8, &[]).unwrap();
        let values = flags.enum_values.iter().map(|v| (v.name.as_str(), v.value)).collect::<Vec<_>>();
        assert_eq!(values, [("None", 0), ("Read", 1), ("Write", 2), ("Both", 3), ("All", -1), ("Letter", 65), ("Newline", 10), ("Hex", 65), ("Octal", 65)]);
    }

    #[test]
    fn parses_logical_enum_constant_expressions() {
        let flags = parse_c("enum Flags { None = 0, Ready = (1 && 1), Empty = !1, Active = 1 || 0, Choice = 1 ? 2 : 3, Plus = +2, Equal = 2 == 2, Ordered = 2 < 3, NotEqual = 2 != 3, Scaled = 3 * 4, Ratio = 12 / 3, Remainder = 14 % 5 }", 8, &[]).unwrap();
        let values = flags.enum_values.iter().map(|v| (v.name.as_str(), v.value)).collect::<Vec<_>>();
        assert_eq!(values, [("None", 0), ("Ready", 1), ("Empty", 0), ("Active", 1), ("Choice", 2), ("Plus", 2), ("Equal", 1), ("Ordered", 1), ("NotEqual", 1), ("Scaled", 12), ("Ratio", 4), ("Remainder", 4)]);
    }

    #[test]
    fn parses_anonymous_typedef_records_and_enums() {
        let record = parse_c("typedef struct { int value; } Value;", 8, &[]).unwrap();
        assert_eq!(record.name, "Value");
        assert_eq!(record.fields[0].name, "value");
        let en = parse_c("typedef enum { Zero, One = 1 } Count;", 8, &[]).unwrap();
        assert_eq!(en.name, "Count");
        assert_eq!(en.enum_values[1].name, "One");
    }

    #[test]
    fn sizes_compiler_128_bit_integer_types() {
        let def = parse_c("struct Wide { __int128 value; __uint128 other; };", 8, &[]).unwrap();
        let aliases = parse_c("struct WideAliases { __int128_t value; __uint128_t other; };", 8, &[]).unwrap();
        assert_eq!(def.size, 32);
        assert_eq!(aliases.size, 32);
        assert_eq!(def.fields.iter().map(|f| f.off).collect::<Vec<_>>(), vec![0, 16]);
    }

    #[test]
    fn sizes_portable_character_types() {
        let def = parse_c("struct Chars { char8_t a; char16_t b; char32_t c; wchar_t d; }", 8, &[]).unwrap();
        assert_eq!(def.size, 12);
        assert_eq!(def.fields.iter().map(|f| f.size).collect::<Vec<_>>(), vec![1, 2, 4, 2]);
    }

    #[test]
    fn sizes_null_pointer_types_as_target_pointers() {
        let def = parse_c("struct Nulls { nullptr_t a; }", 8, &[]).unwrap();
        assert_eq!(def.size, 8);
        assert_eq!(def.fields.iter().map(|f| f.size).collect::<Vec<_>>(), vec![8]);
    }

    #[test]
    fn sizes_common_posix_abi_types() {
        let def = parse_c("struct Posix { off_t offset; time_t stamp; pid_t pid; socklen_t length; }", 8, &[]).unwrap();
        assert_eq!(def.size, 24);
        assert_eq!(def.fields.iter().map(|f| f.size).collect::<Vec<_>>(), vec![8, 8, 4, 4]);
    }

    #[test]
    fn sizes_common_windows_abi_types() {
        let def = parse_c("struct Win { HRESULT result; ULONG count; ULONG_PTR handle; LPARAM data; }", 8, &[]).unwrap();
        assert_eq!(def.size, 24);
        assert_eq!(def.fields.iter().map(|f| f.size).collect::<Vec<_>>(), vec![4, 4, 8, 8]);
    }

    #[test]
    fn packed_records_use_byte_alignment() {
        let packed = parse_c("struct Packet __attribute__((packed)) { char tag; int value; };", 8, &[]).unwrap();
        assert_eq!(packed.fields[1].off, 1);
        assert_eq!(packed.size, 5);
    }

    #[test]
    fn pragma_pack_one_uses_byte_alignment() {
        let packed = parse_c("#pragma pack(1)\nstruct Packet { char tag; int value; };", 8, &[]).unwrap();
        assert_eq!(packed.fields[1].off, 1);
        assert_eq!(packed.size, 5);
    }

    #[test]
    fn pragma_pack_push_one_uses_byte_alignment() {
        let packed = parse_c("#pragma pack(push, 1)\nstruct Packet { char tag; int value; };", 8, &[]).unwrap();
        assert_eq!(packed.fields[1].off, 1);
        assert_eq!(packed.size, 5);
    }

    #[test]
    fn zero_width_bitfield_starts_a_new_storage_unit() {
        let bits = parse_c("struct Bits { char first:1; int :0; int second:1; };", 8, &[]).unwrap();
        assert_eq!(bits.fields[0].off, 0);
        assert_eq!(bits.fields[1].off, 4);
    }

    #[test]
    fn rejects_named_zero_width_bitfields() {
        let err = parse_c("struct Bits { int separator:0; };", 8, &[]).unwrap_err();
        assert!(err.contains("zero-width") || err.contains("Zero-width"), "unexpected error: {err}");
    }

    #[test]
    fn signed_bitfields_are_sign_extended_in_values() {
        let bits = parse_c("struct Bits { int value:3; unsigned int raw:3; };", 8, &[]).unwrap();
        let bin = crate::loader::raw_binary(&crate::loader::RawSpec {
            path: "bits".into(), name: "bits".into(), arch: crate::loader::Arch::X64, big: false,
            segs: vec![(0x1000, vec![0x05, 0, 0, 0, 0x02, 0, 0, 0])], entry: None, format: "test".into(),
        });
        assert!(value(&bin, 0x1000, &bits.fields[0]).starts_with("-3"));
        assert!(value(&bin, 0x1000, &bits.fields[1]).starts_with("2"));
    }

    #[test]
    fn compatible_signedness_bitfields_share_storage() {
        let bits = parse_c("struct Bits { int signed_value:3; signed int raw_value:3; };", 8, &[]).unwrap();
        assert_eq!(bits.fields[0].off, 0);
        assert_eq!(bits.fields[1].off, 0);
        assert_eq!(bits.fields[1].bit_offset, Some(3));
    }

    #[test]
    fn qualified_signed_bitfields_share_storage() {
        let bits = parse_c("struct Bits { const signed int first:3; signed int second:3; };", 8, &[]).unwrap();
        assert_eq!(bits.fields[0].off, 0);
        assert_eq!(bits.fields[1].off, 0);
        assert_eq!(bits.fields[1].bit_offset, Some(3));
    }

    #[test]
    fn cv_qualified_signed_bitfields_share_storage() {
        let bits = parse_c("struct Bits { volatile signed int first:3; restrict signed int second:3; };", 8, &[]).unwrap();
        assert_eq!(bits.fields[0].off, 0);
        assert_eq!(bits.fields[1].off, 0);
        assert_eq!(bits.fields[1].bit_offset, Some(3));
    }
}
