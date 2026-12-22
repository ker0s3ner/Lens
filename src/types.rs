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
    pub value: i128,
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

pub(crate) fn resolve_array_typedef(ty: &str, structs: &[StructDef]) -> Option<(String, Vec<u32>)> {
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

/// Extract the type operand of a complete C11 atomic type specifier.
pub(crate) fn atomic_inner(ty: &str) -> Option<&str> {
    let inner = ty.trim().strip_prefix("_Atomic(")?.strip_suffix(')')?;
    let mut depth = 0u32;
    for ch in inner.chars() {
        match ch {
            '(' => depth = depth.checked_add(1)?,
            ')' => depth = depth.checked_sub(1)?,
            _ => {}
        }
    }
    (depth == 0 && !inner.trim().is_empty()).then_some(inner.trim())
}

pub fn is_pointer_type(ty: &str, structs: &[StructDef]) -> bool {
    let mut current = ty.trim();
    for _ in 0..=structs.len().saturating_add(8) {
        if let Some(inner) = atomic_inner(current) { current = inner; continue; }
        if current.ends_with(['*', '&']) || is_pointer_to_array_declarator(current) || current.contains("(&)") || current.contains("(&&)") { return true; }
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

/// Normalize the order and optional `int` in standard C integer specifiers.
fn c_integer_base(ty: &str) -> Option<&'static str> {
    let words: Vec<_> = ty.split_whitespace().collect();
    if words.is_empty() || words.iter().any(|w| !matches!(*w, "signed" | "unsigned" | "char" | "short" | "int" | "long")) {
        return None;
    }
    let count = |word| words.iter().filter(|w| **w == word).count();
    if count("signed") + count("unsigned") > 1 || count("int") > 1
        || count("char") > 1 || count("short") > 1 || count("long") > 2
        || (count("char") > 0 && (count("int") + count("short") + count("long") > 0))
        || (count("short") > 0 && count("long") > 0)
    { return None; }
    Some(if count("char") > 0 { "char" }
        else if count("short") > 0 { "short" }
        else if count("long") == 2 { "long long" }
        else if count("long") == 1 { "long" }
        else { "int" })
}

fn scalar(ty: &str, ptr: u32, long_size: u32, wchar_size: u32) -> Option<(u32, u32)> {
    let t = ty.trim();
    if let Some(inner) = atomic_inner(t) { return scalar(inner, ptr, long_size, wchar_size); }
    if t.ends_with(['*', '&']) || matches!(t, "nullptr_t" | "std::nullptr_t") {
        return Some((ptr, ptr));
    }
    let t = t.split_whitespace().filter(|word| !matches!(*word, "const" | "volatile" | "restrict")).collect::<Vec<_>>().join(" ");
    let t = c_integer_base(&t).unwrap_or_else(|| {
        t.strip_prefix("unsigned ").or_else(|| t.strip_prefix("signed ")).unwrap_or(&t)
    });
    Some(match t {
        "char" | "char8_t" | "bool" | "_Bool" | "int8_t" | "uint8_t" | "u8" | "i8" | "BYTE" | "byte" | "BOOLEAN" | "UCHAR" | "CHAR" => (1, 1),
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
    size_align_inner(ty, ptr, long_size, wchar_size, known, 8, 0)
}

fn size_align_inner(ty: &str, ptr: u32, long_size: u32, wchar_size: u32, known: &[StructDef], wide_align: u32, depth: usize) -> Option<(u32, u32)> {
    // Alias traversal is bounded by the number of known types, but declarator
    // wrappers (arrays and qualifiers) also consume depth without indicating
    // a cycle. Leave a small fixed allowance for those wrappers.
    if depth > known.len().saturating_add(8) { return None; }
    if let Some(inner) = atomic_inner(ty) {
        // Supported scalar atomics use the underlying layout through 64 bits.
        // Wider atomic representations can require target-specific alignment.
        let layout = size_align_inner(inner, ptr, long_size, wchar_size, known, wide_align, depth + 1)?;
        return (layout.0 <= 8).then_some(layout);
    }
    if ty.contains("(*)") || ty.contains("(&)") || ty.contains("(&&)") {
        return Some((ptr, ptr));
    }
    if let Some(open) = ty.find('[') {
        let element = ty[..open].trim();
        let extents = parse_array_extents(&ty[open..], ty).ok()?;
        let count = array_count(&extents, ty).ok()?;
        let (element_size, element_align) = size_align_inner(element, ptr, long_size, wchar_size, known, wide_align, depth + 1)?;
        return Some((element_size.checked_mul(count)?, element_align));
    }
    if let Some((size, align)) = scalar(ty, ptr, long_size, wchar_size) {
        return Some((size, if size == 8 { align.min(wide_align) } else { align }));
    }
    let n = ty.trim().trim_start_matches("struct ").trim_start_matches("union ").trim_start_matches("enum ").trim();
    let s = known.iter().find(|s| s.name == n)?;
    if s.alignment > 0 { return Some((s.size, s.alignment)); }
    let alias_long_size = if matches!(s.long_size, 4 | 8) { s.long_size } else { long_size };
    let alias_wchar_size = if matches!(s.wchar_size, 2 | 4) { s.wchar_size } else { wchar_size };
    let alignment = if let Some(alias) = &s.alias_of {
        size_align_inner(alias, ptr, alias_long_size, alias_wchar_size, known, wide_align, depth + 1)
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
                        stack.pop().ok_or("#pragma pack(pop) has no matching push")?;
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

/// Expand C declarations such as `int *first, second[2]` into individual
/// declarations while retaining the shared base type.
fn record_declarations(body: &str, known: &[StructDef]) -> Result<Vec<String>, String> {
    let mut result = Vec::new();
    for declaration in body.split(';') {
        let declaration = declaration.trim();
        if declaration.is_empty() { continue; }
        let mut parts = Vec::new();
        let mut depth = 0u32;
        let mut start = 0;
        for (index, ch) in declaration.char_indices() {
            match ch {
                '(' | '[' => depth += 1,
                ')' | ']' => depth = depth.checked_sub(1).ok_or("Unbalanced field declarator")?,
                ',' if depth == 0 => {
                    parts.push(declaration[start..index].trim());
                    start = index + 1;
                }
                _ => {}
            }
        }
        if depth != 0 { return Err("Unbalanced field declarator".into()); }
        parts.push(declaration[start..].trim());
        if parts.iter().any(|part| part.is_empty()) {
            return Err(format!("Empty field declarator in `{declaration}`"));
        }
        if parts.len() == 1 {
            result.push(declaration.to_string());
            continue;
        }
        let first = parts[0];
        let base = if let Some((ret, _)) = first.split_once("(*") {
            ret.trim()
        } else {
            let prefix = first.split(['[', ':']).next().unwrap_or("").trim_end();
            if first.contains(':') && integer_bitfield_type(prefix, known) {
                prefix
            } else {
                let name_start = prefix.trim_end_matches(|c: char| c == '_' || c.is_ascii_alphanumeric()).len();
                if name_start == prefix.len() || !valid_ident(&prefix[name_start..]) {
                    return Err(format!("Can't identify the first field in `{declaration}`"));
                }
                prefix[..name_start].split('*').next().unwrap_or("").trim_end()
            }
        };
        if base.is_empty() { return Err(format!("Missing field type in `{declaration}`")); }
        result.push(first.to_string());
        for part in &parts[1..] {
            result.push(format!("{base} {part}"));
        }
    }
    Ok(result)
}

/// Parse simple C-like struct, union, enum and typedef declarations.
pub fn parse_c(text: &str, ptr: u32, known: &[StructDef]) -> Result<StructDef, String> {
    parse_c_with_abi(text, ptr, if ptr == 8 { 8 } else { 4 }, 2, known)
}

/// Parse a declaration using the target's pointer, C `long`, and `wchar_t` widths.
pub fn parse_c_for_binary(text: &str, bin: &Binary, known: &[StructDef]) -> Result<StructDef, String> {
    let ptr = bin.bitness() / 8;
    let is_windows = crate::consts::os_of(&bin.format) == crate::consts::Os::Windows;
    let long_size = if is_windows || ptr != 8 { 4 } else { 8 };
    let wchar_size = if is_windows || bin.format == "Raw binary" { 2 } else { 4 };
    let bitfield_abi = if is_windows {
        BitfieldAbi::Microsoft
    } else if matches!(bin.arch, crate::loader::Arch::Arm32 | crate::loader::Arch::Thumb | crate::loader::Arch::Arm64)
        && bin.format.starts_with("ELF") {
        BitfieldAbi::ArmEabi
    } else {
        BitfieldAbi::SystemV
    };
    parse_c_with_layout(text, ptr, long_size, wchar_size, wide_field_alignment(bin), bitfield_abi, known)
}

/// The i386 SysV and Darwin ABIs align 64-bit scalar fields to four bytes.
pub(crate) fn wide_field_alignment(bin: &Binary) -> u32 {
    if bin.arch == crate::loader::Arch::X86
        && (bin.format.starts_with("ELF") || bin.format.starts_with("Mach-O")) { 4 } else { 8 }
}

pub fn parse_c_with_abi(text: &str, ptr: u32, long_size: u32, wchar_size: u32, known: &[StructDef]) -> Result<StructDef, String> {
    parse_c_with_layout(text, ptr, long_size, wchar_size, 8, BitfieldAbi::SystemV, known)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BitfieldAbi {
    SystemV,
    ArmEabi,
    Microsoft,
}

fn parse_c_with_layout(text: &str, ptr: u32, long_size: u32, wchar_size: u32, wide_align: u32, bitfield_abi: BitfieldAbi, known: &[StructDef]) -> Result<StructDef, String> {
    let layout_size_align = |ty: &str| size_align_inner(ty, ptr, long_size, wchar_size, known, wide_align, 0);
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
            let mut closed = false;
            // C replaces comments with whitespace. Preserve line boundaries so
            // directives following a multiline comment remain on their own line.
            clean.push(' ');
            for d in chars.by_ref() {
                if prev == '*' && d == '/' { closed = true; break; }
                if d == '\n' { clean.push('\n'); }
                prev = d;
            }
            if !closed { return Err("Unterminated C block comment".into()); }
        } else {
            clean.push(c);
        }
    }
    let (clean, pack_align) = apply_pack_pragmas(&clean)?;
    let Some(open) = clean.find('{') else {
        let decl = clean.trim().trim_end_matches(';').trim();
        let decl = decl.strip_prefix("typedef").ok_or("Expected a struct, union, enum or typedef declaration")?.trim();
        if decl.starts_with("_Atomic(") {
            let close = decl.rfind(')').ok_or("Unclosed atomic typedef")?;
            let target = &decl[..=close];
            atomic_inner(target).ok_or("Invalid atomic typedef")?;
            let name = decl[close + 1..].trim();
            if !valid_ident(name) { return Err("Invalid atomic typedef name".into()); }
            let (size, alignment) = layout_size_align(target).ok_or("Unsupported atomic layout")?;
            return Ok(StructDef { name: name.into(), fields: vec![], size, alignment, long_size,
                wchar_size, is_union: false, is_enum: false, enum_values: vec![], alias_of: Some(target.into()) });
        }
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
            let (element_size, element_align) = layout_size_align(&element_type)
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
        if let Some(callable) = known.iter().find(|def| def.name == target).and_then(|def| def.alias_of.as_deref()).filter(|alias| alias.starts_with("fn(")) {
            return Ok(StructDef { name: alias_name.to_string(), fields: vec![], size: ptr, alignment: ptr, long_size, wchar_size, is_union: false, is_enum: false, enum_values: vec![], alias_of: Some(callable.to_string()) });
        }
        let (size, alignment) = layout_size_align(&target).ok_or(format!("Unknown typedef target `{target}`"))?;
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
        let mut next = 0i128;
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
            if !(i64::MIN as i128..=u64::MAX as i128).contains(&value) {
                return Err(format!("Enum value outside 64-bit range in `{item}`"));
            }
            values.push(EnumValue { name: n.to_string(), value });
            names.insert(n.to_string(), value);
            next = value.saturating_add(1);
        }
        if values.is_empty() { return Err("The enum has no values".into()); }
        let min = values.iter().map(|v| v.value).min().unwrap_or(0);
        let max = values.iter().map(|v| v.value).max().unwrap_or(0);
        if min < 0 && max > i64::MAX as i128 {
            return Err("Enum values require more than 64 bits".into());
        }
        let size = if (min >= i32::MIN as i128 && max <= i32::MAX as i128)
            || (min >= 0 && max <= u32::MAX as i128) { 4 } else { 8 };
        return Ok(StructDef { name, fields: vec![], size, alignment: size, long_size, wchar_size, is_union: false, is_enum: true, enum_values: values, alias_of: None });
    }
    let mut fields = vec![];
    let mut off = 0u32;
    let mut max_align = 1u32;
    let mut bit_unit: Option<(u32, u32, u32, String)> = None; // address, bytes, used bits, type
    let mut bit_cursor: Option<u64> = None;
    let mut previous_bitfield = false;
    let declarations = record_declarations(&clean[open + 1..close], known)?;
    for (decl_index, decl) in declarations.iter().map(String::as_str).enumerate() {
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
            let (sz, al) = match layout_size_align(&ty) {
                Some(layout) => layout,
                None if type_words > 1 => return Err(format!("Zero-width bitfield must be unnamed in `{decl}`")),
                None => return Err(format!("Unknown type `{ty}` in `{}`", decl.trim())),
            };
            let field_align = if packed || field_packed { 1 } else { pack_align.unwrap_or(al).min(al) };
            if is_union || !integer_bitfield_type(&ty, known) || !matches!(sz, 1 | 2 | 4 | 8) {
                return Err(format!("Zero-width bitfield must use an integer storage type in `{decl}`"));
            }
            // Zero-width fields have different ABI effects. SysV uses the
            // declared alignment to advance the cursor without increasing
            // record alignment. ARM EABI also increases record alignment.
            // Microsoft ignores the separator unless it follows a bitfield.
            let boundary = match bitfield_abi {
                BitfieldAbi::SystemV => al,
                BitfieldAbi::ArmEabi => {
                    max_align = max_align.max(al.min(8));
                    al
                }
                BitfieldAbi::Microsoft if previous_bitfield => {
                    max_align = max_align.max(field_align);
                    field_align
                }
                BitfieldAbi::Microsoft => 1,
            };
            off = off.div_ceil(boundary) * boundary;
            bit_unit = None;
            bit_cursor = None;
            previous_bitfield = false;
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
        let (fname, ty, stars) = if bit_width.is_some() && integer_bitfield_type(&d, known) && layout_size_align(&d).is_some() {
            // C permits unnamed nonzero-width bitfields as explicit padding.
            (String::new(), d.trim().to_string(), 0)
        } else if d.starts_with("_Atomic(") {
            let close = d.rfind(')').ok_or("Unclosed atomic type")?;
            let ty = &d[..=close];
            atomic_inner(ty).ok_or("Invalid atomic type")?;
            let tail = d[close + 1..].trim();
            let stars = tail.chars().take_while(|ch| *ch == '*').count();
            let name = tail.trim_start_matches('*').trim();
            if !valid_ident(name) { return Err(format!("Invalid atomic field in `{decl}`")); }
            (name.to_string(), format!("{ty}{}", "*".repeat(stars)), stars)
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
        let (sz, al) = layout_size_align(&ty).ok_or(format!("Unknown type `{ty}` in `{}`", decl.trim()))?;
        let field_align = if packed || field_packed { 1 } else { pack_align.unwrap_or(al).min(al) };
        if let Some(width) = bit_width {
            previous_bitfield = true;
            if stars != 0 || !integer_bitfield_type(&ty, known) || !matches!(sz, 1 | 2 | 4 | 8) || width as u32 > sz * 8 {
                return Err(format!("Bitfield `{}` must fit an integer storage type of at most 64 bits", fname));
            }
            if !fname.is_empty() && fields.iter().any(|field: &Field| field.name == fname) {
                return Err(format!("Duplicate field name `{fname}`"));
            }
            if is_union {
                // Each union member starts at byte zero. SysV allocates the
                // occupied bits and rounds the union to its alignment, while
                // Microsoft reserves the declared storage unit even when packed.
                let storage = if bitfield_abi == BitfieldAbi::Microsoft {
                    sz
                } else {
                    (width as u32).div_ceil(8)
                };
                off = off.max(storage);
                if bitfield_abi != BitfieldAbi::Microsoft {
                    max_align = max_align.max(field_align);
                }
                fields.push(Field { off: 0, name: fname, ty, size: storage,
                    bit_offset: Some(0), bit_width: Some(width) });
                continue;
            }
            if bitfield_abi != BitfieldAbi::Microsoft {
                // SysV and ARM layouts can reuse the unused bytes of a
                // bitfield's declared type for the next ordinary member.
                let mut start = bit_cursor.unwrap_or(u64::from(off) * 8);
                let alignment_bits = u64::from(field_align) * 8;
                let storage_bits = u64::from(sz) * 8;
                if field_align == al && !packed && !field_packed {
                    let unit_start = start / alignment_bits * alignment_bits;
                    if start + u64::from(width) > unit_start + storage_bits {
                        start = start.div_ceil(alignment_bits) * alignment_bits;
                    }
                }
                let end = start.checked_add(u64::from(width)).ok_or("Struct size overflows")?;
                let byte = u32::try_from(start / 8).map_err(|_| "Struct size overflows")?;
                let bit = (start % 8) as u8;
                let storage = (u32::from(bit) + u32::from(width)).div_ceil(8);
                fields.push(Field { off: byte, name: fname, ty, size: storage,
                    bit_offset: Some(bit), bit_width: Some(width) });
                off = u32::try_from(end.div_ceil(8)).map_err(|_| "Struct size overflows")?;
                if bitfield_abi == BitfieldAbi::ArmEabi || !fields.last().unwrap().name.is_empty() {
                    max_align = max_align.max(field_align);
                }
                bit_cursor = Some(end);
                continue;
            }
            let share = bit_unit.as_ref().filter(|(_, unit_size, used, unit_ty)| *unit_size == sz && compatible_bitfield_storage(unit_ty, &ty) && *used + width as u32 <= sz * 8).cloned();
            let (unit_addr, bit_off, used) = if let Some((unit_addr, _, used, _)) = share {
                (unit_addr, used, used)
            } else {
                bit_unit = None;
                off = off.div_ceil(field_align) * field_align;
                let addr = off;
                off = off.checked_add(sz).ok_or("Struct size overflows")?;
                max_align = max_align.max(field_align);
                (addr, 0, 0)
            };
            fields.push(Field { off: unit_addr, name: fname, ty, size: sz, bit_offset: Some(bit_off as u8), bit_width: Some(width) });
            let next_used = used + width as u32;
            bit_unit = if next_used < sz * 8 { Some((unit_addr, sz, next_used, fields.last().unwrap().ty.clone())) } else { None };
            continue;
        }
        bit_unit = None;
        bit_cursor = None;
        previous_bitfield = false;
        if !is_union {
            off = off.div_ceil(field_align) * field_align;
        }
        max_align = max_align.max(field_align);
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
    let t = c_integer_base(&t).unwrap_or(&t);
    matches!(t, "char" | "short" | "int" | "long" | "long long" | "_Bool" | "bool"
        | "int8_t" | "uint8_t" | "int16_t" | "uint16_t" | "int32_t" | "uint32_t" | "int64_t" | "uint64_t"
        | "u8" | "i8" | "u16" | "i16" | "u32" | "i32" | "u64" | "i64" | "BYTE" | "BOOLEAN" | "UCHAR" | "CHAR"
        | "WORD" | "USHORT" | "WCHAR" | "ATOM" | "DWORD" | "DWORD32" | "LONG32" | "INT32" | "UINT32" | "QWORD"
        | "BOOL" | "HRESULT" | "LSTATUS" | "NTSTATUS" | "INT" | "UINT" | "LONG" | "ULONG" | "ULONG32"
        | "ACCESS_MASK" | "REGSAM" | "LONGLONG" | "ULONGLONG" | "LONG64" | "DWORD64" | "ULONG64" | "INT64" | "UINT64")
        || known.iter().any(|d| d.is_enum && d.name == t)
}

fn compatible_bitfield_storage(a: &str, b: &str) -> bool {
    let normalize = |ty: &str| {
        let words = ty.split_whitespace().filter(|word| !matches!(*word, "const" | "volatile" | "restrict"))
            .collect::<Vec<_>>().join(" ");
        c_integer_base(&words).unwrap_or(&words).to_string()
    };
    normalize(a) == normalize(b)
}

fn parse_enum_int(s: &str, names: &HashMap<String, i128>) -> Option<i128> {
    fn atom(raw: &str, names: &HashMap<String, i128>) -> Option<i128> {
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
                return Some(bytes[0] as i128);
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
                _ if ch.starts_with("\\x") => i128::from_str_radix(&ch[2..], 16).ok()?,
                _ if ch.starts_with('\\') && ch[1..].chars().all(|c| ('0'..='7').contains(&c)) => i128::from_str_radix(&ch[1..], 8).ok()?,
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
        let v = i128::from_str_radix(digits, radix).ok()?;
        Some(if neg { v.wrapping_neg() } else { v })
    }
    fn eval(s: &str, names: &HashMap<String, i128>) -> Option<i128> {
        let s = s.trim();
        if s.starts_with('(') && s.ends_with(')') {
            return eval(&s[1..s.len() - 1], names);
        }
        if let Some(rest) = s.strip_prefix('~') {
            return Some(!eval(rest, names)?);
        }
        if let Some(rest) = s.strip_prefix('!') {
            return Some((eval(rest, names)? == 0) as i128);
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
                        "||" => (a != 0 || b != 0) as i128, "&&" => (a != 0 && b != 0) as i128,
                        "|" => a | b, "^" => a ^ b, "&" => a & b,
                        "==" => (a == b) as i128, "!=" => (a != b) as i128,
                        "<" => (a < b) as i128, "<=" => (a <= b) as i128,
                        ">" => (a > b) as i128, ">=" => (a >= b) as i128,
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
    let matched = def.enum_values.iter().find(|v| v.value == i128::from(raw) || v.value == i128::from(signed));
    let (name, value) = matched.map(|v| (v.name.as_str(), v.value)).unwrap_or(("unknown", i128::from(signed)));
    Some(format!("{name} ({value})"))
}

/// Build the enum namespace used by pseudocode constant propagation.
pub fn enum_constants(structs: &[StructDef]) -> HashMap<String, HashMap<i64, String>> {
    structs.iter().filter(|s| s.is_enum).map(|s| {
        (s.name.clone(), s.enum_values.iter().map(|v| (v.value as i64, v.name.clone())).collect())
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
        if bit_width == 0 || bit_width > 64 || u32::from(bit_offset) + u32::from(bit_width) > f.size.saturating_mul(8)
            || f.size > 16 {
            return "?".into();
        }
        // A packed 64-bit field can span nine bytes when it starts mid-byte.
        let raw = if be {
            bytes.iter().fold(0u128, |v, b| (v << 8) | u128::from(*b))
        } else {
            bytes.iter().rev().fold(0u128, |v, b| (v << 8) | u128::from(*b))
        };
        let shift = if be { f.size.saturating_mul(8).saturating_sub(bit_offset as u32 + bit_width as u32) } else { bit_offset as u32 };
        let mask = (1u128 << bit_width) - 1;
        let extracted = (raw >> shift) & mask;
        let ty = f.ty.trim().trim_start_matches("const ");
        let unsigned = ty.split_whitespace().any(|word| word == "unsigned")
            || ty.starts_with("uint") || ty.starts_with('u');
        let shown = if !unsigned && extracted & (1u128 << (bit_width - 1)) != 0 {
            (extracted as i128 - (1i128 << bit_width)).to_string()
        } else {
            extracted.to_string()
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
    fn shared_field_declarations_preserve_declarators() {
        let record = parse_c("struct S { int *first, second[2], **third; unsigned flags:3, mode:2; int (*cb)(int, int), (*other)(int, int); };", 8, &[]).unwrap();
        assert_eq!(record.fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
            ["first", "second", "third", "flags", "mode", "cb", "other"]);
        assert_eq!(record.fields[0].size, 8);
        assert_eq!(record.fields[1].size, 8);
        assert_eq!(record.fields[2].ty, "int**");
        assert_eq!(record.fields[4].bit_offset, Some(3));
        assert_eq!(record.fields[5].ty, record.fields[6].ty);
        assert!(parse_c("struct S { int a,, b; };", 8, &[]).is_err());
    }

    #[test]
    fn standard_integer_specifier_orders_preserve_layout() {
        let bits = parse_c("struct S { unsigned a:3; signed int b:5; long unsigned int c; short signed int d; long long unsigned int e; };", 8, &[]).unwrap();
        assert_eq!(bits.fields[0].size, 1); // Bytes needed to read the bitfield.
        assert_eq!(bits.fields[0].bit_width, Some(3));
        assert_eq!(bits.fields[1].off, 0);
        assert_eq!(bits.fields[1].bit_offset, Some(3));
        assert_eq!(bits.fields[2].size, 8);
        assert_eq!(bits.fields[3].size, 2);
        assert_eq!(bits.fields[4].size, 8);
        assert_eq!(scalar("unsigned", 8, 8, 4), Some((4, 4)));
        assert_eq!(scalar("signed", 8, 8, 4), Some((4, 4)));
        assert_eq!(scalar("long int unsigned", 8, 4, 2), Some((4, 4)));
        assert_eq!(scalar("unsigned __int128", 8, 8, 4), Some((16, 16)));
        assert_eq!(scalar("unsigned char int", 8, 8, 4), None);
    }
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
    fn atomic_scalar_and_pointer_layouts() {
        let record = parse_c("struct AtomicRecord { _Atomic(int) count; _Atomic(int *) pointer; _Atomic(unsigned short) flags; }", 8, &[]).unwrap();
        assert_eq!(record.size, 24);
        assert_eq!(record.fields.iter().map(|f| (f.name.as_str(), f.off, f.size)).collect::<Vec<_>>(),
            [("count", 0, 4), ("pointer", 8, 8), ("flags", 16, 2)]);
        assert!(is_pointer_type("_Atomic(int *)", &[]));
        assert!(!is_pointer_type("_Atomic(int)", &[]));
        let alias = parse_c("typedef _Atomic(int *) AtomicPointer;", 8, &[]).unwrap();
        assert_eq!(alias.size, 8);
        assert_eq!(alias.alias_of.as_deref(), Some("_Atomic(int *)"));
        assert!(atomic_inner("_Atomic(int) *").is_none());
    }

    #[test]
    fn preserves_typedef_pointee_qualifiers_and_signedness() {
        let pointer = parse_c("typedef const unsigned int *ReadWord;", 8, &[]).unwrap();
        assert_eq!(pointer.alias_of.as_deref(), Some("const unsigned int *"));
        assert_eq!(pointer.size, 8);
        let scalar = parse_c("typedef unsigned short SmallWord;", 8, &[]).unwrap();
        assert_eq!(scalar.alias_of.as_deref(), Some("unsigned short"));
        assert_eq!(scalar.size, 2);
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
    fn preserves_unsigned_64_bit_enum_values() {
        let wide = parse_c("enum Wide { Low = 1, High = 0x8000000000000000ULL, Max = 0xffffffffffffffffULL }", 8, &[]).unwrap();
        assert_eq!(wide.size, 8);
        assert_eq!(wide.enum_values[1].value, 1i128 << 63);
        assert_eq!(wide.enum_values[2].value, u64::MAX as i128);
        assert_eq!(enum_constants(&[wide])["Wide"][&-1], "Max");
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
    fn pragma_pack_pop_restores_or_overrides_saved_alignment() {
        let cases = [
            ("#pragma pack(2)\n#pragma pack(push, outer, 1)\n#pragma pack(push, inner, 4)\n#pragma pack(pop, outer)", 2, 6),
            ("#pragma pack(2)\n#pragma pack(push, 1)\n#pragma pack(pop, 4)", 4, 8),
            ("#pragma pack(2)\n#pragma pack(push, outer, 1)\n#pragma pack(pop, outer, 4)", 4, 8),
            ("#pragma pack(1)\n#pragma pack(push)\n#pragma pack()\n#pragma pack(pop)", 1, 5),
        ];
        for (pragmas, offset, size) in cases {
            let declaration = format!("{pragmas}\nstruct Packet {{ char tag; int value; }};");
            let packet = parse_c(&declaration, 8, &[]).unwrap();
            assert_eq!(packet.fields[1].off, offset, "{pragmas}");
            assert_eq!(packet.size, size, "{pragmas}");
        }
        assert!(parse_c("#pragma pack(pop, 2)\nstruct Packet { int value; };", 8, &[]).is_err());
    }

    #[test]
    fn comments_separate_type_tokens_and_preserve_pragma_lines() {
        let record = parse_c("/* layout\n note */\n#pragma pack(1)\nstruct Packet { unsigned/**/int value; char tag; };", 8, &[]).unwrap();
        assert_eq!(record.fields[0].ty, "unsigned int");
        assert_eq!(record.fields[1].off, 4);
        assert_eq!(record.size, 5);
        assert!(parse_c("struct Packet { int value; }; /* unfinished", 8, &[]).is_err());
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
    fn reads_packed_bitfields_in_both_byte_orders() {
        let field = Field { off: 0, name: "value".into(), ty: "int".into(), size: 2,
            bit_offset: Some(3), bit_width: Some(9) };
        for (big, bytes) in [
            (false, (5u16 | ((512 - 37) << 3) | (9 << 12)).to_le_bytes()),
            (true, 0xbdb9u16.to_be_bytes()),
        ] {
            let bin = crate::loader::raw_binary(&crate::loader::RawSpec {
                path: "bits".into(), name: "bits".into(), arch: crate::loader::Arch::X64, big,
                segs: vec![(0x1000, bytes.to_vec())], entry: None, format: "test".into(),
            });
            assert!(value(&bin, 0x1000, &field).starts_with("-37 "), "big={big}");
        }
    }

    #[test]
    fn signed_bitfields_are_sign_extended_in_values() {
        let bits = parse_c("struct Bits { int value:3; unsigned int raw:3; };", 8, &[]).unwrap();
        let bin = crate::loader::raw_binary(&crate::loader::RawSpec {
            path: "bits".into(), name: "bits".into(), arch: crate::loader::Arch::X64, big: false,
            segs: vec![(0x1000, vec![0x15, 0, 0, 0])], entry: None, format: "test".into(),
        });
        assert!(value(&bin, 0x1000, &bits.fields[0]).starts_with("-3"));
        assert!(value(&bin, 0x1000, &bits.fields[1]).starts_with("2"));
    }

    #[test]
    fn packed_wide_bitfields_read_all_bytes_in_both_orders() {
        let field = Field { off: 0, name: "value".into(), ty: "unsigned long long".into(),
            size: 9, bit_offset: Some(1), bit_width: Some(64) };
        for big in [false, true] {
            let raw = u128::from(u64::MAX) << if big { 7 } else { 1 };
            let bytes = if big { raw.to_be_bytes()[7..].to_vec() } else { raw.to_le_bytes()[..9].to_vec() };
            let bin = crate::loader::raw_binary(&crate::loader::RawSpec {
                path: "bits".into(), name: "bits".into(), arch: crate::loader::Arch::X64, big,
                segs: vec![(0x1000, bytes)], entry: None, format: "test".into(),
            });
            assert!(value(&bin, 0x1000, &field).starts_with("18446744073709551615"), "big={big}");
        }
    }

    #[test]
    fn compatible_signedness_bitfields_share_storage() {
        let bits = parse_c("struct Bits { unsigned int raw_value:3; signed int signed_value:3; };", 8, &[]).unwrap();
        assert_eq!(bits.fields[0].off, 0);
        assert_eq!(bits.fields[1].off, 0);
        assert_eq!(bits.fields[1].bit_offset, Some(3));
        assert_eq!(bits.size, 4);
        assert_eq!(bits.fields[0].ty, "unsigned int");
        assert_eq!(bits.fields[1].ty, "signed int");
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

    #[test]
    fn nested_record_respects_explicit_overalignment() {
        let aligned = StructDef {
            name: "Aligned".into(), fields: vec![Field {
                off: 0, name: "value".into(), ty: "int".into(), size: 4,
                bit_offset: None, bit_width: None,
            }],
            size: 32, alignment: 32, long_size: 8, wchar_size: 4,
            is_union: false, is_enum: false, enum_values: vec![], alias_of: None,
        };
        let outer = parse_c("struct Outer { char prefix; struct Aligned item; char suffix; };", 8, &[aligned]).unwrap();
        assert_eq!(outer.fields.iter().map(|f| f.off).collect::<Vec<_>>(), [0, 32, 64]);
        assert_eq!((outer.size, outer.alignment), (96, 32));
    }

}
