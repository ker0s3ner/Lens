//! Pseudo-C decompiler for x86 / x64 functions.
//!
//! Steps: (1) per basic block, run the instructions symbolically so registers become
//! expressions; (2) work out which registers are still needed by later blocks (liveness);
//! (3) turn the jumps into `if` / `else` / `while` / `do … while` where the layout allows and
//! `goto` where it doesn't. The calling convention comes from `detect.rs`.
//!
//! It is a lifter, not a type recoverer: comparisons are printed without signedness and every
//! value is an integer. It is meant to be read next to the listing.

use crate::analysis::{decode_at, display_symbol, is_noreturn_name, Analysis, Flow, Function, NameKind};
use crate::detect::CallConv;
use crate::loader::Binary;
use iced_x86::{ConditionCode, Instruction, Mnemonic, OpKind, Register};

fn is_debug_noreturn(names: &[String], name: &str) -> bool {
    names.iter().any(|candidate| candidate == name)
}
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

mod generic;

// ------------------------------------------------------------------ expressions

#[derive(Clone, PartialEq, Debug)]
pub enum Ex {
    Num(i64),
    Var(String),
    Bin(&'static str, Box<Ex>, Box<Ex>),
    Un(&'static str, Box<Ex>),
    Deref(Box<Ex>, u8),
    Cast(&'static str, Box<Ex>),
    CastOwned(String, Box<Ex>),
    Call(Box<Ex>, Vec<Ex>),
    Tern(Box<Ex>, Box<Ex>, Box<Ex>),
    Raw(String),
}

fn var(s: &str) -> Ex {
    Ex::Var(s.to_string())
}

/// Recover a call prototype from an explicit C-style or normalized function-pointer cast.
fn function_pointer_proto(ty: &str) -> Option<crate::protos::Proto> {
    let t = ty.trim();
    let (ret, params) = if let Some(rest) = t.strip_prefix("fn(") {
        let close = rest.find(") -> ")?;
        let params = &rest[..close];
        let ret = rest[close + 5..].trim_end_matches('*').trim();
        (ret, params)
    } else {
        let (ret, tail) = t.split_once("(*")?;
        let (name, params) = tail.split_once(')')?;
        if !name.trim().chars().all(|ch| ch == '*') || !params.trim_start().starts_with('(') { return None; }
        (ret.trim(), params.trim().trim_start_matches('(').trim_end_matches(')'))
    };
    let (mut parsed, _) = crate::protos::parse(&format!("{ret} __indirect({params});"));
    parsed.pop()
}

fn function_pointer_cast_type(ty: &str) -> Option<String> {
    let proto = function_pointer_proto(ty)?;
    let mut params = proto.params.iter().map(|(ty, _)| ty.clone()).collect::<Vec<_>>();
    if proto.variadic { params.push("...".into()); }
    if params.is_empty() { params.push("void".into()); }
    Some(format!("{} (*)({})", proto.ret, params.join(", ")))
}

fn unqualified_type(mut ty: &str) -> &str {
    loop {
        if let Some(rest) = ["const ", "volatile ", "restrict "]
            .iter()
            .find_map(|qualifier| ty.trim_start().strip_prefix(*qualifier))
        {
            ty = rest.trim_start();
            continue;
        }
        if let Some(qualifier) = [" const", " volatile", " restrict"]
            .iter()
            .find(|qualifier| ty.trim_end().ends_with(**qualifier))
        {
            ty = ty.trim_end();
            ty = &ty[..ty.len() - qualifier.len()];
            continue;
        }
        return ty.trim();
    }
}

fn function_pointer_proto_with_aliases(ty: &str, structs: &[crate::types::StructDef]) -> Option<crate::protos::Proto> {
    let mut current = unqualified_type(ty).to_string();
    let mut seen = HashSet::new();
    for _ in 0..=structs.len() {
        if let Some(proto) = function_pointer_proto(&current) { return Some(proto); }
        let name = current.trim_start_matches("struct ").trim_start_matches("union ").trim();
        if !seen.insert(name.to_string()) { return None; }
        current = unqualified_type(structs.iter().find(|def| def.name == name)?.alias_of.as_deref()?).to_string();
    }
    None
}

fn pointer_target_type(ty: &str, structs: &[crate::types::StructDef]) -> Option<String> {
    let mut current = unqualified_type(ty).to_string();
    let mut seen = HashSet::new();
    let mut pointer = false;
    for _ in 0..=structs.len() {
        current = unqualified_type(&current).to_string();
        if let Some((prefix, tail)) = current.split_once("(*") {
            if let Some((stars, suffix)) = tail.split_once(')') {
                if suffix.trim_start().starts_with('[') {
                    // The `(*` delimiter already consumes one pointer level;
                    // the remaining stars describe the pointee declarator.
                    let remaining = stars.trim().chars().filter(|ch| *ch == '*').collect::<String>();
                    current = if remaining.is_empty() {
                        format!("{} {}", prefix.trim(), suffix.trim())
                    } else {
                        format!("{} ({} ){}", prefix.trim(), remaining, suffix.trim()).replace(" )", ")")
                    };
                    pointer = true;
                    if !remaining.is_empty() { return Some(current); }
                    continue;
                }
            }
        }
        if let Some(target) = current.strip_suffix('*') {
            pointer = true;
            current = target.trim().to_string();
            let lookup = current.trim_start_matches("struct ").trim_start_matches("union ").trim();
            if !lookup.starts_with("struct ") && !lookup.starts_with("union ") && !structs.iter().any(|def| def.name == lookup) {
                return Some(current);
            }
            continue;
        }
        if !seen.insert(current.clone()) { return None; }
        let name = current.trim_start_matches("struct ").trim_start_matches("union ").trim();
        let Some(def) = structs.iter().find(|candidate| candidate.name == name) else {
            return pointer.then_some(current);
        };
        if pointer && !def.fields.is_empty() { return Some(current); }
        current = def.alias_of.as_deref()?.trim().to_string();
        current = unqualified_type(&current).to_string();
    }
    None
}

fn is_pointer_type(ty: &str, structs: &[crate::types::StructDef]) -> bool {
    pointer_target_type(ty, structs).is_some()
        || function_pointer_proto_with_aliases(ty, structs).is_some()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScalarClass {
    Integer { bits: u8, signed: bool },
    Float { bits: u8 },
}

#[derive(Clone, Copy)]
struct ScalarAbi {
    pointer_bits: Option<u8>,
    long_bits: Option<u8>,
    windows: bool,
}

impl ScalarAbi {
    fn for_binary(binary: &Binary) -> Self {
        let pointer_bits = (binary.arch != crate::loader::Arch::Other)
            .then(|| binary.arch.bits().min(u8::MAX as u32) as u8);
        let is_windows = binary.format.starts_with("PE");
        let known_model = is_windows || binary.format.starts_with("ELF") || binary.format.starts_with("Mach-O");
        Self {
            pointer_bits,
            // Windows uses LLP64: pointers are 64-bit while long remains 32-bit.
            // ELF and Mach-O targets use the common ILP32/LP64 data models.
            long_bits: known_model.then(|| if is_windows || pointer_bits.unwrap_or(64) <= 32 { 32 } else { 64 }),
            windows: is_windows,
        }
    }

    fn default_for_helpers() -> Self {
        Self { pointer_bits: None, long_bits: None, windows: false }
    }
}

fn normalize_abi_scalar_type(
    ty: &str,
    structs: &[crate::types::StructDef],
    abi: ScalarAbi,
    depth: usize,
) -> String {
    if depth > structs.len() || ty.contains('*') {
        return ty.to_string();
    }
    let name = unqualified_type(ty);
    if let Some(def) = structs.iter().find(|def| def.name == name) {
        if let Some(alias) = def.alias_of.as_deref() {
            return normalize_abi_scalar_type(alias, structs, abi, depth + 1);
        }
        return ty.to_string();
    }
    let (bits, signed) = match name {
        "long" | "long int" | "signed long" | "signed long int" => {
            let Some(bits) = abi.long_bits else { return ty.to_string() };
            (bits, true)
        }
        "unsigned long" | "unsigned long int" => {
            let Some(bits) = abi.long_bits else { return ty.to_string() };
            (bits, false)
        }
        "size_t" | "uintptr_t" | "ULONG_PTR" | "DWORD_PTR" | "WPARAM" => {
            let Some(bits) = abi.pointer_bits else { return ty.to_string() };
            (bits, false)
        }
        "ssize_t" | "intptr_t" | "ptrdiff_t" | "LPARAM" | "LRESULT" => {
            let Some(bits) = abi.pointer_bits else { return ty.to_string() };
            (bits, true)
        }
        "long32" => (32, true),
        "LONG" | "INT" | "BOOL" if abi.windows => (32, true),
        "UINT" | "DWORD" | "ULONG" if abi.windows => (32, false),
        "WORD" if abi.windows => (16, false),
        "BYTE" | "BOOLEAN" if abi.windows => (8, false),
        "LONG_PTR" | "INT_PTR" if abi.windows => {
            let Some(bits) = abi.pointer_bits else { return ty.to_string() };
            (bits, true)
        }
        "UINT_PTR" if abi.windows => {
            let Some(bits) = abi.pointer_bits else { return ty.to_string() };
            (bits, false)
        }
        "LONGLONG" | "LONG64" if abi.windows => (64, true),
        "ULONGLONG" | "DWORD64" | "ULONG64" if abi.windows => (64, false),
        _ => return ty.to_string(),
    };
    match (bits, signed) {
        (16, true) => "int16_t".into(),
        (16, false) => "uint16_t".into(),
        (32, true) => "int32_t".into(),
        (32, false) => "uint32_t".into(),
        (64, true) => "int64_t".into(),
        (64, false) => "uint64_t".into(),
        _ => ty.to_string(),
    }
}

fn scalar_class(ty: &str, structs: &[crate::types::StructDef], depth: usize) -> Option<ScalarClass> {
    if depth > structs.len() { return None; }
    let name = unqualified_type(ty)
        .trim_start_matches("enum ")
        .trim();
    if let Some(def) = structs.iter().find(|def| def.name == name) {
        if def.is_enum {
            let min = def.enum_values.iter().map(|item| item.value).min().unwrap_or(0);
            let max = def.enum_values.iter().map(|item| item.value).max().unwrap_or(0);
            let (bits, signed) = if min >= i32::MIN as i64 && max <= i32::MAX as i64 {
                (32, true)
            } else if min >= 0 && max <= u32::MAX as i64 {
                (32, false)
            } else {
                (64, true)
            };
            return Some(ScalarClass::Integer { bits, signed });
        }
        return def.alias_of.as_deref().and_then(|alias| scalar_class(alias, structs, depth + 1));
    }
    let (bits, signed) = match name {
        "bool" | "_Bool" => (1, false),
        "char" | "signed char" | "int8_t" | "i8" | "CHAR" => (8, true),
        "unsigned char" | "uint8_t" | "u8" | "char8_t" | "BYTE" | "byte" | "BOOLEAN" | "UCHAR" => (8, false),
        "short" | "short int" | "signed short" | "signed short int" | "int16_t" | "i16" => (16, true),
        "unsigned short" | "unsigned short int" | "uint16_t" | "u16" | "char16_t" | "WORD" | "USHORT" | "WCHAR" | "ATOM" => (16, false),
        "int" | "signed" | "signed int" | "int32_t" | "i32" | "INT32" | "HRESULT" | "LSTATUS" | "NTSTATUS" | "long32" | "LONG32" | "pid_t" | "INT" | "LONG" | "BOOL" => (32, true),
        "unsigned" | "unsigned int" | "uint32_t" | "u32" | "UINT32" | "char32_t" | "DWORD" | "DWORD32" | "ULONG" | "ULONG32" | "socklen_t" | "UINT" | "mode_t" | "ACCESS_MASK" | "REGSAM" => (32, false),
        "long long" | "long long int" | "signed long long" | "signed long long int" | "int64_t" | "INT64" | "i64" | "LONGLONG" | "LONG64" => (64, true),
        "unsigned long long" | "unsigned long long int" | "uint64_t" | "UINT64" | "u64" | "QWORD" | "ULONGLONG" | "DWORD64" | "ULONG64" => (64, false),
        "__int128" | "__int128_t" | "int128_t" => (128, true),
        "unsigned __int128" | "__uint128" | "__uint128_t" | "uint128_t" => (128, false),
        "float" => return Some(ScalarClass::Float { bits: 32 }),
        "double" => return Some(ScalarClass::Float { bits: 64 }),
        "long double" => return Some(ScalarClass::Float { bits: 80 }),
        _ => return None,
    };
    Some(ScalarClass::Integer { bits, signed })
}

/// Return a safe common scalar spelling for C-like arithmetic and value merges.
/// The result follows integer promotions/usual conversions for widths we know;
/// platform-dependent `long` aliases and pointer/integer mixtures stay unknown.
fn common_scalar_type(left: &str, right: &str, structs: &[crate::types::StructDef]) -> Option<String> {
    let (left_class, right_class) = (scalar_class(left, structs, 0)?, scalar_class(right, structs, 0)?);
    let (bits, signed) = match (left_class, right_class) {
        (ScalarClass::Float { bits: left }, ScalarClass::Float { bits: right }) => {
            return Some(match left.max(right) {
                0..=32 => "float",
                33..=64 => "double",
                _ => "long double",
            }.into());
        }
        (ScalarClass::Float { bits }, ScalarClass::Integer { .. })
        | (ScalarClass::Integer { .. }, ScalarClass::Float { bits }) => {
            return Some(if bits > 64 { "long double" } else if bits >= 64 { "double" } else { "float" }.into());
        }
        (ScalarClass::Integer { bits: left_bits, signed: left_signed }, ScalarClass::Integer { bits: right_bits, signed: right_signed }) => {
            let bits = left_bits.max(right_bits);
            let signed = if left_signed == right_signed { left_signed }
                else if left_signed && left_bits > right_bits { true }
                else if right_signed && right_bits > left_bits { true }
                else { false };
            if bits < 32 { (32, true) } else { (bits, signed) }
        }
    };
    Some(match (bits, signed) {
        (8, true) => "int8_t", (8, false) => "uint8_t",
        (16, true) => "int16_t", (16, false) => "uint16_t",
        (32, true) => "int32_t", (32, false) => "uint32_t",
        (64, true) => "int64_t", (64, false) => "uint64_t",
        (128, true) => "__int128", (128, false) => "__uint128",
        _ => return None,
    }.into())
}

fn compatible_scalar_type(left: &str, right: &str, structs: &[crate::types::StructDef]) -> Option<String> {
    if unqualified_type(left) == unqualified_type(right) { return Some(left.to_string()); }
    let is_enum = |ty: &str| {
        let name = unqualified_type(ty).trim_start_matches("enum ");
        structs.iter().any(|def| def.is_enum && def.name == name)
    };
    if is_enum(left) || is_enum(right) { return None; }
    let (left_class, right_class) = (scalar_class(left, structs, 0)?, scalar_class(right, structs, 0)?);
    (left_class == right_class).then(|| left.to_string())
        .or_else(|| common_scalar_type(left, right, structs))
}

fn promote_integer_type(ty: &str, structs: &[crate::types::StructDef]) -> Option<String> {
    match scalar_class(ty, structs, 0)? {
        ScalarClass::Integer { bits, .. } if bits < 32 => Some("int32_t".into()),
        ScalarClass::Integer { .. } => Some(ty.to_string()),
        ScalarClass::Float { .. } => None,
    }
}

/// Apply C's integer promotions to unary arithmetic. Floating `+` and `-`
/// retain their type, while `~` remains unresolved for floating operands.
fn unary_arithmetic_result_type(
    op: &str,
    ty: &str,
    structs: &[crate::types::StructDef],
) -> Option<String> {
    match (op, scalar_class(ty, structs, 0)?) {
        ("~", ScalarClass::Integer { .. }) => promote_integer_type(ty, structs),
        ("~", ScalarClass::Float { .. }) => None,
        (_, ScalarClass::Integer { .. }) => promote_integer_type(ty, structs),
        (_, ScalarClass::Float { .. }) => Some(ty.to_string()),
    }
}

fn simple_object_pointer_pointee(ty: &str) -> Option<&str> {
    let ty = ty.trim();
    if ty.contains('(') || ty.contains('[') || ty.matches('*').count() != 1 {
        return None;
    }
    let (target, suffix) = ty.rsplit_once('*')?;
    suffix.trim().is_empty().then_some(target.trim())
}

fn merge_conditional_type(
    yes: Option<String>,
    no: Option<String>,
    yes_expr: &Ex,
    no_expr: &Ex,
    structs: &[crate::types::StructDef],
) -> Option<String> {
    if yes == no { return yes; }
    if let (Some(yes_type), Some(no_type)) = (&yes, &no) {
        if let Some(common) = common_scalar_type(yes_type, no_type, structs) {
            return Some(common);
        }
        if let (Some(yes_proto), Some(no_proto)) = (
            function_pointer_proto_with_aliases(yes_type, structs),
            function_pointer_proto_with_aliases(no_type, structs),
        ) {
            let same_signature = yes_proto.ret.trim() == no_proto.ret.trim()
                && yes_proto.variadic == no_proto.variadic
                && yes_proto.params.len() == no_proto.params.len()
                && yes_proto.params.iter().zip(&no_proto.params).all(|(yes, no)| {
                    yes.0.trim() == no.0.trim()
                });
            if same_signature {
                return yes;
            }
        }
        // C's conditional operator can combine an object pointer with void *.
        // Preserve the qualified void target instead of dropping the type of
        // the whole conditional expression. Function pointers are excluded:
        // their compatibility rules differ and must stay conservative here.
        let object_pointer_target = |ty: &str| {
            if function_pointer_proto_with_aliases(ty, structs).is_some() {
                return None;
            }
            pointer_target_type(ty, structs)
        };
        if let (Some(yes_target), Some(no_target)) = (
            object_pointer_target(yes_type),
            object_pointer_target(no_type),
        ) {
            // For a simple object pointer, C combines pointee qualifiers from
            // both conditional arms. Keep this limited to one literal pointer
            // level; aliases, callbacks and pointer-to-pointer conversions
            // have additional compatibility rules and remain unresolved.
            if let (Some(yes_pointee), Some(no_pointee)) = (
                simple_object_pointer_pointee(yes_type),
                simple_object_pointer_pointee(no_type),
            )
            {
                let plain_object_targets = !crate::types::is_pointer_type(yes_pointee, structs)
                    && !crate::types::is_pointer_type(no_pointee, structs)
                    && function_pointer_proto_with_aliases(yes_pointee, structs).is_none()
                    && function_pointer_proto_with_aliases(no_pointee, structs).is_none();
                if plain_object_targets
                    && unqualified_type(yes_pointee) == unqualified_type(no_pointee)
                {
                    let mut qualifiers = type_qualifiers(yes_pointee);
                    qualifiers.extend(type_qualifiers(no_pointee));
                    let base = unqualified_type(yes_pointee);
                    let pointee = if qualifiers.is_empty() {
                        base.to_string()
                    } else {
                        format!("{} {base}", qualifiers.into_iter().collect::<Vec<_>>().join(" "))
                    };
                    return Some(format!("{pointee} *"));
                }
                if plain_object_targets
                    && (unqualified_type(yes_pointee) == "void"
                        || unqualified_type(no_pointee) == "void")
                {
                    let mut qualifiers = type_qualifiers(yes_pointee);
                    qualifiers.extend(type_qualifiers(no_pointee));
                    let target = if qualifiers.is_empty() {
                        "void".to_string()
                    } else {
                        format!("{} void", qualifiers.into_iter().collect::<Vec<_>>().join(" "))
                    };
                    return Some(format!("{target} *"));
                }
            }
            if yes_target.trim() == no_target.trim() {
                return yes;
            }
            if unqualified_type(&yes_target) == "void"
                && type_qualifiers(&yes_target) == type_qualifiers(&no_target)
            {
                return Some(yes_type.clone());
            }
            if unqualified_type(&no_target) == "void"
                && type_qualifiers(&yes_target) == type_qualifiers(&no_target)
            {
                return Some(no_type.clone());
            }
        }
    }
    if constant_value(yes_expr) == Some(Ex::Num(0)) {
        if let Some(ty) = no.filter(|ty| is_pointer_type(ty, structs)) { return Some(ty); }
    }
    if constant_value(no_expr) == Some(Ex::Num(0)) {
        if let Some(ty) = yes.filter(|ty| is_pointer_type(ty, structs)) { return Some(ty); }
    }
    None
}

fn type_qualifiers(ty: &str) -> BTreeSet<&str> {
    ty.split_whitespace()
        .filter(|word| matches!(*word, "const" | "volatile" | "restrict"))
        .collect()
}

fn arithmetic_scalar_type(ty: &str, structs: &[crate::types::StructDef], depth: usize) -> bool {
    if depth > structs.len() || crate::types::is_pointer_type(ty, structs) {
        return false;
    }
    let ty = unqualified_type(ty);
    let name = ty
        .trim_start_matches("struct ")
        .trim_start_matches("union ")
        .trim_start_matches("enum ")
        .trim();
    if let Some(def) = structs.iter().find(|def| def.name == name) {
        return def.alias_of.as_deref().is_some_and(|alias| {
            arithmetic_scalar_type(alias, structs, depth + 1)
        }) || def.is_enum;
    }
    let normalized = name
        .strip_prefix("unsigned ")
        .or_else(|| name.strip_prefix("signed "))
        .unwrap_or(name)
        .trim();
    matches!(
        normalized,
        "char" | "char8_t" | "char16_t" | "char32_t" | "wchar_t" | "signed char"
            | "unsigned char" | "short" | "short int"
            | "unsigned short" | "unsigned short int" | "int" | "unsigned"
            | "unsigned int" | "long" | "long int" | "unsigned long"
            | "unsigned long int" | "long long" | "long long int"
            | "unsigned long long" | "unsigned long long int" | "int8_t"
            | "uint8_t" | "int16_t" | "uint16_t" | "int32_t" | "uint32_t"
            | "int64_t" | "uint64_t" | "i8" | "u8" | "i16" | "u16" | "i32"
            | "u32" | "i64" | "u64" | "__int128" | "__int128_t" | "int128_t"
            | "unsigned __int128" | "__uint128" | "__uint128_t" | "uint128_t"
            | "bool" | "_Bool" | "float" | "double" | "long double"
            | "size_t" | "ssize_t" | "intptr_t" | "uintptr_t" | "ptrdiff_t"
            | "off_t" | "time_t" | "pid_t" | "socklen_t" | "mode_t" | "long32" | "LONG32" | "BYTE" | "byte"
            | "CHAR" | "BOOLEAN" | "UCHAR" | "WCHAR" | "WORD" | "USHORT" | "ATOM" | "DWORD" | "DWORD32"
            | "QWORD" | "HRESULT" | "LSTATUS" | "NTSTATUS" | "ULONG" | "ULONG32" | "ACCESS_MASK" | "REGSAM"
            | "ULONG_PTR" | "DWORD_PTR" | "INT" | "UINT" | "LONG" | "BOOL" | "INT32" | "UINT32" | "INT64" | "UINT64"
            | "LONGLONG" | "LONG64" | "ULONGLONG" | "DWORD64" | "ULONG64"
            | "WPARAM" | "LPARAM" | "LRESULT"
    )
}

fn binary_result_type(
    op: &str,
    left: Option<String>,
    right: Option<String>,
    left_expr: &Ex,
    right_expr: &Ex,
    structs: &[crate::types::StructDef],
) -> Option<String> {
    let left_is_null = matches!(left_expr, Ex::Num(_));
    let right_is_null = matches!(right_expr, Ex::Num(_));
    let left_pointer = left.as_deref().is_some_and(|ty| crate::types::is_pointer_type(ty, structs));
    let right_pointer = right.as_deref().is_some_and(|ty| crate::types::is_pointer_type(ty, structs));
    let integer_offset = |ty: Option<&str>, literal: bool| {
        literal || ty.is_some_and(|ty| matches!(scalar_class(ty, structs, 0), Some(ScalarClass::Integer { .. })))
    };

    // Subtracting compatible pointers yields ptrdiff_t, not another pointer.
    // Require a known complete object target; void and function pointers stay
    // unresolved because they do not provide enough type evidence.
    if op == "-" && left_pointer && right_pointer {
        let (Some(left_type), Some(right_type)) = (left.as_deref(), right.as_deref()) else { return None };
        let left_target = complete_pointer_difference_target(left_type, structs)?;
        let right_target = complete_pointer_difference_target(right_type, structs)?;
        if left_target != right_target { return None; }
        return Some("ptrdiff_t".into());
    }

    if matches!(op, "+" | "-") {
        if left_pointer
            && !right_pointer
            && integer_offset(right.as_deref(), right_is_null)
        {
            return left;
        }
        if op == "+" && right_pointer && integer_offset(left.as_deref(), left_is_null) {
            return right;
        }
    }

    let left_type = left.as_deref()?;
    if !arithmetic_scalar_type(left_type, structs, 0) {
        return None;
    }
    if matches!(op, "<<" | ">>" | ">>>") {
        if !matches!(scalar_class(left_type, structs, 0), Some(ScalarClass::Integer { .. }))
            || !integer_offset(right.as_deref(), right_is_null) { return None; }
        return promote_integer_type(left_type, structs);
    }
    if !matches!(op, "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^") {
        return None;
    }
    if matches!(op, "%" | "&" | "|" | "^") {
        if !matches!(scalar_class(left_type, structs, 0), Some(ScalarClass::Integer { .. })) {
            return None;
        }
        if right_is_null { return promote_integer_type(left_type, structs); }
        let right_type = right.as_deref()?;
        if matches!(scalar_class(right_type, structs, 0), Some(ScalarClass::Integer { .. })) {
            return common_scalar_type(left_type, right_type, structs);
        }
        return None;
    }
    if right_is_null {
        return promote_integer_type(left_type, structs).or_else(|| Some(left_type.to_string()));
    }
    let right_type = right.as_deref()?;
    if !arithmetic_scalar_type(right_type, structs, 0) { return None; }
    common_scalar_type(left_type, right_type, structs)
}

fn boolean_result_operator(op: &str) -> bool {
    matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||")
}

fn complete_pointer_difference_target(ty: &str, structs: &[crate::types::StructDef]) -> Option<String> {
    if function_pointer_proto_with_aliases(ty, structs).is_some() {
        return None;
    }
    let target = pointer_target_type(ty, structs)?;
    let target = unqualified_type(&target);
    if scalar_class(target, structs, 0).is_some() {
        return Some(format!("scalar:{target}"));
    }
    let name = target
        .strip_prefix("struct ")
        .or_else(|| target.strip_prefix("union "))
        .or_else(|| target.strip_prefix("enum "))
        .unwrap_or(target)
        .trim();
    let def = structs.iter().find(|def| def.name == name)?;
    if def.is_enum {
        return Some(format!("enum:{name}"));
    }
    (def.size > 0).then(|| format!("{}:{name}", if def.is_union { "union" } else { "struct" }))
}

fn call_return_type(callee: &Ex) -> Option<String> {
    match callee {
        Ex::Var(name) => crate::protos::find(name).map(|p| p.ret).filter(|ret| ret != "void"),
        Ex::Cast(ty, inner) => function_pointer_proto(ty)
            .map(|p| p.ret)
            .or_else(|| if matches!(inner.as_ref(), Ex::Call(_, _)) { Some(ty.trim().to_string()) } else { None })
            .filter(|ret| ret != "void"),
        Ex::CastOwned(ty, inner) => function_pointer_proto(ty)
            .map(|p| p.ret)
            .or_else(|| if matches!(inner.as_ref(), Ex::Call(_, _)) { Some(ty.trim().to_string()) } else { None })
            .filter(|ret| ret != "void"),
        Ex::Call(callee, _) => call_return_type(callee),
        Ex::Bin(op, base, _) if *op == "+" || *op == "-" => call_return_type(base),
        Ex::Tern(_, yes, no) => {
            let yes = call_return_type(yes)?;
            let no = call_return_type(no)?;
            (yes == no).then_some(yes)
        }
        _ => None,
    }
}

fn call_return_type_with_types(callee: &Ex, types: &HashMap<String, String>, structs: &[crate::types::StructDef]) -> Option<String> {
    call_return_type(callee).or_else(|| match callee {
        Ex::Var(name) => types.get(name).and_then(|ty| function_pointer_proto_with_aliases(ty, structs)).map(|proto| proto.ret)
            .or_else(|| types.get(&function_return_summary_key(name)).cloned()),
        Ex::Cast(ty, _) => function_pointer_proto_with_aliases(ty, structs).map(|proto| proto.ret),
        Ex::CastOwned(ty, _) => function_pointer_proto_with_aliases(ty, structs).map(|proto| proto.ret),
        Ex::Deref(inner, _) => call_return_type_with_types(inner, types, structs),
        Ex::Bin("+" | "-", base, _) => call_return_type_with_types(base, types, structs),
        Ex::Tern(_, yes, no) => {
            let yes_return = call_return_type_with_types(yes, types, structs)?;
            let no_return = call_return_type_with_types(no, types, structs)?;
            merge_conditional_type(
                Some(yes_return),
                Some(no_return),
                yes,
                no,
                structs,
            )
        }
        _ => None,
    }).filter(|ret| ret != "void")
}

fn bin(op: &'static str, a: Ex, b: Ex) -> Ex {
    use Ex::*;
    match (op, &a, &b) {
        ("+", Num(x), Num(y)) => Num(x.wrapping_add(*y)),
        ("-", Num(x), Num(y)) => Num(x.wrapping_sub(*y)),
        ("*", Num(x), Num(y)) => Num(x.wrapping_mul(*y)),
        ("/", Num(x), Num(y)) if *y != 0 => Num(x.wrapping_div(*y)),
        ("%", Num(x), Num(y)) if *y != 0 => Num(x.wrapping_rem(*y)),
        ("==", Num(x), Num(y)) => Num((*x == *y) as i64),
        ("!=", Num(x), Num(y)) => Num((*x != *y) as i64),
        ("<", Num(x), Num(y)) => Num((*x < *y) as i64),
        ("<=", Num(x), Num(y)) => Num((*x <= *y) as i64),
        (">", Num(x), Num(y)) => Num((*x > *y) as i64),
        (">=", Num(x), Num(y)) => Num((*x >= *y) as i64),
        ("&&", Num(x), Num(y)) => Num(((*x != 0) && (*y != 0)) as i64),
        ("||", Num(x), Num(y)) => Num(((*x != 0) || (*y != 0)) as i64),
        ("&", Num(x), Num(y)) => Num(x & y),
        ("|", Num(x), Num(y)) => Num(x | y),
        ("^", Num(x), Num(y)) => Num(x ^ y),
        ("<<", Num(x), Num(y)) if *y < 64 => Num(x.wrapping_shl(*y as u32)),
        (">>", Num(x), Num(y)) if *y < 64 => Num(x.wrapping_shr(*y as u32)),
        (">>>", Num(x), Num(y)) if *y < 64 => Num((*x as u64).wrapping_shr(*y as u32) as i64),
        ("+", _, Num(0)) | ("-", _, Num(0)) | ("|", _, Num(0)) | ("^", _, Num(0)) | ("<<", _, Num(0)) | (">>", _, Num(0)) | (">>>", _, Num(0)) => a,
        ("+", Num(0), _) | ("|", Num(0), _) | ("^", Num(0), _) => b,
        ("*", _, Num(1)) | ("/", _, Num(1)) => a,
        ("%", _, Num(1)) => Num(0),
        ("*", Num(1), _) => b,
        ("*", _, Num(0)) | ("*", Num(0), _) | ("&", _, Num(0)) | ("&", Num(0), _) => Num(0),
        ("&", x, Num(-1)) | ("&", Num(-1), x) => x.clone(),
        ("|", _, Num(-1)) | ("|", Num(-1), _) => Num(-1),
        ("&&", _, Num(0)) | ("&&", Num(0), _) => Num(0),
        ("||", _, Num(1)) | ("||", Num(1), _) => Num(1),
        ("&&", x, Num(1)) | ("&&", Num(1), x) => bin("!=", x.clone(), Num(0)),
        ("||", x, Num(0)) | ("||", Num(0), x) => bin("!=", x.clone(), Num(0)),
        ("&&", x, y) if x == y && side_effect_free(x) => bin("!=", x.clone(), Num(0)),
        ("||", x, y) if x == y && side_effect_free(x) => bin("!=", x.clone(), Num(0)),
        ("||", x, Un("!", y)) | ("||", Un("!", y), x) if *x == **y && side_effect_free(x) => Num(1),
        ("&&", x, Un("!", y)) | ("&&", Un("!", y), x) if *x == **y && side_effect_free(x) => Num(0),
        ("^", x, y) if x == y => Num(0),
        ("-", x, y) if x == y => Num(0),
        ("==", x, y) if x == y && matches!(x, Var(_) | Num(_)) => Num(1),
        ("!=", x, y) if x == y && matches!(x, Var(_) | Num(_)) => Num(0),
        ("<=", x, y) | (">=", x, y) if x == y && matches!(x, Var(_) | Num(_)) => Num(1),
        ("<", x, y) | (">", x, y) if x == y && matches!(x, Var(_) | Num(_)) => Num(0),
        ("&", x, y) | ("|", x, y) if x == y => a.clone(),
        ("-", _, Num(c)) => bin("+", a, Num(c.wrapping_neg())),
        ("+", Bin("+", x, y), Num(c)) if matches!(**y, Num(_)) => {
            if let Num(d) = **y {
                bin("+", (**x).clone(), Num(d.wrapping_add(*c)))
            } else {
                unreachable!()
            }
        }
        ("+", Num(_), _) if !matches!(b, Num(_)) => bin("+", b, a),
        ("*", Num(_), _) if !matches!(b, Num(_)) => bin("*", b, a),
        _ => Bin(op, Box::new(a), Box::new(b)),
    }
}

fn un(op: &'static str, a: Ex) -> Ex {
    match (op, &a) {
        ("-", Ex::Num(x)) => Ex::Num(x.wrapping_neg()),
        ("~", Ex::Num(x)) => Ex::Num(!x),
        ("!", Ex::Num(x)) => Ex::Num((*x == 0) as i64),
        ("!", Ex::Un("!", value)) if side_effect_free(value) => bin("!=", (**value).clone(), Ex::Num(0)),
        _ => Ex::Un(op, Box::new(a)),
    }
}

fn side_effect_free(e: &Ex) -> bool {
    match e {
        Ex::Call(..) | Ex::Deref(..) => false,
        Ex::Bin(_, a, b) => side_effect_free(a) && side_effect_free(b),
        Ex::Un(_, a) | Ex::Cast(_, a) | Ex::CastOwned(_, a) => side_effect_free(a),
        Ex::Tern(a, b, c) => side_effect_free(a) && side_effect_free(b) && side_effect_free(c),
        _ => true,
    }
}

fn tern(c: Ex, a: Ex, b: Ex) -> Ex {
    if a == b && side_effect_free(&a) {
        return a;
    }
    if side_effect_free(&c) && a == Ex::Num(1) && b == Ex::Num(0) {
        return bin("!=", c, Ex::Num(0));
    }
    if side_effect_free(&c) && a == Ex::Num(0) && b == Ex::Num(1) {
        return bin("==", c, Ex::Num(0));
    }
    match c {
        Ex::Num(value) => if value != 0 { a } else { b },
        condition => Ex::Tern(Box::new(condition), Box::new(a), Box::new(b)),
    }
}

fn prec(e: &Ex) -> u8 {
    match e {
        Ex::Bin(op, _, _) => match *op {
            "*" | "/" | "%" => 5,
            "+" | "-" => 6,
            "<<" | ">>" | ">>>" => 7,
            "<" | "<=" | ">" | ">=" => 8,
            "==" | "!=" => 9,
            "&" => 10,
            "^" => 11,
            "|" => 12,
            "&&" => 13,
            "||" => 14,
            _ => 15,
        },
        Ex::Tern(..) => 16,
        Ex::Un(..) | Ex::Cast(..) => 3,
        Ex::Deref(..) => 3,
        Ex::Num(n) if *n < 0 => 3,
        _ => 0,
    }
}

fn int_type(size: u8) -> &'static str {
    match size {
        1 => "uint8_t",
        2 => "uint16_t",
        4 => "uint32_t",
        8 => "uint64_t",
        16 => "__m128",
        _ => "uint8_t",
    }
}

struct Fmt<'a> {
    rename: &'a HashMap<String, String>,
    types: &'a HashMap<String, String>,
    structs: &'a [crate::types::StructDef],
}

fn fixed_array_shape(ty: &str) -> Option<(String, Vec<i64>)> {
    let open = ty.find('[')?;
    let element = ty[..open].trim();
    if element.is_empty() || element.contains('(') { return None; }
    let mut suffix = ty[open..].trim();
    let mut dimensions = Vec::new();
    while let Some(rest) = suffix.strip_prefix('[') {
        let close = rest.find(']')?;
        let count = rest[..close].trim().parse::<i64>().ok()?;
        if count <= 0 { return None; }
        dimensions.push(count);
        suffix = rest[close + 1..].trim();
    }
    (!dimensions.is_empty() && suffix.is_empty()).then(|| (element.to_string(), dimensions))
}

fn flexible_array_element(ty: &str) -> Option<&str> {
    let ty = unqualified_type(ty);
    let open = ty.find('[')?;
    (ty[open..].trim() == "[]").then(|| ty[..open].trim()).filter(|element| !element.is_empty())
}

fn fixed_array_indices(relative: i64, element_size: i64, dimensions: &[i64]) -> Option<(String, i64)> {
    if relative < 0 || element_size <= 0 || dimensions.is_empty() { return None; }
    let total = dimensions.iter().try_fold(1_i64, |total, count| total.checked_mul(*count))?;
    if relative >= element_size.checked_mul(total)? { return None; }
    let mut remaining = relative;
    let mut path = String::new();
    for (axis, &count) in dimensions.iter().enumerate() {
        let stride = dimensions[axis + 1..].iter()
            .try_fold(element_size, |stride, count| stride.checked_mul(*count))?;
        let index = remaining / stride;
        if index >= count { return None; }
        remaining %= stride;
        path.push_str(&format!("[{index}]"));
    }
    Some((path, remaining))
}

impl Fmt<'_> {
    fn function_proto(&self, ty: &str) -> Option<crate::protos::Proto> {
        function_pointer_proto_with_aliases(ty, self.structs)
    }

    fn call_proto(&self, callee: &Ex) -> Option<crate::protos::Proto> {
        match callee {
            Ex::Var(name) => crate::protos::find(name)
                .or_else(|| self.types.get(name).and_then(|ty| self.function_proto(ty))),
            Ex::Cast(ty, _) => self.function_proto(ty),
            Ex::CastOwned(ty, _) => self.function_proto(ty),
            Ex::Deref(..) | Ex::Bin(..) | Ex::Tern(..) | Ex::Call(..) => self
                .expression_type(callee)
                .and_then(|ty| self.function_proto(&ty)),
            _ => None,
        }
    }

    fn expression_type(&self, expression: &Ex) -> Option<String> {
        match expression {
            Ex::Num(_) => Some("int".into()),
            Ex::Var(name) => self.types.get(name).cloned(),
            Ex::Cast(ty, _) => Some((*ty).to_string()),
            Ex::CastOwned(ty, _) => Some(ty.clone()),
            Ex::Call(callee, _) => self.call_proto(callee).map(|proto| proto.ret)
                .filter(|ret| ret != "void").or_else(|| call_return_type(callee)),
            Ex::Deref(address, _) => self.expression_type(address).and_then(|ty| self.pointer_target(&ty)),
            Ex::Bin(op, _, _) if boolean_result_operator(op) => Some("int".into()),
            Ex::Bin(op, left, right) => binary_result_type(
                op,
                self.expression_type(left),
                self.expression_type(right),
                left,
                right,
                self.structs,
            ),
            Ex::Tern(_, yes, no) => {
                merge_conditional_type(
                    self.expression_type(yes), self.expression_type(no), yes, no, self.structs,
                )
            }
            Ex::Un("!", _) => Some("int".into()),
            Ex::Un(op @ ("+" | "-" | "~"), inner) => self
                .expression_type(inner)
                .and_then(|ty| unary_arithmetic_result_type(op, &ty, self.structs)),
            _ => None,
        }
    }

    fn call_argument(&self, argument: &Ex, expected: Option<&str>) -> String {
        let shown = self.at(argument, 99);
        let Some(expected) = expected.map(str::trim) else { return shown };
        if let Some(callback_type) = function_pointer_cast_type(expected) {
            return if matches!(argument, Ex::Num(0)) { format!("({callback_type}){shown}") } else { shown };
        }
        let Some(expected_target) = self.pointer_target(expected) else {
            return shown;
        };
        let actual_type = self.expression_type(argument);
        let Some(actual_type) = actual_type else {
            return if matches!(argument, Ex::Raw(_)) { shown } else { format!("({expected}){shown}") };
        };
        let Some(actual_target) = self.pointer_target(&actual_type) else {
            return format!("({expected}){shown}");
        };
        let normalize = |ty: &str| unqualified_type(ty).to_string();
        if normalize(&expected_target) == "void" || normalize(&expected_target) == normalize(&actual_target) { shown }
        else { format!("({expected}){shown}") }
    }

    fn struct_def(&self, ty: &str) -> Option<&crate::types::StructDef> {
        let qualified = unqualified_type(ty).to_string();
        let mut name = qualified.as_str();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..=self.structs.len() {
            name = name.strip_prefix("struct ").or_else(|| name.strip_prefix("union ")).unwrap_or(name).trim();
            if !seen.insert(name.to_string()) { return None; }
            let def = self.structs.iter().find(|candidate| candidate.name == name && !candidate.is_enum)?;
            if !def.fields.is_empty() { return Some(def); }
            let Some(alias) = def.alias_of.as_deref() else { return Some(def); };
            if alias.starts_with("fn(") { return None; }
            name = alias;
        }
        None
    }

    fn pointer_target(&self, ty: &str) -> Option<String> {
        pointer_target_type(ty, self.structs)
    }

    fn pointed_element_size(&self, pointer: &Ex) -> Option<i64> {
        let pointer_type = self.expression_type(pointer)?;
        let element = self.pointer_target(&pointer_type)?;
        let qualified = unqualified_type(&element);
        if let Some((scalar, dimensions)) = fixed_array_shape(qualified) {
            let count = dimensions.iter().try_fold(1_i64, |count, dimension| count.checked_mul(*dimension))?;
            let element_size = self.type_size(&scalar)?;
            return element_size.checked_mul(count);
        }
        self.type_size(qualified)
    }

    fn type_size(&self, ty: &str) -> Option<i64> {
        let qualified = unqualified_type(ty);
        let name = qualified.strip_prefix("struct ").or_else(|| qualified.strip_prefix("union ")).or_else(|| qualified.strip_prefix("enum ")).unwrap_or(qualified).trim();
        if let Some(definition) = self.structs.iter().find(|definition| definition.name == name) {
            return (definition.size > 0).then_some(definition.size as i64);
        }
        let scalar = qualified.strip_prefix("unsigned ").or_else(|| qualified.strip_prefix("signed ")).unwrap_or(qualified).trim();
        Some(match scalar {
            "char" | "char8_t" | "signed char" | "unsigned char" | "int8_t" | "uint8_t" | "i8" | "u8" | "bool" | "_Bool" | "BYTE" | "byte" => 1,
            "short" | "short int" | "signed short" | "unsigned short" | "char16_t" | "wchar_t" | "int16_t" | "uint16_t" | "i16" | "u16" | "WORD" => 2,
            "int" | "signed" | "signed int" | "unsigned" | "unsigned int" | "char32_t" | "int32_t" | "uint32_t" | "i32" | "u32" | "float" | "DWORD" | "HRESULT" | "ULONG" | "pid_t" | "socklen_t" => 4,
            "long" | "long long" | "long long int" | "signed long long" | "unsigned long long" | "int64_t" | "uint64_t" | "i64" | "u64" | "double" | "size_t" | "ssize_t" | "intptr_t" | "uintptr_t" | "ptrdiff_t" | "off_t" | "time_t" | "QWORD" | "ULONG_PTR" | "DWORD_PTR" | "WPARAM" | "LPARAM" | "LRESULT" => 8,
            "__int128" | "__uint128" | "__int128_t" | "__uint128_t" => 16,
            _ => return None,
        })
    }

    fn flexible_element_size(&self, owner: &crate::types::StructDef, ty: &str) -> Option<i64> {
        let ty = unqualified_type(ty).trim();
        let scalar = ty.trim_start_matches("unsigned ").trim_start_matches("signed ").trim();
        match scalar {
            "long" | "long int" => Some(owner.long_size as i64),
            "wchar_t" => Some(owner.wchar_size as i64),
            _ => self.type_size(ty),
        }
    }

    fn resolve_struct_path(&self, def: &crate::types::StructDef, offset: i64, depth: usize) -> Option<String> {
        if depth > self.structs.len() { return None; }
        if def.is_union && def.fields.len() > 1 { return None; }
        let mut fields = def.fields.iter().filter(|field| {
            if field.name.is_empty() { return false; }
            let end = field.off as i64 + field.size as i64;
            offset >= field.off as i64 && (offset < end || flexible_array_element(&field.ty).is_some())
        });
        let field = fields.next()?;
        if fields.next().is_some() { return None; }
        let relative = offset - field.off as i64;
        if let Some(element_type) = flexible_array_element(&field.ty) {
            let element_size = self.flexible_element_size(def, element_type)?;
            if element_size <= 0 || relative < 0 { return None; }
            let index = relative / element_size;
            let within = relative % element_size;
            if let Some(element_def) = self.struct_def(element_type) {
                if let Some(path) = self.resolve_struct_path(element_def, within, depth + 1) {
                    return Some(format!("{}[{index}].{path}", field.name));
                }
            }
            return (within == 0).then(|| format!("{}[{index}]", field.name));
        }
        if relative == 0 && !field.ty.contains('[') { return Some(field.name.clone()); }
        let ty = unqualified_type(&field.ty);
        let named = ty.strip_prefix("struct ").or_else(|| ty.strip_prefix("union ")).unwrap_or(ty);
        if !named.contains('[') {
            if let Some(nested) = self.struct_def(named) {
                if let Some(path) = self.resolve_struct_path(nested, relative, depth + 1) {
                    return Some(format!("{}.{}", field.name, path));
                }
            }
        }
        let (element_ty, dimensions) = fixed_array_shape(&field.ty)?;
        let count = dimensions.iter().try_fold(1_i64, |count, dimension| count.checked_mul(*dimension))?;
        if field.size as i64 % count != 0 { return None; }
        let element_size = field.size as i64 / count;
        let (indices, within) = fixed_array_indices(relative, element_size, &dimensions)?;
        let element_type = unqualified_type(&element_ty);
        let element_name = element_type.strip_prefix("struct ").or_else(|| element_type.strip_prefix("union ")).unwrap_or(element_type);
        if let Some(element_def) = self.struct_def(element_name) {
            if let Some(path) = self.resolve_struct_path(element_def, within, depth + 1) {
                return Some(format!("{}{indices}.{path}", field.name));
            }
        }
        (within == 0).then(|| format!("{}{indices}", field.name))
    }

    fn resolve_struct_array_path(
        &self,
        def: &crate::types::StructDef,
        offset: i64,
        depth: usize,
    ) -> Option<(String, i64, i64, Option<String>)> {
        if depth > self.structs.len() || def.is_union && def.fields.len() > 1 { return None; }
        let mut fields = def.fields.iter().filter(|field| {
            if field.name.is_empty() { return false; }
            let start = field.off as i64;
            offset >= start && (offset < start + field.size as i64 || flexible_array_element(&field.ty).is_some())
        });
        let field = fields.next()?;
        if fields.next().is_some() { return None; }
        let relative = offset - field.off as i64;
        if let Some(element_type) = flexible_array_element(&field.ty) {
            let element_size = self.flexible_element_size(def, element_type)?;
            if element_size <= 0 || relative < 0 { return None; }
            let index_bias = relative / element_size;
            let within = relative % element_size;
            let element_field = if let Some(element_def) = self.struct_def(element_type) {
                Some(self.resolve_struct_path(element_def, within, depth + 1)?)
            } else if within == 0 {
                None
            } else {
                return None;
            };
            return Some((field.name.clone(), element_size, index_bias, element_field));
        }
        if let (Some(open), Some(close)) = (field.ty.rfind('['), field.ty.rfind(']')) {
            if close > open {
                let count = field.ty[open + 1..close].trim().parse::<i64>().ok()?;
                if count <= 0 || field.size as i64 % count != 0 { return None; }
                let element_size = field.size as i64 / count;
                if element_size <= 0 { return None; }
                let index_bias = relative / element_size;
                let within = relative % element_size;
                let element_type = unqualified_type(&field.ty[..open]);
                let element_name = element_type.strip_prefix("struct ").or_else(|| element_type.strip_prefix("union ")).unwrap_or(element_type);
                let element_field = if let Some(element_def) = self.struct_def(element_name) {
                    Some(self.resolve_struct_path(element_def, within, depth + 1)?)
                } else if within == 0 {
                    None
                } else {
                    return None;
                };
                return Some((field.name.clone(), element_size, index_bias, element_field));
            }
        }
        let nested = self.struct_def(&field.ty)?;
        let (path, element_size, index_bias, element_field) = self.resolve_struct_array_path(nested, relative, depth + 1)?;
        Some((format!("{}.{}", field.name, path), element_size, index_bias, element_field))
    }

    fn struct_field(&self, address: &Ex) -> Option<String> {
        let Ex::Bin(op, base, offset) = address else { return None };
        if *op != "+" && *op != "-" { return None; }
        let Ex::Num(raw) = &**offset else { return None };
        let byte_offset = if *op == "+" { *raw } else { raw.wrapping_neg() };
        if byte_offset < 0 { return None; }
        let ty_owned = self.expression_type(base)?;
        let ty = self.pointer_target(&ty_owned)?;
        let ty = ty.trim().trim_start_matches("const ").trim();
        if !ty.starts_with("struct ") && !ty.starts_with("union ") {
            if let Some(element_size) = self.pointed_element_size(base).filter(|size| byte_offset % *size == 0) {
                return Some(format!("{}[{}]", self.at(base, 99), byte_offset / element_size));
            }
        }
        let def = self.struct_def(ty)?;
        let rendered_base = self.at(base, 99);
        let base_text = if matches!(&**base, Ex::Tern(_, _, _)) { format!("({rendered_base})") } else { rendered_base };
        let path = self.resolve_struct_path(def, byte_offset, 0)?;
        Some(format!("{base_text}->{path}"))
    }

    fn num(n: i64) -> String {
        if (-9..=9).contains(&n) {
            n.to_string()
        } else if n < 0 && n > -0x10000 {
            format!("-0x{:X}", -n)
        } else {
            format!("0x{:X}", n as u64)
        }
    }

    fn show(&self, e: &Ex) -> String {
        self.at(e, 99)
    }

    fn pointee_type(&self, e: &Ex, size: u8) -> String {
        self.expression_type(e)
            .and_then(|ty| self.pointer_target(&ty))
            .unwrap_or_else(|| int_type(size).to_string())
    }

    fn pointer_index(&self, address: &Ex) -> Option<(String, String)> {
        fn collect(expression: &Ex, sign: i64, terms: &mut Vec<(Ex, i64)>, displacement: &mut i64) -> Option<()> {
            match expression {
                Ex::Num(value) => {
                    *displacement = (*displacement).checked_add((*value).checked_mul(sign)?)?;
                }
                Ex::Bin("+", left, right) => {
                    collect(left, sign, terms, displacement)?;
                    collect(right, sign, terms, displacement)?;
                }
                Ex::Bin("-", left, right) => {
                    collect(left, sign, terms, displacement)?;
                    collect(right, sign.checked_neg()?, terms, displacement)?;
                }
                other => terms.push((other.clone(), sign)),
            }
            Some(())
        }

        let mut terms = Vec::new();
        let mut displacement = 0i64;
        collect(address, 1, &mut terms, &mut displacement)?;
        let mut base_slot = None;
        for (slot, (term, sign)) in terms.iter().enumerate() {
            let Some(ty) = self.expression_type(term) else { continue };
            if self.pointer_target(&ty).is_some() {
                if *sign != 1 || base_slot.replace(slot).is_some() { return None; }
            }
        }
        let base_slot = base_slot?;
        let base = &terms[base_slot].0;

        let pointer_type = self.expression_type(base)?;
        let target_type = self.pointer_target(&pointer_type)?;
        if let Some((scalar_type, dimensions)) = fixed_array_shape(&target_type) {
            let element_size = self.type_size(&scalar_type)?;
            let array_size = dimensions.iter().try_fold(element_size, |size, dimension| size.checked_mul(*dimension))?;
            if element_size > 0 && array_size > 0 && displacement % element_size == 0 {
                let mut indices = Vec::with_capacity(dimensions.len() + 1);
                let mut expected_strides = vec![array_size];
                for axis in 0..dimensions.len() {
                    expected_strides.push(dimensions[axis + 1..].iter()
                        .try_fold(element_size, |stride, dimension| stride.checked_mul(*dimension))?);
                }
                let mut used = vec![false; expected_strides.len()];
                let mut collected = vec![None::<Ex>; expected_strides.len()];
                for (slot, (term, sign)) in terms.iter().enumerate() {
                    if slot == base_slot { continue; }
                    let (index, stride) = match term {
                        Ex::Bin("*", left, right) => match (&**left, &**right) {
                            (index, Ex::Num(stride)) => (index, *stride),
                            (Ex::Num(stride), index) => (index, *stride),
                            _ => return None,
                        },
                        Ex::Bin("<<", index, shift) => {
                            let Ex::Num(shift) = **shift else { return None };
                            if !(0..=31).contains(&shift) { return None; }
                            (&**index, 1_i64 << shift as u32)
                        }
                        _ => return None,
                    };
                    let axis = expected_strides.iter().enumerate()
                        .find_map(|(axis, expected)| (*expected == stride && !used[axis]).then_some(axis))?;
                    if (*sign != 1 && *sign != -1)
                        || self.expression_type(index).is_some_and(|ty| crate::types::is_pointer_type(&ty, self.structs))
                    { return None; }
                    used[axis] = true;
                    let index = if *sign < 0 {
                        Ex::Un("-", Box::new((*index).clone()))
                    } else {
                        (*index).clone()
                    };
                    collected[axis] = Some(index);
                }
                let mut remaining = displacement / element_size * element_size;
                for (axis, stride) in expected_strides.iter().enumerate() {
                    let bias = remaining / *stride;
                    remaining %= *stride;
                    let mut index = collected[axis].take().unwrap_or(Ex::Num(0));
                    if bias != 0 {
                        index = Ex::Bin("+", Box::new(index), Box::new(Ex::Num(bias)));
                    }
                    indices.push(index);
                }
                if remaining != 0 { return None; }
                let mut rendered_base = self.at(base, 3);
                for index in &indices[..indices.len().saturating_sub(1)] {
                    rendered_base.push_str(&format!("[{}]", self.at(index, 99)));
                }
                return Some((rendered_base, self.at(indices.last()?, 99)));
            }
        }

        let mut index = None;
        for (slot, (term, sign)) in terms.iter().enumerate() {
            if slot == base_slot { continue; }
            let (candidate, stride) = match term {
                Ex::Bin("*", left, right) => match (&**left, &**right) {
                    (candidate, Ex::Num(stride)) => (candidate, *stride),
                    (Ex::Num(stride), candidate) => (candidate, *stride),
                    _ => return None,
                },
                Ex::Bin("<<", candidate, shift) => {
                    let Ex::Num(shift) = **shift else { return None };
                    if !(0..=31).contains(&shift) { return None; }
                    (&**candidate, 1_i64 << shift as u32)
                }
                candidate if self.pointed_element_size(base) == Some(1) => (candidate, 1),
                _ => return None,
            };
            if index.is_some()
                || (*sign != 1 && *sign != -1)
                || self.expression_type(candidate)
                    .is_some_and(|ty| crate::types::is_pointer_type(&ty, self.structs))
            { return None; }
            index = Some((candidate.clone(), *sign, stride));
        }
        let (mut index, sign, stride) = index?;
        if stride <= 0 || self.pointed_element_size(base)? != stride
            || displacement % stride != 0
        { return None; }
        if sign < 0 { index = Ex::Un("-", Box::new(index)); }
        let bias = displacement / stride;
        if bias != 0 {
            index = Ex::Bin("+", Box::new(index), Box::new(Ex::Num(bias)));
        }
        Some((self.at(base, 3), self.at(&index, 99)))
    }

    fn variable_struct_field(&self, address: &Ex) -> Option<String> {
        fn collect_address_terms(expression: &Ex, sign: i64, terms: &mut Vec<(Ex, i64)>, displacement: &mut i64) -> Option<()> {
            match expression {
                Ex::Num(value) => {
                    *displacement = (*displacement).checked_add((*value).checked_mul(sign)?)?;
                }
                Ex::Bin("+", left, right) => {
                    collect_address_terms(left, sign, terms, displacement)?;
                    collect_address_terms(right, sign, terms, displacement)?;
                }
                Ex::Bin("-", left, right) => {
                    collect_address_terms(left, sign, terms, displacement)?;
                    collect_address_terms(right, sign.checked_neg()?, terms, displacement)?;
                }
                other => terms.push((other.clone(), sign)),
            }
            Some(())
        }

        let mut terms = Vec::new();
        let mut displacement = 0i64;
        collect_address_terms(address, 1, &mut terms, &mut displacement)?;

        let mut base = None;
        for (term_index, (term, sign)) in terms.iter().enumerate() {
            let Some(ty) = self.expression_type(term) else { continue };
            let Some(target) = self.pointer_target(&ty) else { continue };
            let Some(def) = self.struct_def(&target) else { continue };
            if base.is_some() { return None; }
            if *sign != 1 { return None; }
            base = Some((term_index, def));
        }
        let (base_index, def) = base?;

        let mut scaled_index = None;
        for (term_index, (term, sign)) in terms.iter().enumerate() {
            if term_index == base_index { continue; }
            let (index, element_size) = match term {
                Ex::Bin("*", left, right) => match (&**left, &**right) {
                    (index, Ex::Num(size)) => (index, *size),
                    (Ex::Num(size), index) => (index, *size),
                    _ => return None,
                },
                Ex::Bin("<<", index, shift) => {
                    let Ex::Num(shift) = **shift else { return None };
                    if !(0..=31).contains(&shift) { return None; }
                    (&**index, 1_i64 << shift as u32)
                }
                _ => return None,
            };
            if scaled_index.is_some() || *sign != 1 && *sign != -1 {
                return None;
            }
            scaled_index = Some(((*index).clone(), *sign, element_size));
        };
        let flexible_offset = displacement >= 0 && def.fields.iter().any(|field| {
            flexible_array_element(&field.ty).is_some() && displacement >= field.off as i64
        });
        if def.size == 0 || displacement < 0 || (displacement >= def.size as i64 && !flexible_offset) { return None; }
        let (index, sign, element_size) = scaled_index?;
        let base = &terms[base_index].0;
        let rendered_base = self.at(base, 3);
        let rendered_base = if matches!(base, Ex::Tern(_, _, _)) { format!("({rendered_base})") } else { rendered_base };
        let index = if sign < 0 { Ex::Un("-", Box::new(index)) } else { index };
        if flexible_offset {
            let (path, array_element_size, index_bias, element_field) = self.resolve_struct_array_path(def, displacement, 0)?;
            if element_size != array_element_size { return None; }
            let index = if index_bias == 0 { index } else {
                Ex::Bin("+", Box::new(index), Box::new(Ex::Num(index_bias)))
            };
            let nested = element_field.map(|field| format!(".{field}")).unwrap_or_default();
            return Some(format!("{rendered_base}->{path}[{}]{nested}", self.at(&index, 99)));
        }
        if element_size == def.size as i64 {
            let field = self.resolve_struct_path(def, displacement, 0)?;
            return Some(format!("{rendered_base}[{}].{field}", self.at(&index, 99)));
        }
        let (path, array_element_size, index_bias, element_field) = self.resolve_struct_array_path(def, displacement, 0)?;
        if element_size != array_element_size { return None; }
        let index = if index_bias == 0 { index } else {
            Ex::Bin("+", Box::new(index), Box::new(Ex::Num(index_bias)))
        };
        let nested = element_field.map(|field| format!(".{field}")).unwrap_or_default();
        Some(format!("{rendered_base}->{path}[{}]{nested}", self.at(&index, 99)))
    }

    fn at(&self, e: &Ex, ctx: u8) -> String {
        let s = match e {
            Ex::Num(n) => Self::num(*n),
            Ex::Var(v) => self.rename.get(v).cloned().unwrap_or_else(|| v.clone()),
            Ex::Raw(s) => s.clone(),
        Ex::Un(op, a) => format!("{op}{}", self.at(a, 3)),
            Ex::Cast(t, a) => format!("({t}){}", self.at(a, 3)),
            Ex::CastOwned(t, a) => format!("({t}){}", self.at(a, 3)),
            Ex::Deref(a, sz) => {
                if let Some(field) = self.variable_struct_field(a) {
                    return field;
                }
                if let Some(field) = self.struct_field(a) {
                    return field;
                }
                if let Some((base, index)) = self.pointer_index(a) {
                    return format!("{base}[{index}]");
                }
                let address = match &**a {
                    Ex::Cast(_, inner) | Ex::CastOwned(_, inner) => self.at(inner, 3),
                    _ => self.at(a, 3),
                };
                format!("*({}*){}", self.pointee_type(a, *sz), address)
            }
            Ex::Call(f, args) => {
                let callee = match &**f {
                    Ex::Var(_) => self.at(f, 0),
                    other => format!("(*{})", self.at(other, 3)),
                };
                let proto = self.call_proto(f);
                let a: Vec<String> = args.iter().enumerate().map(|(index, argument)| {
                    self.call_argument(argument, proto.as_ref().and_then(|p| p.params.get(index)).map(|(ty, _)| ty.as_str()))
                }).collect();
                format!("{callee}({})", a.join(", "))
            }
            Ex::Tern(_, a, b) if a == b => self.at(a, ctx),
            Ex::Tern(c, a, b) => format!("{} ? {} : {}", self.at(c, 15), self.at(a, 15), self.at(b, 15)),
            Ex::Bin(op, a, b) => {
                // x + -4  →  x - 4
                if *op == "+" {
                    if let Ex::Num(n) = **b {
                        if n < 0 && n > i64::MIN {
                            let p = prec(e);
                            let s = format!("{} - {}", self.at(a, p), Self::num(-n));
                            return if p >= ctx { format!("({s})") } else { s };
                        }
                    }
                }
                let p = prec(e);
                let s = format!("{} {op} {}", self.at(a, p), self.at(b, p - 1));
                if p >= ctx {
                    return format!("({s})");
                }
                s
            }
        };
        if prec(e) >= ctx && prec(e) != 0 && !matches!(e, Ex::Bin(..)) {
            format!("({s})")
        } else {
            s
        }
    }
}

fn is_narrow(e: &Ex) -> bool {
    match e {
        Ex::Bin("==" | "!=" | "<" | ">=" | ">" | "<=", ..) => true,
        Ex::Cast("uint8_t" | "uint16_t", _) => true,
        Ex::Num(n) => (0..256).contains(n),
        Ex::Bin("&", a, b) => is_narrow(a) || is_narrow(b),
        Ex::Bin("|" | "^", a, b) => is_narrow(a) && is_narrow(b),
        Ex::Tern(_, a, b) => is_narrow(a) && is_narrow(b),
        Ex::Un("!", _) => true,
        _ => false,
    }
}

fn negate(e: Ex) -> Ex {
    match e {
        Ex::Bin("==", a, b) => Ex::Bin("!=", a, b),
        Ex::Bin("!=", a, b) => Ex::Bin("==", a, b),
        Ex::Bin("<", a, b) => Ex::Bin(">=", a, b),
        Ex::Bin(">=", a, b) => Ex::Bin("<", a, b),
        Ex::Bin(">", a, b) => Ex::Bin("<=", a, b),
        Ex::Bin("<=", a, b) => Ex::Bin(">", a, b),
        Ex::Un("!", a) => *a,
        other => un("!", other),
    }
}

fn mentions(e: &Ex, target: &Ex) -> bool {
    if e == target {
        return true;
    }
    match e {
        Ex::Bin(_, a, b) => mentions(a, target) || mentions(b, target),
        Ex::Un(_, a) | Ex::Cast(_, a) | Ex::CastOwned(_, a) => mentions(a, target),
        Ex::Deref(a, _) => matches!(target, Ex::Deref(..)) || mentions(a, target),
        Ex::Call(f, args) => mentions(f, target) || args.iter().any(|a| mentions(a, target)),
        Ex::Tern(a, b, c) => mentions(a, target) || mentions(b, target) || mentions(c, target),
        _ => false,
    }
}

fn ex_size(e: &Ex) -> usize {
    match e {
        Ex::Bin(_, a, b) => 1 + ex_size(a) + ex_size(b),
        Ex::Un(_, a) | Ex::Cast(_, a) | Ex::CastOwned(_, a) | Ex::Deref(a, _) => 1 + ex_size(a),
        Ex::Call(f, args) => 1 + ex_size(f) + args.iter().map(ex_size).sum::<usize>(),
        Ex::Tern(a, b, c) => 1 + ex_size(a) + ex_size(b) + ex_size(c),
        _ => 1,
    }
}

fn has_deref(e: &Ex) -> bool {
    match e {
        Ex::Deref(..) => true,
        Ex::Bin(_, a, b) => has_deref(a) || has_deref(b),
        Ex::Un(_, a) | Ex::Cast(_, a) | Ex::CastOwned(_, a) => has_deref(a),
        Ex::Call(f, args) => has_deref(f) || args.iter().any(has_deref),
        Ex::Tern(a, b, c) => has_deref(a) || has_deref(b) || has_deref(c),
        _ => false,
    }
}

fn subst(e: &Ex, from: &Ex, to: &Ex) -> Ex {
    if e == from {
        return to.clone();
    }
    match e {
        Ex::Bin(o, a, b) => Ex::Bin(o, Box::new(subst(a, from, to)), Box::new(subst(b, from, to))),
        Ex::Un(o, a) => Ex::Un(o, Box::new(subst(a, from, to))),
        Ex::Cast(t, a) => Ex::Cast(t, Box::new(subst(a, from, to))),
        Ex::CastOwned(t, a) => Ex::CastOwned(t.clone(), Box::new(subst(a, from, to))),
        Ex::Deref(a, s) => Ex::Deref(Box::new(subst(a, from, to)), *s),
        Ex::Call(f, args) => Ex::Call(Box::new(subst(f, from, to)), args.iter().map(|a| subst(a, from, to)).collect()),
        Ex::Tern(a, b, c) => Ex::Tern(Box::new(subst(a, from, to)), Box::new(subst(b, from, to)), Box::new(subst(c, from, to))),
        other => other.clone(),
    }
}

/// Check the remaining uses of this definition after substitution. When it
/// reaches a CFG edge, leave deletion to the function-wide use count.
fn definition_still_needed(o: &BlockOut, start: usize, dst: &Ex, has_successors: bool) -> bool {
    for (_, stmt) in &o.stmts[start..] {
        match stmt {
            Stmt::Assign(left, right) => {
                if mentions(right, dst) { return true; }
                if left == dst { return false; }
                if mentions(left, dst) { return true; }
            }
            Stmt::Expr(e) if mentions(e, dst) => return true,
            _ => {}
        }
    }
    has_successors || o.defs.values().any(|e| mentions(e, dst)) || match &o.term {
        Term::Ret(Some(e)) | Term::Indirect(e) => mentions(e, dst),
        Term::Cond { cond, .. } => mentions(cond, dst),
        _ => false,
    }
}

fn propagate_adjacent_copy(o: &mut BlockOut, has_successors: bool) {
    let mut i = 0;
    while i + 1 < o.stmts.len() {
        let (dst, src) = match &o.stmts[i].1 {
            Stmt::Assign(Ex::Var(dst), Ex::Var(src)) if (dst.starts_with('v') || dst.starts_with('t')) && dst != src => (dst.clone(), src.clone()),
            _ => { i += 1; continue; }
        };
        let from = Ex::Var(dst);
        let replacement = Ex::Var(src);
        let replace_read = |expr: &mut Ex| {
            let new = subst(expr, &from, &replacement);
            let changed = new != *expr;
            *expr = new;
            changed
        };
        let changed = {
            let next = &mut o.stmts[i + 1].1;
            match next {
                Stmt::Assign(left, right) => {
                    // A store reads its address. A direct assignment defines its target.
                    let address_changed = match left {
                        Ex::Deref(address, _) => replace_read(address),
                        _ => false,
                    };
                    replace_read(right) || address_changed
                }
                Stmt::Expr(expr) => replace_read(expr),
                Stmt::Comment(_) => false,
            }
        };
        if changed && !definition_still_needed(o, i + 1, &from, has_successors) {
            o.stmts.remove(i);
        } else {
            i += 1;
        }
    }
    if let Some((_, Stmt::Assign(Ex::Var(dst), Ex::Var(src)))) = o.stmts.last() {
        let dst = Ex::Var(dst.clone());
        let src = Ex::Var(src.clone());
        let replace = |e: &Ex| subst(e, &dst, &src);
        let changed = match &mut o.term {
            Term::Ret(Some(e)) => { let n = replace(e); let changed = n != *e; *e = n; changed }
            Term::Indirect(e) => { let n = replace(e); let changed = n != *e; *e = n; changed }
            Term::Cond { cond, .. } => { let n = replace(cond); let changed = n != *cond; *cond = n; changed }
            _ => false,
        };
        if changed && !definition_still_needed(o, o.stmts.len(), &dst, has_successors) {
            o.stmts.pop();
        }
    }
}

/// Propagate a compiler-generated temporary holding a literal constant through
/// the next safe use.  Keeping this separate from copy propagation avoids
/// rewriting symbolic values whose meaning may change across a block.
fn propagate_adjacent_constant(o: &mut BlockOut, has_successors: bool) {
    let mut i = 0;
    while i < o.stmts.len() {
        let (dst, value) = match &o.stmts[i].1 {
            Stmt::Assign(Ex::Var(dst), value)
                if (dst.starts_with('v') || dst.starts_with('t'))
                    && constant_value(value).is_some() => (dst.clone(), constant_value(value).unwrap()),
            _ => { i += 1; continue; }
        };
        let mut changed = false;
        let mut j = i + 1;
        while j < o.stmts.len() {
            if writes_var(&o.stmts[j].1, &dst) { break; }
            let old = std::mem::replace(&mut o.stmts[j].1, Stmt::Comment(String::new()));
            let (new, did_change) = match old {
                Stmt::Assign(left, right) => {
                    let l = subst(&left, &Ex::Var(dst.clone()), &value);
                    let r = subst(&right, &Ex::Var(dst.clone()), &value);
                    (Stmt::Assign(l.clone(), r.clone()), l != left || r != right)
                }
                Stmt::Expr(expr) => {
                    let n = subst(&expr, &Ex::Var(dst.clone()), &value);
                    (Stmt::Expr(n.clone()), n != expr)
                }
                Stmt::Comment(text) => (Stmt::Comment(text), false),
            };
            o.stmts[j].1 = new;
            changed |= did_change;
            j += 1;
        }
        if j == o.stmts.len() {
            let old = std::mem::replace(&mut o.term, Term::Stop);
            let (new, did_change) = match old {
                Term::Ret(Some(expr)) => { let n = subst(&expr, &Ex::Var(dst.clone()), &value); (Term::Ret(Some(n.clone())), n != expr) }
                Term::Indirect(expr) => { let n = subst(&expr, &Ex::Var(dst.clone()), &value); (Term::Indirect(n.clone()), n != expr) }
                Term::Cond { cond, taken, fall } => { let n = subst(&cond, &Ex::Var(dst.clone()), &value); (Term::Cond { cond: n.clone(), taken, fall }, n != cond) }
                other => (other, false),
            };
            o.term = new;
            changed |= did_change;
        }
        if changed && !definition_still_needed(o, j, &Ex::Var(dst), has_successors) {
            o.stmts.remove(i);
        } else {
            i += 1;
        }
    }
}

fn writes_var(s: &Stmt, name: &str) -> bool {
    matches!(s, Stmt::Assign(Ex::Var(dst), _) if dst == name)
}

fn constant_value(e: &Ex) -> Option<Ex> {
    let value = match e {
        Ex::Num(_) => e.clone(),
        Ex::Un(op, value) => un(op, constant_value(value)?),
        Ex::Bin(op, left, right) => bin(op, constant_value(left)?, constant_value(right)?),
        Ex::Tern(cond, yes, no) => match constant_value(cond)? {
            Ex::Num(value) => constant_value(if value != 0 { yes } else { no })?,
            _ => return None,
        },
        Ex::Cast(_, value) | Ex::CastOwned(_, value) => constant_value(value)?,
        _ => return None,
    };
    matches!(value, Ex::Num(_)).then_some(value)
}

fn fold_expression(e: Ex) -> Ex {
    let folded = match e {
        Ex::Bin(op, left, right) => bin(op, fold_expression(*left), fold_expression(*right)),
        Ex::Un(op, value) => un(op, fold_expression(*value)),
        Ex::Cast(ty, value) => Ex::Cast(ty, Box::new(fold_expression(*value))),
        Ex::CastOwned(ty, value) => Ex::CastOwned(ty, Box::new(fold_expression(*value))),
        Ex::Deref(value, size) => Ex::Deref(Box::new(fold_expression(*value)), size),
        Ex::Call(func, args) => Ex::Call(Box::new(fold_expression(*func)), args.into_iter().map(fold_expression).collect()),
        Ex::Tern(cond, yes, no) => tern(fold_expression(*cond), fold_expression(*yes), fold_expression(*no)),
        other => other,
    };
    constant_value(&folded).unwrap_or(folded)
}

/// Propagate a temporary copy across safe intervening statements. Stop before
/// either side is reassigned so the pass never crosses a value-version change.
fn propagate_forward_copy(o: &mut BlockOut, has_successors: bool) {
    let mut i = 0;
    while i < o.stmts.len() {
        let (dst, src) = match &o.stmts[i].1 {
            Stmt::Assign(Ex::Var(dst), Ex::Var(src)) if (dst.starts_with('v') || dst.starts_with('t')) && dst != src => (dst.clone(), src.clone()),
            _ => { i += 1; continue; }
        };
        let mut changed = false;
        let mut j = i + 1;
        while j < o.stmts.len() {
            if writes_var(&o.stmts[j].1, &dst) || writes_var(&o.stmts[j].1, &src) { break; }
            let old = std::mem::replace(&mut o.stmts[j].1, Stmt::Comment(String::new()));
            let (new, did_change) = match old {
                Stmt::Assign(left, right) => {
                    let new_left = subst(&left, &Ex::Var(dst.clone()), &Ex::Var(src.clone()));
                    let new_right = subst(&right, &Ex::Var(dst.clone()), &Ex::Var(src.clone()));
                    (Stmt::Assign(new_left.clone(), new_right.clone()), new_left != left || new_right != right)
                }
                Stmt::Expr(expr) => { let new = subst(&expr, &Ex::Var(dst.clone()), &Ex::Var(src.clone())); (Stmt::Expr(new.clone()), new != expr) }
                Stmt::Comment(text) => (Stmt::Comment(text), false),
            };
            o.stmts[j].1 = new;
            changed |= did_change;
            j += 1;
        }
        if j == o.stmts.len() {
            let old = std::mem::replace(&mut o.term, Term::Stop);
            let (new, did_change) = match old {
                Term::Ret(Some(expr)) => { let new = subst(&expr, &Ex::Var(dst.clone()), &Ex::Var(src.clone())); (Term::Ret(Some(new.clone())), new != expr) }
                Term::Indirect(expr) => { let new = subst(&expr, &Ex::Var(dst.clone()), &Ex::Var(src.clone())); (Term::Indirect(new.clone()), new != expr) }
                Term::Cond { cond, taken, fall } => { let new = subst(&cond, &Ex::Var(dst.clone()), &Ex::Var(src.clone())); (Term::Cond { cond: new.clone(), taken, fall }, new != cond) }
                other => (other, false),
            };
            o.term = new;
            changed |= did_change;
        }
        if changed && !definition_still_needed(o, j, &Ex::Var(dst), has_successors) {
            o.stmts.remove(i);
        } else {
            i += 1;
        }
    }
}

/// Propagate a final temporary copy across an unambiguous forward edge.
/// This is a deliberately conservative SSA step: the destination block must
/// have exactly one predecessor, and propagation stops at either variable's
/// next assignment.
fn propagate_single_predecessor_copy(outs: &mut [BlockOut], f: &Function) -> bool {
    let index: HashMap<u64, usize> = f.blocks.iter().enumerate().map(|(i, b)| (b.start, i)).collect();
    let mut pred_count = vec![0usize; f.blocks.len()];
    for block in &f.blocks {
        for (target, _) in &block.succs {
            if let Some(&i) = index.get(target) { pred_count[i] += 1; }
        }
    }
    // Address order is topological for the forward edges handled here. This
    // lets newly exposed copies flow across a whole chain in one bounded pass.
    let mut source_order: Vec<usize> = (0..f.blocks.len()).collect();
    source_order.sort_by_key(|&i| f.blocks[i].start);
    let mut any_changed = false;
    for source in source_order {
        let Some((dst, src)) = outs[source].stmts.last().and_then(|(_, stmt)| match stmt {
            Stmt::Assign(Ex::Var(dst), Ex::Var(src))
                if (dst.starts_with('v') || dst.starts_with('t')) && dst != src =>
            {
                Some((dst.clone(), src.clone()))
            }
            _ => None,
        }) else { continue };
        let mut propagated = false;
        for (target, _) in &f.blocks[source].succs {
            if *target <= f.blocks[source].start { continue; }
            let Some(&ti) = index.get(target) else { continue };
            if pred_count[ti] != 1 { continue; }
            let mut stopped = false;
            for (_, stmt) in &mut outs[ti].stmts {
                if writes_var(stmt, &dst) || writes_var(stmt, &src) {
                    stopped = true;
                    break;
                }
                let old = std::mem::replace(stmt, Stmt::Comment(String::new()));
                let (new, changed) = match old {
                    Stmt::Assign(left, right) => {
                        let l = subst(&left, &Ex::Var(dst.clone()), &Ex::Var(src.clone()));
                        let r = subst(&right, &Ex::Var(dst.clone()), &Ex::Var(src.clone()));
                        (Stmt::Assign(l.clone(), r.clone()), l != left || r != right)
                    }
                    Stmt::Expr(expr) => {
                        let n = subst(&expr, &Ex::Var(dst.clone()), &Ex::Var(src.clone()));
                        (Stmt::Expr(n.clone()), n != expr)
                    }
                    Stmt::Comment(text) => (Stmt::Comment(text), false),
                };
                *stmt = new;
                propagated |= changed;
            }
            if !stopped {
                let old = std::mem::replace(&mut outs[ti].term, Term::Stop);
                let (new, changed) = match old {
                    Term::Ret(Some(expr)) => {
                        let n = subst(&expr, &Ex::Var(dst.clone()), &Ex::Var(src.clone()));
                        (Term::Ret(Some(n.clone())), n != expr)
                    }
                    Term::Indirect(expr) => {
                        let n = subst(&expr, &Ex::Var(dst.clone()), &Ex::Var(src.clone()));
                        (Term::Indirect(n.clone()), n != expr)
                    }
                    Term::Cond { cond, taken, fall } => {
                        let n = subst(&cond, &Ex::Var(dst.clone()), &Ex::Var(src.clone()));
                        (Term::Cond { cond: n.clone(), taken, fall }, n != cond)
                    }
                    other => (other, false),
                };
                outs[ti].term = new;
                propagated |= changed;
            }
        }
        if propagated && f.blocks[source].succs.len() == 1 {
            outs[source].stmts.pop();
        }
        any_changed |= propagated;
    }
    any_changed
}

/// Carry a literal temporary across a single-predecessor edge.  This is the
/// constant analogue of the copy pass above and deliberately stops at any
/// reassignment of the temporary.
fn propagate_single_predecessor_constant(outs: &mut [BlockOut], f: &Function) -> bool {
    let index: HashMap<u64, usize> = f.blocks.iter().enumerate().map(|(i, b)| (b.start, i)).collect();
    let mut pred_count = vec![0usize; f.blocks.len()];
    for block in &f.blocks {
        for (target, _) in &block.succs {
            if let Some(&i) = index.get(target) { pred_count[i] += 1; }
        }
    }
    // Address order is topological for the forward edges handled here, so
    // constants flow across chains without repeating a whole-function scan.
    let mut source_order: Vec<usize> = (0..f.blocks.len()).collect();
    source_order.sort_by_key(|&i| f.blocks[i].start);
    let mut any_changed = false;
    for source in source_order {
        let Some((dst, value)) = outs[source].stmts.last().and_then(|(_, stmt)| match stmt {
            Stmt::Assign(Ex::Var(dst), value)
                if (dst.starts_with('v') || dst.starts_with('t'))
                    && constant_value(value).is_some() => Some((dst.clone(), constant_value(value).unwrap())),
            _ => None,
        }) else { continue };
        let mut propagated = false;
        for (target, _) in &f.blocks[source].succs {
            if *target <= f.blocks[source].start { continue; }
            let Some(&ti) = index.get(target) else { continue };
            if pred_count[ti] != 1 { continue; }
            let mut stopped = false;
            for (_, stmt) in &mut outs[ti].stmts {
                if writes_var(stmt, &dst) { stopped = true; break; }
                let old = std::mem::replace(stmt, Stmt::Comment(String::new()));
                let (new, changed) = match old {
                    Stmt::Assign(left, right) => {
                        let l = subst(&left, &Ex::Var(dst.clone()), &value);
                        let r = subst(&right, &Ex::Var(dst.clone()), &value);
                        (Stmt::Assign(l.clone(), r.clone()), l != left || r != right)
                    }
                    Stmt::Expr(expr) => {
                        let n = subst(&expr, &Ex::Var(dst.clone()), &value);
                        (Stmt::Expr(n.clone()), n != expr)
                    }
                    Stmt::Comment(text) => (Stmt::Comment(text), false),
                };
                *stmt = new;
                propagated |= changed;
            }
            if !stopped {
                let term = std::mem::replace(&mut outs[ti].term, Term::Stop);
                let (new, changed) = match term {
                    Term::Ret(Some(expr)) => {
                        let n = subst(&expr, &Ex::Var(dst.clone()), &value);
                        (Term::Ret(Some(n.clone())), n != expr)
                    }
                    Term::Indirect(expr) => {
                        let n = subst(&expr, &Ex::Var(dst.clone()), &value);
                        (Term::Indirect(n.clone()), n != expr)
                    }
                    Term::Cond { cond, taken, fall } => {
                        let n = subst(&cond, &Ex::Var(dst.clone()), &value);
                        (Term::Cond { cond: n.clone(), taken, fall }, n != cond)
                    }
                    other => (other, false),
                };
                outs[ti].term = new;
                propagated |= changed;
            }
            if !stopped && propagated && f.blocks[source].succs.len() == 1 {
                outs[source].stmts.pop();
            }
        }
        any_changed |= propagated;
    }
    any_changed
}

/// Propagate safe pure expressions through forward blocks with a unique
/// predecessor. Copy and constant cases are handled by the smaller passes;
/// this pass carries arithmetic and cast expressions until an input or the
/// destination is reassigned.
fn propagate_single_predecessor_expression(outs: &mut [BlockOut], f: &Function, growth_budget: &mut usize) -> bool {
    const MAX_SOURCE_EXPRESSION_NODES: usize = 128;
    let index: HashMap<u64, usize> = f.blocks.iter().enumerate().map(|(i, block)| (block.start, i)).collect();
    let mut pred_count = vec![0usize; f.blocks.len()];
    for block in &f.blocks {
        for (target, _) in &block.succs {
            if let Some(&target_index) = index.get(target) { pred_count[target_index] += 1; }
        }
    }
    let reaching: Vec<HashMap<String, Ex>> = outs.iter().map(reaching_merge_values).collect();
    let mut source_order: Vec<usize> = (0..f.blocks.len()).collect();
    source_order.sort_by_key(|&block| f.blocks[block].start);
    let mut any_changed = false;

    for source in source_order {
        let mut source_values: Vec<_> = reaching[source].iter().collect();
        source_values.sort_by(|(left, _), (right, _)| left.cmp(right));
        for (dst, value) in source_values {
            let value_size = ex_size(value);
            if !(dst.starts_with('v') || dst.starts_with('t'))
                || value_size <= 1
                || value_size > MAX_SOURCE_EXPRESSION_NODES
                || !merge_safe_expression(value)
            { continue; }
            let mut inputs = HashMap::new();
            count_vars(value, &mut inputs);
            if outs[source].defs.keys().any(|register| inputs.contains_key(&reg_name(*register))) { continue; }

            for (target, _) in &f.blocks[source].succs {
                if *target <= f.blocks[source].start { continue; }
                let Some(&target_index) = index.get(target) else { continue };
                if pred_count[target_index] != 1 { continue; }
                // Register definitions have no statement-order information
                // here, so do not substitute through a block that writes an
                // input register.
                if outs[target_index].defs.keys().any(|register| inputs.contains_key(&reg_name(*register))) { continue; }

                let count_uses = |expression: &Ex| {
                    let mut variables = HashMap::new();
                    count_vars(expression, &mut variables);
                    variables.get(dst).copied().unwrap_or(0)
                };
                let mut target_uses = 0usize;
                for (_, stmt) in &outs[target_index].stmts {
                    match stmt {
                        Stmt::Assign(left, right) => target_uses = target_uses.saturating_add(count_uses(left)).saturating_add(count_uses(right)),
                        Stmt::Expr(expr) => target_uses = target_uses.saturating_add(count_uses(expr)),
                        Stmt::Comment(_) => {}
                    }
                }
                target_uses = target_uses.saturating_add(
                    outs[target_index].defs.values().fold(0usize, |total, expression| total.saturating_add(count_uses(expression)))
                );
                match &outs[target_index].term {
                    Term::Ret(Some(expr)) | Term::Indirect(expr) => target_uses = target_uses.saturating_add(count_uses(expr)),
                    Term::Cond { cond, .. } => target_uses = target_uses.saturating_add(count_uses(cond)),
                    _ => {}
                }
                let expansion = target_uses.saturating_mul(value_size.saturating_sub(1));
                if expansion == 0 || expansion > *growth_budget { continue; }

                let mut stopped = false;
                let mut changed = false;
                for (_, stmt) in &mut outs[target_index].stmts {
                    if writes_var(stmt, dst) || inputs.keys().any(|input| writes_var(stmt, input)) {
                        stopped = true;
                        break;
                    }
                    let old = std::mem::replace(stmt, Stmt::Comment(String::new()));
                    let new = match old.clone() {
                        Stmt::Assign(left, right) => Stmt::Assign(
                            subst(&left, &Ex::Var(dst.clone()), value),
                            subst(&right, &Ex::Var(dst.clone()), value),
                        ),
                        Stmt::Expr(expr) => Stmt::Expr(subst(&expr, &Ex::Var(dst.clone()), value)),
                        Stmt::Comment(text) => Stmt::Comment(text),
                    };
                    changed |= old != new;
                    *stmt = new;
                }
                if !stopped {
                    for expression in outs[target_index].defs.values_mut() {
                        let new = subst(expression, &Ex::Var(dst.clone()), value);
                        changed |= *expression != new;
                        *expression = new;
                    }
                    let old = std::mem::replace(&mut outs[target_index].term, Term::Stop);
                    let new = match old.clone() {
                        Term::Ret(Some(expr)) => Term::Ret(Some(subst(&expr, &Ex::Var(dst.clone()), value))),
                        Term::Indirect(expr) => Term::Indirect(subst(&expr, &Ex::Var(dst.clone()), value)),
                        Term::Cond { cond, taken, fall } => Term::Cond {
                            cond: subst(&cond, &Ex::Var(dst.clone()), value), taken, fall,
                        },
                        other => other,
                    };
                    changed |= old != new;
                    outs[target_index].term = new;
                }
                if changed {
                    *growth_budget -= expansion;
                    any_changed = true;
                }
            }
        }
    }
    any_changed
}

fn merge_safe_expression(e: &Ex) -> bool {
    fn visit(e: &Ex, budget: &mut usize) -> bool {
        if *budget == 0 { return false; }
        *budget -= 1;
        match e {
            Ex::Num(_) | Ex::Var(_) => true,
            Ex::Bin(_, a, b) => visit(a, budget) && visit(b, budget),
            Ex::Un(_, a) | Ex::Cast(_, a) | Ex::CastOwned(_, a) => visit(a, budget),
            Ex::Tern(condition, yes, no) => {
                visit(condition, budget) && visit(yes, budget) && visit(no, budget)
            }
            // Do not duplicate loads, calls, or opaque expressions across a merge.
            Ex::Deref(..) | Ex::Call(..) | Ex::Raw(..) => false,
        }
    }
    visit(e, &mut 256)
}

/// Collect predecessor assignments that still reach the outgoing edge. A
/// reverse pass tracks later writes once, so harmless trailing statements are
/// allowed without rescanning the whole block for every temporary.
fn reaching_merge_values(out: &BlockOut) -> HashMap<String, Ex> {
    let mut candidates: HashMap<String, Option<Ex>> = HashMap::new();
    let mut later_writes = HashSet::new();
    for (_, stmt) in out.stmts.iter().rev() {
        let Stmt::Assign(Ex::Var(dst), value) = stmt else { continue };
        if !candidates.contains_key(dst) {
            let mut value_vars = HashMap::new();
            count_vars(value, &mut value_vars);
            let clobbered = value_vars.keys().any(|name| later_writes.contains(name));
            let safe = !clobbered
                && !mentions(value, &Ex::Var(dst.clone()))
                && merge_safe_expression(value);
            candidates.insert(dst.clone(), safe.then(|| value.clone()));
        }
        later_writes.insert(dst.clone());
    }
    candidates.into_iter().filter_map(|(dst, value)| value.map(|value| (dst, value))).collect()
}

/// Fold a value through a merge block when every incoming edge assigns the
/// same temporary from the same side-effect-free expression. This extends
/// copy/constant propagation without requiring a complete SSA graph.
fn propagate_convergent_copy(outs: &mut [BlockOut], f: &Function) -> bool {
    let index: HashMap<u64, usize> = f.blocks.iter().enumerate().map(|(i, b)| (b.start, i)).collect();
    let mut incoming: Vec<Vec<usize>> = vec![vec![]; f.blocks.len()];
    for (source, block) in f.blocks.iter().enumerate() {
        for (target, _) in &block.succs {
            if let Some(&ti) = index.get(target) { incoming[ti].push(source); }
        }
    }
    let reaching: Vec<HashMap<String, Ex>> = outs.iter().map(reaching_merge_values).collect();
    let mut any_changed = false;
    let mut merge_order: Vec<usize> = (0..f.blocks.len()).collect();
    merge_order.sort_by_key(|&i| f.blocks[i].start);
    for target in merge_order {
        let preds = &incoming[target];
        if preds.len() < 2 { continue; }
        if preds.iter().any(|&p| f.blocks[p].start >= f.blocks[target].start) { continue; }
        let mut candidate_names = HashSet::new();
        let mut candidate = None;
        for (_, stmt) in &outs[preds[0]].stmts {
            let Stmt::Assign(Ex::Var(dst), _) = stmt else { continue };
            if !(dst.starts_with('v') || dst.starts_with('t')) || !candidate_names.insert(dst.clone()) { continue; }
            let Some(value) = reaching[preds[0]].get(dst) else { continue };
            if preds.iter().skip(1).all(|&pred| reaching[pred].get(dst) == Some(value)) {
                candidate = Some((dst.clone(), value));
                break;
            }
        }
        let Some((dst, value)) = candidate else { continue };
        let mut value_vars = HashMap::new();
        count_vars(&value, &mut value_vars);
        let mut stopped = false;
        let mut changed = false;
        for (_, stmt) in &mut outs[target].stmts {
            if writes_var(stmt, &dst) || value_vars.keys().any(|name| writes_var(stmt, name)) { stopped = true; break; }
            let old = std::mem::replace(stmt, Stmt::Comment(String::new()));
            let new = match old.clone() {
                Stmt::Assign(left, right) => Stmt::Assign(subst(&left, &Ex::Var(dst.clone()), &value), subst(&right, &Ex::Var(dst.clone()), &value)),
                Stmt::Expr(expr) => Stmt::Expr(subst(&expr, &Ex::Var(dst.clone()), &value)),
                Stmt::Comment(text) => Stmt::Comment(text),
            };
            changed |= old != new;
            *stmt = new;
        }
        if !stopped {
            for expression in outs[target].defs.values_mut() {
                let new = subst(expression, &Ex::Var(dst.clone()), &value);
                changed |= *expression != new;
                *expression = new;
            }
            let term = std::mem::replace(&mut outs[target].term, Term::Stop);
            let new = match term.clone() {
                Term::Ret(Some(expr)) => Term::Ret(Some(subst(&expr, &Ex::Var(dst.clone()), &value))),
                Term::Indirect(expr) => Term::Indirect(subst(&expr, &Ex::Var(dst.clone()), &value)),
                Term::Cond { cond, taken, fall } => Term::Cond { cond: subst(&cond, &Ex::Var(dst), &value), taken, fall },
                other => other,
            };
            changed |= term != new;
            outs[target].term = new;
        }
        any_changed |= changed;
    }
    any_changed
}

/// Fold an identical literal assignment through a merge block.  All incoming
/// predecessors must agree on both the temporary and its value.
fn propagate_convergent_constant(outs: &mut [BlockOut], f: &Function) -> bool {
    let index: HashMap<u64, usize> = f.blocks.iter().enumerate().map(|(i, b)| (b.start, i)).collect();
    let mut incoming: Vec<Vec<usize>> = vec![vec![]; f.blocks.len()];
    for (source, block) in f.blocks.iter().enumerate() {
        for (target, _) in &block.succs {
            if let Some(&ti) = index.get(target) { incoming[ti].push(source); }
        }
    }
    let reaching: Vec<HashMap<String, Ex>> = outs.iter().map(reaching_merge_values).collect();
    let mut any_changed = false;
    let mut merge_order: Vec<usize> = (0..f.blocks.len()).collect();
    merge_order.sort_by_key(|&i| f.blocks[i].start);
    for target in merge_order {
        let preds = &incoming[target];
        if preds.len() < 2 { continue; }
        if preds.iter().any(|&p| f.blocks[p].start >= f.blocks[target].start) { continue; }
        let mut candidate_names = HashSet::new();
        let mut candidate = None;
        for (_, stmt) in &outs[preds[0]].stmts {
            let Stmt::Assign(Ex::Var(dst), _) = stmt else { continue };
            if !(dst.starts_with('v') || dst.starts_with('t')) || !candidate_names.insert(dst.clone()) { continue; }
            let Some(value) = reaching[preds[0]].get(dst).and_then(constant_value) else { continue };
            if preds.iter().skip(1).all(|&pred| {
                reaching[pred].get(dst).and_then(constant_value).as_ref() == Some(&value)
            }) {
                candidate = Some((dst.clone(), value));
                break;
            }
        }
        let Some((dst, value)) = candidate else { continue };
        let mut stopped = false;
        let mut changed = false;
        for (_, stmt) in &mut outs[target].stmts {
            if writes_var(stmt, &dst) { stopped = true; break; }
            let old = std::mem::replace(stmt, Stmt::Comment(String::new()));
            let new = match old.clone() {
                Stmt::Assign(left, right) => Stmt::Assign(subst(&left, &Ex::Var(dst.clone()), &value), subst(&right, &Ex::Var(dst.clone()), &value)),
                Stmt::Expr(expr) => Stmt::Expr(subst(&expr, &Ex::Var(dst.clone()), &value)),
                Stmt::Comment(text) => Stmt::Comment(text),
            };
            changed |= old != new;
            *stmt = new;
        }
        if !stopped {
            for expression in outs[target].defs.values_mut() {
                let new = subst(expression, &Ex::Var(dst.clone()), &value);
                changed |= *expression != new;
                *expression = new;
            }
            let term = std::mem::replace(&mut outs[target].term, Term::Stop);
            let new = match term.clone() {
                Term::Ret(Some(expr)) => Term::Ret(Some(subst(&expr, &Ex::Var(dst.clone()), &value))),
                Term::Indirect(expr) => Term::Indirect(subst(&expr, &Ex::Var(dst.clone()), &value)),
                Term::Cond { cond, taken, fall } => Term::Cond { cond: subst(&cond, &Ex::Var(dst), &value), taken, fall },
                other => other,
            };
            changed |= term != new;
            outs[target].term = new;
        }
        any_changed |= changed;
    }
    any_changed
}

/// Replace a two-arm phi at a bounded linear diamond merge with a conditional
/// expression. The arm paths must be forward, single-successor chains with no
/// side entry, and the incoming value maps must remain valid to the merge.
fn propagate_diamond_value(outs: &mut [BlockOut], f: &Function) -> bool {
    let index: HashMap<u64, usize> = f.blocks.iter().enumerate().map(|(i, block)| (block.start, i)).collect();
    let mut incoming: Vec<Vec<usize>> = vec![Vec::new(); f.blocks.len()];
    for (source, block) in f.blocks.iter().enumerate() {
        for (target, _) in &block.succs {
            if let Some(&target_index) = index.get(target) {
                incoming[target_index].push(source);
            }
        }
    }
    const MAX_REACHING_VALUES_PER_BLOCK: usize = 256;
    const MAX_REACHING_NODES_PER_FUNCTION: usize = 65_536;
    let mut reaching = vec![HashMap::<String, Ex>::new(); outs.len()];
    let mut remaining_source_nodes = MAX_REACHING_NODES_PER_FUNCTION;
    let mut source_order: Vec<usize> = (0..outs.len()).collect();
    source_order.sort_by_key(|&block| f.blocks[block].start);
    'source_blocks: for block in source_order {
        let mut candidates: Vec<_> = reaching_merge_values(&outs[block]).into_iter().collect();
        candidates.sort_by(|(left, _), (right, _)| left.cmp(right));
        for (name, value) in candidates {
            let cost = ex_size(&value);
            if cost > 128 || reaching[block].len() >= MAX_REACHING_VALUES_PER_BLOCK { continue; }
            if cost > remaining_source_nodes { break 'source_blocks; }
            remaining_source_nodes -= cost;
            reaching[block].insert(name, value);
        }
    }
    // Carry only identical, side-effect-free temporary definitions across
    // forward CFG edges. This supplies values that reach a conditional block
    // from an earlier basic block, while keeping loop-carried definitions out
    // of this deliberately bounded recovery pass.
    let mut entry_reaching = vec![HashMap::<String, Ex>::new(); f.blocks.len()];
    let mut outgoing_reaching = vec![HashMap::<String, Ex>::new(); f.blocks.len()];
    let mut remaining_reaching_nodes = MAX_REACHING_NODES_PER_FUNCTION;
    let mut stop_reaching = false;
    let mut forward_order: Vec<usize> = (0..f.blocks.len()).collect();
    forward_order.sort_by_key(|&block| f.blocks[block].start);
    for block in forward_order {
        if stop_reaching { break; }
        let predecessors = &incoming[block];
        if !predecessors.is_empty() && predecessors.iter().all(|&pred| f.blocks[pred].start < f.blocks[block].start) {
            let first = predecessors[0];
            let mut names: Vec<_> = outgoing_reaching[first].keys().collect();
            names.sort();
            let mut entry = HashMap::new();
            for name in names.into_iter().take(MAX_REACHING_VALUES_PER_BLOCK) {
                let Some(value) = outgoing_reaching[first].get(name) else { continue };
                if predecessors[1..].iter().all(|&pred| outgoing_reaching[pred].get(name) == Some(value)) {
                    entry.insert(name.clone(), value.clone());
                }
            }
            entry_reaching[block] = entry;
        }

        let written: HashSet<String> = outs[block].stmts.iter().filter_map(|(_, stmt)| match stmt {
            Stmt::Assign(Ex::Var(name), _) => Some(name.clone()),
            _ => None,
        }).collect();
        let written_registers: HashSet<String> = outs[block].defs.keys().map(|register| reg_name(*register)).collect();
        let mut outgoing = entry_reaching[block].clone();
        outgoing.retain(|name, value| {
            if written.contains(name) { return false; }
            let mut inputs = HashMap::new();
            count_vars(value, &mut inputs);
            !inputs.keys().any(|input| written.contains(input) || written_registers.contains(input))
        });
        let mut local_values: Vec<_> = reaching[block].iter().collect();
        local_values.sort_by(|(left, _), (right, _)| left.cmp(right));
        for (name, value) in local_values {
            if outgoing.len() >= MAX_REACHING_VALUES_PER_BLOCK && !outgoing.contains_key(name) { continue; }
            if ex_size(value) > 128 { continue; }
            let mut inputs = HashMap::new();
            count_vars(value, &mut inputs);
            if !inputs.keys().any(|input| written_registers.contains(input)) {
                outgoing.insert(name.clone(), value.clone());
            }
        }
        let node_cost = |values: &HashMap<String, Ex>| {
            values.values().fold(0usize, |total, value| total.saturating_add(ex_size(value)))
        };
        let block_cost = node_cost(&entry_reaching[block]).saturating_add(node_cost(&outgoing));
        if block_cost > remaining_reaching_nodes {
            entry_reaching[block].clear();
            outgoing_reaching[block].clear();
            stop_reaching = true;
            continue;
        }
        remaining_reaching_nodes -= block_cost;
        outgoing_reaching[block] = outgoing;
    }
    let mut changed_any = false;
    let mut remaining_path_checks = 8_192usize;
    for (branch, block) in f.blocks.iter().enumerate() {
        if remaining_path_checks == 0 { break; }
        let (cond, taken, fall) = match outs[branch].term.clone() {
            Term::Cond { cond, taken, fall } => (cond, taken, fall),
            _ => continue,
        };
        if !merge_safe_expression(&cond) { continue; }
        let (Some(&then_index), Some(&else_index)) = (index.get(&taken), index.get(&fall)) else { continue };
        if then_index == else_index || taken <= block.start || fall <= block.start { continue; }
        let forward_chain = |start: usize| {
            let mut chain = vec![start];
            let mut seen = HashSet::from([start]);
            while chain.len() < 33 {
                let current = *chain.last().unwrap();
                if f.blocks[current].succs.len() != 1 { break; }
                let Some(&next) = f.blocks[current].succs.first().and_then(|(target, _)| index.get(target)) else { break };
                if f.blocks[next].start <= f.blocks[current].start || !seen.insert(next) { break; }
                chain.push(next);
            }
            chain
        };
        let then_chain = forward_chain(then_index);
        let else_chain = forward_chain(else_index);
        let mut merge_path: Option<(usize, usize, usize, usize)> = None;
        for then_pos in 1..then_chain.len() {
            for else_pos in 1..else_chain.len() {
                if remaining_path_checks == 0 { break; }
                remaining_path_checks -= 1;
                let target = then_chain[then_pos];
                if target != else_chain[else_pos] { continue; }
                let then_path = &then_chain[..then_pos];
                let else_path = &else_chain[..else_pos];
                let then_pred = *then_path.last().unwrap();
                let else_pred = *else_path.last().unwrap();
                if then_pred == else_pred
                    || incoming[target].len() != 2
                    || !incoming[target].contains(&then_pred)
                    || !incoming[target].contains(&else_pred)
                    || then_path.iter().any(|node| else_path.contains(node))
                { continue; }
                let has_side_entry = |path: &[usize]| path.iter().enumerate().any(|(position, &node)| {
                    incoming[node].len() != 1
                        || !incoming[node].contains(if position == 0 { &branch } else { &path[position - 1] })
                });
                if has_side_entry(then_path) || has_side_entry(else_path) { continue; }
                let candidate = (then_pos + else_pos, then_pos, else_pos, target);
                if merge_path.is_none_or(|current| candidate < current) { merge_path = Some(candidate); }
            }
        }
        let Some((_, then_pos, else_pos, target)) = merge_path else { continue };
        let then_path = &then_chain[..then_pos];
        let else_path = &else_chain[..else_pos];
        let then_pred = *then_path.last().unwrap();
        let else_pred = *else_path.last().unwrap();

            let mut candidates = HashSet::new();
            candidates.extend(outgoing_reaching[then_pred].keys().cloned());
            candidates.extend(outgoing_reaching[else_pred].keys().cloned());
            let mut candidates: Vec<_> = candidates.into_iter().collect();
            candidates.sort();
            for dst in candidates {
                if !(dst.starts_with('v') || dst.starts_with('t')) { continue; }
                let Some(then_value) = outgoing_reaching[then_pred].get(&dst) else { continue };
                let Some(else_value) = outgoing_reaching[else_pred].get(&dst) else { continue };
                if !merge_safe_expression(then_value) || !merge_safe_expression(else_value) { continue; }
                let then_value = fold_expression(then_value.clone());
                let else_value = fold_expression(else_value.clone());
                if then_value == else_value { continue; }
                let value = Ex::Tern(Box::new(cond.clone()), Box::new(then_value.clone()), Box::new(else_value.clone()));

                // The condition is re-evaluated at the merge, so its inputs
                // must survive every block on either arm. The outgoing value
                // maps already kill candidates whose inputs change along an
                // arm path.
                let arm_writes_inputs = |path: &[usize], inputs: &HashMap<String, usize>| {
                    path.iter().any(|&arm| inputs.keys().any(|name| {
                        outs[arm].stmts.iter().any(|(_, stmt)| writes_var(stmt, name))
                            || outs[arm].defs.keys().any(|register| reg_name(*register).as_str() == name.as_str())
                    }))
                };
                let mut condition_inputs = HashMap::new();
                count_vars(&cond, &mut condition_inputs);
                if arm_writes_inputs(then_path, &condition_inputs)
                    || arm_writes_inputs(else_path, &condition_inputs)
                {
                    continue;
                }

                let used = outs[target].stmts.iter().any(|(_, stmt)| match stmt {
                    Stmt::Assign(left, right) => mentions(left, &Ex::Var(dst.clone())) || mentions(right, &Ex::Var(dst.clone())),
                    Stmt::Expr(expr) => mentions(expr, &Ex::Var(dst.clone())),
                    Stmt::Comment(_) => false,
                }) || outs[target].defs.values().any(|expr| mentions(expr, &Ex::Var(dst.clone())))
                    || match &outs[target].term {
                        Term::Ret(Some(expr)) | Term::Indirect(expr) => mentions(expr, &Ex::Var(dst.clone())),
                        Term::Cond { cond, .. } => mentions(cond, &Ex::Var(dst.clone())),
                        _ => false,
                    };
                if !used { continue; }

                let mut stopped = false;
                let mut changed = false;
                for (_, stmt) in &mut outs[target].stmts {
                    if writes_var(stmt, &dst) { stopped = true; break; }
                    let old = std::mem::replace(stmt, Stmt::Comment(String::new()));
                    let new = match old.clone() {
                        Stmt::Assign(left, right) => Stmt::Assign(
                            subst(&left, &Ex::Var(dst.clone()), &value),
                            subst(&right, &Ex::Var(dst.clone()), &value),
                        ),
                        Stmt::Expr(expr) => Stmt::Expr(subst(&expr, &Ex::Var(dst.clone()), &value)),
                        Stmt::Comment(text) => Stmt::Comment(text),
                    };
                    changed |= old != new;
                    *stmt = new;
                }
                if !stopped {
                    for expression in outs[target].defs.values_mut() {
                        let new = subst(expression, &Ex::Var(dst.clone()), &value);
                        changed |= *expression != new;
                        *expression = new;
                    }
                    let term = std::mem::replace(&mut outs[target].term, Term::Stop);
                    let new = match term.clone() {
                        Term::Ret(Some(expr)) => Term::Ret(Some(subst(&expr, &Ex::Var(dst.clone()), &value))),
                        Term::Indirect(expr) => Term::Indirect(subst(&expr, &Ex::Var(dst.clone()), &value)),
                        Term::Cond { cond, taken, fall } => Term::Cond {
                            cond: subst(&cond, &Ex::Var(dst.clone()), &value), taken, fall,
                        },
                        other => other,
                    };
                    changed |= term != new;
                    outs[target].term = new;
                }
                changed_any |= changed;
            }
    }
    changed_any
}

fn inline_adjacent_call_temp(o: &mut BlockOut) {
    let mut i = 0;
    while i + 1 < o.stmts.len() {
        let (tmp, call) = match &o.stmts[i].1 {
            Stmt::Assign(Ex::Var(tmp), Ex::Call(_, _)) if tmp.starts_with('v') || tmp.starts_with('t') => (tmp.clone(), o.stmts[i].1.clone()),
            _ => { i += 1; continue; }
        };
        let (left, used) = match &o.stmts[i + 1].1 {
            Stmt::Assign(left, Ex::Var(used)) if used == &tmp && !mentions(left, &Ex::Var(tmp.clone())) => (left.clone(), used.clone()),
            _ => { i += 1; continue; }
        };
        let later_use = o.stmts[i + 2..].iter().any(|(_, stmt)| match stmt {
            Stmt::Assign(l, r) => mentions(l, &Ex::Var(tmp.clone())) || mentions(r, &Ex::Var(tmp.clone())),
            Stmt::Expr(e) => mentions(e, &Ex::Var(tmp.clone())),
            Stmt::Comment(_) => false,
        }) || match &o.term {
            Term::Ret(Some(e)) | Term::Indirect(e) => mentions(e, &Ex::Var(tmp.clone())),
            Term::Cond { cond, .. } => mentions(cond, &Ex::Var(tmp.clone())),
            _ => false,
        };
        if later_use {
            i += 1;
            continue;
        }
        o.stmts[i].1 = Stmt::Comment(String::new());
        o.stmts[i + 1].1 = Stmt::Assign(left, match call { Stmt::Assign(_, rhs) => rhs, _ => unreachable!() });
        let _ = used;
        i += 1;
    }
}

fn fold_constant_term(o: &mut BlockOut) {
    if let Term::Cond { cond, taken, fall } = &o.term {
        if let Some(Ex::Num(value)) = constant_value(cond) {
            o.term = Term::Jmp(if value != 0 { *taken } else { *fall });
        }
    }
}

fn typed_call_value(proto: Option<&crate::protos::Proto>, call: Ex) -> Ex {
    match proto.map(|p| p.ret.trim()) {
        Some(ret) if ret.ends_with('*') => Ex::CastOwned(ret.to_string(), Box::new(call)),
        _ => call,
    }
}

fn count_vars(e: &Ex, m: &mut HashMap<String, usize>) {
    match e {
        Ex::Var(v) => *m.entry(v.clone()).or_default() += 1,
        Ex::Bin(_, a, b) => {
            count_vars(a, m);
            count_vars(b, m)
        }
        Ex::Un(_, a) | Ex::Cast(_, a) | Ex::CastOwned(_, a) | Ex::Deref(a, _) => count_vars(a, m),
        Ex::Call(f, args) => {
            count_vars(f, m);
            args.iter().for_each(|a| count_vars(a, m))
        }
        Ex::Tern(a, b, c) => {
            count_vars(a, m);
            count_vars(b, m);
            count_vars(c, m)
        }
        _ => {}
    }
}

fn is_generated_temp(name: &str) -> bool {
    if !(name.starts_with('v') || name.starts_with('t')) { return false; }
    let suffix = &name[1..];
    !suffix.is_empty() && suffix.chars().all(|ch| ch.is_ascii_digit())
}

fn add_temp_uses(expr: &Ex, uses: &mut HashSet<String>) {
    let mut counts = HashMap::new();
    count_vars(expr, &mut counts);
    uses.extend(counts.into_keys().filter(|name| is_generated_temp(name)));
}

fn add_term_temp_uses(term: &Term, uses: &mut HashSet<String>) {
    match term {
        Term::Ret(Some(expr)) | Term::Indirect(expr) => add_temp_uses(expr, uses),
        Term::Cond { cond, .. } => add_temp_uses(cond, uses),
        _ => {}
    }
}

/// Remove dead generated temporaries with CFG liveness. A function-wide use
/// count keeps a value alive even when every path from its definition to that
/// use overwrites it first; successor liveness proves those paths separately.
fn remove_cfg_dead_temps(
    outs: &mut [BlockOut],
    successors: &[Vec<usize>],
    materialized: &[Vec<(u8, Ex)>],
) {
    // Keep the additional set-based fixed point bounded on unusually large
    // functions; the conservative function-wide cleanup still handles those.
    if outs.len() > 512 { return; }
    let mut block_uses = vec![HashSet::new(); outs.len()];
    let mut block_defs = vec![HashSet::new(); outs.len()];
    for (block, out) in outs.iter().enumerate() {
        let (uses, defs) = (&mut block_uses[block], &mut block_defs[block]);
        for (_, stmt) in &out.stmts {
            match stmt {
                Stmt::Assign(Ex::Var(dst), value) if is_generated_temp(dst) => {
                    let mut rhs_uses = HashSet::new();
                    add_temp_uses(value, &mut rhs_uses);
                    uses.extend(rhs_uses.difference(defs).cloned());
                    defs.insert(dst.clone());
                }
                Stmt::Assign(left, right) => {
                    let mut stmt_uses = HashSet::new();
                    add_temp_uses(left, &mut stmt_uses);
                    add_temp_uses(right, &mut stmt_uses);
                    uses.extend(stmt_uses.difference(defs).cloned());
                }
                Stmt::Expr(expr) => {
                    let mut stmt_uses = HashSet::new();
                    add_temp_uses(expr, &mut stmt_uses);
                    uses.extend(stmt_uses.difference(defs).cloned());
                }
                Stmt::Comment(_) => {}
            }
        }
        let mut term_uses = HashSet::new();
        add_term_temp_uses(&out.term, &mut term_uses);
        uses.extend(term_uses.difference(defs).cloned());
    }

    let mut live_in = vec![HashSet::new(); outs.len()];
    loop {
        let mut changed = false;
        for block in (0..outs.len()).rev() {
            let mut live_out = HashSet::new();
            for successor in &successors[block] {
                if let Some(live) = live_in.get(*successor) {
                    live_out.extend(live.iter().cloned());
                }
            }
            for (_, expr) in &materialized[block] {
                add_temp_uses(expr, &mut live_out);
            }
            let mut next = block_uses[block].clone();
            next.extend(live_out.difference(&block_defs[block]).cloned());
            if next != live_in[block] {
                live_in[block] = next;
                changed = true;
            }
        }
        if !changed { break; }
    }

    for block in (0..outs.len()).rev() {
        let mut live = HashSet::new();
        for successor in &successors[block] {
            if let Some(successor_live) = live_in.get(*successor) {
                live.extend(successor_live.iter().cloned());
            }
        }
        for (_, expr) in &materialized[block] {
            add_temp_uses(expr, &mut live);
        }
        add_term_temp_uses(&outs[block].term, &mut live);

        let mut kept = Vec::with_capacity(outs[block].stmts.len());
        for (address, mut stmt) in outs[block].stmts.drain(..).rev() {
            match &mut stmt {
                Stmt::Assign(Ex::Var(dst), value) if is_generated_temp(dst) => {
                    if !live.contains(dst) {
                        if observable_eval(value) {
                            let expression = value.clone();
                            add_temp_uses(&expression, &mut live);
                            stmt = Stmt::Expr(expression);
                            kept.push((address, stmt));
                        }
                        continue;
                    }
                    live.remove(dst);
                    add_temp_uses(value, &mut live);
                }
                Stmt::Assign(left, right) => {
                    if !matches!(left, Ex::Var(_)) {
                        add_temp_uses(left, &mut live);
                    }
                    add_temp_uses(right, &mut live);
                }
                Stmt::Expr(expr) => add_temp_uses(expr, &mut live),
                Stmt::Comment(_) => {}
            }
            kept.push((address, stmt));
        }
        kept.reverse();
        outs[block].stmts = kept;
    }
}

fn observable_eval(e: &Ex) -> bool {
    match e {
        // Keep calls and memory reads when their result is unused: the former
        // can change program state, and a dereference may target volatile data.
        Ex::Call(..) | Ex::Deref(..) | Ex::Raw(..) => true,
        Ex::Bin("/" | "%", _, _) => true,
        Ex::Bin(_, a, b) => observable_eval(a) || observable_eval(b),
        Ex::Un(_, a) | Ex::Cast(_, a) | Ex::CastOwned(_, a) => observable_eval(a),
        Ex::Tern(a, b, c) => observable_eval(a) || observable_eval(b) || observable_eval(c),
        Ex::Num(_) | Ex::Var(_) => false,
    }
}

// ------------------------------------------------------------------ registers

const GPR: [&str; 16] =
    ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
const RAX: u8 = 0;
const RDX: u8 = 2;
const RSP: u8 = 4;
const RBP: u8 = 5;

fn reg_index(r: Register) -> Option<u8> {
    if r == Register::None {
        return None;
    }
    if r.is_gpr() {
        return Some(r.full_register().number() as u8);
    }
    if r.is_xmm() || r.is_ymm() || r.is_zmm() {
        return Some(16 + (r.number() as u8 % 16));
    }
    None
}

/// Register file of the CPU being decompiled (x86 by default).
#[derive(Clone)]
pub struct Abi {
    pub names: Vec<String>,
    pub word_bytes: u8,
    pub ret: u8,
    pub integer_ret: u8,
    pub sp: u8,
    pub args: Vec<u8>,
    pub float_args: Vec<u8>,
    pub hard_float: bool,
    pub float_abi: u8,
    pub caller_saved: Vec<u8>,
    pub callee_saved: Vec<u8>,
    pub x86: bool,
}

thread_local! {
    static ABI: std::cell::RefCell<Option<Abi>> = const { std::cell::RefCell::new(None) };
}

fn abi_ret() -> u8 {
    ABI.with(|a| a.borrow().as_ref().map(|x| x.ret).unwrap_or(RAX))
}
fn abi_sp() -> u8 {
    ABI.with(|a| a.borrow().as_ref().map(|x| x.sp).unwrap_or(RSP))
}
fn reg_by_name(n: &str) -> Option<u8> {
    ABI.with(|a| match a.borrow().as_ref() {
        Some(x) if !x.x86 => {
            if let Some(i) = n.strip_prefix('f').and_then(|v| v.parse::<u8>().ok()).filter(|i| *i < 32) {
                Some(64 + i)
            } else {
                x.names.iter().position(|g| g == n).map(|i| i as u8)
            }
        }
        _ => GPR.iter().position(|g| *g == n).map(|i| i as u8),
    })
}

fn reg_name(i: u8) -> String {
    if (64..128).contains(&i) {
        return format!("f{}", i - 64);
    }
    let custom = ABI.with(|a| a.borrow().as_ref().filter(|x| !x.x86).and_then(|x| x.names.get(i as usize).cloned()));
    if let Some(n) = custom {
        return n;
    }
    if i < 16 {
        GPR[i as usize].to_string()
    } else {
        format!("xmm{}", i - 16)
    }
}

fn x86_dwarf_register_name(arch: crate::loader::Arch, dwarf_register: u16) -> Option<String> {
    let gpr = match arch {
        crate::loader::Arch::X64 => match dwarf_register {
            0 => "rax", 1 => "rdx", 2 => "rcx", 3 => "rbx",
            4 => "rsp", 5 => "rbp", 6 => "rsi", 7 => "rdi",
            8..=15 => return Some(format!("r{}", dwarf_register)),
            _ => return match dwarf_register {
                17..=32 => Some(format!("xmm{}", dwarf_register - 17)),
                _ => None,
            },
        },
        crate::loader::Arch::X86 | crate::loader::Arch::X16 => match dwarf_register {
            0 => "rax", 1 => "rcx", 2 => "rdx", 3 => "rbx",
            4 => "rsp", 5 => "rbp", 6 => "rsi", 7 => "rdi",
            21..=28 => return Some(format!("xmm{}", dwarf_register - 21)),
            _ => return None,
        },
        _ => return None,
    };
    Some(gpr.to_string())
}

/// Map DWARF register numbers to the shared pseudocode register names. The
/// mappings below are limited to the architectural register sets Lens tracks;
/// unsupported vector and control registers remain unnamed.
fn dwarf_register_name(arch: crate::loader::Arch, register: u16) -> Option<String> {
    use crate::loader::Arch;
    match arch {
        Arch::X64 | Arch::X86 | Arch::X16 => x86_dwarf_register_name(arch, register),
        Arch::Arm64 => match register {
            0..=28 => Some(format!("x{register}")),
            29 => Some("fp".into()),
            30 => Some("lr".into()),
            31 => Some("sp".into()),
            64..=95 => Some(format!("v{}", register - 64)),
            _ => None,
        },
        Arch::Arm32 | Arch::Thumb => match register {
            0..=10 => Some(format!("r{register}")),
            11 => Some("fp".into()),
            12 => Some("ip".into()),
            13 => Some("sp".into()),
            14 => Some("lr".into()),
            15 => Some("pc".into()),
            _ => None,
        },
        Arch::RiscV32 | Arch::RiscV64 => match register {
            0..=31 => generic::abi_for(arch).names.get(register as usize).cloned(),
            32..=63 => Some(format!("f{}", register - 32)),
            _ => None,
        },
        Arch::Sparc32 | Arch::Sparc64 => (0..32).contains(&register).then(|| generic::abi_for(arch).names[register as usize].clone()),
        Arch::SysZ64 => (0..32).contains(&register).then(|| generic::abi_for(arch).names[register as usize].clone()),
        Arch::Mips32 | Arch::Mips64 | Arch::Ppc32 | Arch::Ppc64 | Arch::M68k => {
            if register < 32 {
                generic::abi_for(arch).names.get(register as usize).cloned()
            } else if matches!(arch, Arch::Mips32 | Arch::Mips64 | Arch::Ppc32 | Arch::Ppc64) && (32..64).contains(&register) {
                Some(format!("f{}", register - 32))
            } else {
                None
            }
        }
        Arch::Bpf => (register <= 10).then(|| format!("r{register}")),
        Arch::M680x => None,
        Arch::Other => None,
    }
}

fn dwarf_frame_register(arch: crate::loader::Arch) -> Option<u16> {
    use crate::loader::Arch;
    match arch {
        Arch::Arm64 => Some(29),
        Arch::Arm32 | Arch::Thumb => Some(11),
        Arch::RiscV32 | Arch::RiscV64 => Some(8),
        Arch::Mips32 | Arch::Mips64 => Some(30),
        Arch::Ppc32 | Arch::Ppc64 => Some(31),
        Arch::M68k => Some(14),
        Arch::Sparc32 | Arch::Sparc64 => Some(30),
        Arch::SysZ64 => Some(11),
        _ => None,
    }
}

fn argument_variable(index: usize, registers: &[String]) -> String {
    registers.get(index).cloned().unwrap_or_else(|| format!("a{}", index + 1))
}

fn parameter_index(name: &str) -> Option<usize> {
    let number = name.strip_prefix('a')?.parse::<usize>().ok()?;
    number.checked_sub(1)
}

fn is_callee_saved(i: u8, conv: CallConv) -> bool {
    match conv {
        CallConv::Win64 => matches!(i, 3 | 5 | 6 | 7 | 12 | 13 | 14 | 15),
        _ => matches!(i, 3 | 5 | 12 | 13 | 14 | 15) || (matches!(conv, CallConv::Cdecl32 | CallConv::Fastcall32 | CallConv::Delphi32) && matches!(i, 6 | 7)),
    }
}

// ------------------------------------------------------------------ statements

#[derive(Clone, PartialEq, Debug)]
enum Stmt {
    Assign(Ex, Ex),
    Expr(Ex),
    Comment(String),
}

#[derive(Clone, Debug)]
enum Flags {
    None,
    Cmp(Ex, Ex),
    UCmp(Ex, Ex),
    /// Result of an operation: zero / sign tests apply to it.
    Op(Ex),
    /// SPARC SMULcc/UMULcc use N/Z from the low product word and define V/C as zero.
    SparcMultiply { result: Ex },
    /// SPARC SDIVcc/UDIVcc use the saturated quotient for N/Z, overflow for V, and zero C.
    SparcDivide { result: Ex, overflow: Ex },
    /// SPARC ADDcc/SUBcc update both ICC and XCC on V9; `width` selects the
    /// 32-bit ICC view or the 64-bit XCC view for the following branch.
    SparcArithmetic { lhs: Ex, rhs: Ex, result: Ex, subtract: bool, carry_in: Option<Ex>, width: u8 },
    /// SPARC logical condition-setting forms update N/Z and clear V/C.
    SparcLogical { result: Ex, width: u8 },
    /// SystemZ logical addition has four condition codes (zero/nonzero crossed
    /// with carry/no-carry), which cannot be represented by a result sign test.
    SysZLogicalAdd { lhs: Ex, rhs: Ex, result: Ex, width: u8 },
    /// SystemZ add-with-carry includes bit 18 of the prior condition code.
    SysZLogicalAddCarry { lhs: Ex, rhs: Ex, carry_in: Ex, result: Ex, width: u8 },
    /// SystemZ signed arithmetic reports zero, sign, and signed overflow.
    SysZSignedArithmetic { lhs: Ex, rhs: Ex, result: Ex, width: u8, subtract: bool },
    /// SystemZ checked multiply reports zero/sign or a signed product overflow.
    SysZSignedMultiply { result: Ex, width: u8, overflow: Ex },
    /// SystemZ arithmetic left shifts report the signed result or shift overflow.
    SysZArithmeticShiftLeft { result: Ex, width: u8, overflow: Ex },
    /// SystemZ logical subtraction reports borrow and zero as distinct CCs.
    SysZLogicalSub { lhs: Ex, rhs: Ex, result: Ex, width: u8 },
    /// SystemZ subtract-with-borrow includes the inverse of bit 18 of the prior CC.
    SysZLogicalSubBorrow { lhs: Ex, rhs: Ex, borrow_in: Ex, result: Ex, width: u8 },
    /// SystemZ logical register instructions report only zero or nonzero.
    SysZLogicalResult { result: Ex },
    /// SystemZ TRT reports zero for no match, one for a match with trailing
    /// bytes, and two for a match on the final byte.
    SysZTranslateTest { result: Ex },
    /// SystemZ TM-family instructions use CC0/CC1/CC3; the halfword register
    /// forms can also use CC2 when mixed selected bits start with one.
    SysZTestMask { result: Ex, cc2_possible: bool },
    /// SystemZ BFP arithmetic/compare snapshots its four-way CC classification.
    SysZFloatingCondition { code: Ex },
    /// AArch64 conditional compares can either set flags from an add/subtract
    /// or install the encoded fallback NZCV bits.
    A64Nzcv { n: Ex, z: Ex, c: Ex, v: Ex },
}

#[derive(Clone, PartialEq, Debug)]
enum Term {
    Ret(Option<Ex>),
    Jmp(u64),
    Cond { cond: Ex, taken: u64, fall: u64 },
    Indirect(Ex),
    Fall(u64),
    Stop,
}

struct BlockOut {
    stmts: Vec<(u64, Stmt)>,
    defs: BTreeMap<u8, Ex>,
    uses: BTreeSet<u8>,
    term: Term,
    term_addr: u64,
}

fn enum_const_int(e: &Ex) -> Option<i64> {
    match e {
        Ex::Num(value) => Some(*value),
        Ex::Cast(_, value) | Ex::CastOwned(_, value) => enum_const_int(value),
        Ex::Un("+", value) => enum_const_int(value),
        Ex::Un("-", value) => enum_const_int(value)?.checked_neg(),
        Ex::Un("~", value) => Some(!enum_const_int(value)?),
        Ex::Un("!", value) => Some((enum_const_int(value)? == 0) as i64),
        Ex::Tern(condition, yes, no) => if enum_const_int(condition)? != 0 { enum_const_int(yes) } else { enum_const_int(no) },
        Ex::Bin(op, left, right) => {
            let (left, right) = (enum_const_int(left)?, enum_const_int(right)?);
            match *op {
                "+" => left.checked_add(right),
                "-" => left.checked_sub(right),
                "|" => Some(left | right),
                "&" => Some(left & right),
                "^" => Some(left ^ right),
                "*" => left.checked_mul(right),
                "/" => left.checked_div(right),
                "%" => left.checked_rem(right),
                "<<" => left.checked_shl(right.try_into().ok()?),
                ">>" => left.checked_shr(right.try_into().ok()?),
                "&&" => Some((left != 0 && right != 0) as i64),
                "||" => Some((left != 0 || right != 0) as i64),
                "==" => Some((left == right) as i64),
                "!=" => Some((left != right) as i64),
                "<" => Some((left < right) as i64),
                "<=" => Some((left <= right) as i64),
                ">" => Some((left > right) as i64),
                ">=" => Some((left >= right) as i64),
                _ => None,
            }
        }
        _ => None,
    }
}

fn enum_var_source(e: &Ex, vars: &HashMap<String, String>, current_name: &str, enum_return: Option<&str>) -> Option<String> {
    match e {
        Ex::Var(name) => vars.get(name).cloned(),
        Ex::Cast(_, inner) | Ex::CastOwned(_, inner) => enum_var_source(inner, vars, current_name, enum_return),
        // Keep enum identity through integer unary transforms such as bitwise complement.
        Ex::Un("+" | "-" | "~", inner) => enum_var_source(inner, vars, current_name, enum_return),
        Ex::Tern(_, yes, no) => {
            let ty = enum_var_source(yes, vars, current_name, enum_return)?;
            (enum_var_source(no, vars, current_name, enum_return).as_deref() == Some(ty.as_str())).then_some(ty)
        }
        Ex::Bin(op, left, right) if matches!(*op, "+" | "-" | "|" | "&" | "^" | "<<" | ">>") => {
            if let Some(ty) = enum_var_source(left, vars, current_name, enum_return) {
                enum_const_int(right).is_some().then_some(ty)
            } else if let Some(ty) = enum_var_source(right, vars, current_name, enum_return) {
                enum_const_int(left).is_some().then_some(ty)
            } else { None }
        }
        Ex::Call(function, _) => match &**function {
            Ex::Var(name) => crate::protos::find(name).and_then(|p| p.ret.trim().strip_prefix("enum ").map(str::to_string)).or_else(|| (name == current_name).then(|| enum_return.map(str::to_string)).flatten()),
            _ => None,
        },
        _ => None,
    }
}

fn infer_enum_vars(outs: &[BlockOut], seed: &HashMap<String, String>, current_name: &str, enum_return: Option<&str>) -> HashMap<String, String> {
    let mut vars = seed.clone();
    let max_passes = outs
        .iter()
        .map(|block| block.stmts.len().saturating_add(block.defs.len()))
        .sum::<usize>()
        .max(1);
    for _ in 0..max_passes {
        let mut definitions: HashMap<String, Vec<Option<String>>> = HashMap::new();
        for block in outs {
            for (_, stmt) in &block.stmts {
                if let Stmt::Assign(Ex::Var(dst), rhs) = stmt {
                    let source = enum_var_source(rhs, &vars, current_name, enum_return);
                    definitions.entry(dst.clone()).or_default().push(source);
                }
            }
            for (register, value) in &block.defs {
                let dst = reg_name(*register);
                let source = enum_var_source(value, &vars, current_name, enum_return);
                definitions.entry(dst).or_default().push(source);
            }
        }
        let mut inferred = seed.clone();
        for (dst, candidates) in definitions {
            inferred.remove(&dst);
            let unanimous = candidates.first().and_then(Option::as_ref).cloned().filter(|first| {
                candidates.iter().all(|candidate| candidate.as_ref() == Some(first))
            });
            if let Some(ty) = unanimous {
                inferred.insert(dst, ty);
            }
        }
        if inferred == vars { break; }
        vars = inferred;
    }
    vars
}

#[derive(Clone)]
pub struct DLine {
    pub text: String,
    pub addr: u64,
    pub indent: usize,
    /// Machine instruction address that contributed this pseudocode line, when known.
    pub pc_addr: Option<u64>,
}

pub struct Decompiled {
    pub lines: Vec<DLine>,
    /// Explicit or body-inferred function return type, if known.
    pub return_type: Option<String>,
}

fn sysz_cc_carry_bit(fl: &Flags) -> Ex {
    use ConditionCode as C;
    if matches!(fl, Flags::None) {
        return Ex::Raw("__sysz_cc_carry()".into());
    }
    if let Flags::SysZLogicalSub { lhs, rhs, width, .. } = fl {
        let ty = if *width == 4 { "uint32_t" } else { "uint64_t" };
        return Ex::Bin(">=", Box::new(Ex::Cast(ty, Box::new(lhs.clone()))), Box::new(Ex::Cast(ty, Box::new(rhs.clone()))));
    }
    if let Flags::SysZLogicalSubBorrow { lhs, rhs, borrow_in, width, .. } = fl {
        let ty = if *width == 4 { "uint32_t" } else { "uint64_t" };
        let lhs = Ex::Cast(ty, Box::new(lhs.clone()));
        let rhs = Ex::Cast(ty, Box::new(rhs.clone()));
        let borrowed = Ex::Bin("||", Box::new(Ex::Bin("<", Box::new(lhs.clone()), Box::new(rhs.clone()))), Box::new(Ex::Bin("&&", Box::new(borrow_in.clone()), Box::new(Ex::Bin("==", Box::new(lhs), Box::new(rhs))))));
        return Ex::Un("!", Box::new(borrowed));
    }
    Ex::Bin("||", Box::new(cc_expr(C::g, fl)), Box::new(cc_expr(C::o, fl)))
}

fn cc_expr(cc: ConditionCode, fl: &Flags) -> Ex {
    use ConditionCode as C;
    if let Flags::SparcMultiply { result } = fl {
        let zero = Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(0)));
        let negative = Ex::Bin("<", Box::new(Ex::Cast("int32_t", Box::new(result.clone()))), Box::new(Ex::Num(0)));
        let positive = Ex::Un("!", Box::new(Ex::Bin("||", Box::new(zero.clone()), Box::new(negative.clone()))));
        return match cc {
            C::e => zero.clone(),
            C::ne => Ex::Un("!", Box::new(zero.clone())),
            C::l | C::s | C::np => negative,
            C::g => positive,
            C::le => Ex::Bin("||", Box::new(zero), Box::new(negative)),
            C::ge | C::ns | C::p => Ex::Un("!", Box::new(negative)),
            C::b => Ex::Num(0),
            C::ae | C::no => Ex::Num(1),
            C::be => Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(0))),
            C::a => Ex::Un("!", Box::new(Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(0))))),
            C::o => Ex::Num(0),
            _ => Ex::Raw(format!("/* unsupported SPARC multiply condition {:?} */ cond", cc)),
        };
    }
    if let Flags::SparcDivide { result, overflow } = fl {
        let zero = Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(0)));
        let negative = Ex::Bin("<", Box::new(Ex::Cast("int32_t", Box::new(result.clone()))), Box::new(Ex::Num(0)));
        let less = Ex::Bin("^", Box::new(negative.clone()), Box::new(overflow.clone()));
        let greater = Ex::Un("!", Box::new(Ex::Bin("||", Box::new(zero.clone()), Box::new(less.clone()))));
        return match cc {
            C::e => zero.clone(),
            C::ne => Ex::Un("!", Box::new(zero.clone())),
            C::l | C::np => less,
            C::s => negative,
            C::g => greater,
            C::le => Ex::Bin("||", Box::new(zero), Box::new(less)),
            C::ge => Ex::Un("!", Box::new(less)),
            C::ns | C::p => Ex::Un("!", Box::new(negative)),
            C::b => Ex::Num(0),
            C::ae | C::no => Ex::Num(1),
            C::be => Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(0))),
            C::a => Ex::Un("!", Box::new(Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(0))))),
            C::o => overflow.clone(),
            _ => Ex::Raw(format!("/* unsupported SPARC divide condition {:?} */ cond", cc)),
        };
    }
    if let Flags::SparcArithmetic { lhs, rhs, result, subtract, carry_in, width } = fl {
        let unsigned_ty = if *width == 4 { "uint32_t" } else { "uint64_t" };
        let signed_ty = if *width == 4 { "int32_t" } else { "int64_t" };
        let lhs = Ex::Cast(unsigned_ty, Box::new(lhs.clone()));
        let rhs = Ex::Cast(unsigned_ty, Box::new(rhs.clone()));
        let result = Ex::Cast(unsigned_ty, Box::new(result.clone()));
        let zero = Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(0)));
        let lhs_negative = Ex::Bin("<", Box::new(Ex::Cast(signed_ty, Box::new(lhs.clone()))), Box::new(Ex::Num(0)));
        let rhs_negative = Ex::Bin("<", Box::new(Ex::Cast(signed_ty, Box::new(rhs.clone()))), Box::new(Ex::Num(0)));
        let result_negative = Ex::Bin("<", Box::new(Ex::Cast(signed_ty, Box::new(result.clone()))), Box::new(Ex::Num(0)));
        let same_sign = Ex::Bin("==", Box::new(lhs_negative.clone()), Box::new(rhs_negative.clone()));
        let different_sign = Ex::Bin("!=", Box::new(lhs_negative.clone()), Box::new(rhs_negative.clone()));
        let result_changed_sign = Ex::Bin("!=", Box::new(lhs_negative.clone()), Box::new(result_negative.clone()));
        let overflow = if let Some(carry_in) = carry_in {
            Ex::Call(Box::new(var(&format!("__sparc_{}x_overflow{}", if *subtract { "sub" } else { "add" }, width * 8))), vec![lhs.clone(), rhs.clone(), carry_in.clone()])
        } else if *subtract {
            Ex::Bin("&&", Box::new(different_sign), Box::new(result_changed_sign))
        } else {
            Ex::Bin("&&", Box::new(same_sign), Box::new(result_changed_sign))
        };
        let carry = if *subtract {
            let borrow = Ex::Bin("<", Box::new(lhs.clone()), Box::new(rhs.clone()));
            if let Some(carry_in) = carry_in {
                Ex::Bin("||", Box::new(borrow), Box::new(Ex::Bin("&&", Box::new(carry_in.clone()), Box::new(Ex::Bin("==", Box::new(lhs.clone()), Box::new(rhs.clone()))))))
            } else { borrow }
        } else {
            if let Some(carry_in) = carry_in {
                if *width == 4 {
                    let sum = Ex::Bin("+", Box::new(Ex::Bin("+", Box::new(Ex::Cast("uint64_t", Box::new(lhs.clone()))), Box::new(Ex::Cast("uint64_t", Box::new(rhs.clone()))))), Box::new(carry_in.clone()));
                    Ex::Bin(">", Box::new(sum), Box::new(Ex::Num(0xffff_ffff)))
                } else {
                    let max = Ex::Cast("uint64_t", Box::new(Ex::Num(-1)));
                    let headroom = Ex::Bin("-", Box::new(max.clone()), Box::new(rhs.clone()));
                    let base = Ex::Bin(">", Box::new(lhs.clone()), Box::new(headroom));
                    let sum = Ex::Bin("+", Box::new(lhs.clone()), Box::new(rhs.clone()));
                    Ex::Bin("||", Box::new(base), Box::new(Ex::Bin("&&", Box::new(carry_in.clone()), Box::new(Ex::Bin("==", Box::new(sum), Box::new(Ex::Cast("uint64_t", Box::new(Ex::Num(-1)))))))))
                }
            } else {
                let max = if *width == 4 { Ex::Num(0xffff_ffff) } else { Ex::Cast("uint64_t", Box::new(Ex::Num(-1))) };
                Ex::Bin(">", Box::new(lhs.clone()), Box::new(Ex::Bin("-", Box::new(max), Box::new(rhs.clone()))))
            }
        };
        let less = Ex::Bin("!=", Box::new(result_negative.clone()), Box::new(overflow.clone()));
        let equal_sign = Ex::Bin("==", Box::new(result_negative.clone()), Box::new(overflow.clone()));
        let nonzero = Ex::Un("!", Box::new(zero.clone()));
        let either = |a, b| Ex::Bin("||", Box::new(a), Box::new(b));
        let both = |a, b| Ex::Bin("&&", Box::new(a), Box::new(b));
        return match cc {
            C::e => zero,
            C::ne => nonzero.clone(),
            C::l => less.clone(),
            C::ge => equal_sign,
            C::le => either(zero.clone(), less),
            C::g => both(nonzero, equal_sign),
            C::b => carry.clone(),
            C::ae => Ex::Un("!", Box::new(carry.clone())),
            C::be => either(carry.clone(), zero),
            C::a => both(Ex::Un("!", Box::new(carry)), nonzero),
            C::s => result_negative.clone(),
            C::ns => Ex::Un("!", Box::new(result_negative)),
            C::o => overflow,
            C::no => Ex::Un("!", Box::new(overflow)),
            _ => Ex::Raw(format!("/* unsupported SPARC arithmetic condition {:?} */ cond", cc)),
        };
    }
    if let Flags::SparcLogical { result, width } = fl {
        let unsigned_ty = if *width == 4 { "uint32_t" } else { "uint64_t" };
        let signed_ty = if *width == 4 { "int32_t" } else { "int64_t" };
        let result = Ex::Cast(unsigned_ty, Box::new(result.clone()));
        let zero = Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(0)));
        let negative = Ex::Bin("<", Box::new(Ex::Cast(signed_ty, Box::new(result))), Box::new(Ex::Num(0)));
        let nonzero = Ex::Un("!", Box::new(zero.clone()));
        let either = |a, b| Ex::Bin("||", Box::new(a), Box::new(b));
        let both = |a, b| Ex::Bin("&&", Box::new(a), Box::new(b));
        return match cc {
            C::e => zero,
            C::ne => nonzero.clone(),
            C::l | C::s => negative.clone(),
            C::ge | C::ns => Ex::Un("!", Box::new(negative.clone())),
            C::le => either(zero.clone(), negative),
            C::g => both(nonzero, Ex::Un("!", Box::new(negative))),
            C::b | C::o => Ex::Num(0),
            C::ae | C::no => Ex::Num(1),
            C::be => zero,
            C::a => nonzero,
            _ => Ex::Raw(format!("/* unsupported SPARC logical condition {:?} */ cond", cc)),
        };
    }
    if let Flags::A64Nzcv { n, z, c, v } = fl {
        let eqv = Ex::Bin("==", Box::new(n.clone()), Box::new(v.clone()));
        let neqv = Ex::Bin("!=", Box::new(n.clone()), Box::new(v.clone()));
        let both = |a, b| Ex::Bin("&&", Box::new(a), Box::new(b));
        let either = |a, b| Ex::Bin("||", Box::new(a), Box::new(b));
        return match cc {
            C::e => z.clone(),
            C::ne => Ex::Un("!", Box::new(z.clone())),
            C::b => Ex::Un("!", Box::new(c.clone())),
            C::ae => c.clone(),
            C::s => n.clone(),
            C::ns => Ex::Un("!", Box::new(n.clone())),
            C::o => v.clone(),
            C::no => Ex::Un("!", Box::new(v.clone())),
            C::a => both(c.clone(), Ex::Un("!", Box::new(z.clone()))),
            C::be => either(Ex::Un("!", Box::new(c.clone())), z.clone()),
            C::ge => eqv.clone(),
            C::l => neqv.clone(),
            C::g => both(Ex::Un("!", Box::new(z.clone())), eqv),
            C::le => either(z.clone(), neqv),
            _ => Ex::Raw(format!("/* unsupported AArch64 condition {:?} */ cond", cc)),
        };
    }
    if let Flags::SysZFloatingCondition { code } = fl {
        let is = |value| Ex::Bin("==", Box::new(code.clone()), Box::new(Ex::Num(value)));
        let cc0 = is(0);
        let cc1 = is(1);
        let cc2 = is(2);
        let cc3 = is(3);
        let either = |left, right| Ex::Bin("||", Box::new(left), Box::new(right));
        return match cc {
            C::e => cc0,
            C::ne => Ex::Un("!", Box::new(is(0))),
            C::l | C::b | C::s | C::np => cc1,
            C::g | C::a => cc2,
            C::ge | C::ae | C::ns | C::p => either(cc0, cc2),
            C::le | C::be => either(cc0, cc1),
            C::o => cc3,
            C::no => Ex::Un("!", Box::new(cc3)),
            _ => Ex::Raw(format!("/* unsupported SystemZ floating condition {:?} */ cond", cc)),
        };
    }
    if let Flags::SysZTranslateTest { result } = fl {
        let code = |value| Ex::Bin("==", Box::new(Ex::Call(Box::new(var("__sysz_trt_cc")), vec![result.clone()])), Box::new(Ex::Num(value)));
        let cc0 = code(0);
        let cc1 = code(1);
        let cc2 = code(2);
        return match cc {
            C::e => cc0.clone(),
            C::ne => Ex::Un("!", Box::new(cc0)),
            C::l | C::b | C::s | C::np => cc1.clone(),
            C::g | C::a => cc2.clone(),
            C::ge | C::ae => Ex::Bin("||", Box::new(cc0.clone()), Box::new(cc2)),
            C::le | C::be => Ex::Bin("||", Box::new(cc0), Box::new(cc1)),
            C::ns | C::p => Ex::Bin("||", Box::new(cc0), Box::new(cc2)),
            C::o => Ex::Num(0),
            C::no => Ex::Num(1),
            _ => Ex::Raw(format!("/* unsupported SystemZ translate-test condition {:?} */ cond", cc)),
        };
    }
    if let Flags::SysZTestMask { result, cc2_possible } = fl {
        let code = |value| Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(value)));
        let cc0 = code(0);
        let cc1 = code(1);
        let cc2 = code(2);
        let cc3 = code(3);
        return match cc {
            C::e => cc0.clone(),
            C::ne => Ex::Un("!", Box::new(cc0)),
            C::l | C::b | C::s | C::np => cc1.clone(),
            C::g | C::a => if *cc2_possible { cc2.clone() } else { Ex::Num(0) },
            C::ge | C::ae => if *cc2_possible { Ex::Bin("||", Box::new(cc0.clone()), Box::new(cc2)) } else { cc0.clone() },
            C::le | C::be => Ex::Bin("||", Box::new(cc0), Box::new(cc1)),
            C::ns | C::p => if *cc2_possible { Ex::Bin("||", Box::new(cc0.clone()), Box::new(cc2)) } else { cc0.clone() },
            C::o => cc3,
            C::no => Ex::Un("!", Box::new(cc3)),
            _ => Ex::Raw(format!("/* unsupported SystemZ test-mask condition {:?} */ cond", cc)),
        };
    }
    if let Flags::SysZLogicalAdd { lhs, rhs, result, width } = fl {
        let carry = if *width == 4 {
            let sum = bin("+", Ex::Cast("uint64_t", Box::new(lhs.clone())), Ex::Cast("uint64_t", Box::new(rhs.clone())));
            Ex::Bin(">", Box::new(sum), Box::new(Ex::Num(0xffff_ffff)))
        } else {
            let max = Ex::Cast("uint64_t", Box::new(Ex::Num(-1)));
            Ex::Bin(">", Box::new(Ex::Cast("uint64_t", Box::new(lhs.clone()))), Box::new(bin("-", max, Ex::Cast("uint64_t", Box::new(rhs.clone())))))
        };
        let zero = Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(0)));
        let nonzero = Ex::Un("!", Box::new(zero.clone()));
        let no_carry = Ex::Un("!", Box::new(carry.clone()));
        let both = |a, b| Ex::Bin("&&", Box::new(a), Box::new(b));
        let cc0 = both(zero.clone(), no_carry.clone());
        let cc1 = both(nonzero.clone(), no_carry);
        let cc2 = both(zero, carry.clone());
        let cc3 = both(nonzero, carry);
        let either = |a, b| Ex::Bin("||", Box::new(a), Box::new(b));
        return match cc {
            C::e => cc0.clone(),
            C::ne => Ex::Un("!", Box::new(cc0)),
            C::l => cc1.clone(),
            C::ge => either(cc0, cc2.clone()),
            C::le => either(cc0, cc1),
            C::g | C::a => cc2.clone(),
            C::b => cc1,
            C::ae => either(cc0.clone(), cc2),
            C::be => either(cc0, cc1),
            C::o => cc3.clone(),
            C::no => Ex::Un("!", Box::new(cc3)),
            C::s | C::np => cc1.clone(),
            C::ns | C::p => Ex::Un("!", Box::new(cc1)),
            _ => Ex::Raw(format!("/* unsupported SystemZ logical-add condition {:?} */ cond", cc)),
        };
    }
    if let Flags::SysZLogicalSub { lhs, rhs, result, width } = fl {
        let ty = if *width == 4 { "uint32_t" } else { "uint64_t" };
        let borrow = Ex::Bin("<", Box::new(Ex::Cast(ty, Box::new(lhs.clone()))), Box::new(Ex::Cast(ty, Box::new(rhs.clone()))));
        let zero = Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(0)));
        let nonzero = Ex::Un("!", Box::new(zero.clone()));
        let no_borrow = Ex::Un("!", Box::new(borrow.clone()));
        let both = |a, b| Ex::Bin("&&", Box::new(a), Box::new(b));
        let either = |a, b| Ex::Bin("||", Box::new(a), Box::new(b));
        let cc1 = both(borrow, nonzero.clone());
        let cc2 = both(no_borrow.clone(), zero);
        let cc3 = both(no_borrow, nonzero);
        let not_equal = either(cc1.clone(), cc3.clone());
        return match cc {
            C::e => cc2.clone(),
            C::ne => not_equal,
            C::l | C::b => cc1.clone(),
            C::ge | C::ae => Ex::Un("!", Box::new(cc1)),
            C::le | C::be => either(cc1, cc2),
            C::g | C::a => cc3,
            C::o => cc3.clone(),
            C::no => Ex::Un("!", Box::new(cc3.clone())),
            C::s | C::np => cc1.clone(),
            C::ns | C::p => either(cc2, cc3),
            _ => Ex::Raw(format!("/* unsupported SystemZ logical-subtract condition {:?} */ cond", cc)),
        };
    }
    if let Flags::SysZLogicalAddCarry { lhs, rhs, carry_in, result, width } = fl {
        let ty = if *width == 4 { "uint32_t" } else { "uint64_t" };
        let l = Ex::Cast(ty, Box::new(lhs.clone()));
        let r = Ex::Cast(ty, Box::new(rhs.clone()));
        let sum = Ex::Bin("+", Box::new(l.clone()), Box::new(r.clone()));
        let max = Ex::Cast(ty, Box::new(Ex::Num(-1)));
        let carry = if *width == 4 {
            let wide = Ex::Bin("+", Box::new(Ex::Bin("+", Box::new(Ex::Cast("uint64_t", Box::new(l))), Box::new(Ex::Cast("uint64_t", Box::new(r))))), Box::new(carry_in.clone()));
            Ex::Bin(">", Box::new(wide), Box::new(Ex::Num(0xffff_ffff)))
        } else {
            let base = Ex::Bin(">", Box::new(l), Box::new(Ex::Bin("-", Box::new(max.clone()), Box::new(r))));
            let extra = Ex::Bin("&&", Box::new(carry_in.clone()), Box::new(Ex::Bin("==", Box::new(sum), Box::new(max))));
            Ex::Bin("||", Box::new(base), Box::new(extra))
        };
        let zero = Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(0)));
        let nonzero = Ex::Un("!", Box::new(zero.clone()));
        let no_carry = Ex::Un("!", Box::new(carry.clone()));
        let and = |a, b| Ex::Bin("&&", Box::new(a), Box::new(b));
        let or = |a, b| Ex::Bin("||", Box::new(a), Box::new(b));
        let cc0 = and(zero.clone(), no_carry.clone());
        let cc1 = and(nonzero.clone(), no_carry);
        let cc2 = and(zero, carry.clone());
        let cc3 = and(nonzero, carry);
        return match cc {
            C::e => cc0.clone(), C::ne => Ex::Un("!", Box::new(cc0)),
            C::l | C::b | C::s | C::np => cc1.clone(),
            C::ge | C::ae => or(cc0.clone(), cc2.clone()),
            C::le | C::be => or(cc0, cc1),
            C::g | C::a => cc2, C::o => cc3.clone(), C::no => Ex::Un("!", Box::new(cc3)),
            C::ns | C::p => or(cc0, cc2),
            _ => Ex::Raw(format!("/* unsupported SystemZ add-with-carry condition {:?} */ cond", cc)),
        };
    }
    if let Flags::SysZLogicalSubBorrow { lhs, rhs, borrow_in, result, width } = fl {
        let ty = if *width == 4 { "uint32_t" } else { "uint64_t" };
        let lhs = Ex::Cast(ty, Box::new(lhs.clone()));
        let rhs = Ex::Cast(ty, Box::new(rhs.clone()));
        let borrow = Ex::Bin("||", Box::new(Ex::Bin("<", Box::new(lhs.clone()), Box::new(rhs.clone()))), Box::new(Ex::Bin("&&", Box::new(borrow_in.clone()), Box::new(Ex::Bin("==", Box::new(lhs), Box::new(rhs))))));
        let no_borrow = Ex::Un("!", Box::new(borrow.clone()));
        let zero = Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(0)));
        let nonzero = Ex::Un("!", Box::new(zero.clone()));
        let and = |a, b| Ex::Bin("&&", Box::new(a), Box::new(b));
        let or = |a, b| Ex::Bin("||", Box::new(a), Box::new(b));
        let cc0 = and(borrow.clone(), zero);
        let cc1 = and(borrow, nonzero.clone());
        let cc2 = and(no_borrow.clone(), Ex::Un("!", Box::new(nonzero.clone())));
        let cc3 = and(no_borrow, nonzero);
        return match cc {
            C::e => cc0.clone(), C::ne => or(cc1.clone(), cc3.clone()),
            C::l | C::b | C::s | C::np => cc1.clone(),
            C::ge | C::ae => Ex::Un("!", Box::new(cc1.clone())),
            C::le | C::be => or(cc1, cc2),
            C::g | C::a | C::o => cc3.clone(), C::no => Ex::Un("!", Box::new(cc3)),
            C::ns | C::p => or(cc2, cc3),
            _ => Ex::Raw(format!("/* unsupported SystemZ subtract-with-borrow condition {:?} */ cond", cc)),
        };
    }
    if let Flags::SysZLogicalResult { result } = fl {
        let zero = Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(0)));
        let nonzero = Ex::Un("!", Box::new(zero.clone()));
        return match cc {
            C::e | C::ge | C::ae => zero.clone(),
            C::ne | C::l | C::b | C::s | C::np => nonzero,
            C::le | C::be | C::no | C::ns | C::p => Ex::Num(1),
            C::g | C::a | C::o => Ex::Num(0),
            _ => Ex::Raw(format!("/* unsupported SystemZ logical-result condition {:?} */ cond", cc)),
        };
    }
    if let Flags::SysZSignedArithmetic { lhs, rhs, result, width, subtract } = fl {
        let (signed_ty, unsigned_ty, sign_bit) = if *width == 4 {
            ("int32_t", "uint32_t", Ex::Num(0x8000_0000))
        } else {
            ("int64_t", "uint64_t", Ex::Num(i64::MIN))
        };
        let lhs_bits = Ex::Cast(unsigned_ty, Box::new(lhs.clone()));
        let rhs_bits = Ex::Cast(unsigned_ty, Box::new(rhs.clone()));
        let result_bits = Ex::Cast(unsigned_ty, Box::new(result.clone()));
        let overflow_bits = if *subtract {
            bin("&", bin("&", bin("^", lhs_bits.clone(), rhs_bits.clone()), bin("^", lhs_bits, result_bits.clone())), sign_bit)
        } else {
            bin("&", bin("&", bin("^", lhs_bits.clone(), result_bits.clone()), bin("^", rhs_bits, result_bits.clone())), sign_bit)
        };
        let overflow = Ex::Bin("!=", Box::new(overflow_bits), Box::new(Ex::Num(0)));
        let zero = Ex::Bin("==", Box::new(result_bits), Box::new(Ex::Num(0)));
        let signed_result = Ex::Cast(signed_ty, Box::new(result.clone()));
        let negative = Ex::Bin("<", Box::new(signed_result.clone()), Box::new(Ex::Num(0)));
        let positive = Ex::Bin(">", Box::new(signed_result), Box::new(Ex::Num(0)));
        let no_overflow = Ex::Un("!", Box::new(overflow.clone()));
        let both = |a, b| Ex::Bin("&&", Box::new(a), Box::new(b));
        let either = |a, b| Ex::Bin("||", Box::new(a), Box::new(b));
        let cc0 = both(no_overflow.clone(), zero.clone());
        let cc1 = both(no_overflow.clone(), negative);
        let cc2 = both(no_overflow, positive);
        return match cc {
            C::e => cc0.clone(),
            C::ne => Ex::Un("!", Box::new(cc0)),
            C::l | C::b => cc1.clone(),
            C::ge | C::ae => either(cc0.clone(), cc2.clone()),
            C::le | C::be => either(cc0, cc1),
            C::g | C::a => cc2,
            C::o => overflow,
            C::no => Ex::Un("!", Box::new(overflow)),
            C::s | C::np => cc1,
            C::ns | C::p => either(cc0, cc2),
            _ => Ex::Raw(format!("/* unsupported SystemZ arithmetic condition {:?} */ cond", cc)),
        };
    }
    if let Flags::SysZSignedMultiply { result, width, overflow } = fl {
        let (signed_ty, unsigned_ty) = if *width == 4 { ("int32_t", "uint32_t") } else { ("int64_t", "uint64_t") };
        let result_bits = Ex::Cast(unsigned_ty, Box::new(result.clone()));
        let zero = Ex::Bin("==", Box::new(result_bits), Box::new(Ex::Num(0)));
        let signed_result = Ex::Cast(signed_ty, Box::new(result.clone()));
        let negative = Ex::Bin("<", Box::new(signed_result.clone()), Box::new(Ex::Num(0)));
        let positive = Ex::Bin(">", Box::new(signed_result), Box::new(Ex::Num(0)));
        let no_overflow = Ex::Un("!", Box::new(overflow.clone()));
        let both = |a, b| Ex::Bin("&&", Box::new(a), Box::new(b));
        let either = |a, b| Ex::Bin("||", Box::new(a), Box::new(b));
        let cc0 = both(no_overflow.clone(), zero.clone());
        let cc1 = both(no_overflow.clone(), negative);
        let cc2 = both(no_overflow, positive);
        return match cc {
            C::e => cc0.clone(),
            C::ne => Ex::Un("!", Box::new(cc0)),
            C::l | C::b => cc1.clone(),
            C::ge | C::ae => either(cc0.clone(), cc2.clone()),
            C::le | C::be => either(cc0, cc1),
            C::g | C::a => cc2,
            C::o => overflow.clone(),
            C::no => Ex::Un("!", Box::new(overflow.clone())),
            C::s | C::np => cc1,
            C::ns | C::p => either(cc0, cc2),
            _ => Ex::Raw(format!("/* unsupported SystemZ multiply condition {:?} */ cond", cc)),
        };
    }
    if let Flags::SysZArithmeticShiftLeft { result, width, overflow } = fl {
        let (signed_ty, unsigned_ty) = if *width == 4 { ("int32_t", "uint32_t") } else { ("int64_t", "uint64_t") };
        let result_bits = Ex::Cast(unsigned_ty, Box::new(result.clone()));
        let zero = Ex::Bin("==", Box::new(result_bits), Box::new(Ex::Num(0)));
        let signed_result = Ex::Cast(signed_ty, Box::new(result.clone()));
        let negative = Ex::Bin("<", Box::new(signed_result.clone()), Box::new(Ex::Num(0)));
        let positive = Ex::Bin(">", Box::new(signed_result), Box::new(Ex::Num(0)));
        let no_overflow = Ex::Un("!", Box::new(overflow.clone()));
        let both = |a, b| Ex::Bin("&&", Box::new(a), Box::new(b));
        let either = |a, b| Ex::Bin("||", Box::new(a), Box::new(b));
        let cc0 = both(no_overflow.clone(), zero.clone());
        let cc1 = both(no_overflow.clone(), negative);
        let cc2 = both(no_overflow, positive);
        return match cc {
            C::e => cc0.clone(),
            C::ne => Ex::Un("!", Box::new(cc0)),
            C::l | C::b => cc1.clone(),
            C::ge | C::ae => either(cc0.clone(), cc2.clone()),
            C::le | C::be => either(cc0, cc1),
            C::g | C::a => cc2,
            C::o => overflow.clone(),
            C::no => Ex::Un("!", Box::new(overflow.clone())),
            C::s | C::np => cc1,
            C::ns | C::p => either(cc0, cc2),
            _ => Ex::Raw(format!("/* unsupported SystemZ shift-left condition {:?} */ cond", cc)),
        };
    }
    let (a, b): (Ex, Ex) = match fl {
        Flags::Cmp(x, y) | Flags::UCmp(x, y) => (x.clone(), y.clone()),
        Flags::Op(r) => (r.clone(), Ex::Num(0)),
        Flags::SparcMultiply { .. } | Flags::SparcDivide { .. } | Flags::SparcArithmetic { .. } | Flags::SparcLogical { .. } | Flags::SysZLogicalAdd { .. } | Flags::SysZLogicalAddCarry { .. } | Flags::SysZLogicalSubBorrow { .. } | Flags::SysZSignedArithmetic { .. } | Flags::SysZSignedMultiply { .. } | Flags::SysZArithmeticShiftLeft { .. } | Flags::SysZLogicalSub { .. } | Flags::SysZLogicalResult { .. } | Flags::SysZTranslateTest { .. } | Flags::SysZTestMask { .. } | Flags::SysZFloatingCondition { .. } | Flags::A64Nzcv { .. } => unreachable!("handled above"),
        Flags::None => return Ex::Raw(format!("/* flags {:?} */ cond", cc)),
    };
    let is_cmp = matches!(fl, Flags::Cmp(..) | Flags::UCmp(..));
    let unsigned = |value: Ex| Ex::Cast("uint64_t", Box::new(value));
    let op = |o: &'static str| Ex::Bin(o, Box::new(a.clone()), Box::new(b.clone()));
    match cc {
        C::e => op("=="),
        C::ne => op("!="),
        C::l => op("<"),
        C::ge => op(">="),
        C::le => op("<="),
        C::g => op(">"),
        C::b => if is_cmp { Ex::Bin("<", Box::new(unsigned(a.clone())), Box::new(unsigned(b.clone()))) } else { Ex::Raw("CF".into()) },
        C::ae => if is_cmp { Ex::Bin(">=", Box::new(unsigned(a.clone())), Box::new(unsigned(b.clone()))) } else { Ex::Un("!", Box::new(Ex::Raw("CF".into()))) },
        C::be => if is_cmp { Ex::Bin("<=", Box::new(unsigned(a.clone())), Box::new(unsigned(b.clone()))) } else { Ex::Raw("CF || ZF".into()) },
        C::a => if is_cmp { Ex::Bin(">", Box::new(unsigned(a.clone())), Box::new(unsigned(b.clone()))) } else { op("!=") },
        C::s => Ex::Bin("<", Box::new(bin("-", a.clone(), b.clone())), Box::new(Ex::Num(0))),
        C::ns => Ex::Bin(">=", Box::new(bin("-", a.clone(), b.clone())), Box::new(Ex::Num(0))),
        C::o => Ex::Raw("OF".into()),
        C::no => Ex::Raw("!OF".into()),
        C::p => Ex::Raw("PF".into()),
        C::np => Ex::Raw("!PF".into()),
        _ => Ex::Raw("cond".into()),
    }
}

// ------------------------------------------------------------------ the decompiler

struct Dc<'a> {
    bin: &'a Binary,
    an: &'a Analysis,
    names: &'a HashMap<u64, (String, NameKind)>,
    conv: CallConv,
    word: i64,
    fp: bool,
    locals: BTreeMap<String, u8>,
    stack_args: BTreeSet<usize>,
    tmp: usize,
    dem: std::cell::RefCell<HashMap<u64, String>>,
    /// Stack slots that only hold saved registers (non-x86 front-end).
    spills: BTreeSet<i64>,
    enum_constants: &'a HashMap<String, HashMap<i64, String>>,
}

#[derive(Clone)]
struct St {
    env: HashMap<u8, Ex>,
    flags: Flags,
    /// SPARC floating condition codes are independent of integer ICC flags.
    sparc_fcc: [Option<Ex>; 4],
    sp: i64,
    bp: Option<i64>,
    pending: Vec<Ex>,
    dirty: BTreeSet<u8>,
    uses: BTreeSet<u8>,
    modified: BTreeSet<u8>,
    /// Values placed in outgoing stack argument slots, keyed from current SP.
    stack_writes: HashMap<i64, Ex>,
    stmts: Vec<(u64, Stmt)>,
    out_args_used: bool,
}

impl<'a> Dc<'a> {
    fn disp(&self, a: u64, raw: &str) -> String {
        if let Some(s) = self.dem.borrow().get(&a) {
            return s.clone();
        }
        let s = display_symbol(raw);
        self.dem.borrow_mut().insert(a, s.clone());
        s
    }

    fn callee_name(&self, a: u64) -> String {
        match self.names.get(&a) {
            Some((n, _)) => self.disp(a, n).trim_start_matches("__imp_").trim_start_matches('_').to_string(),
            None => format!("sub_{a:X}"),
        }
        .pipe_nonempty(a)
    }

    fn global(&self, a: u64) -> Ex {
        if let Some(i) = self.an.string_at.get(&a) {
            return Ex::Raw(format!("\"{}\"", crate::code::escape_str(&self.an.strings[*i].text, 60)));
        }
        match self.names.get(&a) {
            Some((n, _)) => Ex::Var(self.disp(a, n)),
            None => Ex::Num(a as i64),
        }
    }

    fn rd_reg(&self, st: &mut St, r: Register) -> Ex {
        let Some(i) = reg_index(r) else { return Ex::Raw(format!("{r:?}").to_lowercase()) };
        if i == RSP && !(r.size() < 4) {
            return Ex::Raw("sp".into());
        }
        if i == RBP && self.fp && !st.env.contains_key(&RBP) {
            return Ex::Raw("fp".into());
        }
        let base = match st.env.get(&i) {
            Some(e) => e.clone(),
            None => {
                st.uses.insert(i);
                Ex::Var(reg_name(i))
            }
        };
        let sz = r.size();
        if r.is_gpr() && sz < 4 {
            if r == Register::AH || r == Register::BH || r == Register::CH || r == Register::DH {
                return Ex::Cast("uint8_t", Box::new(bin(">>>", base, Ex::Num(8))));
            }
            let t = if sz == 1 { "uint8_t" } else { "uint16_t" };
            if is_narrow(&base) {
                return base;
            }
            return Ex::Cast(t, Box::new(base));
        }
        base
    }

    fn wr_reg(&mut self, st: &mut St, r: Register, v: Ex, addr: u64) {
        let Some(i) = reg_index(r) else { return };
        if i == RSP {
            return;
        }
        if i == RBP && self.fp {
            return;
        }
        // writing al / ax keeps the rest of the register
        let v = if r.is_gpr() && r.size() < 4 && !is_narrow(&v) {
            let old = self.rd_reg(st, r.full_register());
            let mask: i64 = if r.size() == 1 { 0xFF } else { 0xFFFF };
            if matches!(old, Ex::Num(0)) {
                bin("&", v, Ex::Num(mask))
            } else {
                bin("|", bin("&", old, Ex::Num(!mask)), bin("&", v, Ex::Num(mask)))
            }
        } else {
            v
        };
        // keep expressions small: long chains become a named temporary
        let v = if ex_size(&v) > 16 {
            self.tmp += 1;
            let t = format!("t{}", self.tmp);
            st.stmts.push((addr, Stmt::Assign(var(&t), v)));
            var(&t)
        } else {
            v
        };
        st.env.insert(i, v);
        st.modified.insert(i);
        st.dirty.insert(i);
    }

    fn frame_slot(&mut self, off: i64, size: u8, bp: Option<i64>) -> Ex {
        let w = self.word;
        if off >= w && off < 0x400 {
            // arguments
            match self.conv {
                CallConv::Win64 if off < 8 + 32 => {
                    let idx = ((off - 8) / 8) as usize;
                    return Ex::Var(GPR[[1usize, 2, 8, 9][idx.min(3)]].to_string());
                }
                CallConv::Win64 => {
                    let k = ((off - 40) / 8) as usize + 5;
                    self.stack_args.insert(k);
                    return Ex::Var(format!("a{k}"));
                }
                CallConv::SysV64 | CallConv::GoAbi => {
                    let k = ((off - 8) / 8) as usize + self.conv.arg_regs().len() + 1;
                    self.stack_args.insert(k);
                    return Ex::Var(format!("a{k}"));
                }
                _ => {
                    let k = ((off - 4) / 4) as usize + 1 + self.conv.arg_regs().len();
                    self.stack_args.insert(k);
                    return Ex::Var(format!("a{k}"));
                }
            }
        }
        if off >= 0 {
            return Ex::Var("retaddr".into());
        }
        let name = match (self.fp, bp) {
            (true, Some(b)) => format!("var_{:X}", (b - off).max(0)),
            _ => format!("var_{:X}", -off),
        };
        let e = self.locals.entry(name.clone()).or_insert(size.max(1));
        if size > *e {
            *e = size;
        }
        Ex::Var(name)
    }

    /// Value of a memory operand's address, and the lvalue it names.
    fn mem_operand(&mut self, st: &mut St, ins: &Instruction, size: u8) -> (Ex, Ex) {
        if ins.is_ip_rel_memory_operand() {
            let a = ins.ip_rel_memory_address();
            let lv = match self.names.get(&a) {
                Some(_) => self.global(a),
                None => Ex::Deref(Box::new(Ex::Num(a as i64)), size),
            };
            return (self.global_addr(a), lv);
        }
        let seg = ins.memory_segment();
        let base = ins.memory_base();
        let index = ins.memory_index();
        let disp = ins.memory_displacement64() as i64;
        let disp = if self.word == 4 { disp as i32 as i64 } else { disp };
        if matches!(seg, Register::FS | Register::GS) {
            let s = if seg == Register::FS { "fs" } else { "gs" };
            let lv = Ex::Raw(format!("__{s}[{}]", Fmt::num(disp)));
            return (Ex::Raw(format!("&__{s}[{}]", Fmt::num(disp))), lv);
        }
        // stack-frame slots
        if index == Register::None {
            let bi = reg_index(base);
            if bi == Some(RSP) {
                let off = st.sp + disp;
                let slot = self.frame_slot(off, size, st.bp);
                return (Ex::Un("&", Box::new(slot.clone())), slot);
            }
            if bi == Some(RBP) && self.fp {
                if let Some(b) = st.bp {
                    let off = b + disp;
                    let slot = self.frame_slot(off, size, st.bp);
                    return (Ex::Un("&", Box::new(slot.clone())), slot);
                }
            }
        }
        let mut addr = if base != Register::None { self.rd_reg(st, base) } else { Ex::Num(0) };
        if index != Register::None {
            let ix = self.rd_reg(st, index);
            let sc = ins.memory_index_scale() as i64;
            addr = bin("+", addr, if sc == 1 { ix } else { bin("*", ix, Ex::Num(sc)) });
        }
        addr = bin("+", addr, Ex::Num(disp));
        if let Ex::Num(a) = addr {
            let a = a as u64;
            if self.names.contains_key(&a) {
                return (self.global_addr(a), self.global(a));
            }
        }
        (addr.clone(), Ex::Deref(Box::new(addr), size))
    }

    fn global_addr(&self, a: u64) -> Ex {
        if let Some(i) = self.an.string_at.get(&a) {
            return Ex::Raw(format!("\"{}\"", crate::code::escape_str(&self.an.strings[*i].text, 60)));
        }
        match self.names.get(&a) {
            Some((n, k)) => {
                let d = Ex::Var(self.disp(a, n));
                if *k == NameKind::Function || *k == NameKind::Import {
                    d
                } else {
                    Ex::Un("&", Box::new(d))
                }
            }
            None => Ex::Num(a as i64),
        }
    }

    fn read_op(&mut self, st: &mut St, ins: &Instruction, i: u32) -> Ex {
        match ins.op_kind(i) {
            OpKind::Register => self.rd_reg(st, ins.op_register(i)),
            OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate8to16
            | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64 | OpKind::Immediate8_2nd => {
                let v = ins.immediate(i);
                let n = match ins.op_kind(i) {
                    OpKind::Immediate8 => v as u8 as i8 as i64,
                    OpKind::Immediate16 => v as u16 as i16 as i64,
                    OpKind::Immediate32 if self.word == 4 => v as u32 as i32 as i64,
                    OpKind::Immediate32 => v as u32 as i64,
                    _ => v as i64,
                };
                // an immediate that is a known address reads better as its name
                let u = v as u64;
                if u > 0xFFF && (self.names.contains_key(&u) || self.an.string_at.contains_key(&u)) {
                    return self.global_addr(u);
                }
                Ex::Num(n)
            }
            OpKind::Memory => {
                let sz = ins.memory_size().size() as u8;
                let (_, lv) = self.mem_operand(st, ins, sz.max(1));
                lv
            }
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => self.global_addr(ins.near_branch_target()),
            _ => Ex::Raw("?".into()),
        }
    }

    fn freeze(&mut self, st: &mut St, addr: u64, only_deref: bool, lv: Option<&Ex>) {
        let keys: Vec<u8> = st.env.keys().copied().collect();
        for k in keys {
            let e = st.env[&k].clone();
            if matches!(e, Ex::Var(_) | Ex::Num(_)) {
                // plain variables are only a problem when that variable is being overwritten
                if let (Some(l), Ex::Var(_)) = (lv, &e) {
                    if &e == l {
                        self.tmp += 1;
                        let t = format!("t{}", self.tmp);
                        st.stmts.push((addr, Stmt::Assign(var(&t), e)));
                        st.env.insert(k, var(&t));
                    }
                }
                continue;
            }
            let bad = match lv {
                Some(l) => mentions(&e, l),
                None => has_deref(&e),
            };
            if bad || (only_deref && has_deref(&e) && lv.is_none()) {
                self.tmp += 1;
                let t = format!("t{}", self.tmp);
                st.stmts.push((addr, Stmt::Assign(var(&t), e)));
                st.env.insert(k, var(&t));
            }
        }
    }

    fn store(&mut self, st: &mut St, addr: u64, lv: Ex, v: Ex) {
        if lv == v {
            return;
        }
        self.freeze(st, addr, false, Some(&lv));
        // a call's return value stored directly keeps a single statement
        st.stmts.push((addr, Stmt::Assign(lv, v)));
    }

    fn write_op(&mut self, st: &mut St, ins: &Instruction, i: u32, v: Ex) {
        let addr = ins.ip();
        match ins.op_kind(i) {
            OpKind::Register => self.wr_reg(st, ins.op_register(i), v, addr),
            OpKind::Memory => {
                let sz = ins.memory_size().size() as u8;
                let (_, lv) = self.mem_operand(st, ins, sz.max(1));
                self.store(st, addr, lv, v);
            }
            _ => {}
        }
    }

    fn do_call(&mut self, st: &mut St, ins: &Instruction, info: &crate::analysis::Insn) {
        let addr = ins.ip();
        let (callee, noret, skip): (Ex, bool, bool) = match info.flow {
            Flow::Call if info.target != 0 => {
                let n = self.callee_name(info.target);
                let nr = self.an.functions.get(&info.target).map(|f| f.noreturn).unwrap_or(false)
                    || is_noreturn_name(&n)
                    || is_debug_noreturn(&self.bin.debug_noreturn, &n);
                let skip = matches!(n.as_str(), "chkstk" | "alloca_probe" | "security_check_cookie" | "__chkstk" | "_alloca_probe" | "_chkstk" | "__security_check_cookie");
                (Ex::Var(n), nr, skip)
            }
            _ => {
                if info.mem != 0 && (self.names.contains_key(&info.mem) || self.an.import_slot.contains_key(&info.mem)) {
                    let n = self.callee_name(info.mem);
                    let nr = is_noreturn_name(&n) || is_debug_noreturn(&self.bin.debug_noreturn, &n);
                    (Ex::Var(n), nr, false)
                } else if ins.op_kind(0) == OpKind::Register {
                    (self.rd_reg(st, ins.op_register(0)), false, false)
                } else {
                    let v = self.read_op(st, ins, 0);
                    (v, false, false)
                }
            }
        };
        if skip {
            return;
        }
        let regs = self.conv.arg_regs();
        let idx = |r: &&str| GPR.iter().position(|g| g == r).unwrap() as u8;
        let mut n_regs = 0;
        for (k, r) in regs.iter().enumerate() {
            if st.dirty.contains(&idx(r)) {
                n_regs = k + 1;
            }
        }
        // a known prototype tells us exactly how many arguments the call takes
        let proto = match &callee {
            Ex::Var(n) => crate::protos::find(n),
            Ex::Cast(ty, _) => function_pointer_proto(ty),
            Ex::CastOwned(ty, _) => function_pointer_proto(ty),
            Ex::Deref(inner, _) => match inner.as_ref() {
                Ex::Cast(ty, _) => function_pointer_proto(ty),
                Ex::CastOwned(ty, _) => function_pointer_proto(ty),
                _ => None,
            },
            _ => None,
        };
        if let Some(p) = &proto {
            let np = p.params.len().min(regs.len());
            n_regs = if p.variadic { n_regs.max(np) } else { np };
        }
        let noret = noret || proto.as_ref().map(|p| p.noreturn).unwrap_or(false);
        let mut args: Vec<Ex> = vec![];
        for r in regs.iter().take(n_regs) {
            let i = idx(r);
            args.push(match st.env.get(&i) {
                Some(e) => e.clone(),
                None => {
                    st.uses.insert(i);
                    Ex::Var(GPR[i as usize].to_string())
                }
            });
        }
        // short strings ("r", "w+") are below the string-detection length, but a char* parameter tells us what they are
        if let Some(p) = &proto {
            for (k, a) in args.iter_mut().enumerate() {
                let is_cstr = p.params.get(k).map(|(t, _)| t.contains("char") && t.contains('*')).unwrap_or(false);
                if !is_cstr { continue; }
                let addr = match a {
                    Ex::Un("&", inner) => match &**inner {
                        Ex::Var(v) => v.strip_prefix("unk_").and_then(|h| u64::from_str_radix(h, 16).ok()),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(ad) = addr {
                    let b = self.bin.read(ad, 8);
                    if let Some(end) = b.iter().position(|c| *c == 0) {
                        if end >= 1 && b[..end].iter().all(|c| (0x20..0x7f).contains(c)) {
                            *a = Ex::Raw(format!("\"{}\"", crate::code::escape_str(&String::from_utf8_lossy(&b[..end]), 8)));
                        }
                    }
                }
            }
        }
        if let Ex::Var(fname) = &callee {
            let literal = |a: &Ex| -> Option<String> {
                let Ex::Raw(raw) = a else { return None };
                raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')).map(str::to_string)
            };
            if fname == "objc_msgSend" {
                if let Some(arg) = args.get_mut(1) {
                    if let Some(selector) = literal(arg) { *arg = Ex::Raw(format!("@selector({selector})")); }
                }
            } else if fname == "objc_getClass" {
                if let Some(arg) = args.get_mut(0) {
                    if let Some(class_name) = literal(arg) { *arg = Ex::Raw(format!("@class({class_name})")); }
                }
            }
        }
        if let Some(p) = &proto {
            for (k, a) in args.iter_mut().enumerate() {
                let Some(ty) = p.params.get(k).map(|(t, _)| t.trim_start_matches("enum ")) else { continue };
                if let Ex::Num(v) = a {
                    if let Some(member) = self.enum_constants.get(ty).and_then(|values| values.get(v)) {
                        *a = Ex::Var(format!("{ty}::{member}"));
                    }
                }
            }
        }
        // magic numbers in arguments become the constant names they stand for
        if let Ex::Var(fname) = &callee {
            let os = crate::consts::os_of(&self.bin.format);
            for (k, a) in args.iter_mut().enumerate() {
                if let Ex::Num(v) = a {
                    if let Some(sym) = crate::consts::symbolize(os, fname, k, *v) {
                        *a = Ex::Var(sym);
                    }
                }
            }
        }
        // Preserve an explicit pointer prototype at known call boundaries. The
        // prototype is authoritative here, so inferred values can retain their
        // pointer type instead of losing it at the call expression.
        if let Some(p) = &proto {
            for (k, a) in args.iter_mut().enumerate() {
                let Some(ty) = p.params.get(k).map(|(t, _)| t.as_str()) else { continue };
                let pointer_like = ty.ends_with('*') || ty.contains("(*") || ty.starts_with("fn(") || ty.contains('[');
                if pointer_like && !matches!(a, Ex::Cast(_, _) | Ex::CastOwned(_, _)) {
                    let old = std::mem::replace(a, Ex::Num(0));
                    *a = Ex::CastOwned(ty.to_string(), Box::new(old));
                }
            }
        }
        let mut pend = std::mem::take(&mut st.pending);
        pend.reverse();
        args.extend(pend);
        // caller-saved registers die with the call
        let dead: Vec<u8> = match self.conv {
            CallConv::Win64 => vec![0, 1, 2, 8, 9, 10, 11],
            _ => vec![0, 1, 2, 6, 7, 8, 9, 10, 11],
        };
        for d in &dead {
            st.env.remove(d);
        }
        // everything else that reads memory must be read before the callee can change it
        self.freeze(st, addr, true, None);
        let call = Ex::Call(Box::new(callee), args);
        if noret {
            st.stmts.push((addr, Stmt::Expr(call)));
            st.stmts.push((addr, Stmt::Comment("does not return".into())));
            st.flags = Flags::None;
            // mark so the terminator becomes Stop
            st.out_args_used = true;
            return;
        }
        self.tmp += 1;
        let t = format!("v{}", self.tmp);
        let call_value = typed_call_value(proto.as_ref(), call);
        st.stmts.push((addr, Stmt::Assign(var(&t), call_value)));
        st.env.insert(RAX, var(&t));
        st.modified.insert(RAX);
        st.modified.extend(dead.iter().copied());
        st.dirty.clear();
        st.dirty.insert(RAX);
        st.flags = Flags::None;
    }

    fn exec(&mut self, f: &Function, bi: usize, sp_in: i64, bp_in: Option<i64>, is_entry: bool) -> BlockOut {
        let blk = &f.blocks[bi];
        let mut st = St {
            env: HashMap::new(),
            flags: Flags::None,
            sparc_fcc: std::array::from_fn(|_| None),
            sp: sp_in,
            bp: bp_in,
            pending: vec![],
            dirty: BTreeSet::new(),
            uses: BTreeSet::new(),
            modified: BTreeSet::new(),
            stack_writes: HashMap::new(),
            stmts: vec![],
            out_args_used: false,
        };
        let decoded: Vec<(u64, Instruction, crate::analysis::Insn)> =
            blk.insns.iter().filter_map(|a| decode_at(self.bin, *a).map(|(i, info)| (*a, i, info))).collect();
        // epilogue = trailing pops / leave / add rsp before ret
        let mut epi_from = decoded.len();
        if decoded.last().map(|d| d.2.flow == Flow::Ret).unwrap_or(false) {
            let mut k = decoded.len() - 1;
            while k > 0 {
                let m = decoded[k - 1].1.mnemonic();
                let ins = &decoded[k - 1].1;
                let ok = matches!(m, Mnemonic::Pop | Mnemonic::Leave | Mnemonic::Nop)
                    || (matches!(m, Mnemonic::Add | Mnemonic::Mov | Mnemonic::Lea) && ins.op_kind(0) == OpKind::Register && ins.op0_register() == if self.word == 8 { Register::RSP } else { Register::ESP });
                if ok {
                    k -= 1;
                } else {
                    break;
                }
            }
            epi_from = k;
        }
        let mut in_prologue = is_entry;
        let mut term = Term::Fall(blk.end);
        let mut term_addr = blk.end;
        let mut ret_val_known = false;
        for (k, (addr, ins, info)) in decoded.iter().enumerate() {
            let addr = *addr;
            let m = ins.mnemonic();
            let in_epi = k >= epi_from;
            // prologue: push regs, mov rbp,rsp, sub rsp
            if in_prologue {
                let pro = match m {
                    Mnemonic::Push => ins.op_kind(0) == OpKind::Register,
                    Mnemonic::Mov => ins.op_kind(0) == OpKind::Register && ins.op0_register() == Register::RBP && ins.op_kind(1) == OpKind::Register && ins.op1_register() == Register::RSP
                        || ins.op_kind(0) == OpKind::Register && ins.op0_register() == Register::EBP && ins.op_kind(1) == OpKind::Register && ins.op1_register() == Register::ESP,
                    Mnemonic::Sub | Mnemonic::Endbr64 | Mnemonic::Endbr32 | Mnemonic::Nop => true,
                    _ => false,
                };
                if !pro {
                    in_prologue = false;
                }
            }
            match m {
                Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32 | Mnemonic::Int3 | Mnemonic::Ud2 | Mnemonic::Hlt if m != Mnemonic::Ud2 && m != Mnemonic::Hlt => {}
                Mnemonic::Ud2 | Mnemonic::Hlt => {
                    st.stmts.push((addr, Stmt::Comment(format!("{}", format!("{m:?}").to_lowercase()))));
                    st.out_args_used = true;
                }
                Mnemonic::Push => {
                    st.sp -= self.word;
                    if in_prologue && ins.op_kind(0) == OpKind::Register {
                        continue;
                    }
                    let v = self.read_op(&mut st, ins, 0);
                    if self.word == 4 {
                        st.pending.push(v);
                    } else {
                        st.stmts.push((addr, Stmt::Expr(Ex::Call(Box::new(var("push")), vec![v]))));
                    }
                }
                Mnemonic::Pop => {
                    st.sp += self.word;
                    if in_epi {
                        continue;
                    }
                    let v = if self.word == 4 && !st.pending.is_empty() { st.pending.pop().unwrap() } else { Ex::Call(Box::new(var("pop")), vec![]) };
                    self.write_op(&mut st, ins, 0, v);
                }
                Mnemonic::Leave => {
                    if let Some(b) = st.bp {
                        st.sp = b + self.word;
                    }
                }
                Mnemonic::Mov if ins.op_kind(0) == OpKind::Register && ins.op0_register().full_register() == Register::RSP => {
                    if ins.op_kind(1) == OpKind::Register && ins.op1_register().full_register() == Register::RBP {
                        if let Some(b) = st.bp {
                            st.sp = b;
                        }
                    } else if ins.op_kind(1) == OpKind::Register && ins.op1_register().full_register() == Register::RSP {
                        st.bp = Some(st.sp);
                    }
                }
                Mnemonic::Mov if ins.op_kind(0) == OpKind::Register && ins.op0_register().full_register() == Register::RBP && ins.op_kind(1) == OpKind::Register && ins.op1_register().full_register() == Register::RSP && self.fp => {
                    st.bp = Some(st.sp);
                }
                Mnemonic::Sub | Mnemonic::Add if ins.op_kind(0) == OpKind::Register && ins.op0_register().full_register() == Register::RSP => {
                    if ins.op_kind(1) != OpKind::Register {
                        let v = ins.immediate(1) as i64;
                        let v = if ins.op_kind(1) == OpKind::Immediate32 && self.word == 4 { v as u32 as i32 as i64 } else { v };
                        if m == Mnemonic::Sub {
                            st.sp -= v;
                        } else {
                            st.sp += v;
                        }
                    }
                }
                Mnemonic::Lea if ins.op_kind(0) == OpKind::Register && ins.op0_register().full_register() == Register::RSP => {
                    if ins.memory_base().full_register() == Register::RBP {
                        if let Some(b) = st.bp {
                            st.sp = b + ins.memory_displacement64() as i64;
                        }
                    }
                }
                Mnemonic::Vmovss | Mnemonic::Vmovsd if ins.op_count() >= 3 => {
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(&format!("__{:?}", m))), args));
                }
                Mnemonic::Vandps | Mnemonic::Vandpd | Mnemonic::Vandnps | Mnemonic::Vandnpd
                | Mnemonic::Vorps | Mnemonic::Vorpd | Mnemonic::Vxorps | Mnemonic::Vxorpd
                if ins.op_count() >= 3 => {
                    let a = self.read_op(&mut st, ins, 1);
                    let b = self.read_op(&mut st, ins, 2);
                    let r = match m {
                        Mnemonic::Vandps | Mnemonic::Vandpd => bin("&", a, b),
                        Mnemonic::Vandnps | Mnemonic::Vandnpd => bin("&", un("~", a), b),
                        Mnemonic::Vorps | Mnemonic::Vorpd => bin("|", a, b),
                        _ => bin("^", a, b),
                    };
                    self.write_op(&mut st, ins, 0, r);
                }
                Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movaps | Mnemonic::Movups | Mnemonic::Movapd | Mnemonic::Movupd | Mnemonic::Movdqa
                | Mnemonic::Movdqu | Mnemonic::Movq | Mnemonic::Movd | Mnemonic::Movss | Mnemonic::Movsd | Mnemonic::Vmovss | Mnemonic::Vmovsd
                | Mnemonic::Vmovaps | Mnemonic::Vmovups | Mnemonic::Vmovapd | Mnemonic::Vmovupd | Mnemonic::Vmovdqa | Mnemonic::Vmovdqu => {
                    if m == Mnemonic::Movsd && ins.op_count() == 0 {
                        continue;
                    }
                    let v = self.read_op(&mut st, ins, 1);
                    self.write_op(&mut st, ins, 0, v);
                }
                Mnemonic::Movsx | Mnemonic::Movsxd => {
                    let v = self.read_op(&mut st, ins, 1);
                    let sz = if ins.op_kind(1) == OpKind::Register { ins.op1_register().size() } else { ins.memory_size().size() };
                    let t = match sz {
                        1 => "int8_t",
                        2 => "int16_t",
                        _ => "int32_t",
                    };
                    let v = match v {
                        Ex::Cast(_, inner) => *inner,
                        v => v,
                    };
                    self.write_op(&mut st, ins, 0, Ex::Cast(t, Box::new(v)));
                }
                Mnemonic::Cdqe => {
                    let v = self.rd_reg(&mut st, Register::EAX);
                    self.wr_reg(&mut st, Register::RAX, Ex::Cast("int32_t", Box::new(v)), addr);
                }
                Mnemonic::Cdq | Mnemonic::Cqo | Mnemonic::Cwd => {
                    let value = self.rd_reg(&mut st, Register::RAX);
                    self.wr_reg(&mut st, Register::RDX, Ex::Call(Box::new(var("__sign_extend_high")), vec![value]), addr);
                }
                Mnemonic::Vfmadd132ps | Mnemonic::Vfmadd132pd | Mnemonic::Vfmadd132ss | Mnemonic::Vfmadd132sd
                | Mnemonic::Vfmadd213ps | Mnemonic::Vfmadd213pd | Mnemonic::Vfmadd213ss | Mnemonic::Vfmadd213sd
                | Mnemonic::Vfmadd231ps | Mnemonic::Vfmadd231pd | Mnemonic::Vfmadd231ss | Mnemonic::Vfmadd231sd
                | Mnemonic::Vfmsub132ps | Mnemonic::Vfmsub132pd | Mnemonic::Vfmsub132ss | Mnemonic::Vfmsub132sd
                | Mnemonic::Vfmsub213ps | Mnemonic::Vfmsub213pd | Mnemonic::Vfmsub213ss | Mnemonic::Vfmsub213sd
                | Mnemonic::Vfmsub231ps | Mnemonic::Vfmsub231pd | Mnemonic::Vfmsub231ss | Mnemonic::Vfmsub231sd
                | Mnemonic::Vfnmadd132ps | Mnemonic::Vfnmadd132pd | Mnemonic::Vfnmadd132ss | Mnemonic::Vfnmadd132sd
                | Mnemonic::Vfnmadd213ps | Mnemonic::Vfnmadd213pd | Mnemonic::Vfnmadd213ss | Mnemonic::Vfnmadd213sd
                | Mnemonic::Vfnmadd231ps | Mnemonic::Vfnmadd231pd | Mnemonic::Vfnmadd231ss | Mnemonic::Vfnmadd231sd
                | Mnemonic::Vfnmsub132ps | Mnemonic::Vfnmsub132pd | Mnemonic::Vfnmsub132ss | Mnemonic::Vfnmsub132sd
                | Mnemonic::Vfnmsub213ps | Mnemonic::Vfnmsub213pd | Mnemonic::Vfnmsub213ss | Mnemonic::Vfnmsub213sd
                | Mnemonic::Vfnmsub231ps | Mnemonic::Vfnmsub231pd | Mnemonic::Vfnmsub231ss | Mnemonic::Vfnmsub231sd
                if ins.op_count() >= 3 => {
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(&format!("__{:?}", m))), args));
                }
                Mnemonic::Vblendvps | Mnemonic::Vblendvpd | Mnemonic::Vpermilps | Mnemonic::Vpermilpd
                | Mnemonic::Vpshufb | Mnemonic::Vpshufd | Mnemonic::Vpshufhw | Mnemonic::Vpshuflw
                | Mnemonic::Vshufps | Mnemonic::Vshufpd
                if ins.op_count() >= 2 => {
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(&format!("__{:?}", m))), args));
                }
                Mnemonic::Paddb | Mnemonic::Paddw | Mnemonic::Paddd | Mnemonic::Paddq
                | Mnemonic::Psubb | Mnemonic::Psubw | Mnemonic::Psubd | Mnemonic::Psubq
                | Mnemonic::Vpaddb | Mnemonic::Vpaddw | Mnemonic::Vpaddd | Mnemonic::Vpaddq
                | Mnemonic::Vpsubb | Mnemonic::Vpsubw | Mnemonic::Vpsubd | Mnemonic::Vpsubq
                | Mnemonic::Vpand | Mnemonic::Vpandd | Mnemonic::Vpandq | Mnemonic::Vpandn
                | Mnemonic::Vpor | Mnemonic::Vpord | Mnemonic::Vporq | Mnemonic::Vpxor | Mnemonic::Vpxord | Mnemonic::Vpxorq
                | Mnemonic::Vpmulld | Mnemonic::Vpmullq
                if ins.op_count() >= 2 => {
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(&format!("__{:?}", m))), args));
                }
                Mnemonic::Pcmpeqb | Mnemonic::Pcmpeqw | Mnemonic::Pcmpeqd | Mnemonic::Pcmpeqq
                | Mnemonic::Pcmpgtb | Mnemonic::Pcmpgtw | Mnemonic::Pcmpgtd | Mnemonic::Pcmpgtq
                | Mnemonic::Vpcmpeqb | Mnemonic::Vpcmpeqw | Mnemonic::Vpcmpeqd | Mnemonic::Vpcmpeqq
                | Mnemonic::Vpcmpgtb | Mnemonic::Vpcmpgtw | Mnemonic::Vpcmpgtd | Mnemonic::Vpcmpgtq
                | Mnemonic::Vcmpps | Mnemonic::Vcmppd | Mnemonic::Vcmpss | Mnemonic::Vcmpsd
                if ins.op_count() >= 2 => {
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(&format!("__{:?}", m))), args));
                }
                Mnemonic::Vpermd | Mnemonic::Vpermq | Mnemonic::Vpermps | Mnemonic::Vpermpd
                | Mnemonic::Vgatherdpd | Mnemonic::Vgatherdps | Mnemonic::Vgatherqpd | Mnemonic::Vgatherqps
                | Mnemonic::Vpgatherdd | Mnemonic::Vpgatherdq | Mnemonic::Vpgatherqd | Mnemonic::Vpgatherqq
                if ins.op_count() >= 2 => {
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(&format!("__{:?}", m))), args));
                }
                Mnemonic::Vpmovdb | Mnemonic::Vpmovdw | Mnemonic::Vpmovqb | Mnemonic::Vpmovqd | Mnemonic::Vpmovqw
                | Mnemonic::Vpmovsdb | Mnemonic::Vpmovsdw | Mnemonic::Vpmovsqb | Mnemonic::Vpmovsqd | Mnemonic::Vpmovsqw | Mnemonic::Vpmovswb
                | Mnemonic::Vpmovusdb | Mnemonic::Vpmovusdw | Mnemonic::Vpmovusqb | Mnemonic::Vpmovusqd | Mnemonic::Vpmovusqw | Mnemonic::Vpmovuswb
                | Mnemonic::Vpmovsxbd | Mnemonic::Vpmovsxbq | Mnemonic::Vpmovsxbw | Mnemonic::Vpmovsxdq | Mnemonic::Vpmovsxwd | Mnemonic::Vpmovsxwq
                | Mnemonic::Vpmovzxbd | Mnemonic::Vpmovzxbq | Mnemonic::Vpmovzxbw | Mnemonic::Vpmovzxdq | Mnemonic::Vpmovzxwd | Mnemonic::Vpmovzxwq
                | Mnemonic::Vpmovmskb
                if ins.op_count() >= 2 => {
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(&format!("__{:?}", m))), args));
                }
                Mnemonic::Vpsllw | Mnemonic::Vpslld | Mnemonic::Vpsllq | Mnemonic::Vpsllvd | Mnemonic::Vpsllvq
                | Mnemonic::Vpsrlw | Mnemonic::Vpsrld | Mnemonic::Vpsrlq | Mnemonic::Vpsrlvd | Mnemonic::Vpsrlvq
                | Mnemonic::Vpsraw | Mnemonic::Vpsrad | Mnemonic::Vpsravd
                if ins.op_count() >= 2 => {
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(&format!("__{:?}", m))), args));
                }
                Mnemonic::Vpabsb | Mnemonic::Vpabsw | Mnemonic::Vpabsd | Mnemonic::Vpabsq
                | Mnemonic::Vpmaxsb | Mnemonic::Vpmaxsw | Mnemonic::Vpmaxsd | Mnemonic::Vpmaxsq
                | Mnemonic::Vpmaxub | Mnemonic::Vpmaxuw | Mnemonic::Vpmaxud | Mnemonic::Vpmaxuq
                | Mnemonic::Vpminsb | Mnemonic::Vpminsw | Mnemonic::Vpminsd | Mnemonic::Vpminsq
                | Mnemonic::Vpminub | Mnemonic::Vpminuw | Mnemonic::Vpminud | Mnemonic::Vpminuq
                if ins.op_count() >= 2 => {
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(&format!("__{:?}", m))), args));
                }
                Mnemonic::Vpmulhw | Mnemonic::Vpmulhuw | Mnemonic::Vpmulhrsw | Mnemonic::Vpmaddubsw | Mnemonic::Vpmaddwd
                | Mnemonic::Vpmadd52huq | Mnemonic::Vpmadd52luq | Mnemonic::Vpmulhd | Mnemonic::Vpmulhud
                if ins.op_count() >= 2 => {
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(&format!("__{:?}", m))), args));
                }
                Mnemonic::Kandb | Mnemonic::Kandd | Mnemonic::Kandnb | Mnemonic::Kandnd | Mnemonic::Kandnq | Mnemonic::Kandnw | Mnemonic::Kandq | Mnemonic::Kandw
                | Mnemonic::Kmovb | Mnemonic::Kmovd | Mnemonic::Kmovq | Mnemonic::Kmovw
                | Mnemonic::Knotb | Mnemonic::Knotd | Mnemonic::Knotq | Mnemonic::Knotw
                | Mnemonic::Korb | Mnemonic::Kord | Mnemonic::Korq | Mnemonic::Korw
                | Mnemonic::Kshiftlb | Mnemonic::Kshiftld | Mnemonic::Kshiftlq | Mnemonic::Kshiftlw
                | Mnemonic::Kshiftrb | Mnemonic::Kshiftrd | Mnemonic::Kshiftrq | Mnemonic::Kshiftrw
                | Mnemonic::Kxorb | Mnemonic::Kxord | Mnemonic::Kxorq | Mnemonic::Kxorw
                if ins.op_count() >= 1 => {
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(&format!("__{:?}", m))), args));
                }
                Mnemonic::Vpdpbusd | Mnemonic::Vpdpbusds | Mnemonic::Vpdpwssd | Mnemonic::Vpdpwssds
                | Mnemonic::Vpdpbssd | Mnemonic::Vpdpbssds | Mnemonic::Vpdpbsud | Mnemonic::Vpdpbsuds
                | Mnemonic::Vpdpbuud | Mnemonic::Vpdpbuuds | Mnemonic::Vpdpwsud | Mnemonic::Vpdpwsuds
                | Mnemonic::Vpdpwusd | Mnemonic::Vpdpwusds | Mnemonic::Vpdpwuud | Mnemonic::Vpdpwuuds
                | Mnemonic::V4fmaddps | Mnemonic::V4fmaddss
                if ins.op_count() >= 2 => {
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(&format!("__{:?}", m))), args));
                }
                Mnemonic::Vpternlogd | Mnemonic::Vpternlogq
                if ins.op_count() >= 3 => {
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(&format!("__{:?}", m))), args));
                }
                Mnemonic::Lea => {
                    let sz = 1;
                    let (a, _) = self.mem_operand(&mut st, ins, sz);
                    self.write_op(&mut st, ins, 0, a);
                }
                // VEX arithmetic is non-destructive: operand 0 is only the
                // destination, while operands 1 and 2 are the actual inputs.
                // Reusing the legacy two-operand path would read the previous
                // destination value and silently drop the final source.
                Mnemonic::Vaddss | Mnemonic::Vaddsd | Mnemonic::Vsubss | Mnemonic::Vsubsd
                | Mnemonic::Vmulss | Mnemonic::Vmulsd | Mnemonic::Vdivss | Mnemonic::Vdivsd
                | Mnemonic::Vaddps | Mnemonic::Vaddpd | Mnemonic::Vsubps | Mnemonic::Vsubpd
                | Mnemonic::Vmulps | Mnemonic::Vmulpd | Mnemonic::Vdivps | Mnemonic::Vdivpd
                | Mnemonic::Vminss | Mnemonic::Vminsd | Mnemonic::Vminps | Mnemonic::Vminpd
                | Mnemonic::Vmaxss | Mnemonic::Vmaxsd | Mnemonic::Vmaxps | Mnemonic::Vmaxpd
                if ins.op_count() >= 3 => {
                    let a = self.read_op(&mut st, ins, 1);
                    let b = self.read_op(&mut st, ins, 2);
                    let r = match m {
                        Mnemonic::Vaddss | Mnemonic::Vaddsd | Mnemonic::Vaddps | Mnemonic::Vaddpd => bin("+", a, b),
                        Mnemonic::Vsubss | Mnemonic::Vsubsd | Mnemonic::Vsubps | Mnemonic::Vsubpd => bin("-", a, b),
                        Mnemonic::Vmulss | Mnemonic::Vmulsd | Mnemonic::Vmulps | Mnemonic::Vmulpd => bin("*", a, b),
                        Mnemonic::Vminss | Mnemonic::Vminsd | Mnemonic::Vminps | Mnemonic::Vminpd => Ex::Call(Box::new(var("fmin")), vec![a, b]),
                        Mnemonic::Vmaxss | Mnemonic::Vmaxsd | Mnemonic::Vmaxps | Mnemonic::Vmaxpd => Ex::Call(Box::new(var("fmax")), vec![a, b]),
                        _ => bin("/", a, b),
                    };
                    st.flags = Flags::Op(r.clone());
                    self.write_op(&mut st, ins, 0, r);
                }
                Mnemonic::Xchg => {
                    let a = self.read_op(&mut st, ins, 0);
                    let b = self.read_op(&mut st, ins, 1);
                    self.write_op(&mut st, ins, 0, b);
                    self.write_op(&mut st, ins, 1, a);
                }
                Mnemonic::Add | Mnemonic::Sub | Mnemonic::And | Mnemonic::Or | Mnemonic::Xor | Mnemonic::Shl | Mnemonic::Sal | Mnemonic::Shr
                | Mnemonic::Sar | Mnemonic::Addss | Mnemonic::Addsd | Mnemonic::Subss | Mnemonic::Subsd | Mnemonic::Mulss | Mnemonic::Mulsd
                | Mnemonic::Divss | Mnemonic::Divsd | Mnemonic::Addps | Mnemonic::Addpd | Mnemonic::Subps | Mnemonic::Subpd
                | Mnemonic::Mulps | Mnemonic::Mulpd | Mnemonic::Divps | Mnemonic::Divpd
                | Mnemonic::Vaddps | Mnemonic::Vaddpd | Mnemonic::Vsubps | Mnemonic::Vsubpd | Mnemonic::Vmulps | Mnemonic::Vmulpd | Mnemonic::Vdivps | Mnemonic::Vdivpd
                | Mnemonic::Minss | Mnemonic::Minsd | Mnemonic::Minps | Mnemonic::Minpd | Mnemonic::Maxss | Mnemonic::Maxsd | Mnemonic::Maxps | Mnemonic::Maxpd
                | Mnemonic::Vminss | Mnemonic::Vminsd | Mnemonic::Vminps | Mnemonic::Vminpd | Mnemonic::Vmaxss | Mnemonic::Vmaxsd | Mnemonic::Vmaxps | Mnemonic::Vmaxpd
                | Mnemonic::Pxor | Mnemonic::Xorps | Mnemonic::Xorpd | Mnemonic::Andps | Mnemonic::Andpd
                | Mnemonic::Orps | Mnemonic::Paddd | Mnemonic::Paddq | Mnemonic::Psubd | Mnemonic::Adc | Mnemonic::Sbb if ins.op_count() >= 2 => {
                    let a = self.read_op(&mut st, ins, 0);
                    let b = self.read_op(&mut st, ins, 1);
                    let same = ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Register && ins.op0_register() == ins.op1_register();
                    let r = match m {
                        Mnemonic::Xor | Mnemonic::Pxor | Mnemonic::Xorps | Mnemonic::Xorpd if same => Ex::Num(0),
                        Mnemonic::Add | Mnemonic::Addss | Mnemonic::Addsd | Mnemonic::Addps | Mnemonic::Addpd | Mnemonic::Vaddps | Mnemonic::Vaddpd | Mnemonic::Paddd | Mnemonic::Paddq => bin("+", a.clone(), b),
                        Mnemonic::Adc => bin("+", bin("+", a.clone(), b), Ex::Raw("CF".into())),
                        Mnemonic::Sub | Mnemonic::Subss | Mnemonic::Subsd | Mnemonic::Subps | Mnemonic::Subpd | Mnemonic::Vsubps | Mnemonic::Vsubpd | Mnemonic::Psubd => bin("-", a.clone(), b),
                        Mnemonic::Sbb => bin("-", bin("-", a.clone(), b), Ex::Raw("CF".into())),
                        Mnemonic::And | Mnemonic::Andps | Mnemonic::Andpd => bin("&", a.clone(), b),
                        Mnemonic::Or | Mnemonic::Orps => bin("|", a.clone(), b),
                        Mnemonic::Xor | Mnemonic::Pxor | Mnemonic::Xorps | Mnemonic::Xorpd => bin("^", a.clone(), b),
                        Mnemonic::Shl | Mnemonic::Sal => bin("<<", a.clone(), b),
                        Mnemonic::Shr => bin(">>>", a.clone(), b),
                        Mnemonic::Sar => bin(">>", a.clone(), b),
                        Mnemonic::Mulss | Mnemonic::Mulsd | Mnemonic::Mulps | Mnemonic::Mulpd | Mnemonic::Vmulps | Mnemonic::Vmulpd => bin("*", a.clone(), b),
                        Mnemonic::Minss | Mnemonic::Minsd | Mnemonic::Minps | Mnemonic::Minpd | Mnemonic::Vminss | Mnemonic::Vminsd | Mnemonic::Vminps | Mnemonic::Vminpd => Ex::Call(Box::new(var("fmin")), vec![a.clone(), b]),
                        Mnemonic::Maxss | Mnemonic::Maxsd | Mnemonic::Maxps | Mnemonic::Maxpd | Mnemonic::Vmaxss | Mnemonic::Vmaxsd | Mnemonic::Vmaxps | Mnemonic::Vmaxpd => Ex::Call(Box::new(var("fmax")), vec![a.clone(), b]),
                        _ => bin("/", a.clone(), b),
                    };
                    st.flags = match m {
                        Mnemonic::Sub => Flags::Cmp(a, self.read_op(&mut st, ins, 1)),
                        _ => Flags::Op(r.clone()),
                    };
                    self.write_op(&mut st, ins, 0, r);
                }
                Mnemonic::Inc | Mnemonic::Dec | Mnemonic::Neg | Mnemonic::Not => {
                    let a = self.read_op(&mut st, ins, 0);
                    let r = match m {
                        Mnemonic::Inc => bin("+", a, Ex::Num(1)),
                        Mnemonic::Dec => bin("-", a, Ex::Num(1)),
                        Mnemonic::Neg => {
                            st.flags = Flags::Cmp(Ex::Num(0), a.clone());
                            un("-", a)
                        }
                        _ => un("~", a),
                    };
                    if m != Mnemonic::Neg && m != Mnemonic::Not {
                        st.flags = Flags::Op(r.clone());
                    }
                    self.write_op(&mut st, ins, 0, r);
                }
                Mnemonic::Imul if ins.op_count() >= 2 => {
                    let (a, b) = if ins.op_count() == 3 {
                        (self.read_op(&mut st, ins, 1), self.read_op(&mut st, ins, 2))
                    } else {
                        (self.read_op(&mut st, ins, 0), self.read_op(&mut st, ins, 1))
                    };
                    let r = bin("*", a, b);
                    st.flags = Flags::Op(r.clone());
                    self.write_op(&mut st, ins, 0, r);
                }
                Mnemonic::Imul | Mnemonic::Mul => {
                    let a = self.rd_reg(&mut st, Register::RAX);
                    let b = self.read_op(&mut st, ins, 0);
                    self.wr_reg(&mut st, Register::RDX, Ex::Call(Box::new(var("__mulhi")), vec![a.clone(), b.clone()]), addr);
                    self.wr_reg(&mut st, Register::RAX, bin("*", a, b), addr);
                }
                Mnemonic::Rol | Mnemonic::Ror if ins.op_count() >= 2 && matches!(ins.op_kind(1), OpKind::Immediate8 | OpKind::Register) => {
                    let value = self.read_op(&mut st, ins, 0);
                    let bits = (ins.op0_register().size() as u32 * 8).clamp(8, 64);
                    let shift = if ins.op_kind(1) == OpKind::Immediate8 { Ex::Num((ins.immediate8() as u32 % bits) as i64) } else { self.read_op(&mut st, ins, 1) };
                    let zero = matches!(shift, Ex::Num(0));
                    let opposite = if let Ex::Num(n) = &shift { Ex::Num((bits as i64 - *n).rem_euclid(bits as i64)) } else { bin("-", Ex::Num(bits as i64), shift.clone()) };
                    let r = if zero {
                        value
                    } else if m == Mnemonic::Rol {
                        bin("|", bin("<<", value.clone(), shift), bin(">>>", value, opposite))
                    } else {
                        bin("|", bin(">>>", value.clone(), shift), bin("<<", value, opposite))
                    };
                    self.write_op(&mut st, ins, 0, r);
                }
                Mnemonic::Shld | Mnemonic::Shrd if ins.op_count() >= 3 && matches!(ins.op_kind(2), OpKind::Immediate8 | OpKind::Register) => {
                    let dst = self.read_op(&mut st, ins, 0);
                    let src = self.read_op(&mut st, ins, 1);
                    let bits = (ins.op0_register().size() as u32 * 8).clamp(8, 64);
                    let shift = if ins.op_kind(2) == OpKind::Immediate8 { Ex::Num((ins.immediate8() as u32 % bits) as i64) } else { self.read_op(&mut st, ins, 2) };
                    let opposite = if let Ex::Num(n) = &shift { Ex::Num((bits as i64 - *n).rem_euclid(bits as i64)) } else { bin("-", Ex::Num(bits as i64), shift.clone()) };
                    let r = if ins.mnemonic() == Mnemonic::Shld {
                        bin("|", bin("<<", dst, shift), bin(">>>", src, opposite))
                    } else {
                        bin("|", bin(">>>", dst, shift), bin("<<", src, opposite))
                    };
                    self.write_op(&mut st, ins, 0, r);
                }
                Mnemonic::Popcnt | Mnemonic::Tzcnt | Mnemonic::Lzcnt | Mnemonic::Bsf | Mnemonic::Bsr if ins.op_count() >= 2 => {
                    let value = self.read_op(&mut st, ins, 1);
                    let name = match m {
                        Mnemonic::Popcnt => "popcount",
                        Mnemonic::Tzcnt | Mnemonic::Bsf => "ctz",
                        Mnemonic::Lzcnt => "clz",
                        Mnemonic::Bsr => "msb_index",
                        _ => "bitop",
                    };
                    let value = if m == Mnemonic::Bsr {
                        bin("-", Ex::Num((ins.op0_register().size() as i64 * 8) - 1), Ex::Call(Box::new(var("clz")), vec![value]))
                    } else {
                        Ex::Call(Box::new(var(name)), vec![value])
                    };
                    self.write_op(&mut st, ins, 0, value);
                }
                Mnemonic::Pext | Mnemonic::Pdep | Mnemonic::Bzhi if ins.op_count() >= 3 => {
                    let name = match m { Mnemonic::Pext => "pext", Mnemonic::Pdep => "pdep", _ => "bzhi" };
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(name)), args));
                }
                Mnemonic::Bswap if ins.op_count() >= 1 => {
                    let value = self.read_op(&mut st, ins, 0);
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var("byteswap")), vec![value]));
                }
                Mnemonic::Blsi | Mnemonic::Blsr | Mnemonic::Blsmsk if ins.op_count() >= 2 => {
                    let value = self.read_op(&mut st, ins, 1);
                    let helper = match m { Mnemonic::Blsi => "blsi", Mnemonic::Blsr => "blsr", _ => "blsmsk" };
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(helper)), vec![value]));
                }
                Mnemonic::Bextr if ins.op_count() >= 3 => {
                    let value = self.read_op(&mut st, ins, 1);
                    let control = self.read_op(&mut st, ins, 2);
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var("bextr")), vec![value, control]));
                }
                Mnemonic::Mulx if ins.op_count() >= 3 => {
                    let a = self.rd_reg(&mut st, Register::RDX);
                    let b = self.read_op(&mut st, ins, 2);
                    let wide = Ex::Call(Box::new(var("mulx")), vec![a, b]);
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var("mulx_low")), vec![wide.clone()]));
                    self.write_op(&mut st, ins, 1, Ex::Call(Box::new(var("mulx_high")), vec![wide]));
                }
                Mnemonic::Rorx if ins.op_count() >= 3 => {
                    let value = self.read_op(&mut st, ins, 1);
                    let amount = self.read_op(&mut st, ins, 2);
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var("rorx")), vec![value, amount]));
                }
                Mnemonic::Adcx | Mnemonic::Adox if ins.op_count() >= 2 => {
                    let acc = self.read_op(&mut st, ins, 0);
                    let value = self.read_op(&mut st, ins, 1);
                    let helper = if m == Mnemonic::Adcx { "adcx" } else { "adox" };
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(helper)), vec![acc, value]));
                }
                Mnemonic::Shlx | Mnemonic::Shrx | Mnemonic::Sarx if ins.op_count() >= 3 => {
                    let value = self.read_op(&mut st, ins, 1);
                    let amount = self.read_op(&mut st, ins, 2);
                    let helper = match m { Mnemonic::Shlx => "shlx", Mnemonic::Shrx => "shrx", _ => "sarx" };
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(helper)), vec![value, amount]));
                }
                Mnemonic::Idiv | Mnemonic::Div => {
                    let a = Ex::Call(Box::new(var("__wide_dividend")), vec![
                        self.rd_reg(&mut st, Register::RDX),
                        self.rd_reg(&mut st, Register::RAX),
                    ]);
                    let b = self.read_op(&mut st, ins, 0);
                    self.wr_reg(&mut st, Register::RDX, Ex::Bin("%", Box::new(a.clone()), Box::new(b.clone())), addr);
                    self.wr_reg(&mut st, Register::RAX, Ex::Bin("/", Box::new(a), Box::new(b)), addr);
                }
                Mnemonic::Cmp | Mnemonic::Ucomiss | Mnemonic::Ucomisd | Mnemonic::Comiss | Mnemonic::Comisd
                | Mnemonic::Vucomiss | Mnemonic::Vucomisd | Mnemonic::Vcomiss | Mnemonic::Vcomisd => {
                    let a = self.read_op(&mut st, ins, 0);
                    let b = self.read_op(&mut st, ins, 1);
                    st.flags = Flags::Cmp(a, b);
                }
                Mnemonic::Test => {
                    let a = self.read_op(&mut st, ins, 0);
                    let b = self.read_op(&mut st, ins, 1);
                    st.flags = if a == b { Flags::Op(a) } else { Flags::Op(bin("&", a, b)) };
                }
                Mnemonic::Vcvtsi2sd | Mnemonic::Vcvtsi2ss | Mnemonic::Vcvtss2sd | Mnemonic::Vcvtsd2ss
                if ins.op_count() >= 3 => {
                    let args = (1..ins.op_count()).map(|i| self.read_op(&mut st, ins, i)).collect();
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var(&format!("__{:?}", m))), args));
                }
                Mnemonic::Cvtsi2sd | Mnemonic::Cvtsi2ss | Mnemonic::Cvtss2sd | Mnemonic::Cvtsd2ss | Mnemonic::Cvttsd2si | Mnemonic::Cvttss2si
                | Mnemonic::Cvtsd2si | Mnemonic::Cvtss2si | Mnemonic::Vcvttsd2si | Mnemonic::Vcvttss2si
                | Mnemonic::Vcvtsd2si | Mnemonic::Vcvtss2si => {
                    let t = match m {
                        Mnemonic::Cvtsi2sd | Mnemonic::Cvtss2sd | Mnemonic::Vcvtsi2sd | Mnemonic::Vcvtss2sd => "double",
                        Mnemonic::Cvtsi2ss | Mnemonic::Cvtsd2ss | Mnemonic::Vcvtsi2ss | Mnemonic::Vcvtsd2ss => "float",
                        _ => "int64_t",
                    };
                    let v = self.read_op(&mut st, ins, 1);
                    self.write_op(&mut st, ins, 0, Ex::Cast(t, Box::new(v)));
                }
                Mnemonic::Sqrtss | Mnemonic::Sqrtsd | Mnemonic::Vsqrtss | Mnemonic::Vsqrtsd => {
                    let v = self.read_op(&mut st, ins, 1);
                    self.write_op(&mut st, ins, 0, Ex::Call(Box::new(var("sqrt")), vec![v]));
                }
                Mnemonic::Call => {
                    self.do_call(&mut st, ins, info);
                    if st.out_args_used {
                        term = Term::Stop;
                        term_addr = addr;
                        break;
                    }
                }
                Mnemonic::Ret | Mnemonic::Retf => {
                    let rax_set = st.modified.contains(&RAX) || st.env.contains_key(&RAX);
                    let v = if rax_set || ret_val_known {
                        Some(self.rd_reg(&mut st, Register::RAX))
                    } else {
                        None
                    };
                    term = Term::Ret(v);
                    term_addr = addr;
                }
                _ => {
                    let ms = format!("{m:?}");
                    if info.flow == Flow::CondJump {
                        let cc = ins.condition_code();
                        let cond = cc_expr(cc, &st.flags);
                        let fall = ins.next_ip();
                        term = Term::Cond { cond, taken: info.target, fall };
                        term_addr = addr;
                    } else if info.flow == Flow::Jump {
                        term = Term::Jmp(info.target);
                        term_addr = addr;
                    } else if info.flow == Flow::IndirectJump {
                        let v = self.read_op(&mut st, ins, 0);
                        term = Term::Indirect(v);
                        term_addr = addr;
                    } else if ms.starts_with("Set") && ins.op_count() == 1 {
                        let cond = cc_expr(ins.condition_code(), &st.flags);
                        self.write_op(&mut st, ins, 0, cond);
                    } else if ms.starts_with("Cmov") && ins.op_count() == 2 {
                        let cond = cc_expr(ins.condition_code(), &st.flags);
                        let a = self.read_op(&mut st, ins, 1);
                        let old = self.read_op(&mut st, ins, 0);
                        self.write_op(&mut st, ins, 0, tern(cond, a, old));
                    } else {
                        // anything else becomes an intrinsic so nothing is silently dropped
                        let name = format!("__{}", ms.to_lowercase());
                        let n = ins.op_count();
                        if n == 0 {
                            st.stmts.push((addr, Stmt::Comment(ms.to_lowercase())));
                            continue;
                        }
                        let writes_op0 = !matches!(m, Mnemonic::Bt | Mnemonic::Ptest | Mnemonic::Prefetcht0 | Mnemonic::Prefetchnta | Mnemonic::Clflush);
                        let args: Vec<Ex> = (if writes_op0 { 1 } else { 0 }..n).map(|i| self.read_op(&mut st, ins, i)).collect();
                        let mut args = args;
                        if writes_op0 && matches!(ins.op_kind(0), OpKind::Register | OpKind::Memory) && (matches!(m, Mnemonic::Rol | Mnemonic::Ror | Mnemonic::Bswap | Mnemonic::Bsf | Mnemonic::Bsr | Mnemonic::Popcnt) || n == 1) {
                            let a = self.read_op(&mut st, ins, 0);
                            if matches!(m, Mnemonic::Rol | Mnemonic::Ror | Mnemonic::Bswap) || n == 1 {
                                args.insert(0, a);
                            }
                        }
                        let call = Ex::Call(Box::new(var(&name)), args);
                        if writes_op0 && matches!(ins.op_kind(0), OpKind::Register | OpKind::Memory) {
                            self.write_op(&mut st, ins, 0, call);
                        } else {
                            st.flags = Flags::Op(call);
                        }
                    }
                }
            }
        }
        let _ = &mut ret_val_known;
        // fall-through block end: a block that ends because the next one starts
        if let Term::Fall(_) = term {
            let next = blk.succs.first().map(|s| s.0);
            term = match next {
                Some(n) => Term::Fall(n),
                None => Term::Stop,
            };
        }
        // direct-jump terminators found through block successors (jmp to an import etc. = tail call)
        if let Term::Jmp(t) = &term {
            if !f.blocks.iter().any(|b| b.start == *t) && self.an.functions.contains_key(t) {
                // tail call: call then return
                let fake = Ex::Call(Box::new(Ex::Var(self.callee_name(*t))), vec![]);
                let regs = self.conv.arg_regs();
                let mut args = vec![];
                for r in regs {
                    let i = GPR.iter().position(|g| g == r).unwrap() as u8;
                    if st.dirty.contains(&i) {
                        args.push(st.env.get(&i).cloned().unwrap_or(var(r)));
                    }
                }
                let call = if let Ex::Call(f, _) = fake { Ex::Call(f, args) } else { fake };
                term = Term::Ret(Some(call));
            }
        }
        let defs: BTreeMap<u8, Ex> = st.modified.iter().filter_map(|r| st.env.get(r).map(|e| (*r, e.clone()))).filter(|(r, e)| *e != Ex::Var(reg_name(*r))).collect();
        // ret uses rax (resolved later)
        BlockOut { stmts: st.stmts, defs, uses: st.uses, term, term_addr }
    }
}

trait PipeNonEmpty {
    fn pipe_nonempty(self, a: u64) -> String;
}
impl PipeNonEmpty for String {
    fn pipe_nonempty(self, a: u64) -> String {
        if self.is_empty() {
            format!("sub_{a:X}")
        } else {
            self
        }
    }
}

fn cfg_dominator_intersection(
    mut left: usize,
    mut right: usize,
    immediate: &[Option<usize>],
    rpo_index: &[usize],
) -> usize {
    while left != right {
        while rpo_index[left] > rpo_index[right] {
            let Some(parent) = immediate[left] else { return 0 };
            if parent == left { return 0; }
            left = parent;
        }
        while rpo_index[right] > rpo_index[left] {
            let Some(parent) = immediate[right] else { return 0 };
            if parent == right { return 0; }
            right = parent;
        }
    }
    left
}

/// Compute immediate dominators with the Cooper-Harvey-Kennedy algorithm.
/// Storage is linear in the CFG size, unlike materializing one full dominator
/// set per block; the resulting tree gives constant-time dominance checks.
fn cfg_dominators(
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
) -> (Vec<Option<usize>>, Vec<usize>, Vec<usize>) {
    let count = successors.len();
    let mut visited = vec![false; count];
    let mut postorder = Vec::with_capacity(count);
    if count == 0 {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    visited[0] = true;
    let mut dfs = vec![(0usize, 0usize)];
    while !dfs.is_empty() {
        let last = dfs.len() - 1;
        let node = dfs[last].0;
        if dfs[last].1 < successors[node].len() {
            let next = successors[node][dfs[last].1];
            dfs[last].1 += 1;
            if next < count && !visited[next] {
                visited[next] = true;
                dfs.push((next, 0));
            }
        } else {
            postorder.push(node);
            dfs.pop();
        }
    }
    postorder.reverse();
    let mut rpo_index = vec![usize::MAX; count];
    for (order, &node) in postorder.iter().enumerate() {
        rpo_index[node] = order;
    }

    let mut immediate = vec![None; count];
    immediate[0] = Some(0);
    loop {
        let mut changed = false;
        for &node in postorder.iter().skip(1) {
            let mut known = predecessors[node]
                .iter()
                .copied()
                .filter(|pred| immediate[*pred].is_some());
            let Some(mut next) = known.next() else { continue };
            for pred in known {
                next = cfg_dominator_intersection(next, pred, &immediate, &rpo_index);
            }
            if immediate[node] != Some(next) {
                immediate[node] = Some(next);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut children = vec![Vec::new(); count];
    for (node, parent) in immediate.iter().enumerate().skip(1) {
        if let Some(parent) = parent {
            children[*parent].push(node);
        }
    }
    let mut entered = vec![usize::MAX; count];
    let mut exited = vec![usize::MAX; count];
    let mut timer = 0usize;
    let mut walk = vec![(0usize, false)];
    while let Some((node, leaving)) = walk.pop() {
        if leaving {
            exited[node] = timer;
            continue;
        }
        entered[node] = timer;
        timer += 1;
        walk.push((node, true));
        for &child in children[node].iter().rev() {
            walk.push((child, false));
        }
    }
    (immediate, entered, exited)
}

// ------------------------------------------------------------------ structuring

struct Emit<'a> {
    f: &'a Function,
    outs: &'a [BlockOut],
    mat: Vec<Vec<(u8, Ex)>>,
    idx: HashMap<u64, usize>,
    fmt: Fmt<'a>,
    lines: Vec<DLine>,
    labels: HashSet<u64>,
    suppress: HashSet<usize>,
    suppressed_stmts: HashSet<(usize, usize)>,
    suppressed_mat: HashSet<(usize, u8)>,
    open: HashSet<usize>,
    loops: HashMap<usize, Vec<usize>>,
    done: HashSet<usize>,
    switches: &'a HashMap<u64, Vec<u64>>,
    switch_case_indices: &'a HashMap<u64, Vec<i64>>,
    enum_constants: &'a HashMap<String, HashMap<i64, String>>,
    enum_return: Option<String>,
    enum_vars: HashMap<String, String>,
}

impl Emit<'_> {
    fn line(&mut self, ind: usize, addr: u64, text: String) {
        self.lines.push(DLine { text, addr, indent: ind, pc_addr: Some(addr) });
    }

    fn block_stmts(&mut self, b: usize, ind: usize) {
        let blk_start = self.f.blocks[b].start;
        if self.labels.contains(&blk_start) {
            // labels are printed at indent-1 so they stand out
            self.line(ind.saturating_sub(1), blk_start, format!("L_{blk_start:X}:"));
        }
        let outs = self.outs;
        let o = &outs[b];
        for (statement_index, (addr, s)) in o.stmts.iter().enumerate() {
            if self.suppressed_stmts.contains(&(b, statement_index)) {
                continue;
            }
            let t = match s {
                Stmt::Assign(l, r) => format!("{} = {};", self.fmt.show(l), self.fmt.show(r)),
                Stmt::Expr(e) => format!("{};", self.fmt.show(e)),
                Stmt::Comment(c) => format!("// {c}"),
            };
            self.line(ind, *addr, t);
        }
        for (r, e) in self.mat[b].clone() {
            if self.suppressed_mat.contains(&(b, r)) {
                continue;
            }
            let n = self.fmt.show(&var(&reg_name(r)));
            let v = self.fmt.show(&e);
            if n != v {
                self.line(ind, o.term_addr, format!("{n} = {v};"));
            }
        }
    }

    fn stmts_empty(&self, b: usize) -> bool {
        self.outs[b].stmts.is_empty() && self.mat[b].is_empty()
    }

    fn simple_loop_step(&self, b: usize, condition: &Ex) -> Option<(Vec<usize>, Vec<u8>, String, Vec<String>)> {
        let block = self.outs.get(b)?;
        let materialized = self.mat.get(b)?;
        if (block.stmts.is_empty() && materialized.is_empty())
            || block.stmts.iter().any(|(_, stmt)| !matches!(stmt, Stmt::Assign(Ex::Var(_), _)))
            || materialized.len() > 1
        {
            return None;
        }
        let mut statement_indices = Vec::new();
        let mut registers = Vec::new();
        let mut steps = Vec::new();
        let mut controls_condition = false;
        let mut condition_variables = Vec::new();
        for (index, (_, stmt)) in block.stmts.iter().enumerate() {
            let Stmt::Assign(Ex::Var(destination), value) = stmt else { return None };
            let (matches_condition, step) = self.simple_loop_step_assignment(destination, value, condition)?;
            controls_condition |= matches_condition;
            if matches_condition {
                condition_variables.push(destination.clone());
            }
            statement_indices.push(index);
            steps.push(step);
        }
        for (register, value) in materialized {
            let destination = reg_name(*register);
            let (matches_condition, step) = self.simple_loop_step_assignment(&destination, value, condition)?;
            controls_condition |= matches_condition;
            if matches_condition {
                condition_variables.push(destination);
            }
            registers.push(*register);
            steps.push(step);
        }
        controls_condition.then_some((statement_indices, registers, steps.join(", "), condition_variables))
    }

    fn common_loop_step(
        &self,
        head: usize,
        latches: &[usize],
        condition: &Ex,
    ) -> Option<(Vec<(usize, usize)>, Vec<(usize, u8)>, String, Vec<String>)> {
        let mut statement_indices = Vec::new();
        let mut registers = Vec::new();
        let mut control_variables = Vec::new();
        let mut seen_controls = HashSet::new();
        let mut common_step: Option<String> = None;
        for &latch in latches {
            let block = self.outs.get(latch)?;
            if !matches!(&block.term, Term::Jmp(target) if self.idx.get(target) == Some(&head)) {
                return None;
            }
            let (statements, materialized, step, controls) = self.simple_loop_step(latch, condition)?;
            if common_step.as_ref().is_some_and(|known| known != &step) {
                return None;
            }
            common_step.get_or_insert(step);
            statement_indices.extend(statements.into_iter().map(|index| (latch, index)));
            registers.extend(materialized.into_iter().map(|register| (latch, register)));
            for variable in controls {
                if seen_controls.insert(variable.clone()) {
                    control_variables.push(variable);
                }
            }
        }
        Some((statement_indices, registers, common_step?, control_variables))
    }

    fn simple_loop_initializer(&self, head: usize, latches: &[usize], control_variables: &[String]) -> Option<(Vec<u64>, String)> {
        if head == 0 {
            return None;
        }
        let preheader = head - 1;
        let preheader_start = self.f.blocks.get(preheader)?.start;
        let head_start = self.f.blocks.get(head)?.start;
        if self.labels.contains(&preheader_start)
            || !matches!(&self.outs[preheader].term, Term::Jmp(target) if *target == head_start)
            || !self.mat[preheader].is_empty()
        {
            return None;
        }
        let predecessors: HashSet<usize> = self.f.blocks.iter().enumerate()
            .filter(|(_, block)| block.succs.iter().any(|(target, _)| *target == head_start))
            .map(|(index, _)| index)
            .filter(|index| !latches.contains(index))
            .collect();
        if predecessors.len() != 1 || !predecessors.contains(&preheader) {
            return None;
        }
        let controls = control_variables.iter().map(|variable| self.fmt.show(&var(variable))).collect::<HashSet<_>>();
        let mut addresses = Vec::new();
        let mut clauses = Vec::new();
        for (address, statement) in self.outs[preheader].stmts.iter().rev() {
            let Stmt::Assign(Ex::Var(initialized), value) = statement else { break };
            let initialized = self.fmt.show(&var(initialized));
            if enum_const_int(value).is_some() && controls.contains(&initialized) {
                addresses.push(*address);
                clauses.push(format!("{initialized} = {}", self.fmt.show(value)));
            } else {
                break;
            }
        }
        addresses.reverse();
        clauses.reverse();
        (!clauses.is_empty()).then(|| (addresses, clauses.join(", ")))
    }

    fn simple_loop_step_assignment(&self, destination: &str, value: &Ex, condition: &Ex) -> Option<(bool, String)> {
        let destination_expr = var(destination);
        let matches_condition = mentions(condition, &destination_expr)
            || self.expression_mentions_formatted_variable(condition, &self.fmt.show(&destination_expr));
        let Ex::Bin(operator, left, right) = value else { return None };
        let (assignment_operator, increment) = match (*operator, &**left, &**right) {
            ("+", Ex::Var(name), value) if name.as_str() == destination && enum_const_int(value).is_some() => ("+=", value),
            ("+", value, Ex::Var(name)) if name.as_str() == destination && enum_const_int(value).is_some() => ("+=", value),
            ("-", Ex::Var(name), value) if name.as_str() == destination && enum_const_int(value).is_some() => ("-=", value),
            _ => return None,
        };
        if enum_const_int(increment) == Some(0) {
            return None;
        }
        Some((matches_condition, format!(
            "{} {assignment_operator} {}",
            self.fmt.show(&destination_expr),
            self.fmt.show(increment),
        )))
    }

    fn expression_mentions_formatted_variable(&self, expression: &Ex, target: &str) -> bool {
        match expression {
            Ex::Var(name) => self.fmt.show(&var(name)) == target,
            Ex::Bin(_, left, right) => self.expression_mentions_formatted_variable(left, target)
                || self.expression_mentions_formatted_variable(right, target),
            Ex::Un(_, inner) | Ex::Cast(_, inner) | Ex::CastOwned(_, inner) | Ex::Deref(inner, _) => {
                self.expression_mentions_formatted_variable(inner, target)
            }
            Ex::Call(function, args) => self.expression_mentions_formatted_variable(function, target)
                || args.iter().any(|argument| self.expression_mentions_formatted_variable(argument, target)),
            Ex::Tern(condition, yes, no) => self.expression_mentions_formatted_variable(condition, target)
                || self.expression_mentions_formatted_variable(yes, target)
                || self.expression_mentions_formatted_variable(no, target),
            Ex::Num(_) | Ex::Raw(_) => false,
        }
    }

    fn cond_for(&self, b: usize) -> Option<Ex> {
        let o = &self.outs[b];
        if let Term::Cond { cond, .. } = &o.term {
            let mut c = cond.clone();
            for (r, e) in &self.mat[b] {
                if *e != Ex::Var(reg_name(*r)) {
                    c = subst(&c, e, &Ex::Var(reg_name(*r)));
                }
            }
            return Some(self.enumize(c));
        }
        None
    }

    fn enumize(&self, e: Ex) -> Ex {
        match e {
            Ex::Bin(op, left, right) => {
                let left = self.enumize(*left);
                let right = self.enumize(*right);
                let named = |param: &Ex, value: &Ex| -> Option<Ex> {
                    let value = enum_const_int(value)?;
                    let ty = self.enum_type(param)?;
                    let values = self.enum_constants.get(&ty)?;
                    if let Some(member) = values.get(&value) {
                        return Some(Ex::Var(format!("{ty}::{member}")));
                    }
                    if value <= 0 { return None; }
                    let mut parts: Vec<(i64, Ex)> = values.iter()
                        .filter(|(candidate, _)| **candidate > 0 && (**candidate & (**candidate - 1)) == 0 && (**candidate & value) != 0)
                        .map(|(candidate, member)| (*candidate, Ex::Var(format!("{ty}::{member}"))))
                        .collect();
                    parts.sort_by_key(|(candidate, _)| std::cmp::Reverse(*candidate));
                    let mut remaining = value;
                    let mut named = vec![];
                    for (candidate, member) in parts {
                        if remaining & candidate == candidate {
                            remaining &= !candidate;
                            named.push(member);
                        }
                    }
                    if remaining == 0 && named.len() > 1 {
                        let mut out = named.into_iter();
                        let first = out.next().unwrap();
                        Some(out.fold(first, |left, right| Ex::Bin("|", Box::new(left), Box::new(right))))
                    } else {
                        None
                    }
                };
                if let Some(value) = named(&left, &right) { return Ex::Bin(op, Box::new(left), Box::new(value)); }
                if let Some(value) = named(&right, &left) { return Ex::Bin(op, Box::new(value), Box::new(right)); }
                Ex::Bin(op, Box::new(left), Box::new(right))
            }
            Ex::Un(op, value) => Ex::Un(op, Box::new(self.enumize(*value))),
            Ex::Cast(op, value) => Ex::Cast(op, Box::new(self.enumize(*value))),
            Ex::CastOwned(op, value) => Ex::CastOwned(op, Box::new(self.enumize(*value))),
            Ex::Deref(value, size) => Ex::Deref(Box::new(self.enumize(*value)), size),
            Ex::Tern(a, b, c) => Ex::Tern(Box::new(self.enumize(*a)), Box::new(self.enumize(*b)), Box::new(self.enumize(*c))),
            Ex::Call(f, args) => Ex::Call(Box::new(self.enumize(*f)), args.into_iter().map(|a| self.enumize(a)).collect()),
            other => other,
        }
    }

    fn enum_type(&self, e: &Ex) -> Option<String> {
        match e {
            Ex::Var(name) => self.enum_vars.get(name).cloned().or_else(|| {
                let (ty, member) = name.split_once("::")?;
                self.enum_constants.get(ty)?.values().any(|known| known == member).then(|| ty.to_string())
            }),
            Ex::Cast(_, inner) | Ex::CastOwned(_, inner) => self.enum_type(inner),
            Ex::Tern(_, yes, no) => {
                let yes_ty = self.enum_type(yes)?;
                (self.enum_type(no).as_deref() == Some(yes_ty.as_str())).then_some(yes_ty)
            }
            Ex::Un("+" | "-" | "~", inner) => self.enum_type(inner),
            Ex::Bin(op, left, right) if matches!(*op, "+" | "-" | "|" | "&" | "^" | "<<" | ">>") => {
                if self.enum_type(left).is_some() && (enum_const_int(right).is_some() || self.enum_type(right).is_some()) {
                    self.enum_type(left)
                } else if self.enum_type(right).is_some() && (enum_const_int(left).is_some() || self.enum_type(left).is_some()) {
                    self.enum_type(right)
                } else {
                    None
                }
            }
            Ex::Call(function, _) => match &**function {
                Ex::Var(name) => crate::protos::find(name).and_then(|p| p.ret.trim().strip_prefix("enum ").map(str::to_string)),
                _ => None,
            },
            _ => None,
        }
    }

    fn goto(&mut self, ind: usize, addr: u64, target: u64, lp: Option<(usize, usize)>, cond: Option<String>) {
        let pre = match &cond {
            Some(c) => format!("if ({c}) "),
            None => String::new(),
        };
        if let (Some((head, exit)), Some(&ti)) = (lp, self.idx.get(&target)) {
            if ti == head {
                self.line(ind, addr, format!("{pre}continue;"));
                return;
            }
            if ti == exit {
                self.line(ind, addr, format!("{pre}break;"));
                return;
            }
        }
        self.labels.insert(target);
        self.line(ind, addr, format!("{pre}goto L_{target:X};"));
    }

    fn emit(&mut self, mut i: usize, hi: usize, ind: usize, lp: Option<(usize, usize)>) {
        while i < hi {
            if let Some(latches) = self.loops.get(&i).cloned() {
                if !self.open.contains(&i) {
                    i = self.emit_loop(i, latches, hi, ind, lp);
                    continue;
                }
            }
            i = self.emit_one(i, hi, ind, lp);
        }
    }

    fn emit_loop(&mut self, h: usize, latches: Vec<usize>, hi: usize, ind: usize, outer: Option<(usize, usize)>) -> usize {
        let k = *latches.iter().max().unwrap();
        if k >= hi {
            // the loop runs past the current region: fall back to goto
            self.open.insert(h);
            let n = self.emit_one(h, hi, ind, outer);
            self.open.remove(&h);
            return n;
        }
        let exit = k + 1;
        let lp = Some((h, exit));
        self.open.insert(h);
        let latch_term = self.outs[k].term.clone();
        let latch_repeats = match &latch_term {
            Term::Cond { taken, fall, .. }
                if self.idx.get(taken) == Some(&h) && self.idx.get(fall) == Some(&exit) => Some(true),
            Term::Cond { taken, fall, .. }
                if self.idx.get(fall) == Some(&h) && self.idx.get(taken) == Some(&exit) => Some(false),
            _ => None,
        };
        let latch_condition = latch_repeats.and_then(|taken_edge| {
            self.cond_for(k).map(|cond| if taken_edge { cond } else { negate(cond) })
        });
        let entered_at_latch = h > 0
            && matches!(&self.outs[h - 1].term, Term::Jmp(t) if self.idx.get(t) == Some(&k))
            && latch_condition.is_some();
        let ba = self.f.blocks[h].start;
        if entered_at_latch {
            self.suppress.insert(h - 1);
            let c = latch_condition.clone().unwrap();
            if self.stmts_empty(k) {
                self.line(ind, ba, format!("while ({}) {{", self.fmt.show(&c)));
                self.emit(h, k, ind + 1, lp);
                self.line(ind, ba, "}".into());
            } else {
                self.line(ind, ba, "while (1) {".into());
                self.block_stmts(k, ind + 1);
                self.line(ind + 1, ba, format!("if (!({})) break;", self.fmt.show(&c)));
                self.emit(h, k, ind + 1, lp);
                self.line(ind, ba, "}".into());
            }
            self.done.insert(k);
        } else if let Some(c) = latch_condition {
            self.line(ind, ba, "do {".into());
            self.emit(h, k, ind + 1, lp);
            self.block_stmts(k, ind + 1);
            self.line(ind, ba, format!("}} while ({});", self.fmt.show(&c)));
            self.done.insert(k);
        } else {
            // header-tested or plain infinite loop
            let header_repeats = match &self.outs[h].term {
                Term::Cond { taken, fall, .. }
                    if self.idx.get(taken) == Some(&exit) && self.idx.get(fall) == Some(&(h + 1)) => Some(false),
                Term::Cond { taken, fall, .. }
                    if self.idx.get(fall) == Some(&exit) && self.idx.get(taken) == Some(&(h + 1)) => Some(true),
                _ => None,
            };
            let header_condition = header_repeats.and_then(|repeat_taken| {
                self.cond_for(h).map(|cond| if repeat_taken { cond } else { negate(cond) })
            });
            if let Some(c) = header_condition.filter(|_| h < k && matches!(&latch_term, Term::Jmp(t) if self.idx.get(t) == Some(&h))) {
                if self.stmts_empty(h) {
                    if let Some((statement_indices, registers, step, control_variables)) = self.common_loop_step(h, &latches, &c) {
                        let initializer = self.simple_loop_initializer(h, &latches, &control_variables);
                        if let Some((addresses, _)) = &initializer {
                            self.lines.retain(|line| !addresses.contains(&line.addr));
                        }
                        let init = initializer.map(|(_, clause)| clause).unwrap_or_default();
                        self.line(ind, ba, format!("for ({init}; {}; {}) {{", self.fmt.show(&c), step));
                        self.suppress.insert(k);
                        let previous_suppressed_stmts = self.suppressed_stmts.clone();
                        let previous_suppressed_mat = self.suppressed_mat.clone();
                        self.suppressed_stmts.extend(statement_indices);
                        self.suppressed_mat.extend(registers);
                        self.done.insert(h);
                        self.emit(h + 1, k + 1, ind + 1, lp);
                        self.suppressed_stmts = previous_suppressed_stmts;
                        self.suppressed_mat = previous_suppressed_mat;
                        self.line(ind, ba, "}".into());
                    } else {
                        self.line(ind, ba, format!("while ({}) {{", self.fmt.show(&c)));
                        self.suppress.insert(k);
                        self.done.insert(h);
                        self.emit(h + 1, k + 1, ind + 1, lp);
                        self.line(ind, ba, "}".into());
                    }
                } else if self.stmts_empty(h) {
                    self.line(ind, ba, format!("while ({}) {{", self.fmt.show(&c)));
                    self.suppress.insert(k);
                    self.done.insert(h);
                    self.emit(h + 1, k + 1, ind + 1, lp);
                    self.line(ind, ba, "}".into());
                } else {
                    self.line(ind, ba, "while (1) {".into());
                    self.block_stmts(h, ind + 1);
                    self.line(ind + 1, ba, format!("if (!({})) break;", self.fmt.show(&c)));
                    self.suppress.insert(k);
                    self.done.insert(h);
                    self.emit(h + 1, k + 1, ind + 1, lp);
                    self.line(ind, ba, "}".into());
                }
            } else {
                self.line(ind, ba, "while (1) {".into());
                self.suppress.insert(k);
                let tmp_open = self.open.clone();
                self.open.insert(h);
                // emit the header as an ordinary block (it is `open`, so no re-entry)
                self.emit(h, k + 1, ind + 1, lp);
                self.open = tmp_open;
                self.line(ind, ba, "}".into());
            }
        }
        self.open.remove(&h);
        let _ = outer;
        exit
    }

    /// Structure jump-table cases made of linear basic-block chains that
    /// return, exit to one shared continuation, or fall through to the next
    /// case. Cases can also conditionally break to a shared exit or return from
    /// a single-entry return block; other branching keeps the goto fallback.
    fn emit_flat_switch(&mut self, dispatch: usize, addr: u64, expression: &Ex, targets: &[u64], ind: usize) -> Option<usize> {
        enum GuardedExit {
            Break { when_taken: bool },
            Return { when_taken: bool, block: usize, value: Option<Ex> },
        }
        if targets.is_empty() { return None; }
        let enum_ty = self.enum_type(expression);
        let indices = self.switch_case_indices.get(&addr);
        let mut cases: Vec<(usize, Vec<i64>)> = Vec::new();
        for (ordinal, target) in targets.iter().enumerate() {
            let Some(&block) = self.idx.get(target) else { return None };
            if block <= dispatch || self.done.contains(&block) || self.labels.contains(target) { return None; }
            let case_value = indices.and_then(|values| values.get(ordinal).copied()).unwrap_or(ordinal as i64);
            if let Some((_, values)) = cases.iter_mut().find(|(known, _)| *known == block) {
                values.push(case_value);
            } else {
                cases.push((block, vec![case_value]));
            }
        }
        cases.sort_by_key(|(block, _)| *block);
        let case_blocks: HashSet<usize> = cases.iter().map(|(block, _)| *block).collect();
        let mut incoming_edges: HashMap<u64, usize> = HashMap::new();
        for block in &self.f.blocks {
            for (target, _) in &block.succs {
                *incoming_edges.entry(*target).or_default() += 1;
            }
        }
        let mut bodies: Vec<Vec<usize>> = Vec::with_capacity(cases.len());
        let mut body_owner: HashMap<usize, usize> = HashMap::new();
        let mut conditional_exits: HashMap<usize, GuardedExit> = HashMap::new();
        let mut common_exit = None;
        for (position, (start, _)) in cases.iter().enumerate() {
            let mut body = Vec::new();
            let mut current = *start;
            loop {
                if current <= dispatch || current >= self.outs.len() || current >= self.f.blocks.len()
                    || body_owner.contains_key(&current)
                    || (current != *start && (case_blocks.contains(&current) || self.done.contains(&current) || self.labels.contains(&self.f.blocks[current].start)))
                {
                    return None;
                }
                body.push(current);
                match &self.outs[current].term {
                    Term::Ret(_) => break,
                    Term::Jmp(target) | Term::Fall(target) => {
                        let target_block = self.idx.get(target).copied();
                        if let Some(target_block) = target_block.filter(|target| case_blocks.contains(target)) {
                            if cases.get(position + 1).is_none_or(|(next, _)| *next != target_block) { return None; }
                            break;
                        }
                        if target_block == Some(current + 1) {
                            if incoming_edges.get(target).copied().unwrap_or_default() > 1 {
                                if common_exit.is_some_and(|known| known != *target) { return None; }
                                common_exit = Some(*target);
                                break;
                            }
                            current += 1;
                            continue;
                        }
                        if common_exit.is_some_and(|known| known != *target) { return None; }
                        common_exit = Some(*target);
                        break;
                    }
                    Term::Cond { taken, fall, .. } => {
                        let next = current + 1;
                        let taken_block = self.idx.get(taken).copied();
                        let fall_block = self.idx.get(fall).copied();
                        let (exit, break_when_taken) = if fall_block == Some(next) && taken_block != Some(next) {
                            (*taken, true)
                        } else if taken_block == Some(next) && fall_block != Some(next) {
                            (*fall, false)
                        } else {
                            return None;
                        };
                        if case_blocks.contains(&next) {
                            return None;
                        }
                        let exit_block = self.idx.get(&exit).copied();
                        if let Some(exit_block) = exit_block.filter(|block| {
                            *block > dispatch && !case_blocks.contains(block) && !body_owner.contains_key(block)
                                && !self.done.contains(block) && !self.labels.contains(&self.f.blocks[*block].start)
                                && incoming_edges.get(&exit).copied() == Some(1)
                        }) {
                            if let Term::Ret(value) = &self.outs[exit_block].term {
                                conditional_exits.insert(current, GuardedExit::Return {
                                    when_taken: break_when_taken,
                                    block: exit_block,
                                    value: value.clone(),
                                });
                                current = next;
                                continue;
                            }
                        }
                        if self.idx.get(&exit).is_some_and(|block| case_blocks.contains(block))
                            || common_exit.is_some_and(|known| known != exit)
                        { return None; }
                        common_exit = Some(exit);
                        conditional_exits.insert(current, GuardedExit::Break { when_taken: break_when_taken });
                        current = next;
                        continue;
                    }
                    _ => return None,
                }
            }
            for block in &body { body_owner.insert(*block, position); }
            bodies.push(body);
        }
        let exit_block = if let Some(exit) = common_exit {
            let Some(&block) = self.idx.get(&exit) else { return None };
            block
        } else if bodies.iter().enumerate().all(|(position, body)| {
            let Some(last) = body.last() else { return false };
            matches!(self.outs[*last].term, Term::Ret(_))
                || cases.get(position + 1).is_some_and(|(next, _)| {
                    matches!(&self.outs[*last].term, Term::Jmp(target) | Term::Fall(target) if self.f.blocks[*next].start == *target)
                })
        }) {
            bodies.iter().filter_map(|body| body.last().copied()).max()?.saturating_add(1)
        } else {
            return None;
        };
        if exit_block <= dispatch || body_owner.contains_key(&exit_block) { return None; }

        // Every edge into a case region must come from the dispatch, the
        // preceding block in that case, or the immediately preceding case.
        let mut block_positions = HashMap::new();
        for (case_position, body) in bodies.iter().enumerate() {
            for (body_position, block) in body.iter().enumerate() {
                block_positions.insert(*block, (case_position, body_position));
            }
        }
        for (source, block) in self.f.blocks.iter().enumerate() {
            for (target, _) in &block.succs {
                let Some(&target_block) = self.idx.get(target) else { continue };
                let Some(&(target_case, target_position)) = block_positions.get(&target_block) else { continue };
                if source == dispatch && target_position == 0 { continue; }
                if let Some(&(source_case, source_position)) = block_positions.get(&source) {
                    if source_case == target_case && source_position + 1 == target_position { continue; }
                    if target_position == 0 && source_case + 1 == target_case
                        && bodies.get(source_case).is_some_and(|body| source_position + 1 == body.len())
                        && cases.get(source_case + 1).is_some_and(|(next, _)| *next == target_block)
                    { continue; }
                }
                return None;
            }
        }

        self.line(ind, addr, format!("switch ({}) {{", self.fmt.at(expression, 3)));
        for (position, (_, values)) in cases.iter().enumerate() {
            for case_value in values {
                let label = enum_ty.as_ref()
                    .and_then(|ty| self.enum_constants.get(ty).and_then(|known| known.get(case_value).map(|member| format!("{ty}::{member}"))))
                    .unwrap_or_else(|| case_value.to_string());
                self.line(ind + 1, addr, format!("case {label}:"));
            }
            let body = &bodies[position];
            for body_block in body.iter().take(body.len().saturating_sub(1)) {
                self.block_stmts(*body_block, ind + 2);
                if let Some(action) = conditional_exits.get(body_block) {
                    let condition = self.cond_for(*body_block)?;
                    match action {
                        GuardedExit::Break { when_taken } => {
                            let condition = if *when_taken { condition } else { negate(condition) };
                            self.line(ind + 2, self.outs[*body_block].term_addr,
                                format!("if ({}) break;", self.fmt.show(&condition)));
                        }
                        GuardedExit::Return { when_taken, block, value } => {
                            let condition = if *when_taken { condition } else { negate(condition) };
                            self.line(ind + 2, self.outs[*body_block].term_addr,
                                format!("if ({}) {{", self.fmt.show(&condition)));
                            self.block_stmts(*block, ind + 3);
                            if let Some(value) = value {
                                self.line(ind + 3, self.outs[*block].term_addr, format!("return {};", self.fmt.show(value)));
                            } else {
                                self.line(ind + 3, self.outs[*block].term_addr, "return;".into());
                            }
                            self.line(ind + 2, self.outs[*body_block].term_addr, "}".into());
                            self.done.insert(*block);
                        }
                    }
                }
            }
            let last = *body.last()?;
            self.block_stmts(last, ind + 2);
            let case_term = self.outs[last].term.clone();
            let case_addr = self.outs[last].term_addr;
            match case_term {
                Term::Ret(Some(value)) => self.line(ind + 2, case_addr, format!("return {};", self.fmt.show(&value))),
                Term::Ret(None) => self.line(ind + 2, case_addr, "return;".into()),
                Term::Jmp(target) | Term::Fall(target)
                    if cases.get(position + 1).is_some_and(|(next, _)| self.f.blocks[*next].start == target) => {}
                Term::Jmp(_) | Term::Fall(_) => self.line(ind + 2, case_addr, "break;".into()),
                _ => unreachable!("switch case terms were validated above"),
            }
            self.done.extend(body.iter().copied());
        }
        self.line(ind, addr, "}".into());
        // Do not skip non-case blocks that happen to be laid out between the
        // dispatch and its continuation. They may be reachable from elsewhere
        // in the function, so let the enclosing linear walk emit them after
        // the case blocks (which are now marked done).
        Some(dispatch + 1)
    }

    fn emit_one(&mut self, i: usize, hi: usize, ind: usize, lp: Option<(usize, usize)>) -> usize {
        if self.done.contains(&i) {
            return i + 1;
        }
        self.done.insert(i);
        self.block_stmts(i, ind);
        let o = &self.outs[i];
        let term = o.term.clone();
        let ta = o.term_addr;
        let next_start = self.f.blocks.get(i + 1).map(|b| b.start);
        match term {
            Term::Ret(v) => {
                let t = match v {
                    Some(Ex::Num(value)) => {
                        let rendered = self.enum_return.as_ref().and_then(|ty| self.enum_constants.get(ty).and_then(|values| values.get(&value)).map(|member| format!("{ty}::{member}"))).unwrap_or_else(|| self.fmt.show(&Ex::Num(value)));
                        format!("return {rendered};")
                    }
                    Some(e) => format!("return {};", self.fmt.show(&e)),
                    None => "return;".into(),
                };
                self.line(ind, ta, t);
                i + 1
            }
            Term::Stop => i + 1,
            Term::Indirect(e) => {
                if let Some(ts) = self.switches.get(&ta).cloned() {
                    if let Some(next) = self.emit_flat_switch(i, ta, &e, &ts, ind) {
                        return next;
                    }
                    let enum_ty = self.enum_type(&e);
                    self.line(ind, ta, format!("switch ({}) {{ // jump table, {} targets", self.fmt.at(&e, 3), ts.len()));
                    let indices = self.switch_case_indices.get(&ta);
                    for (k, t) in ts.iter().enumerate() {
                        self.labels.insert(*t);
                        let case_value = indices.and_then(|values| values.get(k).copied()).unwrap_or(k as i64);
                        let label = enum_ty.as_ref().and_then(|ty| self.enum_constants.get(ty).and_then(|values| values.get(&case_value).map(|member| format!("{ty}::{member}")))).unwrap_or_else(|| case_value.to_string());
                        self.line(ind + 1, ta, format!("case {label}: goto L_{t:X};"));
                    }
                    self.line(ind, ta, "}".into());
                } else {
                    self.line(ind, ta, format!("goto *{}; // indirect jump (switch table?)", self.fmt.at(&e, 3)));
                }
                i + 1
            }
            Term::Fall(t) => {
                if Some(t) != next_start {
                    self.goto(ind, ta, t, lp, None);
                }
                i + 1
            }
            Term::Jmp(t) => {
                if self.suppress.contains(&i) || Some(t) == next_start {
                    return i + 1;
                }
                self.goto(ind, ta, t, lp, None);
                i + 1
            }
            Term::Cond { taken, fall, .. } => {
                let c = self.cond_for(i).unwrap();
                let ti = self.idx.get(&taken).copied();
                let fi = self.idx.get(&fall).copied();
                // forward skip inside this region: if (!c) { fallthrough part }
                if let (Some(t), Some(fi)) = (ti, fi) {
                    if fi == i + 1 && t > i + 1 && t <= hi && !self.has_back_target(i + 1, t) {
                        let last = t - 1;
                        let else_end = match &self.outs[last].term {
                            Term::Jmp(e) if last > i => self.idx.get(e).copied().filter(|e| *e > t && *e <= hi && !self.suppress.contains(&last)),
                            _ => None,
                        };
                        if let Some(e) = else_end {
                            self.line(ind, ta, format!("if ({}) {{", self.fmt.show(&negate(c.clone()))));
                            self.suppress.insert(last);
                            self.emit(i + 1, t, ind + 1, lp);
                            self.line(ind, ta, "} else {".into());
                            self.emit(t, e, ind + 1, lp);
                            self.line(ind, ta, "}".into());
                            return e;
                        }
                        self.line(ind, ta, format!("if ({}) {{", self.fmt.show(&negate(c))));
                        self.emit(i + 1, t, ind + 1, lp);
                        self.line(ind, ta, "}".into());
                        return t;
                    }
                }
                // otherwise: conditional jump out
                self.goto(ind, ta, taken, lp, Some(self.fmt.show(&c)));
                if Some(fall) != next_start {
                    self.goto(ind, ta, fall, lp, None);
                }
                i + 1
            }
        }
    }

    fn has_back_target(&self, from: usize, to: usize) -> bool {
        // A forward conditional can look like a simple guarded block even when
        // its body contains a loop header. Keep the generic branch emission in
        // that case so the back edge is not hidden inside an `if`.
        self.loops.keys().any(|target| *target >= from && *target < to)
    }
}

pub fn decompile(
    bin: &Binary,
    an: &Analysis,
    names: &HashMap<u64, (String, NameKind)>,
    f: &Function,
    conv: CallConv,
    comp_note: &str,
) -> Decompiled {
    let enums = HashMap::new();
    decompile_inner(bin, an, names, f, conv, comp_note, &enums, &[], &HashMap::new())
}

pub fn decompile_with_types(
    bin: &Binary,
    an: &Analysis,
    names: &HashMap<u64, (String, NameKind)>,
    f: &Function,
    conv: CallConv,
    comp_note: &str,
    structs: &[crate::types::StructDef],
) -> Decompiled {
    let mut all_structs = structs.to_vec();
    for debug in &bin.debug_structs {
        if !all_structs.iter().any(|existing| existing.name == debug.name) {
            all_structs.push(debug.clone());
        }
    }
    let enums = crate::types::enum_constants(&all_structs);
    decompile_inner(bin, an, names, f, conv, comp_note, &enums, &all_structs, &HashMap::new())
}

pub fn decompile_with_variable_types(
    bin: &Binary, an: &Analysis, names: &HashMap<u64, (String, NameKind)>, f: &Function,
    conv: CallConv, comp_note: &str, structs: &[crate::types::StructDef],
    var_types: &HashMap<String, String>,
) -> Decompiled {
    let mut all_structs = structs.to_vec();
    for debug in &bin.debug_structs {
        if !all_structs.iter().any(|existing| existing.name == debug.name) { all_structs.push(debug.clone()); }
    }
    let enums = crate::types::enum_constants(&all_structs);
    decompile_inner(bin, an, names, f, conv, comp_note, &enums, &all_structs, var_types)
}

/// Decompile using return types already recovered for other functions in the
/// current analysis session. Explicit prototypes retain precedence.
pub fn decompile_with_return_summaries(
    bin: &Binary, an: &Analysis, names: &HashMap<u64, (String, NameKind)>, f: &Function,
    conv: CallConv, comp_note: &str, structs: &[crate::types::StructDef],
    var_types: &HashMap<String, String>, return_types: &HashMap<String, String>,
) -> Decompiled {
    let mut typed_names = var_types.clone();
    for (name, ty) in return_types {
        if !name.is_empty() && !ty.is_empty() && ty != "void" {
            typed_names.insert(function_return_summary_key(name), ty.clone());
        }
    }
    decompile_with_variable_types(bin, an, names, f, conv, comp_note, structs, &typed_names)
}

fn function_return_summary_key(name: &str) -> String {
    format!("\u{1f}lens_function_return:{name}")
}

fn float_register_types(bin: &Binary, function: &Function) -> HashMap<String, String> {
    let mips = matches!(bin.arch, crate::loader::Arch::Mips32 | crate::loader::Arch::Mips64);
    let riscv = matches!(bin.arch, crate::loader::Arch::RiscV32 | crate::loader::Arch::RiscV64);
    let sparc = matches!(bin.arch, crate::loader::Arch::Sparc32 | crate::loader::Arch::Sparc64);
    let sysz = bin.arch == crate::loader::Arch::SysZ64;
    let aarch64 = bin.arch == crate::loader::Arch::Arm64;
    if !mips && !riscv && !sparc && !sysz && !aarch64 {
        return HashMap::new();
    }
    let mut types = HashMap::<String, Option<&'static str>>::new();
    for block in &function.blocks {
        for addr in &block.insns {
            let Some(ins) = crate::multiarch::one(bin, *addr) else { continue };
            if aarch64 {
                for operand in ins.ops.split(',') {
                    let token = operand.trim().trim_start_matches('$').trim_start_matches('%');
                    let (prefix, ty) = if token.starts_with('s') { ("s", "float") }
                        else if token.starts_with('d') { ("d", "double") }
                        else { continue };
                    let Some(index) = token.strip_prefix(prefix).and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 32) else { continue };
                    types.entry(format!("v{index}"))
                        .and_modify(|current| if *current != Some(ty) { *current = None })
                        .or_insert(Some(ty));
                }
                continue;
            }
            if sparc && matches!(ins.mnemonic.as_str(), "ld" | "ldd" | "st" | "std") {
                let operand_index = if matches!(ins.mnemonic.as_str(), "ld" | "ldd") { 1 } else { 0 };
                if let Some(token) = ins.ops.split(',').nth(operand_index).map(str::trim).map(|s| s.trim_start_matches('%')) {
                    if let Some(index) = token.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 64) {
                        let ty = if matches!(ins.mnemonic.as_str(), "ldd" | "std") { "double" } else { "float" };
                        types.entry(format!("f{index}"))
                            .and_modify(|current| if *current != Some(ty) { *current = None })
                            .or_insert(Some(ty));
                    }
                }
                continue;
            }
            if sparc {
                if let Some((source_type, destination_type)) = generic::sparc_float_conversion_types(&ins.mnemonic) {
                    for (operand, ty) in ins.ops.split(',').zip([source_type, destination_type]) {
                        let token = operand.trim().trim_start_matches('%');
                        if let Some(index) = token.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 64) {
                            types.entry(format!("f{index}"))
                                .and_modify(|current| if *current != Some(ty) { *current = None })
                                .or_insert(Some(ty));
                        }
                    }
                    continue;
                }
                if ins.mnemonic == "fsmuld" {
                    for (operand, ty) in ins.ops.split(',').zip(["float", "float", "double"]) {
                        let token = operand.trim().trim_start_matches('%');
                        if let Some(index) = token.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 64) {
                            types.entry(format!("f{index}"))
                                .and_modify(|current| if *current != Some(ty) { *current = None })
                                .or_insert(Some(ty));
                        }
                    }
                    continue;
                }
            }
            let sparc_float = matches!(ins.mnemonic.as_str(), "fadds" | "fsubs" | "fmuls" | "fdivs" | "faddd" | "fsubd" | "fmuld" | "fdivd" | "fcmps" | "fcmpes" | "fcmpd" | "fcmped" | "fmovs" | "fmovd" | "fnegs" | "fnegd" | "fabss" | "fabsd" | "fsqrts" | "fsqrtd" | "fsmuld");
            if sysz && matches!(ins.mnemonic.as_str(), "mdebr" | "mdeb") {
                for (operand, ty) in ins.ops.split(',').zip(["double", "float"]) {
                    let token = operand.trim().trim_start_matches('$').trim_start_matches('%');
                    if let Some(index) = token.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 16) {
                        types.entry(format!("f{index}"))
                            .and_modify(|current| if *current != Some(ty) { *current = None })
                            .or_insert(Some(ty));
                    }
                }
                continue;
            }
            if sysz && ins.mnemonic == "ldebr" {
                for (operand, ty) in ins.ops.split(',').zip(["double", "float"]) {
                    let token = operand.trim().trim_start_matches('$').trim_start_matches('%');
                    if let Some(index) = token.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 16) {
                        types.entry(format!("f{index}"))
                            .and_modify(|current| if *current != Some(ty) { *current = None })
                            .or_insert(Some(ty));
                    }
                }
                continue;
            }
            let sysz_single = matches!(ins.mnemonic.as_str(), "aebr" | "aeb" | "sebr" | "seb" | "meebr" | "meeb" | "debr" | "deb" | "maebr" | "msebr" | "maeb" | "mseb" | "cebr" | "ceb" | "ltebr" | "lteb" | "lpebr" | "lpeb" | "lnebr" | "lneb" | "lcebr" | "lceb" | "ler" | "le" | "ley" | "ste" | "stey" | "sqebr" | "sqeb" | "cfebr" | "cfebra" | "cgebr" | "cgebra" | "cefbr" | "cefbra" | "cegbr" | "cegbra" | "celfbr" | "celgbr");
            let sysz_double = matches!(ins.mnemonic.as_str(), "adbr" | "adb" | "sdbr" | "sdb" | "mdbr" | "mdb" | "ddbr" | "ddb" | "madbr" | "msdbr" | "madb" | "msdb" | "cdbr" | "cdb" | "ltdbr" | "ltdb" | "lpdbr" | "lpdb" | "lndbr" | "lndb" | "lcdbr" | "lcdb" | "ldr" | "ld" | "ldy" | "std" | "stdy" | "sqdbr" | "sqdb" | "cfdbr" | "cfdbra" | "cgdbr" | "cgdbra" | "cdfbr" | "cdfbra" | "cdgbr" | "cdgbra" | "cdlfbr" | "cdlgbr" | "ldgr" | "lgdr" | "ldeb");
            let ty = if ins.mnemonic.ends_with(".s") || riscv && (ins.mnemonic.contains(".s.") || matches!(ins.mnemonic.as_str(), "flw" | "fsw" | "fmv.w.x" | "fmv.x.w")) || sparc && sparc_float && ins.mnemonic.ends_with('s') || sysz && sysz_single { "float" }
                else if ins.mnemonic.ends_with(".d") || riscv && (ins.mnemonic.contains(".d.") || matches!(ins.mnemonic.as_str(), "fld" | "fsd" | "fmv.d.x" | "fmv.x.d" | "fmvh.x.d" | "fmvp.d.x")) || sparc && sparc_float && ins.mnemonic.ends_with('d') || sysz && sysz_double { "double" }
                else { continue };
            for operand in ins.ops.split(',') {
                let token = operand.trim().trim_start_matches('$').trim_start_matches('%');
                let index = if mips {
                    token.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 32)
                } else if sparc {
                    token.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 64)
                } else if sysz {
                    token.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 16)
                } else {
                    crate::decomp::generic::rv_float_register_index(token)
                };
                let Some(index) = index else { continue };
                types.entry(format!("f{index}"))
                    .and_modify(|current| if *current != Some(ty) { *current = None })
                    .or_insert(Some(ty));
            }
        }
    }
    types.into_iter().filter_map(|(name, ty)| ty.map(|ty| (name, ty.to_string()))).collect()
}

fn decompile_inner(
    bin: &Binary,
    an: &Analysis,
    names: &HashMap<u64, (String, NameKind)>,
    f: &Function,
    conv: CallConv,
    comp_note: &str,
    enum_constants: &HashMap<String, HashMap<i64, String>>,
    structs: &[crate::types::StructDef],
    var_type_overrides: &HashMap<String, String>,
) -> Decompiled {
    let word: i64 = if bin.arch == crate::loader::Arch::M680x { 2 } else if bin.bitness() == 64 { 8 } else { 4 };
    let x86 = bin.arch.is_x86();
    ABI.with(|a| *a.borrow_mut() = Some(if x86 { Abi { names: vec![], word_bytes: (bin.arch.bits() / 8) as u8, ret: RAX, integer_ret: RAX, sp: RSP, args: vec![], float_args: vec![], hard_float: false, float_abi: 0, caller_saved: vec![], callee_saved: vec![], x86: true } } else { generic::abi_for(bin.arch) }));
    let mut dc = Dc { bin, an, names, conv, word, fp: false, locals: BTreeMap::new(), stack_args: BTreeSet::new(), tmp: 0, dem: Default::default(), spills: BTreeSet::new(), enum_constants };
    let name = names.get(&f.start).map(|n| display_symbol(&n.0)).unwrap_or_else(|| format!("sub_{:X}", f.start));
    let own_proto = crate::protos::find(&name);
    let fp_register_types = float_register_types(bin, f);
    if matches!(bin.arch, crate::loader::Arch::RiscV32 | crate::loader::Arch::RiscV64) {
        ABI.with(|slot| {
            if let Some(abi) = slot.borrow_mut().as_mut() {
                abi.float_abi = bin.riscv_float_abi;
                abi.hard_float = abi.float_abi != 0;
                if abi.hard_float {
                    abi.float_args = (74..82).collect(); // fa0–fa7
                    if own_proto.as_ref().is_some_and(|p| generic::float_abi_supports_type(abi.float_abi, &p.ret)) {
                        abi.ret = 74; // fa0
                    }
                    // The hardware FP ABI preserves fs0-fs11 only when the
                    // value in a register fits within ABI_FLEN. Keep unknown
                    // or wider values caller-clobbered conservatively.
                    for index in (8_u8..=9).chain(18..=27) {
                        let register = 64 + index;
                        let ty = format!("f{index}");
                        if fp_register_types.get(&ty).is_some_and(|ty| generic::float_abi_supports_type(abi.float_abi, ty)) {
                            abi.caller_saved.retain(|saved| *saved != register);
                            if !abi.callee_saved.contains(&register) { abi.callee_saved.push(register); }
                        }
                    }
                }
            }
        });
    }
    if bin.arch == crate::loader::Arch::Arm64 {
        ABI.with(|slot| {
            if let Some(abi) = slot.borrow_mut().as_mut() {
                if own_proto.as_ref().is_some_and(|proto| generic::float_abi_supports_type(abi.float_abi, &proto.ret)) {
                    abi.ret = abi.float_args[0];
                }
            }
        });
    }
    if matches!(bin.arch, crate::loader::Arch::Sparc32 | crate::loader::Arch::Sparc64) {
        ABI.with(|slot| {
            if let Some(abi) = slot.borrow_mut().as_mut() {
                if let Some(register) = own_proto.as_ref().and_then(|proto| generic::sparc_float_return_register(bin.arch, &proto.ret)) {
                    abi.ret = register;
                }
            }
        });
    }
    if matches!(bin.arch, crate::loader::Arch::Arm32 | crate::loader::Arch::Thumb) {
        ABI.with(|slot| {
            if let Some(abi) = slot.borrow_mut().as_mut() {
                // EF_ARM_ABI_FLOAT_HARD indicates the VFP variant. Model the
                // scalar single/double subset; HFA and variadic rules remain
                // outside the current prototype mapper.
                abi.float_abi = if bin.arm_float_abi != 0 { 0x4 } else { 0 };
                abi.hard_float = bin.arm_float_abi != 0;
                if abi.hard_float && own_proto.as_ref().is_some_and(|proto| generic::float_abi_supports_type(abi.float_abi, &proto.ret)) {
                    abi.ret = abi.float_args[0]; // s0 / d0
                }
            }
        });
    }
    if f.blocks.is_empty() {
        return Decompiled { lines: vec![DLine { text: format!("// {name}: no code to show"), addr: f.start, indent: 0, pc_addr: None }], return_type: None };
    }
    // frame pointer?
    if let Some(first) = f.blocks.first().filter(|_| x86) {
        let ins: Vec<Instruction> = first.insns.iter().take(6).filter_map(|a| decode_at(bin, *a).map(|x| x.0)).collect();
        let (pb, mb) = if word == 8 { (Register::RBP, Register::RSP) } else { (Register::EBP, Register::ESP) };
        dc.fp = ins.iter().any(|i| i.mnemonic() == Mnemonic::Push && i.op_kind(0) == OpKind::Register && i.op0_register() == pb)
            && ins.iter().any(|i| i.mnemonic() == Mnemonic::Mov && i.op_kind(0) == OpKind::Register && i.op0_register() == pb && i.op_kind(1) == OpKind::Register && i.op1_register() == mb);
    }
    let n = f.blocks.len();
    let idx: HashMap<u64, usize> = f.blocks.iter().enumerate().map(|(i, b)| (b.start, i)).collect();

    // pass 1: stack pointer at the start of each block
    let mut sp_in: Vec<Option<(i64, Option<i64>)>> = vec![None; n];
    sp_in[0] = Some((0, None));
    let mut work = if x86 { vec![0usize] } else { vec![] };
    if !x86 {
        sp_in = generic::sp_pass(&dc, f, &idx);
    }
    while let Some(b) = work.pop() {
        let (mut sp, mut bp) = sp_in[b].unwrap();
        for a in &f.blocks[b].insns {
            let Some((ins, _)) = decode_at(bin, *a) else { continue };
            let sp_r = if word == 8 { Register::RSP } else { Register::ESP };
            let bp_r = if word == 8 { Register::RBP } else { Register::EBP };
            match ins.mnemonic() {
                Mnemonic::Push => sp -= word,
                Mnemonic::Pop => sp += word,
                Mnemonic::Leave => {
                    if let Some(b) = bp {
                        sp = b + word;
                    }
                }
                Mnemonic::Mov if ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Register => {
                    if ins.op0_register() == bp_r && ins.op1_register() == sp_r {
                        bp = Some(sp);
                    } else if ins.op0_register() == sp_r && ins.op1_register() == bp_r {
                        if let Some(b) = bp {
                            sp = b;
                        }
                    }
                }
                Mnemonic::Lea if ins.op_kind(0) == OpKind::Register && ins.op0_register() == sp_r && ins.memory_base() == bp_r => {
                    if let Some(b) = bp {
                        sp = b + ins.memory_displacement64() as i64;
                    }
                }
                Mnemonic::Sub | Mnemonic::Add if ins.op_kind(0) == OpKind::Register && ins.op0_register() == sp_r && ins.op_kind(1) != OpKind::Register => {
                    let v = ins.immediate(1) as i64;
                    let v = if ins.op_kind(1) == OpKind::Immediate32 && word == 4 { v as u32 as i32 as i64 } else { v };
                    if ins.mnemonic() == Mnemonic::Sub {
                        sp -= v;
                    } else {
                        sp += v;
                    }
                }
                _ => {}
            }
        }
        for (t, _) in &f.blocks[b].succs {
            if let Some(&ti) = idx.get(t) {
                if sp_in[ti].is_none() {
                    sp_in[ti] = Some((sp, bp));
                    work.push(ti);
                }
            }
        }
    }

    // pass 2: symbolic execution of each block
    let mut outs: Vec<BlockOut> = vec![];
    for b in 0..n {
        let (sp, bp) = sp_in[b].unwrap_or((0, None));
        outs.push(if x86 { dc.exec(f, b, sp, bp, b == 0) } else { generic::exec(&mut dc, f, b, sp, bp) });
    }
    for out in &mut outs {
        for (_, stmt) in &mut out.stmts {
            match stmt {
                Stmt::Assign(left, right) => {
                    *left = fold_expression(std::mem::replace(left, Ex::Num(0)));
                    *right = fold_expression(std::mem::replace(right, Ex::Num(0)));
                }
                Stmt::Expr(expr) => {
                    *expr = fold_expression(std::mem::replace(expr, Ex::Num(0)));
                }
                Stmt::Comment(_) => {}
            }
        }
        out.term = match std::mem::replace(&mut out.term, Term::Stop) {
            Term::Ret(Some(expr)) => Term::Ret(Some(fold_expression(expr))),
            Term::Indirect(expr) => Term::Indirect(fold_expression(expr)),
            Term::Cond { cond, taken, fall } => Term::Cond { cond: fold_expression(cond), taken, fall },
            other => other,
        };
        propagate_adjacent_copy(out, false);
        propagate_adjacent_constant(out, false);
        propagate_forward_copy(out, false);
        inline_adjacent_call_temp(out);
        fold_constant_term(out);
    }
    // Repeat CFG propagation until no definitions move further. One pass is
    // insufficient when block order differs from graph order or a merge
    // exposes a value that can then flow through another edge.
    let mut expression_growth_budget = 16_384;
    loop {
        let mut changed = false;
        changed |= propagate_single_predecessor_copy(&mut outs, f);
        changed |= propagate_single_predecessor_constant(&mut outs, f);
        changed |= propagate_single_predecessor_expression(&mut outs, f, &mut expression_growth_budget);
        changed |= propagate_convergent_copy(&mut outs, f);
        changed |= propagate_convergent_constant(&mut outs, f);
        changed |= propagate_diamond_value(&mut outs, f);
        if !changed { break; }
    }
    for out in &mut outs {
        fold_constant_term(out);
    }

    // pass 3: liveness of registers
    let mut live_in: Vec<BTreeSet<u8>> = vec![BTreeSet::new(); n];
    let rax_defined = outs.iter().any(|o| o.defs.contains_key(&abi_ret()));
    // `ret` that returns rax from an earlier block needs it live
    let ret_needs_rax: Vec<bool> = outs.iter().map(|o| matches!(&o.term, Term::Ret(Some(Ex::Var(v))) if *v == reg_name(abi_ret()))).collect();
    let mut changed = true;
    let succ_idx: Vec<Vec<usize>> = f.blocks.iter().map(|b| b.succs.iter().filter_map(|(t, _)| idx.get(t).copied()).collect()).collect();
    while changed {
        changed = false;
        for b in (0..n).rev() {
            let mut out: BTreeSet<u8> = BTreeSet::new();
            for s in &succ_idx[b] {
                out.extend(live_in[*s].iter().copied());
            }
            if ret_needs_rax[b] && rax_defined {
                out.insert(abi_ret());
            }
            let mut li: BTreeSet<u8> = out.into_iter().filter(|r| !outs[b].defs.contains_key(r)).collect();
            li.extend(outs[b].uses.iter().copied());
            if li != live_in[b] {
                live_in[b] = li;
                changed = true;
            }
        }
    }
    // registers to write out at the end of each block
    let mut mat: Vec<Vec<(u8, Ex)>> = vec![];
    for b in 0..n {
        let mut out: BTreeSet<u8> = BTreeSet::new();
        for s in &succ_idx[b] {
            out.extend(live_in[*s].iter().copied());
        }
        if ret_needs_rax[b] {
            out.insert(abi_ret());
        }
        let mut v = vec![];
        for (r, e) in &outs[b].defs {
            if out.contains(r) && *r != abi_sp() {
                v.push((*r, e.clone()));
            }
        }
        mat.push(v);
    }
    // parameters
    let mut rename: HashMap<String, String> = HashMap::new();
    let arg_regs: Vec<String> = if x86 { conv.arg_regs().iter().map(|s| s.to_string()).collect() } else {
        ABI.with(|a| a.borrow().as_ref().map(|abi| {
            if abi.hard_float || matches!(bin.arch, crate::loader::Arch::Sparc32 | crate::loader::Arch::Sparc64)
            {
                if let Some(proto) = &own_proto {
                    return generic::typed_argument_locations(abi, &proto.params).into_iter()
                        .map(|location| match location {
                            Some(generic::TypedArgLocation::Register(i)) if matches!(bin.arch, crate::loader::Arch::Sparc32 | crate::loader::Arch::Sparc64) && (64..128).contains(&i) => format!("f{}", i - 64),
                            Some(generic::TypedArgLocation::Register(i)) if (64..96).contains(&i) => format!("f{}", i - 64),
                            Some(generic::TypedArgLocation::Register(i)) => abi.names[i as usize].clone(),
                            Some(generic::TypedArgLocation::Stack(offset)) => format!("stack_arg_{offset:X}"),
                            None => String::new(),
                        })
                        .collect();
                }
            }
            abi.args.iter().map(|i| abi.names[*i as usize].clone()).collect()
        }).unwrap_or_default())
    };
    // Match DWARF stack/register locations to Lens variables. Stack offsets are
    // accepted only when Lens observed the corresponding frame slot; register
    // locals use architecture-specific DWARF numbering where Lens tracks it.
    let mut debug_local_slots = BTreeMap::<String, Option<(String, String)>>::new();
    for local in bin.debug_locals.iter().filter(|local| local.function == f.start) {
        let slot = match local.location {
            crate::dwarf::DebugLocalLocation::Stack(offset) if x86 && dc.fp && offset < 0 => {
                let slot = format!("var_{:X}", offset.unsigned_abs());
                if !dc.locals.contains_key(&slot) { continue; }
                slot
            }
            crate::dwarf::DebugLocalLocation::FrameStack { register, offset }
                if x86 && dc.fp && offset < 0 && dwarf_register_name(bin.arch, register).as_deref() == Some("rbp") =>
            {
                let slot = format!("var_{:X}", offset.unsigned_abs());
                if !dc.locals.contains_key(&slot) { continue; }
                slot
            }
            crate::dwarf::DebugLocalLocation::FrameStack { register, offset }
                if !x86 && offset < 0 && dwarf_frame_register(bin.arch) == Some(register) =>
            {
                let Some(frame_offset) = sp_in.iter().copied().flatten().find_map(|(_, bp)| bp)
                    .and_then(|base| base.checked_add(offset))
                    .filter(|frame_offset| *frame_offset < 0) else { continue; };
                let slot = format!("var_{:X}", frame_offset.unsigned_abs());
                if !dc.locals.contains_key(&slot) { continue; }
                slot
            }
            crate::dwarf::DebugLocalLocation::Register(register) => {
                let Some(register) = dwarf_register_name(bin.arch, register) else { continue; };
                register
            }
            crate::dwarf::DebugLocalLocation::Stack(_) | crate::dwarf::DebugLocalLocation::FrameStack { .. } => continue,
        };
        let candidate = (local.name.clone(), local.ty.clone());
        debug_local_slots.entry(slot).and_modify(|existing| {
            if existing.as_ref() != Some(&candidate) { *existing = None; }
        }).or_insert(Some(candidate));
    }
    let reserved = ["auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long", "register", "restrict", "return", "short", "signed", "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned", "void", "volatile", "while", "_Bool"];
    for (slot, candidate) in &debug_local_slots {
        let Some((name, ty)) = candidate else { continue; };
        if name.is_empty() || !name.chars().all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
            || name.chars().next().is_some_and(|ch| ch.is_ascii_digit()) || reserved.contains(&name.as_str())
            || ty.starts_with("fn(") || rename.values().any(|existing| existing == name)
            || own_proto.as_ref().is_some_and(|proto| proto.params.iter().any(|(_, parameter)| parameter == name))
        { continue; }
        rename.insert(slot.clone(), name.clone());
    }
    let debug_name_to_slot: HashMap<String, String> = debug_local_slots.iter().filter_map(|(slot, candidate)| {
        let (name, _) = candidate.as_ref()?;
        (rename.get(slot) == Some(name)).then(|| (name.clone(), slot.clone()))
    }).collect();
    let annotation_variable = |name: &str| {
        parameter_index(name).map(|index| argument_variable(index, &arg_regs))
            .or_else(|| debug_name_to_slot.get(name).cloned())
            .unwrap_or_else(|| name.to_string())
    };
    let mut nparams = 0;
    for (k, r) in arg_regs.iter().enumerate() {
        if r.starts_with("stack_arg_") {
            rename.insert(r.to_string(), format!("a{}", k + 1));
            continue;
        }
        let i = reg_by_name(r.as_str()).unwrap_or(255);
        if live_in[0].contains(&i) {
            nparams = k + 1;
        }
    }
    for (k, r) in arg_regs.iter().enumerate().take(nparams) {
        if !r.starts_with("stack_arg_") { rename.insert(r.to_string(), format!("a{}", k + 1)); }
    }
    let stack_max = dc.stack_args.iter().max().copied().unwrap_or(0);
    let total_params = nparams.max(stack_max).min(48);
    if word == 4 && x86 {
        for (i, g) in GPR.iter().enumerate().take(8) {
            if !rename.contains_key(*g) {
                rename.insert(g.to_string(), format!("e{}", &g[1..]));
            }
            let _ = i;
        }
    }
    if dc.fp {
        rename.insert("fp".into(), "frame".into());
    }
    // `v5 = f(); … rax = v5;` at the end of a block reads better as `rax = f();`
    for b in 0..n {
        for (r, e) in mat[b].clone() {
            let Ex::Var(v) = &e else { continue };
            if !(v.starts_with('v') && v[1..].chars().all(|c| c.is_ascii_digit())) {
                continue;
            }
            let target = Ex::Var(reg_name(r));
            let clash = mat[b].iter().any(|(r2, e2)| *r2 != r && mentions(e2, &target));
            if clash {
                continue;
            }
            // statements after the call must not read the old value of the register
            let call_pos = outs[b].stmts.iter().position(|(_, s)| matches!(s, Stmt::Assign(Ex::Var(x), _) if x == v));
            let late_use = call_pos.map(|p| outs[b].stmts[p + 1..].iter().any(|(_, s)| match s {
                Stmt::Assign(l, r2) => mentions(l, &target) || mentions(r2, &target),
                Stmt::Expr(x) => mentions(x, &target),
                _ => false,
            })).unwrap_or(true);
            if late_use || rename.contains_key(v) {
                continue;
            }
            let shown = rename.get(&reg_name(r)).cloned().unwrap_or_else(|| reg_name(r));
            rename.insert(v.clone(), shown);
        }
    }
    // A loop back edge must return to a block that dominates its source.
    // Address order alone also matches ordinary backward gotos and can turn
    // them into false while/do structures. Immediate dominators keep this
    // analysis linear in storage and available for larger functions.
    let mut loops: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut predecessors = vec![Vec::new(); n];
    for (block, successors) in succ_idx.iter().enumerate() {
        for successor in successors {
            predecessors[*successor].push(block);
        }
    }
    for incoming in &mut predecessors {
        incoming.sort_unstable();
        incoming.dedup();
    }
    let (immediate, dom_enter, dom_exit) = cfg_dominators(&succ_idx, &predecessors);
    // Collect natural-loop members for each dominating back edge, then
    // structure only a contiguous region without entries into its body.
    // Forward-address loops and irreducible regions remain explicit gotos.
    let mut back_edges: HashMap<usize, Vec<usize>> = HashMap::new();
    for b in 0..n {
        if immediate[b].is_none() {
            continue;
        }
        for s in &succ_idx[b] {
            let s = *s;
            if s <= b
                && dom_enter[s] != usize::MAX
                && dom_enter[b] >= dom_enter[s]
                && dom_exit[b] <= dom_exit[s]
            {
                back_edges.entry(s).or_default().push(b);
            }
        }
    }
    let mut loop_analysis_budget = 1_000_000usize;
    'loop_candidates: for (head, mut latches) in back_edges {
        latches.sort_unstable();
        latches.dedup();
        let mut members = BTreeSet::from([head]);
        let mut work = latches.clone();
        let mut budget_exceeded = false;
        while let Some(block) = work.pop() {
            if loop_analysis_budget == 0 {
                budget_exceeded = true;
                break;
            }
            loop_analysis_budget -= 1;
            if block == head || !members.insert(block) {
                continue;
            }
            work.extend(
                predecessors[block]
                    .iter()
                    .copied()
                    .filter(|pred| immediate[*pred].is_some()),
            );
        }
        if budget_exceeded {
            break 'loop_candidates;
        }
        let end = *latches.last().unwrap();
        let span_cost = end.saturating_sub(head).saturating_add(1).saturating_mul(2);
        if span_cost > loop_analysis_budget {
            break 'loop_candidates;
        }
        loop_analysis_budget -= span_cost;
        let contiguous = members.iter().all(|block| *block >= head && *block <= end)
            && (head..=end).all(|block| members.contains(&block));
        let no_body_entries = (head + 1..=end).all(|block| {
            members.contains(&block)
                && predecessors[block]
                    .iter()
                    .all(|pred| immediate[*pred].is_none() || members.contains(pred))
        });
        if contiguous && no_body_entries {
            loops.insert(head, latches);
        }
    }
    // Remove dead temporary chains to a fixed point. Recount after each pass:
    // deleting `v2 = v1 + 1` can make the earlier definition of `v1` dead too.
    loop {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for o in &outs {
            for (_, s) in &o.stmts {
                match s {
                    Stmt::Assign(l, r) => {
                        if !matches!(l, Ex::Var(_)) {
                            count_vars(l, &mut counts);
                        }
                        count_vars(r, &mut counts)
                    }
                    Stmt::Expr(e) => count_vars(e, &mut counts),
                    _ => {}
                }
            }
            match &o.term {
                Term::Ret(Some(e)) | Term::Indirect(e) => count_vars(e, &mut counts),
                Term::Cond { cond, .. } => count_vars(cond, &mut counts),
                _ => {}
            }
        }
        for m in &mat {
            for (_, e) in m {
                count_vars(e, &mut counts);
            }
        }
        let mut removed = false;
        for o in outs.iter_mut() {
            for (_, s) in o.stmts.iter_mut() {
                if let Stmt::Assign(Ex::Var(v), r) = s {
                    if (v.starts_with('v') || v.starts_with('t'))
                        && v[1..].chars().all(|c| c.is_ascii_digit())
                        && counts.get(v.as_str()).copied().unwrap_or(0) == 0
                    {
                        if observable_eval(r) {
                            *s = Stmt::Expr(r.clone());
                            removed = true;
                        } else {
                            *s = Stmt::Comment(String::new());
                            removed = true;
                        }
                    }
                }
            }
        }
        if !removed {
            break;
        }
    }
    remove_cfg_dead_temps(&mut outs, &succ_idx, &mat);
    // inline single-use call results: `v1 = f(); x = v1;`-style is left alone; only drop trivial self-assignments
    for o in outs.iter_mut() {
        o.stmts.retain(|(_, s)| !matches!(s, Stmt::Assign(a, b) if a == b) && !matches!(s, Stmt::Comment(c) if c.is_empty()));
    }

    // emit (twice: the first run finds which blocks are jump targets, the second prints their labels)
    let mut type_seeds = HashMap::<String, String>::new();
    if let Some(proto) = &own_proto {
        for (index, (ty, _)) in proto.params.iter().enumerate() {
            type_seeds.insert(argument_variable(index, &arg_regs), ty.trim().to_string());
        }
        if let Some(register) = generic::sparc_float_return_register(bin.arch, &proto.ret) {
            type_seeds.insert(format!("f{}", register - 64), proto.ret.trim().to_string());
        }
    }
    for (register, ty) in &fp_register_types {
        type_seeds.entry(register.clone()).or_insert_with(|| ty.clone());
    }
    // Debug-info globals are expressions in the lifted body too. Seeding their
    // recovered types lets assignments and dereferences inherit the pointee
    // or record layout instead of falling back to an untyped integer.
    for (address, ty) in &bin.debug_data_types {
        if let Some((name, _)) = names.get(address) {
            type_seeds.entry(display_symbol(name)).or_insert_with(|| ty.clone());
        }
    }
    for (slot, candidate) in &debug_local_slots {
        if let Some((_, ty)) = candidate {
            if !ty.starts_with("fn(") {
                type_seeds.insert(slot.clone(), ty.clone());
            }
        }
    }
    let var_prefix = format!("{:X}:", f.start);
    for (key, ty) in var_type_overrides {
        if ty.trim().is_empty() { continue; }
        if key.starts_with("\u{1f}lens_function_return:") {
            type_seeds.insert(key.clone(), ty.trim().to_string());
        } else if let Some(name) = key.strip_prefix(&var_prefix) {
            let variable = annotation_variable(name);
            type_seeds.insert(variable, ty.trim().to_string());
        }
    }
    let rename_ref = rename.clone();
    let scalar_abi = ScalarAbi::for_binary(bin);
    let mut render_types = infer_render_types_with_seeds(&outs, type_seeds.clone(), structs, scalar_abi);
    for (key, ty) in var_type_overrides {
        if let Some(name) = key.strip_prefix(&var_prefix) {
            if !ty.trim().is_empty() {
                let variable = annotation_variable(name);
                render_types.insert(variable, ty.trim().to_string());
            }
        } else if key.starts_with("\u{1f}lens_function_return:") && !ty.trim().is_empty() {
            render_types.insert(key.clone(), ty.trim().to_string());
        }
    }
    let enum_return = own_proto.as_ref().and_then(|p| p.ret.trim().strip_prefix("enum ").map(str::to_string));
    let mut enum_params: HashMap<String, String> = own_proto.as_ref().map(|p| p.params.iter().enumerate().filter_map(|(i, (ty, _))| ty.trim().strip_prefix("enum ").map(|name| (argument_variable(i, &arg_regs), name.to_string()))).collect()).unwrap_or_default();
    for (key, ty) in var_type_overrides {
        let Some(variable) = key.strip_prefix(&var_prefix).map(annotation_variable) else { continue };
        if let Some(enum_name) = ty.trim().strip_prefix("enum ") {
            enum_params.insert(variable, enum_name.to_string());
        }
    }
    let enum_vars = infer_enum_vars(&outs, &enum_params, &name, enum_return.as_deref());
    let make = |labels: HashSet<u64>, mat: Vec<Vec<(u8, Ex)>>| Emit {
        f,
        outs: &outs,
        mat,
        idx: idx.clone(),
        fmt: Fmt { rename: &rename_ref, types: &render_types, structs },
        lines: vec![],
        labels,
        suppress: HashSet::new(),
        suppressed_stmts: HashSet::new(),
        suppressed_mat: HashSet::new(),
        open: HashSet::new(),
        loops: loops.clone(),
        done: HashSet::new(),
        switches: &an.switches,
        switch_case_indices: &an.switch_case_indices,
        enum_constants,
        enum_return: enum_return.clone(),
        enum_vars: enum_vars.clone(),
    };
    let mut first = make(HashSet::new(), mat.clone());
    first.emit(0, n, 1, None);
    let found = first.labels.clone();
    let mut em = make(found, mat);
    em.emit(0, n, 1, None);
    let body = std::mem::take(&mut em.lines);
    let labels = std::mem::take(&mut em.labels);

    // header & declarations
    let returns_value = outs.iter().any(|o| matches!(o.term, Term::Ret(Some(_))));
    let ptype = if word == 8 { "int64_t" } else { "int32_t" };
    let params: Vec<String> = (1..=total_params).map(|k| {
        let name = format!("a{k}");
        let variable = argument_variable(k - 1, &arg_regs);
        let ty = render_types.get(&variable).map(String::as_str).unwrap_or(ptype).trim();
        if ty.ends_with('*') { format!("{ty}{name}") } else { format!("{ty} {name}") }
    }).collect();
    let mut lines: Vec<DLine> = vec![];
    if !comp_note.is_empty() {
        lines.push(DLine { text: format!("// {comp_note}"), addr: f.start, indent: 0, pc_addr: None });
    }
    // the function's own prototype (built in or typed by the person) gives it real types and parameter names
    let own = own_proto;
    let mut param_names: Vec<(String, String)> = vec![];
    let inferred_return_type = if own.is_none() {
        if returns_value {
            infer_return_type(&outs, &render_types, structs, scalar_abi)
        } else {
            Some("void".to_string())
        }
    } else {
        None
    };
    let return_type = own.as_ref().map(|p| p.ret.clone()).or(inferred_return_type);
    let ret_ty = return_type.clone().unwrap_or_else(|| ptype.to_string());
    let params = match &own {
        Some(p) => {
            let mut ps: Vec<String> = vec![];
            for (k, (t, n)) in p.params.iter().enumerate() {
                let n = if n.is_empty() { format!("a{}", k + 1) } else { n.clone() };
                param_names.push((format!("a{}", k + 1), n.clone()));
                ps.push(if t.ends_with('*') { format!("{t}{n}") } else { format!("{t} {n}") });
            }
            if p.variadic { ps.push("...".into()); }
            ps
        }
        None => params,
    };
    lines.push(DLine {
        text: format!("{} {}({})", ret_ty, name, if params.is_empty() { "void".to_string() } else { params.join(", ") }),
        addr: f.start,
        indent: 0,
        pc_addr: None,
    });
    lines.push(DLine { text: "{".into(), addr: f.start, indent: 0, pc_addr: None });
    for (n, sz) in &dc.locals {
        let fallback = match sz {
            1 => "int8_t",
            2 => "int16_t",
            4 => "int32_t",
            8 => "int64_t",
            _ => "int64_t",
        };
        let ty = render_types.get(n).map(String::as_str).unwrap_or(fallback);
        let shown = rename.get(n).map(String::as_str).unwrap_or(n);
        let declaration = if let Some(array) = ty.find('[') {
            format!("{} {}{};", ty[..array].trim(), shown, &ty[array..])
        } else if ty.contains("(*)") {
            ty.replace("(*)", &format!("(*{shown})")) + ";"
        } else if ty.trim_end().ends_with('*') {
            format!("{}{shown};", ty.trim_end())
        } else {
            format!("{ty} {shown};")
        };
        lines.push(DLine { text: declaration, addr: f.start, indent: 1, pc_addr: None });
    }
    // variables that are still plain registers or temps
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut all: HashMap<String, usize> = HashMap::new();
    for o in &outs {
        for (_, s) in &o.stmts {
            match s {
                Stmt::Assign(l, r) => {
                    count_vars(l, &mut all);
                    count_vars(r, &mut all)
                }
                Stmt::Expr(e) => count_vars(e, &mut all),
                _ => {}
            }
        }
    }
    for m in &em.mat {
        for (r, e) in m {
            used.insert(reg_name(*r));
            count_vars(e, &mut all);
        }
    }
    for k in all.keys() {
        if dc.locals.contains_key(k) || k == "retaddr" {
            continue;
        }
        if k.starts_with('a') && k[1..].chars().all(|c| c.is_ascii_digit()) && !k[1..].is_empty() {
            continue;
        }
        let is_reg = reg_by_name(k).is_some() || GPR.contains(&k.as_str())
            || (k.starts_with("xmm") && k[3..].chars().all(|c| c.is_ascii_digit()))
            || (k.starts_with('v') && k[1..].chars().all(|c| c.is_ascii_digit()))
            || (matches!(bin.arch, crate::loader::Arch::Mips32 | crate::loader::Arch::Mips64)
                && k.starts_with('f') && k[1..].chars().all(|c| c.is_ascii_digit()));
        let is_tmp = (k.starts_with('v') || k.starts_with('t')) && k.len() > 1 && k[1..].chars().all(|c| c.is_ascii_digit());
        if is_reg || is_tmp {
            used.insert(k.clone());
        }
    }
    let mut decl_regs: Vec<String> = vec![];
    for u in used {
        let disp = rename.get(&u).cloned().unwrap_or(u.clone());
        if disp.starts_with('a') && disp[1..].chars().all(|c| c.is_ascii_digit()) && !disp[1..].is_empty() {
            continue; // a parameter
        }
        if decl_regs.contains(&disp) {
            continue;
        }
        decl_regs.push(disp);
    }
    // Results of calls to functions with a known prototype get the declared return type.
    // Keep that information through copy/cast chains so a temporary introduced by the
    // lifter does not erase useful pointer or scalar type information.
    let mut assigned: HashMap<String, (usize, Option<String>)> = HashMap::new();
    let known_types = render_types.clone();
    let mut assignments = Vec::new();
    for o in &outs {
        for (_, st) in &o.stmts {
            if let Stmt::Assign(Ex::Var(t), rhs) = st {
                assignments.push((t.clone(), rhs.clone()));
                assigned.entry(t.clone()).or_insert((0, None)).0 += 1;
            }
        }
    }
    let mut type_candidates: HashMap<String, String> = HashMap::new();
    let mut type_conflicts = HashSet::new();
    let mut zero_assignments = HashSet::new();
    let mut other_unknown_assignments = HashSet::new();
    for (t, rhs) in &assignments {
        let ty = render_expression_type(rhs, &known_types, structs, scalar_abi);
        if let Some(ty) = ty {
            if let Some(old) = type_candidates.get(t).cloned() {
                if old != ty {
                    if let Some(common) = compatible_scalar_type(&old, &ty, structs) {
                        type_candidates.insert(t.clone(), common);
                    } else {
                        type_conflicts.insert(t.clone());
                    }
                }
            } else {
                type_candidates.insert(t.clone(), ty);
            }
        } else if constant_value(rhs) == Some(Ex::Num(0)) {
            zero_assignments.insert(t.clone());
        } else {
            other_unknown_assignments.insert(t.clone());
        }
    }
    for (t, e) in &mut assigned {
        let null_pointer_merge = zero_assignments.contains(t)
            && !other_unknown_assignments.contains(t)
            && type_candidates.get(t).is_some_and(|ty| is_pointer_type(ty, structs));
        let all_assignments_typed = !zero_assignments.contains(t)
            && !other_unknown_assignments.contains(t);
        if !type_conflicts.contains(t) && (all_assignments_typed || null_pointer_merge) {
            e.1 = type_candidates.get(t).cloned();
        }
    }
    let mut typed: Vec<(String, String)> = vec![];
    decl_regs.retain(|d| {
        let source = assigned.get(d).or_else(|| rename.iter().find(|(_, shown)| *shown == d).and_then(|(original, _)| assigned.get(original)));
        match source {
        Some((count, Some(ty))) if *count > 0 => { typed.push((ty.clone(), d.clone())); false }
        _ => true,
        }
    });
    for (slot, candidate) in &debug_local_slots {
        if slot.starts_with("var_") { continue; }
        let Some((_, ty)) = candidate else { continue; };
        let shown = rename.get(slot).cloned().unwrap_or_else(|| slot.clone());
        if decl_regs.iter().any(|name| name == &shown) {
            decl_regs.retain(|name| name != &shown);
            if !typed.iter().any(|(_, name)| name == &shown) {
                typed.push((ty.clone(), shown));
            }
        }
    }
    // A person's explicit local type takes precedence over inferred assignment
    // types and must also produce a typed declaration when inference found none.
    let var_prefix = format!("{:X}:", f.start);
    for (key, ty) in var_type_overrides {
        let Some(original) = key.strip_prefix(&var_prefix) else { continue };
        if original.starts_with('a') && original[1..].chars().all(|c| c.is_ascii_digit()) && !original[1..].is_empty() { continue; }
        let shown = rename.get(original).cloned().unwrap_or_else(|| original.to_string());
        let in_registers = decl_regs.contains(&shown);
        let in_typed = typed.iter().any(|(_, name)| name == &shown);
        if !in_registers && !in_typed { continue; }
        decl_regs.retain(|name| name != &shown);
        typed.retain(|(_, name)| name != &shown);
        typed.push((ty.trim().to_string(), shown));
    }
    typed.sort();
    // XMM temporaries used to be emitted as integer declarations even when the
    // instruction stream clearly identified scalar float/double or vector data.
    // Recover the narrow type from the SSE mnemonic family for readable output.
    let mut sse_types: HashMap<String, String> = HashMap::new();
    for block in &f.blocks {
        for addr in &block.insns {
            let Some((ins, _)) = decode_at(bin, *addr) else { continue };
            let ty = match ins.mnemonic() {
                Mnemonic::Addss | Mnemonic::Subss | Mnemonic::Mulss | Mnemonic::Divss
                | Mnemonic::Vaddss | Mnemonic::Vsubss | Mnemonic::Vmulss | Mnemonic::Vdivss
                | Mnemonic::Vminss | Mnemonic::Vmaxss | Mnemonic::Vsqrtss | Mnemonic::Vucomiss | Mnemonic::Vcomiss
                | Mnemonic::Movss | Mnemonic::Vmovss
                | Mnemonic::Cvtsi2ss | Mnemonic::Cvtss2sd | Mnemonic::Vcvtsi2ss | Mnemonic::Vcvtsd2ss => "float",
                Mnemonic::Addsd | Mnemonic::Subsd | Mnemonic::Mulsd | Mnemonic::Divsd
                | Mnemonic::Vaddsd | Mnemonic::Vsubsd | Mnemonic::Vmulsd | Mnemonic::Vdivsd
                | Mnemonic::Vminsd | Mnemonic::Vmaxsd | Mnemonic::Vsqrtsd | Mnemonic::Vucomisd | Mnemonic::Vcomisd
                | Mnemonic::Movsd | Mnemonic::Vmovsd
                | Mnemonic::Cvtsi2sd | Mnemonic::Cvtsd2ss | Mnemonic::Vcvtsi2sd | Mnemonic::Vcvtss2sd => "double",
                Mnemonic::Addps | Mnemonic::Subps | Mnemonic::Mulps | Mnemonic::Divps
                | Mnemonic::Movaps | Mnemonic::Movups | Mnemonic::Paddd | Mnemonic::Psubd => "__m128",
                Mnemonic::Vaddps | Mnemonic::Vsubps | Mnemonic::Vmulps | Mnemonic::Vdivps
                | Mnemonic::Vandps | Mnemonic::Vandnps | Mnemonic::Vorps | Mnemonic::Vxorps
                | Mnemonic::Vmovaps | Mnemonic::Vmovups | Mnemonic::Vmovdqa | Mnemonic::Vmovdqu => "__m256",
                Mnemonic::Addpd | Mnemonic::Subpd | Mnemonic::Mulpd | Mnemonic::Divpd
                | Mnemonic::Movapd | Mnemonic::Movupd | Mnemonic::Xorpd | Mnemonic::Andpd => "__m128d",
                Mnemonic::Vaddpd | Mnemonic::Vsubpd | Mnemonic::Vmulpd | Mnemonic::Vdivpd
                | Mnemonic::Vandpd | Mnemonic::Vandnpd | Mnemonic::Vorpd | Mnemonic::Vxorpd
                | Mnemonic::Vmovapd | Mnemonic::Vmovupd => "__m256d",
                _ => continue,
            };
            for operand in 0..ins.op_count() {
                if ins.op_kind(operand) == OpKind::Register && (ins.op_register(operand).is_xmm() || ins.op_register(operand).is_ymm() || ins.op_register(operand).is_zmm()) {
                    let r = ins.op_register(operand);
                    let actual = match (ty, r.is_xmm(), r.is_ymm(), r.is_zmm()) {
                        ("__m256", true, _, _) => "__m128",
                        ("__m256", _, _, true) => "__m512",
                        ("__m256d", true, _, _) => "__m128d",
                        ("__m256d", _, _, true) => "__m512d",
                        _ => ty,
                    };
                    sse_types.insert(reg_name(reg_index(r).unwrap()), actual.into());
                }
            }
        }
    }
    sse_types.extend(float_register_types(bin, f));
    decl_regs.retain(|name| {
        if let Some(ty) = sse_types.get(name) {
            typed.push((ty.clone(), name.clone()));
            false
        } else { true }
    });
    if bin.arch == crate::loader::Arch::Arm64 {
        decl_regs.retain(|name| {
            if name.starts_with('v') && name[1..].chars().all(|c| c.is_ascii_digit()) {
                typed.push(("uint8x16_t".into(), name.clone()));
                false
            } else { true }
        });
    }
    typed.sort();
    for (ty, n) in &typed {
        lines.push(DLine { text: if ty.ends_with('*') { format!("{ty}{n};") } else { format!("{ty} {n};") }, addr: f.start, indent: 1, pc_addr: None });
    }
    if !decl_regs.is_empty() {
        for chunk in decl_regs.chunks(8) {
            lines.push(DLine { text: format!("{ptype} {};", chunk.join(", ")), addr: f.start, indent: 1, pc_addr: None });
        }
    }
    if !lines.is_empty() && lines.len() > 2 {
        lines.push(DLine { text: String::new(), addr: f.start, indent: 0, pc_addr: None });
    }
    // labels that were only needed for gotos: already printed in place
    let _ = labels;
    lines.extend(body);
    lines.push(DLine { text: "}".into(), addr: f.end, indent: 0, pc_addr: None });
    for (from, to) in &param_names {
        if from != to {
            for l in lines.iter_mut().skip(1) {
                l.text = crate::protos::replace_word(&l.text, from, to);
            }
        }
    }
    Decompiled { lines, return_type }
}

pub fn render_text(d: &Decompiled) -> String {
    let mut s = String::new();
    for l in &d.lines {
        s.push_str(&"    ".repeat(l.indent));
        s.push_str(&l.text);
        s.push('\n');
    }
    s
}

fn render_pointee_type(
    expression: &Ex,
    types: &HashMap<String, String>,
    structs: &[crate::types::StructDef],
    abi: ScalarAbi,
) -> Option<String> {
    match expression {
        Ex::Call(callee, _) => call_return_type_with_types(callee, types, structs)
            .and_then(|ret| pointer_target_type(&ret, structs)),
        Ex::Var(name) => types.get(name).and_then(|ty| pointer_target_type(ty, structs)),
        Ex::Cast(ty, _) => pointer_target_type(ty, structs),
        Ex::CastOwned(ty, _) => pointer_target_type(ty, structs),
        Ex::Bin("+" | "-", base, offset) => {
            let base_pointee = render_pointee_type(base, types, structs, abi);
            if base_pointee.is_some() && render_pointee_type(offset, types, structs, abi).is_none() {
                base_pointee
            } else if render_pointee_type(offset, types, structs, abi).is_some()
                && (matches!(base.as_ref(), Ex::Num(_))
                    || render_expression_type(base, types, structs, abi)
                        .is_some_and(|ty| arithmetic_scalar_type(&ty, structs, 0)))
            {
                render_pointee_type(offset, types, structs, abi)
            } else {
                None
            }
        }
        Ex::Tern(_, yes, no) => {
            let yes_type = render_expression_type(yes, types, structs, abi);
            let no_type = render_expression_type(no, types, structs, abi);
            merge_conditional_type(yes_type, no_type, yes, no, structs)
                .and_then(|ty| pointer_target_type(&ty, structs))
        }
        _ => None,
    }
}

fn render_expression_type(
    expression: &Ex,
    types: &HashMap<String, String>,
    structs: &[crate::types::StructDef],
    abi: ScalarAbi,
) -> Option<String> {
    let inferred = match expression {
        Ex::Call(callee, _) => call_return_type_with_types(callee, types, structs),
        Ex::Deref(inner, _) => render_pointee_type(inner, types, structs, abi),
        Ex::Cast(ty, _) => Some((*ty).to_string()),
        Ex::CastOwned(ty, _) => Some(ty.clone()),
        Ex::Var(name) => types.get(name).cloned(),
        Ex::Bin(op, _, _) if boolean_result_operator(op) => Some("int".into()),
        Ex::Bin(op, left, right) => binary_result_type(
            op,
            render_expression_type(left, types, structs, abi),
            render_expression_type(right, types, structs, abi),
            left,
            right,
            structs,
        ),
        Ex::Un("!", _) => Some("int".into()),
        Ex::Un(op @ ("+" | "-" | "~"), inner) => render_expression_type(inner, types, structs, abi)
            .and_then(|ty| unary_arithmetic_result_type(op, &ty, structs)),
        Ex::Tern(_, yes, no) => {
            let yes_ty = render_expression_type(yes, types, structs, abi);
            let no_ty = render_expression_type(no, types, structs, abi);
            merge_conditional_type(yes_ty, no_ty, yes, no, structs)
        }
        _ => None,
    };
    inferred.map(|ty| normalize_abi_scalar_type(&ty, structs, abi, 0))
}

fn infer_return_type(
    outs: &[BlockOut],
    types: &HashMap<String, String>,
    structs: &[crate::types::StructDef],
    abi: ScalarAbi,
) -> Option<String> {
    let mut inferred: Option<String> = None;
    let mut saw_null_return = false;
    for out in outs {
        let Term::Ret(value) = &out.term else { continue };
        let Some(value) = value else { return None };
        if let Some(candidate) = render_expression_type(value, types, structs, abi) {
            if let Some(existing) = inferred.take() {
                if existing != candidate {
                    inferred = Some(compatible_scalar_type(&existing, &candidate, structs)?);
                } else {
                    inferred = Some(existing);
                }
            } else {
                inferred = Some(candidate);
            }
        } else if constant_value(value) == Some(Ex::Num(0)) {
            saw_null_return = true;
        } else {
            return None;
        }
    }
    let inferred = inferred?;
    // Keep pointer/null exit paths typed when every otherwise-unknown return
    // is the conventional null value. Other untyped return expressions remain
    // ambiguous and fall back to the architecture-width integer type.
    if saw_null_return && !is_pointer_type(&inferred, structs) {
        return None;
    }
    Some(inferred)
}

fn infer_render_types(outs: &[BlockOut]) -> HashMap<String, String> {
    infer_render_types_with_seeds(outs, HashMap::new(), &[], ScalarAbi::default_for_helpers())
}

fn infer_render_types_with_seeds(
    outs: &[BlockOut],
    mut types: HashMap<String, String>,
    structs: &[crate::types::StructDef],
    abi: ScalarAbi,
) -> HashMap<String, String> {
    let seeds = types.clone();
    let mut assignments = Vec::new();
    for out in outs {
        for (_, stmt) in &out.stmts {
            if let Stmt::Assign(Ex::Var(name), rhs) = stmt {
                assignments.push((name.clone(), rhs.clone()));
            }
        }
        // Final register definitions are materialized at CFG edges after the
        // statement pass. Include them so their inferred types can guide
        // downstream member access, casts, and pseudocode formatting.
        assignments.extend(out.defs.iter().map(|(register, value)| {
            (reg_name(*register), value.clone())
        }));
    }
    // Each inference round can only advance types along one assignment edge.
    // Bound the fixed point by the number of destination variables rather
    // than the raw instruction count, which can be much larger in generated
    // or flattened functions with many repeated writes.
    let max_iterations = assignments
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<HashSet<_>>()
        .len()
        .max(1);
    for _ in 0..max_iterations {
        let mut candidates = HashMap::<String, String>::new();
        let mut conflicts = HashSet::<String>::new();
        let mut zero_assignments = HashSet::<String>::new();
        let mut other_unknown_assignments = HashSet::<String>::new();
        for (name, rhs) in &assignments {
            // Parameters with known prototypes keep their declared type even if
            // the body later assigns to them.
            if seeds.contains_key(name) {
                continue;
            }
            let ty = render_expression_type(rhs, &types, structs, abi);
            if let Some(ty) = ty {
                if let Some(previous) = candidates.get(name).cloned() {
                    if previous != ty {
                        if let Some(common) = compatible_scalar_type(&previous, &ty, structs) {
                            candidates.insert(name.clone(), common);
                        } else {
                            conflicts.insert(name.clone());
                        }
                    }
                } else {
                    candidates.insert(name.clone(), ty);
                }
            } else if constant_value(rhs) == Some(Ex::Num(0)) {
                zero_assignments.insert(name.clone());
            } else {
                other_unknown_assignments.insert(name.clone());
            }
        }
        let mut next = seeds.clone();
        for (name, ty) in candidates {
            let null_pointer_merge = zero_assignments.contains(&name)
                && !other_unknown_assignments.contains(&name)
                && is_pointer_type(&ty, structs);
            let all_assignments_typed = !zero_assignments.contains(&name)
                && !other_unknown_assignments.contains(&name);
            if !conflicts.contains(&name) && (all_assignments_typed || null_pointer_merge) {
                next.insert(name, ty);
            }
        }
        if next == types { break; }
        types = next;
    }
    types
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{analyze, Settings};
    use crate::loader::{raw_binary, Arch, RawSpec};
    use std::sync::{atomic::AtomicU32, Arc};

    #[test]
    fn sparc_dwarf_frame_pointer_registers_map_to_the_frame_register() {
        for arch in [Arch::Sparc32, Arch::Sparc64] {
            assert_eq!(dwarf_register_name(arch, 30).as_deref(), Some("fp"));
            assert_eq!(dwarf_frame_register(arch), Some(30));
        }
    }

    #[test]
    fn pdb_no_return_names_match_pseudocode_callees_exactly() {
        let names = vec!["fatal_error".to_string(), "panic".to_string()];
        assert!(is_debug_noreturn(&names, "fatal_error"));
        assert!(!is_debug_noreturn(&names, "fatal_error_extra"));
    }

    #[test]
    fn enum_condition_rewrites_numeric_member_through_a_cast() {
        let function = crate::analysis::Function { start: 0, end: 0, blocks: vec![], insn_count: 0, kind: crate::analysis::FuncKind::Normal, noreturn: false, calls: vec![], has_symbol: false, thunk_target: None };
        let outs = vec![];
        let empty = HashMap::new();
        let constants = HashMap::from([(String::from("Color"), HashMap::from([(1_i64, String::from("One")), (2_i64, String::from("Two"))]))]);
        let params = HashMap::from([(String::from("a1"), String::from("Color"))]);
        let switches = HashMap::new();
        let switch_case_indices = HashMap::new();
        let emit = Emit { f: &function, outs: &outs, mat: vec![], idx: HashMap::new(), fmt: Fmt { rename: &empty, types: &empty, structs: &[] }, lines: vec![], labels: HashSet::new(), suppress: HashSet::new(), suppressed_stmts: HashSet::new(), suppressed_mat: HashSet::new(), open: HashSet::new(), loops: HashMap::new(), done: HashSet::new(), switches: &switches, switch_case_indices: &switch_case_indices, enum_constants: &constants, enum_return: None, enum_vars: params };
        let expression = emit.enumize(Ex::Bin("==", Box::new(Ex::Cast("int", Box::new(Ex::Var("a1".into())))), Box::new(Ex::Num(1))));
        assert_eq!(emit.fmt.show(&expression), "(int)a1 == Color::One");
        let flags = emit.enumize(Ex::Bin("==", Box::new(Ex::Var("a1".into())), Box::new(Ex::Num(3))));
        assert_eq!(emit.fmt.show(&flags), "a1 == (Color::Two | Color::One)");
        let folded = emit.enumize(Ex::Bin("==", Box::new(Ex::Var("a1".into())), Box::new(Ex::Bin("<<", Box::new(Ex::Num(1)), Box::new(Ex::Num(1))))));
        assert_eq!(emit.fmt.show(&folded), "a1 == Color::Two");
        let multiplied = emit.enumize(Ex::Bin("==", Box::new(Ex::Var("a1".into())), Box::new(Ex::Bin("*", Box::new(Ex::Num(1)), Box::new(Ex::Num(2))))));
        assert_eq!(emit.fmt.show(&multiplied), "a1 == Color::Two");
        let divided = emit.enumize(Ex::Bin("==", Box::new(Ex::Var("a1".into())), Box::new(Ex::Bin("/", Box::new(Ex::Num(4)), Box::new(Ex::Num(2))))));
        assert_eq!(emit.fmt.show(&divided), "a1 == Color::Two");
        let remainder = emit.enumize(Ex::Bin("==", Box::new(Ex::Var("a1".into())), Box::new(Ex::Bin("%", Box::new(Ex::Num(5)), Box::new(Ex::Num(3))))));
        assert_eq!(emit.fmt.show(&remainder), "a1 == Color::Two");
        let shifted_member = emit.enumize(Ex::Bin("==", Box::new(Ex::Bin("+", Box::new(Ex::Var("a1".into())), Box::new(Ex::Num(1)))), Box::new(Ex::Num(2))));
        assert_eq!(emit.fmt.show(&shifted_member), "a1 + Color::One == Color::Two");
        let flag_member = emit.enumize(Ex::Bin("==", Box::new(Ex::Bin("|", Box::new(Ex::Var("a1".into())), Box::new(Ex::Num(1)))), Box::new(Ex::Num(3))));
        assert_eq!(emit.fmt.show(&flag_member), "(a1 | Color::One) == (Color::Two | Color::One)");
        let shifted_flag = emit.enumize(Ex::Bin("==", Box::new(Ex::Bin("<<", Box::new(Ex::Var("a1".into())), Box::new(Ex::Num(1)))), Box::new(Ex::Num(2))));
        assert_eq!(emit.fmt.show(&shifted_flag), "a1 << Color::One == Color::Two");
        let conditional_member = emit.enumize(Ex::Bin("==", Box::new(Ex::Tern(Box::new(Ex::Var("cond".into())), Box::new(Ex::Var("a1".into())), Box::new(Ex::Var("a1".into())))), Box::new(Ex::Num(1))));
        assert_eq!(emit.fmt.show(&conditional_member), "(a1) == Color::One");
        let inverted_member = emit.enumize(Ex::Bin("==", Box::new(Ex::Un("~", Box::new(Ex::Var("a1".into())))), Box::new(Ex::Num(1))));
        assert_eq!(emit.fmt.show(&inverted_member), "~a1 == Color::One");
        let logical_member = emit.enumize(Ex::Bin("==", Box::new(Ex::Var("a1".into())), Box::new(Ex::Bin("&&", Box::new(Ex::Num(1)), Box::new(Ex::Num(1))))));
        assert_eq!(emit.fmt.show(&logical_member), "a1 == Color::One");
        let not_member = emit.enumize(Ex::Bin("==", Box::new(Ex::Var("a1".into())), Box::new(Ex::Un("!", Box::new(Ex::Num(0))))));
        assert_eq!(emit.fmt.show(&not_member), "a1 == Color::One");
        let ternary_member = emit.enumize(Ex::Bin("==", Box::new(Ex::Var("a1".into())), Box::new(Ex::Tern(Box::new(Ex::Num(1)), Box::new(Ex::Num(2)), Box::new(Ex::Num(1))))));
        assert_eq!(emit.fmt.show(&ternary_member), "a1 == Color::Two");
        let cast_constant = emit.enumize(Ex::Bin("==", Box::new(Ex::Var("a1".into())), Box::new(Ex::CastOwned("uint32_t".into(), Box::new(Ex::Num(2))))));
        assert_eq!(emit.fmt.show(&cast_constant), "a1 == Color::Two");
        let unary_constant = emit.enumize(Ex::Bin("==", Box::new(Ex::Un("+", Box::new(Ex::Var("a1".into())))), Box::new(Ex::Num(1))));
        assert_eq!(emit.fmt.show(&unary_constant), "+a1 == Color::One");
        let negated_value = emit.enumize(Ex::Bin("==", Box::new(Ex::Un("-", Box::new(Ex::Var("a1".into())))), Box::new(Ex::Num(1))));
        assert_eq!(emit.fmt.show(&negated_value), "-a1 == Color::One");
    }

    #[test]
    fn enum_parameter_type_propagates_through_local_copies() {
        let outs = vec![BlockOut {
            stmts: vec![
                (0, Stmt::Assign(Ex::Var("v1".into()), Ex::Var("a1".into()))),
                (1, Stmt::Assign(Ex::Var("v2".into()), Ex::Var("v1".into()))),
                (2, Stmt::Assign(Ex::Var("v2".into()), Ex::Var("rax".into()))),
                (3, Stmt::Assign(Ex::Var("v3".into()), Ex::Cast("int".into(), Box::new(Ex::Var("v1".into()))))),
                (4, Stmt::Assign(Ex::Var("v4".into()), Ex::Tern(Box::new(Ex::Var("cond".into())), Box::new(Ex::Var("a1".into())), Box::new(Ex::Var("a1".into()))))),
                (5, Stmt::Assign(Ex::Var("v5".into()), Ex::Bin("+", Box::new(Ex::Var("a1".into())), Box::new(Ex::Num(1))))),
                (6, Stmt::Assign(Ex::Var("v6".into()), Ex::Call(Box::new(Ex::Var("enum_color".into())), vec![]))),
            ],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Stop, term_addr: 2,
        }];
        let seed = HashMap::from([(String::from("a1"), String::from("Color"))]);
        let vars = infer_enum_vars(&outs, &seed, "enum_color", Some("Color"));
        assert_eq!(vars.get("v1").map(String::as_str), Some("Color"));
        assert!(!vars.contains_key("v2"));
        assert_eq!(vars.get("v3").map(String::as_str), Some("Color"));
        assert_eq!(vars.get("v4").map(String::as_str), Some("Color"));
        assert_eq!(vars.get("v5").map(String::as_str), Some("Color"));
        assert_eq!(vars.get("v6").map(String::as_str), Some("Color"));
    }

    #[test]
    fn copy_propagation_recurses_through_owned_casts() {
        let mut out = BlockOut {
            stmts: vec![
                (0, Stmt::Assign(Ex::Var("v1".into()), Ex::Var("p".into()))),
                (1, Stmt::Assign(Ex::Var("v2".into()), Ex::CastOwned("uint32_t *".into(), Box::new(Ex::Var("v1".into()))))),
            ],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Ret(Some(Ex::Var("v2".into()))), term_addr: 1,
        };
        propagate_forward_copy(&mut out, false);
        assert!(matches!(out.stmts[0].1, Stmt::Assign(Ex::Var(ref name), Ex::CastOwned(_, ref inner)) if name == "v2" && **inner == Ex::Var("p".into())));
    }

    #[test]
    fn dereference_formatter_preserves_pointer_pointees() {
        let empty = HashMap::new();
        let fmt = Fmt { rename: &empty, types: &empty, structs: &[] };
        let call = Ex::Deref(Box::new(Ex::Call(Box::new(var("strdup")), vec![])), 1);
        assert_eq!(fmt.show(&call), "*(char*)strdup()");
        let cast = Ex::Deref(Box::new(Ex::CastOwned("uint32_t *".into(), Box::new(var("p")))), 4);
        assert_eq!(fmt.show(&cast), "*(uint32_t*)p");
        let types = HashMap::from([(String::from("p"), String::from("char *"))]);
        let copied = Fmt { rename: &empty, types: &types, structs: &[] };
        let read = Ex::Deref(Box::new(var("p")), 1);
        assert_eq!(copied.show(&read), "*(char*)p");
    }

    #[test]
    fn pointer_return_prototypes_wrap_call_values() {
        let proto = crate::protos::find("strdup").expect("built-in strdup prototype");
        let value = typed_call_value(Some(&proto), Ex::Call(Box::new(var("strdup")), vec![]));
        assert!(matches!(value, Ex::CastOwned(ref ty, _) if ty == "char *"));
        let plain = typed_call_value(None, Ex::Call(Box::new(var("unknown")), vec![]));
        assert!(matches!(plain, Ex::Call(_, _)));
    }

    #[test]
    fn render_type_inference_keeps_dereferenced_pointer_return_type() {
        let rhs = Ex::Deref(Box::new(Ex::Call(Box::new(var("strdup")), vec![])), 1);
        let outs = vec![BlockOut {
            stmts: vec![(0, Stmt::Assign(Ex::Var("ch".into()), rhs))],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Stop, term_addr: 0,
        }];
        assert_eq!(infer_render_types(&outs).get("ch").map(String::as_str), Some("char"));
    }

    #[test]
    fn render_type_inference_keeps_pointer_type_through_constant_offset() {
        let outs = vec![BlockOut {
            stmts: vec![
                (0, Stmt::Assign(Ex::Var("p".into()), Ex::Call(Box::new(var("strdup")), vec![]))),
                (1, Stmt::Assign(Ex::Var("q".into()), Ex::Bin("+", Box::new(Ex::Var("p".into())), Box::new(Ex::Num(4))))),
            ],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Stop, term_addr: 0,
        }];
        assert_eq!(infer_render_types(&outs).get("q").map(String::as_str), Some("char *"));
    }

    #[test]
    fn render_type_inference_keeps_common_type_through_conditional_value() {
        let call = || Ex::Call(Box::new(var("strdup")), vec![]);
        let outs = vec![BlockOut {
            stmts: vec![
                (0, Stmt::Assign(Ex::Var("p".into()), call())),
                (1, Stmt::Assign(Ex::Var("q".into()), call())),
                (2, Stmt::Assign(Ex::Var("chosen".into()), Ex::Tern(Box::new(var("flag")), Box::new(var("p")), Box::new(var("q"))))),
            ],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Stop, term_addr: 0,
        }];
        assert_eq!(infer_render_types(&outs).get("chosen").map(String::as_str), Some("char *"));
    }

    #[test]
    fn render_type_inference_keeps_common_type_through_conditional_calls() {
        let call = |name: &str| Ex::Call(Box::new(var(name)), vec![]);
        let outs = vec![BlockOut {
            stmts: vec![(0, Stmt::Assign(
                Ex::Var("chosen".into()),
                Ex::Tern(Box::new(var("flag")), Box::new(call("strdup")), Box::new(call("strdup"))),
            ))],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Stop, term_addr: 0,
        }];
        assert_eq!(infer_render_types(&outs).get("chosen").map(String::as_str), Some("char *"));
    }

    #[test]
    fn render_type_inference_keeps_pointee_through_conditional_dereference() {
        let call = || Ex::Call(Box::new(var("strdup")), vec![]);
        let rhs = Ex::Deref(Box::new(Ex::Tern(Box::new(var("flag")), Box::new(call()), Box::new(call()))), 1);
        let outs = vec![BlockOut {
            stmts: vec![(0, Stmt::Assign(Ex::Var("ch".into()), rhs))],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Stop, term_addr: 0,
        }];
        assert_eq!(infer_render_types(&outs).get("ch").map(String::as_str), Some("char"));
    }

    #[test]
    fn render_type_inference_recovers_pointee_from_typed_pointer_temporary() {
        let outs = vec![BlockOut {
            stmts: vec![
                (0, Stmt::Assign(Ex::Var("p".into()), Ex::Call(Box::new(var("strdup")), vec![]))),
                (1, Stmt::Assign(Ex::Var("ch".into()), Ex::Deref(Box::new(Ex::Var("p".into())), 1))),
            ],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Stop, term_addr: 0,
        }];
        assert_eq!(infer_render_types(&outs).get("ch").map(String::as_str), Some("char"));
    }

    #[test]
    fn render_type_inference_recovers_pointee_through_pointer_cast() {
        let outs = vec![BlockOut {
            stmts: vec![(0, Stmt::Assign(
                Ex::Var("ch".into()),
                Ex::Deref(Box::new(Ex::CastOwned("uint32_t *".into(), Box::new(var("p")))), 4),
            ))],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Stop, term_addr: 0,
        }];
        assert_eq!(infer_render_types(&outs).get("ch").map(String::as_str), Some("uint32_t"));
    }

    #[test]
    fn simple_return_has_stable_pseudocode_golden() {
        let bin = raw_binary(&RawSpec {
            path: "golden".into(), name: "golden".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0xB8, 42, 0, 0, 0, 0xC3])], entry: Some(0x1000), format: "test".into(),
        });
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        let f = an.functions.get(&0x1000).unwrap();
        let d = decompile(&bin, &an, &an.names, f, crate::detect::CallConv::SysV64, "");
        let text = render_text(&d);
        assert!(text.contains("return 0x2A;"), "unexpected pseudocode:\n{text}");
    }

    #[test]
    fn m68k_moveq_return_has_stable_pseudocode_golden() {
        let bin = raw_binary(&RawSpec {
            path: "m68k-golden".into(), name: "m68k-golden".into(), arch: Arch::M68k, big: true,
            segs: vec![(0x1000, vec![0x70, 0x2A, 0x4E, 0x75])], entry: Some(0x1000), format: "test".into(),
        });
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        let f = an.functions.get(&0x1000).unwrap();
        let raw = crate::multiarch::one(&bin, 0x1000).unwrap();
        assert_eq!((raw.mnemonic.as_str(), raw.ops.as_str()), ("moveq", "#$2a, d0"));
        let text = render_text(&decompile(&bin, &an, &an.names, f, crate::detect::CallConv::SysV64, ""));
        assert!(text.contains("return 0x2A;"), "unexpected M68k pseudocode:\n{text}");
    }

    #[test]
    fn m68k_link_frame_recovers_first_stack_argument() {
        let bin = raw_binary(&RawSpec {
            path: "m68k-stack-arg".into(), name: "m68k-stack-arg".into(), arch: Arch::M68k, big: true,
            // link.w a6, #-4; move.l 8(a6), d0; unlk a6; rts
            segs: vec![(0x1000, vec![0x4E, 0x56, 0xFF, 0xFC, 0x20, 0x2E, 0x00, 0x08, 0x4E, 0x5E, 0x4E, 0x75])],
            entry: Some(0x1000), format: "test".into(),
        });
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        let f = an.functions.get(&0x1000).unwrap();
        let text = render_text(&decompile(&bin, &an, &an.names, f, crate::detect::CallConv::SysV64, ""));
        assert!(text.contains("a1"), "expected first stack argument a1:\n{text}");
        assert!(!text.contains("a3"), "first stack argument was misnumbered:\n{text}");
    }

    #[test]
    fn scalar_sse_registers_get_float_declarations() {
        let bin = raw_binary(&RawSpec {
            path: "sse".into(), name: "sse".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0xF3, 0x0F, 0x58, 0xC1, 0xF3, 0x0F, 0x11, 0x05, 0, 0, 0, 0, 0xC3])], entry: Some(0x1000), format: "test".into(),
        });
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        let f = an.functions.get(&0x1000).unwrap();
        let text = render_text(&decompile(&bin, &an, &an.names, f, crate::detect::CallConv::SysV64, ""));
        assert!(text.contains("float xmm0;") || text.contains("float xmm1;"), "unexpected pseudocode:\n{text}");
    }

    #[test]
    fn packed_sse_registers_get_vector_declarations() {
        let bin = raw_binary(&RawSpec {
            path: "sse2".into(), name: "sse2".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0x0F, 0x58, 0xC1, 0x0F, 0x29, 0x05, 0, 0, 0, 0, 0xC3])], entry: Some(0x1000), format: "test".into(),
        });
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        let f = an.functions.get(&0x1000).unwrap();
        let text = render_text(&decompile(&bin, &an, &an.names, f, crate::detect::CallConv::SysV64, ""));
        assert!(text.contains("__m128 xmm0;") || text.contains("__m128 xmm1;"), "unexpected pseudocode:\n{text}");
    }

    #[test]
    fn integer_division_preserves_quotient_and_remainder() {
        let bin = raw_binary(&RawSpec {
            path: "div".into(), name: "div".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0x48, 0xF7, 0xF9, 0xC3])], entry: Some(0x1000), format: "test".into(),
        });
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        let f = an.functions.get(&0x1000).unwrap();
        let text = render_text(&decompile(&bin, &an, &an.names, f, crate::detect::CallConv::SysV64, ""));
        assert!(text.contains("__wide_dividend") && text.contains("/"), "unexpected pseudocode:\n{text}");
    }

    #[test]
    fn enum_return_constants_render_as_named_members() {
        crate::protos::set_user("enum Color color_value(void);");
        let bin = raw_binary(&RawSpec {
            path: "enum-return".into(), name: "enum-return".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0xB8, 1, 0, 0, 0, 0xC3])], entry: Some(0x1000), format: "test".into(),
        });
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        let f = an.functions.get(&0x1000).unwrap();
        let names = HashMap::from([(0x1000, ("color_value".into(), NameKind::Function))]);
        let color = crate::types::parse_c("enum Color { Zero = 0, One = 1 };", 8, &[]).unwrap();
        let text = render_text(&decompile_with_types(&bin, &an, &names, f, crate::detect::CallConv::SysV64, "", &[color]));
        assert!(text.contains("return Color::One;"), "unexpected pseudocode:\n{text}");
    }

    #[test]
    fn renders_known_struct_pointer_fields() {
        let def = crate::types::parse_c("struct Pair { int first; int second; }", 8, &[]).unwrap();
        let types = HashMap::from([(String::from("p"), String::from("struct Pair *"))]);
        let empty = HashMap::new();
        let fmt = Fmt { rename: &empty, types: &types, structs: &[def] };
        let expression = Ex::Deref(Box::new(Ex::Bin("+", Box::new(var("p")), Box::new(Ex::Num(4)))), 4);
        assert_eq!(fmt.show(&expression), "p->second");
    }

    #[test]
    fn folds_adjacent_temporary_copy() {
        let mut out = BlockOut {
            stmts: vec![
                (0, Stmt::Assign(Ex::Var("v1".into()), Ex::Var("rax".into()))),
                (1, Stmt::Assign(Ex::Var("x".into()), Ex::Bin("+", Box::new(Ex::Var("v1".into())), Box::new(Ex::Num(1))))),
            ],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Stop, term_addr: 2,
        };
        propagate_adjacent_copy(&mut out, false);
        assert_eq!(out.stmts.len(), 1);
        assert!(matches!(&out.stmts[0].1, Stmt::Assign(Ex::Var(x), Ex::Bin("+", left, _)) if x == "x" && **left == Ex::Var("rax".into())));

        let mut ret = BlockOut {
            stmts: vec![(0, Stmt::Assign(Ex::Var("v2".into()), Ex::Var("rax".into())))],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Ret(Some(Ex::Var("v2".into()))), term_addr: 1,
        };
        propagate_adjacent_copy(&mut ret, false);
        assert!(ret.stmts.is_empty());
        assert!(matches!(ret.term, Term::Ret(Some(Ex::Var(ref v))) if v == "rax"));
    }

    #[test]
    fn adjacent_copy_preserves_read_modify_write_target() {
        let mut out = BlockOut {
            stmts: vec![
                (0, Stmt::Assign(var("v1"), var("rax"))),
                (1, Stmt::Assign(var("v1"), bin("+", var("v1"), Ex::Num(1)))),
            ],
            defs: BTreeMap::new(), uses: BTreeSet::new(),
            term: Term::Ret(Some(var("v1"))), term_addr: 2,
        };
        propagate_adjacent_copy(&mut out, false);
        assert!(matches!(out.stmts.as_slice(), [(1, Stmt::Assign(dst, rhs))]
            if *dst == var("v1") && *rhs == bin("+", var("rax"), Ex::Num(1))));
        assert!(matches!(&out.term, Term::Ret(Some(value)) if *value == var("v1")));
    }

    #[test]
    fn folds_adjacent_temporary_constant() {
        let mut out = BlockOut {
            stmts: vec![
                (0, Stmt::Assign(Ex::Var("v1".into()), Ex::Num(42))),
                (1, Stmt::Assign(Ex::Var("x".into()), Ex::Bin("+", Box::new(Ex::Var("v1".into())), Box::new(Ex::Num(1))))),
            ],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Ret(Some(Ex::Var("v1".into()))), term_addr: 2,
        };
        propagate_adjacent_constant(&mut out, false);
        assert_eq!(out.stmts.len(), 1);
        assert!(matches!(&out.stmts[0].1, Stmt::Assign(Ex::Var(x), Ex::Bin("+", left, _)) if x == "x" && **left == Ex::Num(42)));
        assert!(matches!(out.term, Term::Ret(Some(Ex::Num(42)))));
    }

    #[test]
    fn evaluates_compile_time_temporary_constants() {
        let mut out = BlockOut {
            stmts: vec![
                (0, Stmt::Assign(Ex::Var("v1".into()), Ex::Bin("+", Box::new(Ex::Num(2)), Box::new(Ex::Num(3))))),
                (1, Stmt::Assign(Ex::Var("x".into()), Ex::Bin("*", Box::new(Ex::Var("v1".into())), Box::new(Ex::Num(4))))),
            ],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Ret(Some(Ex::Var("v1".into()))), term_addr: 2,
        };
        propagate_adjacent_constant(&mut out, false);
        assert!(matches!(&out.stmts[0].1, Stmt::Assign(Ex::Var(x), Ex::Bin("*", left, _)) if x == "x" && **left == Ex::Num(5)));
        assert!(matches!(out.term, Term::Ret(Some(Ex::Num(5)))));
    }

    #[test]
    fn folds_copy_across_safe_statements_but_stops_at_source_reassignment() {
        let mut out = BlockOut {
            stmts: vec![
                (0, Stmt::Assign(Ex::Var("v1".into()), Ex::Var("rax".into()))),
                (1, Stmt::Assign(Ex::Var("x".into()), Ex::Num(7))),
                (2, Stmt::Assign(Ex::Var("y".into()), Ex::Bin("+", Box::new(Ex::Var("v1".into())), Box::new(Ex::Num(1))))),
            ],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Stop, term_addr: 3,
        };
        propagate_forward_copy(&mut out, false);
        assert!(matches!(&out.stmts[1].1, Stmt::Assign(Ex::Var(y), Ex::Bin("+", left, _)) if y == "y" && **left == Ex::Var("rax".into())));

        let mut stopped = BlockOut {
            stmts: vec![
                (0, Stmt::Assign(Ex::Var("v2".into()), Ex::Var("rax".into()))),
                (1, Stmt::Assign(Ex::Var("rax".into()), Ex::Num(9))),
                (2, Stmt::Assign(Ex::Var("z".into()), Ex::Var("v2".into()))),
            ],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Stop, term_addr: 3,
        };
        propagate_forward_copy(&mut stopped, false);
        assert!(matches!(&stopped.stmts[2].1, Stmt::Assign(Ex::Var(z), Ex::Var(v)) if z == "z" && v == "v2"));
    }

    #[test]
    fn propagates_copy_into_single_predecessor_successor() {
        let f = Function {
            start: 0x1000, end: 0x1002,
            blocks: vec![
                crate::analysis::Block { start: 0x1000, end: 0x1001, insns: vec![], succs: vec![(0x1001, crate::analysis::EdgeKind::Always)] },
                crate::analysis::Block { start: 0x1001, end: 0x1002, insns: vec![], succs: vec![] },
            ],
            insn_count: 0, kind: crate::analysis::FuncKind::Normal, noreturn: false, calls: vec![], has_symbol: false, thunk_target: None,
        };
        let mut outs = vec![
            BlockOut { stmts: vec![(0, Stmt::Assign(Ex::Var("v1".into()), Ex::Var("a1".into())))], defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Jmp(0x1001), term_addr: 0 },
            BlockOut { stmts: vec![(1, Stmt::Assign(Ex::Var("v2".into()), Ex::Var("v1".into())))], defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Ret(Some(Ex::Var("v1".into()))), term_addr: 1 },
        ];
        propagate_single_predecessor_copy(&mut outs, &f);
        assert!(outs[0].stmts.is_empty());
        assert!(matches!(&outs[1].stmts[0].1, Stmt::Assign(Ex::Var(dst), Ex::Var(src)) if dst == "v2" && src == "a1"));
        assert!(matches!(&outs[1].term, Term::Ret(Some(Ex::Var(v))) if v == "a1"));
    }

    #[test]
    fn propagates_constant_into_single_predecessor_successor() {
        let f = Function {
            start: 0x1000, end: 0x1002,
            blocks: vec![
                crate::analysis::Block { start: 0x1000, end: 0x1001, insns: vec![], succs: vec![(0x1001, crate::analysis::EdgeKind::Always)] },
                crate::analysis::Block { start: 0x1001, end: 0x1002, insns: vec![], succs: vec![] },
            ],
            insn_count: 0, kind: crate::analysis::FuncKind::Normal, noreturn: false, calls: vec![], has_symbol: false, thunk_target: None,
        };
        let mut outs = vec![
            BlockOut { stmts: vec![(0, Stmt::Assign(Ex::Var("v1".into()), Ex::Num(7)))], defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Jmp(0x1001), term_addr: 0 },
            BlockOut { stmts: vec![(1, Stmt::Assign(Ex::Var("x".into()), Ex::Bin("+", Box::new(Ex::Var("v1".into())), Box::new(Ex::Num(1)))))], defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Ret(Some(Ex::Var("v1".into()))), term_addr: 1 },
        ];
        propagate_single_predecessor_constant(&mut outs, &f);
        assert!(outs[0].stmts.is_empty());
        assert!(matches!(&outs[1].stmts[0].1, Stmt::Assign(Ex::Var(x), Ex::Bin("+", left, _)) if x == "x" && **left == Ex::Num(7)));
        assert!(matches!(&outs[1].term, Term::Ret(Some(Ex::Num(7)))));
    }

    #[test]
    fn propagates_identical_copies_through_merge_block() {
        let f = Function {
            start: 0x1000, end: 0x1004,
            blocks: vec![
                crate::analysis::Block { start: 0x1000, end: 0x1001, insns: vec![], succs: vec![(0x1002, crate::analysis::EdgeKind::Taken)] },
                crate::analysis::Block { start: 0x1001, end: 0x1002, insns: vec![], succs: vec![(0x1002, crate::analysis::EdgeKind::NotTaken)] },
                crate::analysis::Block { start: 0x1002, end: 0x1004, insns: vec![], succs: vec![] },
            ],
            insn_count: 0, kind: crate::analysis::FuncKind::Normal, noreturn: false, calls: vec![], has_symbol: false, thunk_target: None,
        };
        let copy = || BlockOut { stmts: vec![(0, Stmt::Assign(Ex::Var("v1".into()), Ex::Var("a1".into())))], defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Jmp(0x1002), term_addr: 0 };
        let mut outs = vec![copy(), copy(), BlockOut { stmts: vec![(1, Stmt::Assign(Ex::Var("x".into()), Ex::Var("v1".into())))], defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Ret(Some(Ex::Var("v1".into()))), term_addr: 1 }];
        propagate_convergent_copy(&mut outs, &f);
        assert!(matches!(&outs[2].stmts[0].1, Stmt::Assign(Ex::Var(dst), Ex::Var(src)) if dst == "x" && src == "a1"));
        assert!(matches!(&outs[2].term, Term::Ret(Some(Ex::Var(v))) if v == "a1"));
    }

    #[test]
    fn propagates_identical_constants_through_merge_block() {
        let f = Function {
            start: 0x1000, end: 0x1004,
            blocks: vec![
                crate::analysis::Block { start: 0x1000, end: 0x1001, insns: vec![], succs: vec![(0x1002, crate::analysis::EdgeKind::Taken)] },
                crate::analysis::Block { start: 0x1001, end: 0x1002, insns: vec![], succs: vec![(0x1002, crate::analysis::EdgeKind::NotTaken)] },
                crate::analysis::Block { start: 0x1002, end: 0x1004, insns: vec![], succs: vec![] },
            ],
            insn_count: 0, kind: crate::analysis::FuncKind::Normal, noreturn: false, calls: vec![], has_symbol: false, thunk_target: None,
        };
        let constant = || BlockOut { stmts: vec![(0, Stmt::Assign(Ex::Var("v1".into()), Ex::Num(9)))], defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Jmp(0x1002), term_addr: 0 };
        let mut outs = vec![constant(), constant(), BlockOut { stmts: vec![(1, Stmt::Assign(Ex::Var("x".into()), Ex::Bin("+", Box::new(Ex::Var("v1".into())), Box::new(Ex::Num(1)))))], defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Ret(Some(Ex::Var("v1".into()))), term_addr: 1 }];
        propagate_convergent_constant(&mut outs, &f);
        assert!(matches!(&outs[2].stmts[0].1, Stmt::Assign(Ex::Var(x), Ex::Bin("+", left, _)) if x == "x" && **left == Ex::Num(9)));
        assert!(matches!(&outs[2].term, Term::Ret(Some(Ex::Num(9)))));
    }

    #[test]
    fn inlines_single_use_adjacent_call_temp() {
        let mut out = BlockOut {
            stmts: vec![
                (0, Stmt::Assign(Ex::Var("v1".into()), Ex::Call(Box::new(var("make")), vec![]))),
                (1, Stmt::Assign(Ex::Var("result".into()), Ex::Var("v1".into()))),
            ],
            defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Ret(None), term_addr: 2,
        };
        inline_adjacent_call_temp(&mut out);
        assert!(matches!(&out.stmts[0].1, Stmt::Comment(c) if c.is_empty()));
        assert!(matches!(&out.stmts[1].1, Stmt::Assign(Ex::Var(name), Ex::Call(_, _)) if name == "result"));
    }

    #[test]
    fn folds_constant_division_remainder_and_comparisons() {
        assert_eq!(bin("/", Ex::Num(20), Ex::Num(4)), Ex::Num(5));
        assert_eq!(bin("%", Ex::Num(21), Ex::Num(4)), Ex::Num(1));
        assert_eq!(bin("<", Ex::Num(2), Ex::Num(3)), Ex::Num(1));
        assert_eq!(bin("==", Ex::Num(2), Ex::Num(3)), Ex::Num(0));
        assert!(matches!(bin("/", Ex::Num(1), Ex::Num(0)), Ex::Bin("/", ..)));
        assert_eq!(bin("&&", Ex::Num(1), Ex::Num(0)), Ex::Num(0));
        assert_eq!(bin("||", Ex::Num(0), Ex::Num(4)), Ex::Num(1));
        assert_eq!(un("-", Ex::Num(4)), Ex::Num(-4));
        assert_eq!(un("~", Ex::Num(0)), Ex::Num(-1));
        assert_eq!(un("!", Ex::Num(0)), Ex::Num(1));
        assert_eq!(un("!", Ex::Un("!", Box::new(var("value")))), bin("!=", var("value"), Ex::Num(0)));
    }

    #[test]
    fn folds_boolean_and_bitmask_identities() {
        let x = var("flag");
        assert_eq!(bin("&&", x.clone(), Ex::Num(0)), Ex::Num(0));
        assert_eq!(bin("||", x.clone(), Ex::Num(1)), Ex::Num(1));
        assert_eq!(bin("&&", x.clone(), Ex::Num(1)), bin("!=", x.clone(), Ex::Num(0)));
        assert_eq!(bin("||", x.clone(), Ex::Num(0)), bin("!=", x, Ex::Num(0)));
        let bits = var("bits");
        assert_eq!(bin("&", bits.clone(), Ex::Num(-1)), bits);
        assert_eq!(bin("|", var("bits"), Ex::Num(-1)), Ex::Num(-1));
        let value = var("value");
        assert_eq!(bin("==", value.clone(), value.clone()), Ex::Num(1));
        assert_eq!(bin("!=", value.clone(), value.clone()), Ex::Num(0));
        assert_eq!(bin("<=", value.clone(), value.clone()), Ex::Num(1));
        assert_eq!(bin(">", value.clone(), value), Ex::Num(0));
        let condition = var("condition");
        assert_eq!(bin("&&", condition.clone(), condition.clone()), bin("!=", var("condition"), Ex::Num(0)));
        assert_eq!(bin("||", condition.clone(), condition), bin("!=", var("condition"), Ex::Num(0)));
        let value = var("value");
        assert_eq!(bin("||", value.clone(), Ex::Un("!", Box::new(value.clone()))), Ex::Num(1));
        assert_eq!(bin("&&", value.clone(), Ex::Un("!", Box::new(value))), Ex::Num(0));
    }

    #[test]
    fn folds_nested_expression_constants() {
        let expression = Ex::Bin(
            "+",
            Box::new(Ex::Var("value".into())),
            Box::new(Ex::Bin("*", Box::new(Ex::Num(3)), Box::new(Ex::Num(4)))),
        );
        assert_eq!(fold_expression(expression), Ex::Bin("+", Box::new(Ex::Var("value".into())), Box::new(Ex::Num(12))));
    }

    #[test]
    fn folds_signed_right_shift_and_unit_remainder() {
        assert_eq!(bin(">>", Ex::Num(-8), Ex::Num(2)), Ex::Num(-2));
        assert_eq!(bin(">>", Ex::Num(8), Ex::Num(2)), Ex::Num(2));
        assert_eq!(bin(">>>", Ex::Num(-8), Ex::Num(2)), Ex::Num(0x3FFF_FFFF_FFFF_FFFE));
        assert_eq!(bin("%", var("value"), Ex::Num(1)), Ex::Num(0));
    }

    #[test]
    fn folds_constant_ternary_conditions() {
        assert_eq!(tern(Ex::Num(0), var("left"), var("right")), var("right"));
        assert_eq!(tern(Ex::Num(1), var("left"), var("right")), var("left"));
        assert_eq!(tern(var("condition"), var("same"), var("same")), var("same"));
        assert_eq!(tern(var("condition"), Ex::Num(1), Ex::Num(0)), bin("!=", var("condition"), Ex::Num(0)));
        assert_eq!(tern(var("condition"), Ex::Num(0), Ex::Num(1)), bin("==", var("condition"), Ex::Num(0)));
        assert!(matches!(tern(var("condition"), var("left"), var("right")), Ex::Tern(..)));
    }

    #[test]
    fn folds_expression_conditions_into_jumps() {
        let mut out = BlockOut {
            stmts: vec![],
            defs: BTreeMap::new(), uses: BTreeSet::new(),
            term: Term::Cond { cond: Ex::Bin("+", Box::new(Ex::Num(2)), Box::new(Ex::Num(3))), taken: 0x2000, fall: 0x3000 },
            term_addr: 0x1000,
        };
        fold_constant_term(&mut out);
        assert!(matches!(out.term, Term::Jmp(0x2000)));
    }

    #[test]
    fn renders_identical_ternary_branches_once() {
        let empty = HashMap::new();
        let fmt = Fmt { rename: &empty, types: &empty, structs: &[] };
        let expression = Ex::Tern(Box::new(var("condition")), Box::new(var("value")), Box::new(var("value")));
        assert_eq!(fmt.show(&expression), "value");
    }

    #[test]
    fn folds_constant_conditional_terminators() {
        let mut out = BlockOut {
            stmts: vec![], defs: BTreeMap::new(), uses: BTreeSet::new(),
            term: Term::Cond { cond: Ex::Num(0), taken: 0x2000, fall: 0x3000 }, term_addr: 1,
        };
        fold_constant_term(&mut out);
        assert!(matches!(out.term, Term::Jmp(0x3000)));
    }

    #[test]
    fn renders_known_scalar_pointer_index() {
        let types = HashMap::from([(String::from("p"), String::from("uint32_t *"))]);
        let empty = HashMap::new();
        let fmt = Fmt { rename: &empty, types: &types, structs: &[] };
        let expression = Ex::Deref(Box::new(Ex::Bin("+", Box::new(var("p")), Box::new(Ex::Num(8)))), 4);
        assert_eq!(fmt.show(&expression), "p[2]");
    }

    #[test]
    fn renders_variable_scalar_pointer_index() {
        let types = HashMap::from([(String::from("p"), String::from("uint32_t *"))]);
        let empty = HashMap::new();
        let fmt = Fmt { rename: &empty, types: &types, structs: &[] };
        let expression = Ex::Deref(Box::new(Ex::Bin("+", Box::new(var("p")), Box::new(Ex::Bin("*", Box::new(var("i")), Box::new(Ex::Num(4)))))), 4);
        assert_eq!(fmt.show(&expression), "p[i]");
        let reversed = Ex::Deref(Box::new(Ex::Bin("+", Box::new(var("p")), Box::new(Ex::Bin("*", Box::new(Ex::Num(4)), Box::new(var("i")))))), 4);
        assert_eq!(fmt.show(&reversed), "p[i]");
        let shifted = Ex::Deref(Box::new(Ex::Bin("+", Box::new(var("p")), Box::new(Ex::Bin("<<", Box::new(var("i")), Box::new(Ex::Num(2)))))), 4);
        assert_eq!(fmt.show(&shifted), "p[i]");
        let reverse = Ex::Deref(Box::new(Ex::Bin("-", Box::new(var("p")), Box::new(Ex::Bin("*", Box::new(var("i")), Box::new(Ex::Num(4)))))), 4);
        assert_eq!(fmt.show(&reverse), "p[-i]");
    }

    #[test]
    fn renders_struct_field_from_typed_call_return() {
        crate::protos::set_user("struct Pair *make_pair(void);");
        let def = crate::types::parse_c("struct Pair { uint32_t first; uint32_t second; }", 8, &[]).unwrap();
        let empty_types = HashMap::new();
        let empty = HashMap::new();
        let fmt = Fmt { rename: &empty, types: &empty_types, structs: &[def] };
        let call = Ex::Call(Box::new(var("make_pair")), vec![]);
        let expression = Ex::Deref(Box::new(Ex::Bin("+", Box::new(call), Box::new(Ex::Num(4)))), 4);
        assert_eq!(fmt.show(&expression), "make_pair()->second");
    }

    #[test]
    fn resolves_pointee_type_through_pointer_typedef() {
        let base = crate::types::parse_c("struct Pair { uint32_t first; uint32_t second; }", 8, &[]).unwrap();
        let alias = crate::types::parse_c("typedef struct Pair *PairPtr;", 8, &[base.clone()]).unwrap();
        let empty_types = HashMap::new();
        let empty = HashMap::new();
        let defs = [base, alias];
        let fmt = Fmt { rename: &empty, types: &empty_types, structs: &defs };
        let call = Ex::CastOwned("PairPtr const".into(), Box::new(Ex::Call(Box::new(var("unknown")), vec![])));
        assert_eq!(fmt.pointee_type(&call, 4), "struct Pair");
    }

    #[test]
    fn renders_struct_field_from_cast_function_pointer_return() {
        let def = crate::types::parse_c("struct Pair { uint32_t first; uint32_t second; }", 8, &[]).unwrap();
        let empty_types = HashMap::new();
        let empty = HashMap::new();
        let fmt = Fmt { rename: &empty, types: &empty_types, structs: &[def] };
        let callee = Ex::CastOwned("struct Pair *(*)(void)".into(), Box::new(var("fp")));
        let call = Ex::Call(Box::new(callee), vec![]);
        let expression = Ex::Deref(Box::new(Ex::Bin("+", Box::new(call), Box::new(Ex::Num(4)))), 4);
        assert_eq!(fmt.show(&expression), "(*(struct Pair *(*)(void))fp)()->second");
    }

    #[test]
    fn preserves_explicit_pointer_cast_on_call_return() {
        let def = crate::types::parse_c("struct Pair { uint32_t first; uint32_t second; }", 8, &[]).unwrap();
        let empty_types = HashMap::new();
        let empty = HashMap::new();
        let fmt = Fmt { rename: &empty, types: &empty_types, structs: &[def] };
        let call = Ex::CastOwned("struct Pair *".into(), Box::new(Ex::Call(Box::new(var("malloc")), vec![])));
        let expression = Ex::Deref(Box::new(Ex::Bin("+", Box::new(call), Box::new(Ex::Num(4)))), 4);
        assert_eq!(fmt.show(&expression), "(struct Pair *)malloc()->second");
    }

    #[test]
    fn parses_explicit_function_pointer_call_type() {
        let proto = function_pointer_proto("int (*)(const char *, int)").unwrap();
        assert_eq!(proto.ret, "int");
        assert_eq!(proto.params.len(), 2);
        let normalized = function_pointer_proto("fn(const char *, int) -> int *").unwrap();
        assert_eq!(normalized.params.len(), 2);
        assert_eq!(normalized.ret, "int");
    }

    #[test]
    fn infers_return_type_from_cast_function_pointer_call() {
        let callee = Ex::CastOwned("struct Pair *(*)(void)".into(), Box::new(var("fp")));
        assert_eq!(call_return_type(&callee).as_deref(), Some("struct Pair *"));
    }

    #[test]
    fn infers_common_pointer_type_from_conditional_calls() {
        let expression = Ex::Tern(
            Box::new(Ex::Var("condition".into())),
            Box::new(Ex::Call(Box::new(var("malloc")), vec![])),
            Box::new(Ex::Call(Box::new(var("malloc")), vec![])),
        );
        assert_eq!(call_return_type(&expression).as_deref(), Some("void *"));
    }

    #[test]
    fn renders_struct_field_from_conditional_pointer_call() {
        crate::protos::set_user("struct Pair *make_pair(void); struct Pair *make_other(void);");
        let def = crate::types::parse_c("struct Pair { uint32_t first; uint32_t second; }", 8, &[]).unwrap();
        let empty_types = HashMap::new();
        let empty = HashMap::new();
        let fmt = Fmt { rename: &empty, types: &empty_types, structs: &[def] };
        let call = Ex::Tern(
            Box::new(Ex::Var("condition".into())),
            Box::new(Ex::Call(Box::new(var("make_pair")), vec![])),
            Box::new(Ex::Call(Box::new(var("make_other")), vec![])),
        );
        let expression = Ex::Deref(Box::new(Ex::Bin("+", Box::new(call), Box::new(Ex::Num(4)))), 4);
        assert_eq!(fmt.show(&expression), "(condition ? make_pair() : make_other())->second");
    }

    #[test]
    fn preserves_pointer_type_through_pointer_arithmetic() {
        crate::protos::set_user("struct Pair *make_pair(void);");
        let call = Ex::Call(Box::new(var("make_pair")), vec![]);
        let adjusted = Ex::Bin("+", Box::new(call), Box::new(Ex::Num(4)));
        assert_eq!(call_return_type(&adjusted).as_deref(), Some("struct Pair *"));
    }

    #[test]
    fn preserves_nested_pointer_type_through_arithmetic() {
        crate::protos::set_user("struct Pair *make_pair(void);");
        let call = Ex::Call(Box::new(var("make_pair")), vec![]);
        let adjusted = Ex::Bin(
            "+",
            Box::new(Ex::Bin("+", Box::new(call), Box::new(Ex::Num(4)))),
            Box::new(Ex::Num(4)),
        );
        assert_eq!(call_return_type(&adjusted).as_deref(), Some("struct Pair *"));
    }

    #[test]
    fn renders_known_struct_array_field_index() {
        let def = crate::types::parse_c("struct Packet { uint32_t tag; uint16_t items[4]; }", 8, &[]).unwrap();
        let types = HashMap::from([(String::from("p"), String::from("struct Packet *"))]);
        let empty = HashMap::new();
        let fmt = Fmt { rename: &empty, types: &types, structs: &[def] };
        let expression = Ex::Deref(Box::new(Ex::Bin("+", Box::new(var("p")), Box::new(Ex::Num(6)))), 2);
        assert_eq!(fmt.show(&expression), "p->items[1]");
    }

    #[test]
    fn renders_first_element_of_known_struct_array() {
        let def = crate::types::parse_c("struct Packet { uint16_t items[4]; }", 8, &[]).unwrap();
        let types = HashMap::from([(String::from("p"), String::from("struct Packet *"))]);
        let empty = HashMap::new();
        let fmt = Fmt { rename: &empty, types: &types, structs: &[def] };
        let expression = Ex::Deref(Box::new(Ex::Bin("+", Box::new(var("p")), Box::new(Ex::Num(0)))), 2);
        assert_eq!(fmt.show(&expression), "p->items[0]");
    }

    #[test]
    fn renders_known_nested_struct_field() {
        let inner = crate::types::parse_c("struct Inner { uint32_t tag; uint32_t value; }", 8, &[]).unwrap();
        let outer = crate::types::parse_c("struct Outer { struct Inner inner; }", 8, &[inner.clone()]).unwrap();
        let types = HashMap::from([(String::from("p"), String::from("struct Outer *"))]);
        let empty = HashMap::new();
        let fmt = Fmt { rename: &empty, types: &types, structs: &[inner, outer] };
        let expression = Ex::Deref(Box::new(Ex::Bin("+", Box::new(var("p")), Box::new(Ex::Num(4)))), 4);
        assert_eq!(fmt.show(&expression), "p->inner.value");
    }

    #[test]
    fn renders_array_of_nested_struct_field() {
        let inner = crate::types::parse_c("struct Item { uint32_t id; uint32_t value; }", 8, &[]).unwrap();
        let outer = crate::types::parse_c("struct Batch { struct Item items[2]; }", 8, &[inner.clone()]).unwrap();
        let types = HashMap::from([(String::from("p"), String::from("struct Batch *"))]);
        let empty = HashMap::new();
        let fmt = Fmt { rename: &empty, types: &types, structs: &[inner, outer] };
        let expression = Ex::Deref(Box::new(Ex::Bin("+", Box::new(var("p")), Box::new(Ex::Num(12)))), 4);
        assert_eq!(fmt.show(&expression), "p->items[1].value");
    }

    #[test]
    fn renders_variable_struct_array_field_index() {
        let item = crate::types::parse_c("struct Item { uint32_t id; uint32_t value; }", 8, &[]).unwrap();
        let types = HashMap::from([(String::from("p"), String::from("struct Item *"))]);
        let empty = HashMap::new();
        let fmt = Fmt { rename: &empty, types: &types, structs: &[item] };
        let scaled = Ex::Bin("*", Box::new(var("i")), Box::new(Ex::Num(8)));
        let address = Ex::Bin("+", Box::new(Ex::Bin("+", Box::new(var("p")), Box::new(scaled))), Box::new(Ex::Num(4)));
        let expression = Ex::Deref(Box::new(address), 4);
        assert_eq!(fmt.show(&expression), "p[i].value");
        let shifted = Ex::Bin("<<", Box::new(var("i")), Box::new(Ex::Num(3)));
        let shifted_address = Ex::Bin("+", Box::new(Ex::Bin("+", Box::new(var("p")), Box::new(shifted))), Box::new(Ex::Num(4)));
        assert_eq!(fmt.show(&Ex::Deref(Box::new(shifted_address), 4)), "p[i].value");
        let reverse_scaled = Ex::Bin("*", Box::new(var("i")), Box::new(Ex::Num(8)));
        let reverse_base = Ex::Bin("-", Box::new(var("p")), Box::new(reverse_scaled));
        let reverse_address = Ex::Bin("+", Box::new(reverse_base), Box::new(Ex::Num(4)));
        assert_eq!(fmt.show(&Ex::Deref(Box::new(reverse_address), 4)), "p[-i].value");
    }

    #[test]
    fn resolves_struct_field_through_typedef_alias() {
        let base = crate::types::parse_c("struct Inner { uint32_t value; }", 8, &[]).unwrap();
        let alias = crate::types::parse_c("typedef struct Inner InnerAlias;", 8, &[base.clone()]).unwrap();
        let outer = crate::types::parse_c("struct Outer { InnerAlias inner; }", 8, &[base.clone(), alias.clone()]).unwrap();
        let types = HashMap::from([(String::from("p"), String::from("OuterAlias *"))]);
        let outer_alias = crate::types::parse_c("typedef struct Outer OuterAlias;", 8, &[base.clone(), alias.clone(), outer.clone()]).unwrap();
        let empty = HashMap::new();
        let defs = vec![base, alias, outer, outer_alias];
        let fmt = Fmt { rename: &empty, types: &types, structs: &defs };
        let expression = Ex::Deref(Box::new(Ex::Bin("+", Box::new(var("p")), Box::new(Ex::Num(0)))), 4);
        assert_eq!(fmt.show(&expression), "p->inner");
    }

    #[test]
    fn resolves_struct_field_through_pointer_typedef_alias() {
        let outer = crate::types::parse_c("struct Outer { uint32_t value; }", 8, &[]).unwrap();
        let pointer = crate::types::parse_c("typedef struct Outer *OuterPtr;", 8, &[outer.clone()]).unwrap();
        let types = HashMap::from([(String::from("p"), String::from("OuterPtr"))]);
        let empty = HashMap::new();
        let defs = vec![outer, pointer];
        let fmt = Fmt { rename: &empty, types: &types, structs: &defs };
        let expression = Ex::Deref(Box::new(Ex::Bin("+", Box::new(var("p")), Box::new(Ex::Num(0)))), 4);
        assert_eq!(fmt.show(&expression), "p->value");
    }

    #[test]
    fn resolves_struct_field_through_chained_pointer_typedef_alias() {
        let outer = crate::types::parse_c("struct Outer { uint32_t value; }", 8, &[]).unwrap();
        let named = crate::types::parse_c("typedef struct Outer OuterAlias;", 8, &[outer.clone()]).unwrap();
        let pointer = crate::types::parse_c("typedef OuterAlias *OuterPtr;", 8, &[outer.clone(), named.clone()]).unwrap();
        let types = HashMap::from([(String::from("p"), String::from("OuterPtr"))]);
        let empty = HashMap::new();
        let defs = vec![outer, named, pointer];
        let fmt = Fmt { rename: &empty, types: &types, structs: &defs };
        let expression = Ex::Deref(Box::new(Ex::Bin("+", Box::new(var("p")), Box::new(Ex::Num(0)))), 4);
        assert_eq!(fmt.show(&expression), "p->value");
    }

    #[test]
    fn division_pseudocode_preserves_cdq_sign_extension() {
        let bin = raw_binary(&RawSpec {
            path: "divsx".into(), name: "divsx".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0x48, 0x99, 0x48, 0xF7, 0xF9, 0xC3])], entry: Some(0x1000), format: "test".into(),
        });
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        let f = an.functions.get(&0x1000).unwrap();
        let text = render_text(&decompile(&bin, &an, &an.names, f, crate::detect::CallConv::SysV64, ""));
        assert!(text.contains("__sign_extend_high"), "unexpected pseudocode:\n{text}");
    }

    #[test]
    fn structures_header_tested_counting_loop_as_for() {
        let mut blocks: Vec<_> = (0..5).map(|index| crate::analysis::Block {
            start: 0x1000 + index,
            end: 0x1001 + index,
            insns: vec![0x1000 + index],
            succs: vec![],
        }).collect();
        blocks[0].succs = vec![(0x1001, crate::analysis::EdgeKind::Always)];
        blocks[1].succs = vec![
            (0x1004, crate::analysis::EdgeKind::Taken),
            (0x1002, crate::analysis::EdgeKind::NotTaken),
        ];
        blocks[2].succs = vec![(0x1003, crate::analysis::EdgeKind::Always)];
        blocks[3].succs = vec![(0x1001, crate::analysis::EdgeKind::Always)];
        let function = crate::analysis::Function {
            start: 0x1000,
            end: 0x1005,
            blocks,
            insn_count: 5,
            kind: crate::analysis::FuncKind::Normal,
            noreturn: false,
            calls: vec![],
            has_symbol: false,
            thunk_target: None,
        };
        let outs = vec![
            BlockOut {
                stmts: vec![(0x1000, Stmt::Assign(var("rax"), Ex::Num(0)))],
                defs: BTreeMap::new(), uses: BTreeSet::new(),
                term: Term::Jmp(0x1001), term_addr: 0x1000,
            },
            BlockOut {
                stmts: vec![], defs: BTreeMap::new(), uses: BTreeSet::new(),
                term: Term::Cond {
                    cond: Ex::Bin(">=", Box::new(var("rax")), Box::new(var("n"))),
                    taken: 0x1004, fall: 0x1002,
                }, term_addr: 0x1001,
            },
            BlockOut {
                stmts: vec![(0x1002, Stmt::Assign(var("sum"), Ex::Bin("+", Box::new(var("sum")), Box::new(var("rax")))))],
                defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Jmp(0x1003), term_addr: 0x1002,
            },
            BlockOut {
                stmts: vec![(0x1003, Stmt::Assign(var("sum"), Ex::Bin("+", Box::new(var("sum")), Box::new(Ex::Num(1)))))],
                defs: BTreeMap::new(), uses: BTreeSet::new(), term: Term::Jmp(0x1001), term_addr: 0x1003,
            },
            BlockOut {
                stmts: vec![], defs: BTreeMap::new(), uses: BTreeSet::new(),
                term: Term::Ret(Some(var("sum"))), term_addr: 0x1004,
            },
        ];
        let empty = HashMap::new();
        let enum_constants = HashMap::new();
        let rename = HashMap::from([(String::from("rax"), String::from("i"))]);
        let switches = HashMap::new();
        let switch_case_indices = HashMap::new();
        let mut emit = Emit {
            f: &function, outs: &outs,
            mat: vec![vec![], vec![], vec![], vec![(RAX, Ex::Bin("+", Box::new(var("rax")), Box::new(Ex::Num(1))))], vec![]],
            idx: (0..5).map(|i| (0x1000 + i as u64, i)).collect(),
            fmt: Fmt { rename: &rename, types: &empty, structs: &[] },
            lines: vec![], labels: HashSet::new(), suppress: HashSet::new(),
            suppressed_stmts: HashSet::new(), suppressed_mat: HashSet::new(), open: HashSet::new(), loops: HashMap::new(),
            done: HashSet::new(), switches: &switches,
            switch_case_indices: &switch_case_indices, enum_constants: &enum_constants,
            enum_return: None, enum_vars: HashMap::new(),
        };

        emit.emit_one(0, 5, 0, None);
        assert_eq!(emit.emit_loop(1, vec![3], 5, 0, None), 4);
        let output = emit.lines.iter().map(|line| line.text.as_str()).collect::<Vec<_>>().join("\n");
        assert!(output.contains("for (i = 0; i < n; sum += 1, i += 1) {"), "unexpected pseudocode:\n{output}");
        assert!(output.contains("sum = sum + i;"), "loop body was lost:\n{output}");
        assert_eq!(output.matches("i = 0;").count(), 1, "initializer was emitted twice or lost:\n{output}");
        assert!(!output.contains("i = i + 1;"), "step was emitted twice:\n{output}");
        assert!(!output.contains("sum = sum + 1;"), "step assignment was emitted twice:\n{output}");
    }
}
