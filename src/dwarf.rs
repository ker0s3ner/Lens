//! Reads DWARF debug information (inside the program, or in an adjacent .dSYM on macOS) and turns it into
//! function names and C prototypes with real types and parameter names.

use crate::loader::Binary;
use gimli::AttributeValue;
use gimli::Reader;
use object::{Object, ObjectSection};
use std::borrow::Cow;
use std::collections::HashMap;

pub struct DebugInfo {
    /// (address, function name)
    pub functions: Vec<(u64, String)>,
    /// C declarations, one per line
    pub protos: String,
    /// Address-specific signatures preserve C++ overloads and methods.
    pub function_protos: HashMap<u64, crate::protos::Proto>,
    /// struct / union / enum definitions found, as C text
    pub types: String,
    /// Structs, unions and enums with member offsets taken directly from DWARF.
    pub parsed_types: Vec<crate::types::StructDef>,
    /// Unambiguous stack/register locals mapped to variables used by the x86
    /// decompiler.
    pub locals: Vec<DebugLocal>,
    /// Location lists preserve optimized variables whose storage changes.
    pub variables: Vec<DebugVariable>,
    /// Globals with a direct, statically known address and a recovered type.
    pub globals: Vec<(u64, String, String)>,
    pub source_lines: Vec<DebugSourceLine>,
}

#[derive(Clone, Debug)]
pub struct DebugSourceLine {
    pub start: u64,
    pub end: u64,
    pub file: std::sync::Arc<str>,
    pub line: u64,
    pub column: Option<u64>,
}

/// Recover half-open address ranges from DWARF line sequences.
fn source_lines<'a>(c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, output: &mut Vec<DebugSourceLine>) {
    let Some(program) = unit.line_program.clone() else { return; };
    let mut rows = program.rows();
    let mut previous: Option<DebugSourceLine> = None;
    let mut files = HashMap::<u64, std::sync::Arc<str>>::new();
    let comp_dir = unit.comp_dir.as_ref().map(|dir| dir.to_string_lossy().to_string()).unwrap_or_default();
    while output.len() < 1_000_000 {
        let Ok(Some((header, row))) = rows.next_row() else { break; };
        let address = row.address();
        if let Some(mut prior) = previous.take() {
            if address > prior.start {
                prior.end = address;
                output.push(prior);
            }
        }
        if row.end_sequence() { continue; }
        let Some(line) = row.line().map(|line| line.get()) else { continue; };
        let file = if let Some(path) = files.get(&row.file_index()) {
            path.clone()
        } else {
            let Some(entry) = row.file(header) else { continue; };
            let Some(name) = attr_string(c, unit, entry.path_name()) else { continue; };
            let dir = entry.directory(header).and_then(|value| attr_string(c, unit, value))
                .unwrap_or_else(|| comp_dir.clone());
            let absolute = name.starts_with('/') || name.as_bytes().get(1) == Some(&b':');
            let directory = if !dir.is_empty() && !dir.starts_with('/') && !comp_dir.is_empty() && dir != comp_dir {
                std::path::Path::new(&comp_dir).join(&dir)
            } else { std::path::PathBuf::from(&dir) };
            let path: std::sync::Arc<str> = if absolute || directory.as_os_str().is_empty() { name.into() }
                else { directory.join(name).to_string_lossy().into_owned().into() };
            files.insert(row.file_index(), path.clone());
            path
        };
        let column = match row.column() {
            gimli::ColumnType::LeftEdge => None,
            gimli::ColumnType::Column(column) => Some(column.get()),
        };
        previous = Some(DebugSourceLine { start: address, end: address, file, line, column });
    }
}

#[derive(Clone, Debug)]
pub struct DebugLocal {
    pub function: u64,
    pub location: DebugLocalLocation,
    pub name: String,
    pub ty: String,
}

#[derive(Clone, Debug)]
pub struct DebugVariable {
    pub function: u64,
    pub name: String,
    pub ty: String,
    pub source: &'static str,
    pub parameter: bool,
    pub locations: Vec<DebugVariableLocation>,
}

#[derive(Clone, Debug)]
pub struct DebugVariableLocation {
    /// None denotes an expression with no explicit location-list range.
    pub range: Option<(u64, u64)>,
    pub storage: DebugLocalLocation,
    /// Ordered pieces for a composite location. Empty for single locations.
    pub pieces: Vec<DebugLocationPiece>,
}

#[derive(Clone, Debug)]
pub struct DebugLocationPiece {
    pub size_bits: u64,
    pub bit_offset: Option<u64>,
    /// None denotes an unavailable or unsupported piece.
    pub storage: Option<DebugLocalLocation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebugLocalLocation {
    Stack(i64),
    /// Offset from the canonical frame address, before architecture-specific
    /// normalization by the decompiler.
    CfaStack(i64),
    /// Offset from a DWARF frame-base register. Generic decompilers normalize
    /// this against their observed frame-pointer position before matching it.
    FrameStack { register: u16, offset: i64 },
    /// CodeView's x86 virtual frame requires FPO metadata to resolve.
    CodeViewVirtualFrame(i64),
    Register(u16),
    /// Value of a register at subprogram entry, independent of its current contents.
    EntryRegister(u16),
    /// Address-width arithmetic on a register's value at function entry.
    EntryRegisterOffset { register: u16, offset: i64, bits: u8 },
    /// A known value, with its representation width in bits.
    Constant { value: u64, bits: u8 },
    Composite,
}

pub fn display_local_location(arch: crate::loader::Arch, storage: DebugLocalLocation) -> String {
    let register_name = |register| display_register_name(arch, register)
        .unwrap_or_else(|| format!("DWARF register {register}"));
    match storage {
        DebugLocalLocation::Register(register) => register_name(register),
        DebugLocalLocation::EntryRegister(register) => format!("entry value of {}", register_name(register)),
        DebugLocalLocation::EntryRegisterOffset { register, offset, bits } =>
            format!("entry value of {} {offset:+} ({bits} bits)", register_name(register)),
        DebugLocalLocation::Constant { value, bits } => format!("0x{value:X} ({bits} bits)"),
        DebugLocalLocation::Stack(offset) => format!("stack {offset:+}"),
        DebugLocalLocation::CfaStack(offset) => format!("CFA {offset:+}"),
        DebugLocalLocation::CodeViewVirtualFrame(offset) => format!("CodeView VFRAME {offset:+}"),
        DebugLocalLocation::FrameStack { register, offset } => format!("{} {offset:+}", register_name(register)),
        DebugLocalLocation::Composite => "composite".into(),
    }
}

/// Display architectural register names in debug inspectors.
pub fn display_register_name(arch: crate::loader::Arch, register: u16) -> Option<String> {
    if matches!(arch, crate::loader::Arch::X86 | crate::loader::Arch::X16) {
        return match register {
            0..=7 => Some(["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"][register as usize].into()),
            21..=28 => Some(format!("xmm{}", register - 21)),
            _ => None,
        };
    }
    crate::decomp::dwarf_register_name(arch, register)
}

type R<'a> = gimli::EndianSlice<'a, gimli::RunTimeEndian>;

fn section<'a>(file: &'a object::File<'a>, name: &str) -> Cow<'a, [u8]> {
    // Mach-O calls them __debug_info, ELF .debug_info; the gimli id gives the ELF name
    let alt = format!("__{}", name.trim_start_matches('.'));
    file.section_by_name(name)
        .or_else(|| file.section_by_name(&alt))
        .and_then(|s| {
            // Reject implausibly large declared sections before allocating.
            const MAX_DEBUG_SECTION: u64 = 512 * 1024 * 1024;
            let compressed = s.compressed_data().ok()?;
            if compressed.uncompressed_size > MAX_DEBUG_SECTION { return None; }
            if compressed.format == object::read::CompressionFormat::Zstandard {
                use std::io::Read;
                let expected = usize::try_from(compressed.uncompressed_size).ok()?;
                let mut input = compressed.data;
                let mut output = Vec::new();
                while !input.is_empty() {
                    let before = input.len();
                    {
                        let decoder = ruzstd::StreamingDecoder::new(&mut input).ok()?;
                        let remaining = expected.checked_sub(output.len())?;
                        decoder.take(remaining as u64 + 1).read_to_end(&mut output).ok()?;
                    }
                    if output.len() > expected || input.len() >= before { return None; }
                }
                return (output.len() == expected).then_some(Cow::Owned(output));
            }
            compressed.decompress().ok()
        })
        .unwrap_or(Cow::Borrowed(&[]))
}

type Headers<'a> = std::sync::Arc<Vec<(usize, gimli::UnitHeader<R<'a>>)>>;
type PackageType<'a> = (gimli::Dwarf<R<'a>>, gimli::UnitHeader<R<'a>>, gimli::UnitOffset, Headers<'a>);

struct PackageTypes<'a> {
    package: &'a gimli::DwarfPackage<R<'a>>,
    entries: HashMap<u64, std::cell::OnceCell<Option<PackageType<'a>>>>,
}

impl<'a> PackageTypes<'a> {
    fn get(&self, signature: gimli::DebugTypeSignature, parent: &gimli::Dwarf<R<'a>>) -> Option<&PackageType<'a>> {
        self.entries.get(&signature.0)?.get_or_init(|| {
            let dwarf = self.package.find_tu(signature, parent).ok()??;
            let header = dwarf.units().next().ok().flatten().or_else(|| dwarf.type_units().next().ok().flatten())?;
            let (gimli::UnitType::Type { type_signature, type_offset }
                | gimli::UnitType::SplitType { type_signature, type_offset }) = header.type_() else { return None };
            if type_signature != signature { return None; }
            let headers = unit_headers(&dwarf);
            Some((dwarf, header, type_offset, headers))
        }).as_ref()
    }
}

fn unit_headers<'a>(dwarf: &gimli::Dwarf<R<'a>>) -> Headers<'a> {
    let mut headers = Vec::new();
    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        if let Some(offset) = header.offset().as_debug_info_offset() { headers.push((offset.0, header)); }
    }
    std::sync::Arc::new(headers)
}

/// Read the signature slots after the validated package index header.
fn package_signatures(bytes: &[u8], little: bool) -> Vec<u64> {
    let Some(count) = bytes.get(12..16).and_then(|b| b.try_into().ok()) else { return vec![] };
    let count = if little { u32::from_le_bytes(count) } else { u32::from_be_bytes(count) } as usize;
    let Some(end) = count.checked_mul(8).and_then(|n| n.checked_add(16)) else { return vec![] };
    let Some(slots) = bytes.get(16..end) else { return vec![] };
    slots.chunks_exact(8).map(|b| {
        let b: [u8; 8] = b.try_into().unwrap();
        if little { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) }
    }).filter(|&id| id != 0).collect()
}

struct Ctx<'a> {
    stride_types: std::rc::Rc<std::cell::RefCell<HashMap<String, crate::types::StructDef>>>,
    dwarf: &'a gimli::Dwarf<R<'a>>,
    little_endian: bool,
    long_size: u32,
    wchar_size: u32,
    itanium_member_pointers: bool,
    headers: Headers<'a>,
    supplementary_headers: std::cell::OnceCell<Headers<'a>>,
    type_headers: std::cell::OnceCell<HashMap<u64, (gimli::UnitHeader<R<'a>>, gimli::UnitOffset)>>,
    package_types: Option<&'a PackageTypes<'a>>,
    scoped_names: std::cell::RefCell<HashMap<(bool, usize), HashMap<gimli::UnitOffset, String>>>,
    signature_scopes: std::rc::Rc<std::cell::RefCell<HashMap<u64, String>>>,
}

fn attr_string<'a>(c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, v: AttributeValue<R<'a>>) -> Option<String> {
    let s = c.dwarf.attr_string(unit, v).ok()?;
    Some(s.to_string_lossy().to_string())
}

/// Preserve namespace and enclosing-record scopes when producers emit only
/// the short DW_AT_name. Offsets are scoped to this DWARF unit.
fn scoped_name<'a>(c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, offset: gimli::UnitOffset) -> Option<String> {
    let section = unit.header.offset();
    let key = if let Some(offset) = section.as_debug_info_offset() { (false, offset.0) }
        else { (true, section.as_debug_types_offset()?.0) };
    let mut cache = c.scoped_names.borrow_mut();
    let names = cache.entry(key).or_insert_with(|| {
        let mut names = HashMap::new();
        let mut scopes: Vec<(isize, String)> = Vec::new();
        let mut depth = 0isize;
        let mut entries = unit.entries();
        while let Ok(Some((delta, entry))) = entries.next_dfs() {
            depth += delta;
            while scopes.last().is_some_and(|(level, _)| *level >= depth) { scopes.pop(); }
            let tag = entry.tag();
            let scoped = matches!(tag, gimli::DW_TAG_namespace | gimli::DW_TAG_structure_type |
                gimli::DW_TAG_class_type | gimli::DW_TAG_union_type | gimli::DW_TAG_enumeration_type);
            let named_type = matches!(tag, gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type |
                gimli::DW_TAG_union_type | gimli::DW_TAG_enumeration_type | gimli::DW_TAG_typedef |
                gimli::DW_TAG_variable | gimli::DW_TAG_subprogram);
            if !scoped && !named_type { continue; }
            let signature = entry.attr_value(gimli::DW_AT_signature).ok().flatten();
            let name = entry.attr_value(gimli::DW_AT_name).ok().flatten().and_then(|v| attr_string(c, unit, v))
                .filter(|name| !name.is_empty()).or_else(|| {
                    with_die_ref(c, unit, signature?, |other_ctx, other, offset| {
                        let target = other.entry(offset).ok()?;
                        let value = target.attr_value(gimli::DW_AT_name).ok().flatten()?;
                        // Read the short name directly to avoid recursively building the scope cache.
                        other_ctx.dwarf.attr_string(other, value).ok().map(|s| s.to_string_lossy().to_string())
                    })
                }).or_else(|| {
                    // Give anonymous record types stable identities so named
                    // members can refer to their layouts. Unit and DIE offsets
                    // distinguish unrelated anonymous types in the same file.
                    (matches!(tag, gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type | gimli::DW_TAG_enumeration_type)
                        && entry.attr_value(gimli::DW_AT_byte_size).ok().flatten().is_some())
                        .then(|| {
                            let identity = if let Some(id) = unit.dwo_id {
                                format!("d{:X}", id.0)
                            } else if let gimli::UnitType::Type { type_signature, .. }
                                | gimli::UnitType::SplitType { type_signature, .. } = unit.header.type_()
                            {
                                format!("s{:X}", type_signature.0)
                            } else {
                                format!("{}{:X}", if key.0 { "t" } else { "i" }, key.1)
                            };
                            format!("__anon_{identity}_{:X}", entry.offset().0)
                        })
                });
            let Some(name) = name else { continue };
            let full = if scopes.is_empty() || name.contains("::") { name.clone() }
                else { format!("{}::{name}", scopes.last().unwrap().1) };
            if let Some(AttributeValue::DebugTypesRef(signature)) = signature {
                let mut hints = c.signature_scopes.borrow_mut();
                let hint = hints.entry(signature.0).or_default();
                if full.matches("::").count() > hint.matches("::").count() || hint.is_empty() { *hint = full.clone(); }
            }
            if named_type { names.insert(entry.offset(), full.clone()); }
            if scoped && entry.has_children() { scopes.push((depth, full)); }
        }
        names
    });
    let name = names.get(&offset).cloned()?;
    if let gimli::UnitType::Type { type_signature, type_offset }
        | gimli::UnitType::SplitType { type_signature, type_offset } = unit.header.type_() {
        if type_offset == offset {
            if let Some(hint) = c.signature_scopes.borrow().get(&type_signature.0) {
                if hint.matches("::").count() > name.matches("::").count() { return Some(hint.clone()); }
            }
        }
    }
    Some(name)
}

fn enum_is_unsigned<'a>(c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, entry: &gimli::DebuggingInformationEntry<'_, '_, R<'a>>) -> bool {
    integer_unsigned(c, unit, AttributeValue::UnitRef(entry.offset()), 0).unwrap_or(false)
}

fn enum_constant_value(value: AttributeValue<R<'_>>, unsigned: bool) -> Option<i128> {
    if unsigned {
        value.udata_value().map(i128::from).or_else(|| value.sdata_value().map(i128::from))
    } else {
        value.sdata_value().map(i128::from).or_else(|| value.udata_value().map(i128::from))
    }
}

/// Resolve references local to this unit without constructing another unit.
fn unit_ref(unit: &gimli::Unit<R<'_>>, value: AttributeValue<R<'_>>) -> Option<gimli::UnitOffset> {
    match value {
        AttributeValue::UnitRef(offset) => Some(offset),
        AttributeValue::DebugInfoRef(offset) => offset.to_unit_offset(&unit.header),
        _ => None,
    }
}

/// Resolve a DIE reference in the current unit or another compilation unit.
fn with_die_ref<'a, T>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, value: AttributeValue<R<'a>>,
    resolve: impl FnOnce(&Ctx<'a>, &gimli::Unit<R<'a>>, gimli::UnitOffset) -> Option<T>,
) -> Option<T> {
    if let Some(offset) = unit_ref(unit, value) { return resolve(c, unit, offset); }
    if let AttributeValue::DebugTypesRef(signature) = value {
        if let Some((dwarf, header, offset, headers)) = c.package_types.and_then(|types| types.get(signature, c.dwarf)) {
            let other = dwarf.unit(*header).ok()?;
            let context = Ctx { stride_types: c.stride_types.clone(), dwarf, headers: headers.clone(), supplementary_headers: Default::default(),
                type_headers: Default::default(), package_types: c.package_types, scoped_names: Default::default(), signature_scopes: c.signature_scopes.clone(), little_endian: c.little_endian,
                long_size: c.long_size, wchar_size: c.wchar_size, itanium_member_pointers: c.itanium_member_pointers };
            return resolve(&context, &other, *offset);
        }
        let types = c.type_headers.get_or_init(|| {
            let mut types = HashMap::new();
            let mut info = c.dwarf.units();
            while let Ok(Some(header)) = info.next() {
                if let gimli::UnitType::Type { type_signature, type_offset }
                    | gimli::UnitType::SplitType { type_signature, type_offset } = header.type_() {
                    types.insert(type_signature.0, (header, type_offset));
                }
            }
            let mut legacy = c.dwarf.type_units();
            while let Ok(Some(header)) = legacy.next() {
                if let gimli::UnitType::Type { type_signature, type_offset }
                    | gimli::UnitType::SplitType { type_signature, type_offset } = header.type_() {
                    types.insert(type_signature.0, (header, type_offset));
                }
            }
            types
        });
        let (header, offset) = *types.get(&signature.0)?;
        let other = c.dwarf.unit(header).ok()?;
        return resolve(c, &other, offset);
    }
    if let AttributeValue::DebugInfoRefSup(offset) = value {
        let dwarf = c.dwarf.sup()?;
        let headers = c.supplementary_headers.get_or_init(|| {
            let mut units = dwarf.units();
            let mut headers = Vec::new();
            while let Ok(Some(header)) = units.next() {
                if let Some(start) = header.offset().as_debug_info_offset() { headers.push((start.0, header)); }
            }
            std::sync::Arc::new(headers)
        }).clone();
        let index = headers.partition_point(|(start, _)| *start <= offset.0).checked_sub(1)?;
        let header = headers[index].1;
        let relative = offset.to_unit_offset(&header)?;
        let other = dwarf.unit(header).ok()?;
        let context = Ctx { stride_types: c.stride_types.clone(), dwarf, headers, supplementary_headers: Default::default(), type_headers: Default::default(), package_types: None, scoped_names: Default::default(), signature_scopes: Default::default(), little_endian: c.little_endian, long_size: c.long_size,
            wchar_size: c.wchar_size, itanium_member_pointers: c.itanium_member_pointers };
        return resolve(&context, &other, relative);
    }
    let AttributeValue::DebugInfoRef(offset) = value else { return None };
    let index = c.headers.partition_point(|(start, _)| *start <= offset.0).checked_sub(1)?;
    let header = &c.headers[index].1;
    let relative = offset.to_unit_offset(header)?;
    let other = c.dwarf.unit(*header).ok()?;
    resolve(c, &other, relative)
}

/// Resolve DWARF declaration references used by optimized concrete DIEs
/// and their abstract declarations. Limit traversal so
/// malformed or cyclic reference chains cannot stall binary loading.
fn inherited_name<'a>(c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, offset: gimli::UnitOffset, depth: u8) -> Option<String> {
    if depth >= 8 { return None; }
    let entry = unit.entry(offset).ok()?;
    if let Some(name) = entry.attr_value(gimli::DW_AT_name).ok().flatten().and_then(|value| attr_string(c, unit, value)) {
        return Some(name);
    }
    for attribute in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Some(value) = entry.attr_value(attribute).ok().flatten() {
            if let Some(name) = with_die_ref(c, unit, value, |c, other, target|
                inherited_name(c, other, target, depth + 1)) { return Some(name); }
        }
    }
    None
}

/// Definitions of C++ functions and globals may carry only a specification
/// reference. Recover the declaration's enclosing scope.
fn inherited_scoped_name<'a>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, offset: gimli::UnitOffset, depth: u8,
) -> Option<String> {
    if depth >= 8 { return None; }
    let entry = unit.entry(offset).ok()?;
    for attribute in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Some(value) = entry.attr_value(attribute).ok().flatten() {
            if let Some(name) = with_die_ref(c, unit, value, |c, other, target|
                inherited_scoped_name(c, other, target, depth + 1)) { return Some(name); }
        }
    }
    scoped_name(c, unit, offset).filter(|name| !name.is_empty())
}

fn inherited_type_name<'a>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, offset: gimli::UnitOffset, depth: u8,
) -> Option<String> {
    if depth >= 8 { return None; }
    let entry = unit.entry(offset).ok()?;
    if let Some(value) = entry.attr_value(gimli::DW_AT_type).ok().flatten() {
        return with_die_ref(c, unit, value, |c, other, target| Some(type_name(c, other, Some(target), 0)));
    }
    for attribute in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Some(value) = entry.attr_value(attribute).ok().flatten() {
            if let Some(ty) = with_die_ref(c, unit, value, |c, other, target|
                inherited_type_name(c, other, target, depth + 1)) { return Some(ty); }
        }
    }
    None
}

/// Recover a complete parameter list from an abstract origin or declaration.
/// Optimized concrete DIEs may omit parameters that have no location.
fn declaration_parameters<'a>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, offset: gimli::UnitOffset, depth: u8,
) -> Option<(Vec<(String, String)>, bool)> {
    if depth >= 8 { return None; }
    let entry = unit.entry(offset).ok()?;
    for attribute in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Some(value) = entry.attr_value(attribute).ok().flatten() {
            if let Some(params) = with_die_ref(c, unit, value, |c, other, target|
                declaration_parameters(c, other, target, depth + 1)) { return Some(params); }
        }
    }
    direct_parameters(c, unit, offset)
}

fn direct_parameters<'a>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, offset: gimli::UnitOffset,
) -> Option<(Vec<(String, String)>, bool)> {
    let mut tree = unit.entries_at_offset(offset).ok()?;
    tree.next_dfs().ok()??;
    let mut level = 0isize;
    let mut params = Vec::new();
    let mut variadic = false;
    while let Some((delta, child)) = tree.next_dfs().ok()? {
        level += delta;
        if level < 1 { break; }
        if level != 1 { continue; }
        match child.tag() {
            gimli::DW_TAG_formal_parameter => {
                let ty = inherited_type_name(c, unit, child.offset(), 0)?;
                let name = inherited_name(c, unit, child.offset(), 0).unwrap_or_default();
                params.push((tidy(&ty), name));
            }
            gimli::DW_TAG_unspecified_parameters => variadic = true,
            _ => {}
        }
    }
    if params.is_empty() && !variadic { None } else { Some((params, variadic)) }
}

fn array_language(unit: &gimli::Unit<R<'_>>) -> Option<gimli::DwLang> {
    unit.entries().next_dfs().ok().flatten()
        .and_then(|(_, root)| root.attr_value(gimli::DW_AT_language).ok().flatten())
        .and_then(|value| match value {
            AttributeValue::Language(lang) => Some(lang),
            _ => None,
        })
}

fn array_column_major(unit: &gimli::Unit<R<'_>>, off: gimli::UnitOffset) -> bool {
    let fortran = array_language(unit).is_some_and(|lang| matches!(lang,
        gimli::DW_LANG_Fortran77 | gimli::DW_LANG_Fortran90 | gimli::DW_LANG_Fortran95
        | gimli::DW_LANG_Fortran03 | gimli::DW_LANG_Fortran08 | gimli::DW_LANG_Fortran18));
    unit.entry(off).ok()
        .and_then(|entry| entry.attr_value(gimli::DW_AT_ordering).ok().flatten())
        .map_or(fortran, |value| matches!(value, AttributeValue::Ordering(gimli::DW_ORD_col_major)))
}

fn array_dimensions(unit: &gimli::Unit<R<'_>>, off: gimli::UnitOffset) -> Vec<Option<u64>> {
    // Omitted lower bounds follow the source language, notably one-based
    // Fortran arrays. Counts already encode the extent directly.
    let language = array_language(unit);
    let default_lower = language.and_then(|lang| lang.default_lower_bound().map(|n| n as i128))
        .unwrap_or(if language.is_some_and(|lang| matches!(lang,
            gimli::DW_LANG_Fortran77 | gimli::DW_LANG_Fortran90 | gimli::DW_LANG_Fortran95
            | gimli::DW_LANG_Fortran03 | gimli::DW_LANG_Fortran08 | gimli::DW_LANG_Fortran18)) { 1 } else { 0 });
    let column_major = array_column_major(unit, off);
    let Ok(mut tree) = unit.entries_at_offset(off) else {
        return Vec::new();
    };
    if tree.next_dfs().ok().flatten().is_none() {
        return Vec::new();
    }
    let mut dimensions = Vec::new();
    let mut depth = 0isize;
    while let Ok(Some((delta, child))) = tree.next_dfs() {
        depth += delta;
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
                let lower = integer(gimli::DW_AT_lower_bound).unwrap_or(default_lower);
                u64::try_from(upper.checked_sub(lower)?.checked_add(1)?).ok()
            });
        dimensions.push(count);
    }
    // The rest of the importer uses C array declarators and row-major
    // indexing. Reverse column-major dimensions to preserve byte strides.
    if column_major { dimensions.reverse(); }
    dimensions
}

/// Validate explicit strides from the innermost axis outward. A padded axis
/// is represented by a record containing the previous axis's value.
fn padded_array_layout(
    unit: &gimli::Unit<R<'_>>,
    entry: &gimli::DebuggingInformationEntry<'_, '_, R<'_>>,
    element_size: u32,
) -> Option<Vec<(u32, u32)>> {
    let dimensions = array_dimensions(unit, entry.offset()).into_iter()
        .collect::<Option<Vec<_>>>()?;
    if dimensions.is_empty() || element_size == 0 { return None; }
    fn stride(entry: &gimli::DebuggingInformationEntry<'_, '_, R<'_>>) -> Option<Option<u32>> {
        let mut result = None;
        for (attr, bits) in [(gimli::DW_AT_byte_stride, false), (gimli::DW_AT_bit_stride, true)] {
            if let Some(value) = entry.attr_value(attr).ok()? {
                let mut n = value.udata_value()?;
                if bits {
                    if n % 8 != 0 { return None; }
                    n /= 8;
                }
                let n = u32::try_from(n).ok()?;
                if result.is_some_and(|previous| previous != n) { return None; }
                result = Some(n);
            }
        }
        Some(result)
    }
    let array_stride = stride(entry)?;
    if dimensions.len() > 1 && array_stride.is_some_and(|n| n != element_size) { return None; }
    let mut ranges = Vec::new();
    let mut tree = unit.entries_at_offset(entry.offset()).ok()?;
    tree.next_dfs().ok()??;
    let mut depth = 0isize;
    while let Some((delta, child)) = tree.next_dfs().ok()? {
        depth += delta;
        if depth < 1 { break; }
        if depth == 1 && child.tag() == gimli::DW_TAG_subrange_type {
            ranges.push(stride(&child)?);
        }
    }
    if array_column_major(unit, entry.offset()) { ranges.reverse(); }
    if ranges.len() != dimensions.len() { return None; }
    if dimensions.len() == 1 {
        ranges[0] = match (ranges[0], array_stride) {
            (Some(a), Some(b)) if a != b => return None,
            (a, b) => a.or(b),
        };
    }
    let mut size = element_size;
    let mut axes = Vec::new();
    for (count, stride) in dimensions.into_iter().zip(ranges).rev() {
        let count = u32::try_from(count).ok()?;
        let stride = stride.unwrap_or(size);
        if count == 0 || stride < size { return None; }
        size = stride.checked_mul(count)?;
        axes.push((count, stride));
    }
    let extent = entry.attr_value(gimli::DW_AT_byte_size).ok()??.udata_value()?;
    if u64::from(size) != extent { return None; }
    Some(axes)
}

fn array_name_with_dimensions(element: &str, dimensions: &[u64]) -> String {
    if dimensions.is_empty() { return element.to_string(); }
    let suffix = dimensions.iter().map(|n| format!("[{n}]")).collect::<String>();
    if let Some((_, end)) = abstract_pointer(element) {
        if !element[..end].contains('[') {
            return format!("{}{suffix}{}", &element[..end], &element[end..]);
        }
    }
    if let Some(index) = element.find('[') {
        format!("{}{suffix}{}", &element[..index], &element[index..])
    } else {
        format!("{element}{suffix}")
    }
}

fn padded_array_name(c: &Ctx<'_>, element: &str, element_size: u32, count: u32, stride: u32) -> String {
    use std::hash::{Hash, Hasher};
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    (element, element_size, stride).hash(&mut hash);
    let name = format!("__lens_stride_{:016x}", hash.finish());
    c.stride_types.borrow_mut().entry(name.clone()).or_insert_with(|| crate::types::StructDef {
        name: name.clone(),
        fields: vec![crate::types::Field { off: 0, name: "value".into(), ty: element.into(),
            size: element_size, bit_offset: None, bit_width: None }],
        size: stride, alignment: 1, long_size: c.long_size, wchar_size: c.wchar_size,
        is_union: false, is_enum: false, enum_values: vec![], alias_of: None,
    });
    format!("struct {name}[{count}]")
}

// C array declarators cannot express a padded element stride. Preserve
// the storage extent as bytes when the producer supplies it.
fn noncontiguous_array_stride(
    unit: &gimli::Unit<R<'_>>,
    entry: &gimli::DebuggingInformationEntry<'_, '_, R<'_>>,
    element_size: u32,
) -> bool {
    fn strides(entry: &gimli::DebuggingInformationEntry<'_, '_, R<'_>>) -> Vec<Option<u64>> {
        [(gimli::DW_AT_byte_stride, 8u64), (gimli::DW_AT_bit_stride, 1)]
            .into_iter().filter_map(|(attribute, multiplier)| {
                entry.attr_value(attribute).ok().flatten().map(|value|
                    value.udata_value().and_then(|n| n.checked_mul(multiplier)))
            }).collect()
    }
    let stride_matches = |strides: &[Option<u64>], expected: Option<u64>|
        strides.iter().all(|bits| bits.is_some() && *bits == expected);
    let element_bits = u64::from(element_size) * 8;
    if !stride_matches(&strides(entry), Some(element_bits)) { return true; }
    let dimensions = array_dimensions(unit, entry.offset());
    let mut tree = match unit.entries_at_offset(entry.offset()) { Ok(tree) => tree, Err(_) => return true };
    if !matches!(tree.next_dfs(), Ok(Some(_))) { return true; }
    let mut depth = 0isize;
    let mut ranges = Vec::new();
    while let Ok(Some((delta, child))) = tree.next_dfs() {
        depth += delta;
        if depth < 1 { break; }
        if depth == 1 && child.tag() == gimli::DW_TAG_subrange_type {
            ranges.push(strides(&child));
        }
    }
    if array_column_major(unit, entry.offset()) { ranges.reverse(); }
    if ranges.len() != dimensions.len() { return true; }
    let mut expected = Some(element_bits);
    for (range, dimension) in ranges.iter().zip(dimensions).rev() {
        if !stride_matches(range, expected) { return true; }
        expected = expected.and_then(|stride| stride.checked_mul(dimension?));
    }
    false
}

fn type_name<'a>(c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, off: Option<gimli::UnitOffset>, depth: u32) -> String {
    let Some(off) = off else { return "void".into() };
    if depth > 8 {
        return "void".into();
    }
    let Ok(e) = unit.entry(off) else { return "void".into() };
    if let Some(signature) = e.attr_value(gimli::DW_AT_signature).ok().flatten() {
        if let Some(name) = scoped_name(c, unit, off) {
            let prefix = match e.tag() {
                gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type => "struct ",
                gimli::DW_TAG_union_type => "union ",
                gimli::DW_TAG_enumeration_type => "enum ",
                _ => "",
            };
            return format!("{prefix}{name}");
        }
        if let Some(name) = with_die_ref(c, unit, signature, |c, other, target|
            Some(type_name(c, other, Some(target), depth + 1))) { return name; }
    }
    let name = if matches!(e.tag(), gimli::DW_TAG_typedef | gimli::DW_TAG_structure_type |
        gimli::DW_TAG_class_type | gimli::DW_TAG_union_type | gimli::DW_TAG_enumeration_type) {
        scoped_name(c, unit, off)
    } else { e.attr_value(gimli::DW_AT_name).ok().flatten().and_then(|v| attr_string(c, unit, v)) };
    let inner = || e.attr_value(gimli::DW_AT_type).ok().flatten();
    let inner_name = || type_name_ref(c, unit, inner(), depth + 1);
    match e.tag() {
        gimli::DW_TAG_base_type | gimli::DW_TAG_typedef => name.unwrap_or_else(|| "int".into()),
        gimli::DW_TAG_unspecified_type => name.unwrap_or_else(|| "void".into()),
        gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type => {
            let t = inner_name();
            let marker = match e.tag() {
                gimli::DW_TAG_reference_type => "&",
                gimli::DW_TAG_rvalue_reference_type => "&&",
                _ => "*",
            };
            if let Some(signature) = t.strip_prefix("fn(") {
                if let Some((params, ret)) = signature.split_once(") -> ") {
                    return format!("{ret} ({marker})({params})");
                }
            }
            if let Some((_, end)) = abstract_pointer(&t) {
                let separator = if t[..end].ends_with('*') { "" } else { " " };
                return format!("{}{separator}{marker}{}", &t[..end], &t[end..]);
            }
            if let Some(array) = t.find('[') {
                return format!("{} ({marker}){}", t[..array].trim_end(), &t[array..]);
            }
            if t.ends_with('*') || t.ends_with('&') { format!("{t}{marker}") } else { format!("{t} {marker}") }
        }
        gimli::DW_TAG_const_type => qualified_type(&inner_name(), "const"),
        gimli::DW_TAG_volatile_type => qualified_type(&inner_name(), "volatile"),
        gimli::DW_TAG_restrict_type => qualified_type(&inner_name(), "restrict"),
        gimli::DW_TAG_atomic_type => format!("_Atomic({})", inner_name()),
        gimli::DW_TAG_ptr_to_member_type => {
            let owner = type_name_ref(c, unit, e.attr_value(gimli::DW_AT_containing_type).ok().flatten(), depth + 1);
            let owner = owner.trim_start_matches("struct ").trim_start_matches("union ");
            let target = inner();
            let method = target.and_then(|value| with_die_ref(c, unit, value, |c, other, offset| {
                let entry = other.entry(offset).ok()?;
                if entry.tag() != gimli::DW_TAG_subroutine_type { return None; }
                let ret = type_name_ref(c, other, entry.attr_value(gimli::DW_AT_type).ok().flatten(), depth + 1);
                let mut params = Vec::new();
                let mut qualifiers = String::new();
                let mut tree = other.entries_at_offset(offset).ok()?;
                let _ = tree.next_dfs().ok()?;
                let mut level = 0isize;
                while let Some((delta, child)) = tree.next_dfs().ok()? {
                    level += delta;
                    if level < 1 { break; }
                    if level != 1 { continue; }
                    if child.tag() == gimli::DW_TAG_formal_parameter {
                        let ty = type_name_ref(c, other, child.attr_value(gimli::DW_AT_type).ok().flatten(), depth + 1);
                        if matches!(child.attr_value(gimli::DW_AT_artificial).ok().flatten(), Some(AttributeValue::Flag(true))) {
                            if ty.starts_with("const ") { qualifiers.push_str(" const"); }
                            if ty.starts_with("volatile ") { qualifiers.push_str(" volatile"); }
                        } else { params.push(ty); }
                    } else if child.tag() == gimli::DW_TAG_unspecified_parameters {
                        params.push("...".into());
                    }
                }
                for (attribute, spelling) in [
                    (gimli::DW_AT_reference, " &"),
                    (gimli::DW_AT_rvalue_reference, " &&"),
                ] {
                    if matches!(entry.attr_value(attribute).ok().flatten(), Some(AttributeValue::Flag(true))) {
                        qualifiers.push_str(spelling);
                    }
                }
                Some(format!("{ret} ({owner}::*)({}){qualifiers}", params.join(", ")))
            }));
            method.unwrap_or_else(|| format!("{} {owner}::*", inner_name()))
        }
        gimli::DW_TAG_structure_type => format!("struct {}", name.unwrap_or_else(|| "anon".into())),
        gimli::DW_TAG_union_type => format!("union {}", name.unwrap_or_else(|| "anon".into())),
        gimli::DW_TAG_class_type => format!("struct {}", name.unwrap_or_else(|| "anon".into())),
        gimli::DW_TAG_enumeration_type => format!("enum {}", name.unwrap_or_else(|| "anon".into())),
        gimli::DW_TAG_array_type => {
            let element = e.attr_value(gimli::DW_AT_type).ok().flatten();
            if let Some(size) = type_size_ref(c, unit, element, 0).filter(|size| noncontiguous_array_stride(unit, &e, *size)) {
                if let Some(axes) = padded_array_layout(unit, &e, size) {
                    let mut name = inner_name();
                    let mut row_size = size;
                    if name != "void" {
                        for (count, stride) in axes {
                            name = if stride > row_size {
                                padded_array_name(c, &name, row_size, count, stride)
                            } else {
                                array_name_with_dimensions(&name, &[u64::from(count)])
                            };
                            row_size = stride * count;
                        }
                        return name;
                    }
                }
                let extent = e.attr_value(gimli::DW_AT_byte_size).ok().flatten()
                    .and_then(|value| value.udata_value()).map(|n| n.to_string()).unwrap_or_default();
                return format!("uint8_t[{extent}]");
            }
            let t = inner_name();
            let dimensions = array_dimensions(unit, e.offset());
            if dimensions.is_empty() {
                format!("{t}[]")
            } else {
                let suffix = dimensions
                    .iter()
                    .map(|count| count.map(|n| n.to_string()).unwrap_or_default())
                    .map(|count| format!("[{count}]"))
                    .collect::<String>();
                if let Some((_, end)) = abstract_pointer(&t) {
                    if !t[..end].contains('[') {
                        return format!("{}{suffix}{}", &t[..end], &t[end..]);
                    }
                }
                if let Some(existing_dimensions) = t.find('[') {
                    format!("{}{suffix}{}", &t[..existing_dimensions], &t[existing_dimensions..])
                } else {
                    format!("{t}{suffix}")
                }
            }
        }
        gimli::DW_TAG_subroutine_type => {
            let ret = inner_name();
            let mut params = Vec::new();
            if let Ok(mut tree) = unit.entries_at_offset(e.offset()) {
                let _ = tree.next_dfs();
                let mut level = 0isize;
                while let Ok(Some((delta, child))) = tree.next_dfs() {
                    level += delta;
                    if level < 1 { break; }
                    if level == 1 && child.tag() == gimli::DW_TAG_formal_parameter {
                        let p = type_name_ref(c, unit, child.attr_value(gimli::DW_AT_type).ok().flatten(), depth + 1);
                        let pname = child.attr_value(gimli::DW_AT_name).ok().flatten().and_then(|v| attr_string(c, unit, v));
                        params.push(pname.filter(|n| !n.is_empty()).map(|n| named_type(&p, &n)).unwrap_or(p));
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

fn type_name_ref<'a>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, value: Option<AttributeValue<R<'a>>>, depth: u32,
) -> String {
    value.and_then(|v| with_die_ref(c, unit, v, |c, other, offset|
        Some(type_name(c, other, Some(offset), depth)))).unwrap_or_else(|| "void".into())
}

fn type_size_ref<'a>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, value: Option<AttributeValue<R<'a>>>, depth: u32,
) -> Option<u32> {
    with_die_ref(c, unit, value?, |c, other, offset| type_size(c, other, Some(offset), depth))
}

fn type_size<'a>(c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, off: Option<gimli::UnitOffset>, depth: u32) -> Option<u32> {
    if depth > 12 { return None; }
    let off = off?;
    let e = unit.entry(off).ok()?;
    if let Some(signature) = e.attr_value(gimli::DW_AT_signature).ok().flatten() {
        if let Some(size) = with_die_ref(c, unit, signature, |c, other, target|
            type_size(c, other, Some(target), depth + 1)) { return Some(size); }
    }
    let number = |attr| e.attr_value(attr).ok().flatten().and_then(|v| v.udata_value().or_else(|| v.sdata_value().map(|n| n as u64)));
    if let Some(n) = number(gimli::DW_AT_byte_size) { return u32::try_from(n).ok(); }
    match e.tag() {
        gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type => Some(unit.header.address_size() as u32),
        gimli::DW_TAG_unspecified_type => {
            // Clang describes C++ nullptr_t without a byte size. Its ABI
            // representation has pointer size on the supported targets.
            let name = e.attr_value(gimli::DW_AT_name).ok().flatten().and_then(|v| attr_string(c, unit, v))?;
            matches!(name.as_str(), "decltype(nullptr)" | "std::nullptr_t" | "nullptr_t")
                .then_some(u32::from(unit.header.address_size()))
        }
        gimli::DW_TAG_ptr_to_member_type if c.itanium_member_pointers => {
            let target = e.attr_value(gimli::DW_AT_type).ok().flatten()?;
            let is_method = with_die_ref(c, unit, target, |_c, other, offset|
                Some(other.entry(offset).ok()?.tag() == gimli::DW_TAG_subroutine_type))?;
            Some(u32::from(unit.header.address_size()) * if is_method { 2 } else { 1 })
        }
        gimli::DW_TAG_array_type => {
            let element_type = e.attr_value(gimli::DW_AT_type).ok().flatten();
            let element_size = type_size_ref(c, unit, element_type, depth + 1)?;
            if noncontiguous_array_stride(unit, &e, element_size) { return None; }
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
            let inner = e.attr_value(gimli::DW_AT_type).ok().flatten();
            type_size_ref(c, unit, inner, depth + 1)
        }
        _ => None,
    }
}

fn integer_unsigned<'a>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, ty: AttributeValue<R<'a>>, depth: u8,
) -> Option<bool> {
    if depth >= 16 { return None; }
    with_die_ref(c, unit, ty, |c, unit, offset| {
        let entry = unit.entry(offset).ok()?;
        if let Some(encoding) = entry.attr_value(gimli::DW_AT_encoding).ok().flatten() {
            return match encoding {
                AttributeValue::Encoding(gimli::DW_ATE_unsigned | gimli::DW_ATE_unsigned_char | gimli::DW_ATE_boolean) => Some(true),
                AttributeValue::Encoding(gimli::DW_ATE_signed | gimli::DW_ATE_signed_char) => Some(false),
                _ => None,
            };
        }
        if !matches!(entry.tag(), gimli::DW_TAG_typedef | gimli::DW_TAG_const_type
            | gimli::DW_TAG_volatile_type | gimli::DW_TAG_restrict_type
            | gimli::DW_TAG_atomic_type | gimli::DW_TAG_enumeration_type) { return None; }
        let underlying = entry.attr_value(gimli::DW_AT_type).ok().flatten()?;
        integer_unsigned(c, unit, underlying, depth + 1)
    })
}

fn discriminator_unsigned<'a>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, member: AttributeValue<R<'a>>,
) -> Option<bool> {
    with_die_ref(c, unit, member, |c, unit, offset| {
        let member = unit.entry(offset).ok()?;
        let ty = member.attr_value(gimli::DW_AT_type).ok().flatten()?;
        integer_unsigned(c, unit, ty, 0)
    })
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
    let unsigned = unit.entry(offset)?.attr_value(gimli::DW_AT_discr)?
        .and_then(|member| discriminator_unsigned(c, unit, member));
    while let Some((delta, child)) = tree.next_dfs()? {
        depth += delta;
        if depth < 1 { break; }
        if depth != 1 || child.tag() != gimli::DW_TAG_variant { continue; }
        variants += 1;
        let name = child.attr_value(gimli::DW_AT_name)?
            .and_then(|value| attr_string(c, unit, value));
        let single = child.attr_value(gimli::DW_AT_discr_value)?;
        let list = child.attr_value(gimli::DW_AT_discr_list)?;
        let labels = match (single, list) {
            (Some(value), None) => enum_constant_value(value, unsigned.unwrap_or(false)).map(|value| vec![value]),
            (None, Some(AttributeValue::Block(bytes))) => unsigned.and_then(|unsigned| discriminant_list(bytes, unsigned)),
            _ => None,
        };
        let (Some(name), Some(labels)) = (name.filter(|name| !name.is_empty()), labels) else {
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
        for (index, value) in labels.into_iter().enumerate() {
            let name = if index == 0 { name.clone() } else { format!("{name}__{index}") };
            if values.iter().any(|entry: &crate::types::EnumValue| entry.name == name || entry.value == value) {
                explicit_values = false;
            }
            values.push(crate::types::EnumValue { name, value });
        }
    }
    if variants == 0 || !explicit_values || values.len() < variants {
        Ok(None)
    } else {
        Ok(Some(values))
    }
}

/// Decode a bounded DWARF discriminant list. Large ranges remain unsupported
/// because the type database represents individual enum values.
fn discriminant_list(mut bytes: R<'_>, unsigned: bool) -> Option<Vec<i128>> {
    let mut values = Vec::new();
    let read = |bytes: &mut R<'_>| -> Option<i128> {
        if unsigned { bytes.read_uleb128().ok().map(i128::from) }
        else { bytes.read_sleb128().ok().map(i128::from) }
    };
    while !bytes.is_empty() {
        let kind = bytes.read_u8().ok()?;
        let first = read(&mut bytes)?;
        let last = match kind {
            0 => first,
            1 => read(&mut bytes)?,
            _ => return None,
        };
        if last < first || last - first >= 256 || values.len() as i128 + last - first + 1 > 256 {
            return None;
        }
        for value in first..=last {
            if values.contains(&value) { return None; }
            values.push(value);
        }
    }
    (!values.is_empty()).then_some(values)
}

type VariantMembers = Vec<(String, Vec<crate::types::Field>)>;

/// Recover fixed-offset discriminated variants. Multi-member variants retain
/// their member layouts in a separate view. Reject ambiguous layouts.
fn tagged_variant_layout<'a>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, part: gimli::UnitOffset, size: u32,
) -> Option<(Vec<crate::types::Field>, Vec<crate::types::EnumValue>, u32, bool, VariantMembers)> {
    let entry = unit.entry(part).ok()?;
    let discr = unit_ref(unit, entry.attr_value(gimli::DW_AT_discr).ok().flatten()?)?;
    let mut tree = unit.entries_at_offset(part).ok()?;
    tree.next_dfs().ok()??;
    let mut depth = 0isize;
    let mut fields = Vec::new();
    let mut values: Vec<crate::types::EnumValue> = Vec::new();
    let mut default_variant = false;
    let mut groups = Vec::new();
    // The discriminant member can follow the variants in the DIE tree.
    // Resolve its encoding before interpreting any discriminant values.
    let tag_unsigned = discriminator_unsigned(c, unit, AttributeValue::UnitRef(discr));
    let mut variant_count = 0usize;
    while let Some((delta, child)) = tree.next_dfs().ok()? {
        depth += delta;
        if depth < 1 { break; }
        if depth != 1 { continue; }
        if child.tag() == gimli::DW_TAG_member && child.offset() == discr {
            let reference = child.attr_value(gimli::DW_AT_type).ok().flatten()?;
            let off = member_byte_offset(child.attr_value(gimli::DW_AT_data_member_location).ok().flatten()?, unit.encoding())?;
            let width = type_size_ref(c, unit, Some(reference), 0)?;
            let off = u32::try_from(off).ok()?;
            if !(1..=8).contains(&width) || off.checked_add(width).is_none_or(|end| end > size) { return None; }
            fields.push(crate::types::Field { off, name: "__tag".into(),
                ty: tidy(&type_name_ref(c, unit, Some(reference), 0)), size: width,
                bit_offset: None, bit_width: None });
        } else if child.tag() == gimli::DW_TAG_variant {
            variant_count += 1;
            let single = child.attr_value(gimli::DW_AT_discr_value).ok()?;
            let list = child.attr_value(gimli::DW_AT_discr_list).ok()?;
            let variant_values = match (single, list) {
                (Some(v), None) => vec![enum_constant_value(v, tag_unsigned.unwrap_or(false))?],
                (None, Some(AttributeValue::Block(bytes))) => discriminant_list(bytes, tag_unsigned?)?,
                (None, None) if !default_variant => { default_variant = true; Vec::new() },
                _ => return None,
            };
            let mut variant = unit.entries_at_offset(child.offset()).ok()?;
            variant.next_dfs().ok()??;
            let mut members: Vec<crate::types::Field> = Vec::new();
            let mut member_depth = 0isize;
            while let Some((delta, member)) = variant.next_dfs().ok()? {
                member_depth += delta;
                if member_depth < 1 { break; }
                if member_depth != 1 || member.tag() != gimli::DW_TAG_member { return None; }
                let mut layout = member_layout(c, unit, member, false, Some(size), 0)?;
                if layout.len() != 1 { return None; }
                let field = layout.remove(0);
                if field.name.is_empty() || members.iter().any(|other| other.name == field.name) { return None; }
                let range = |f: &crate::types::Field| -> Option<(u64, u64)> {
                    let start = u64::from(f.off).checked_mul(8)?.checked_add(u64::from(f.bit_offset.unwrap_or(0)))?;
                    let width = f.bit_width.map(u64::from).unwrap_or(u64::from(f.size) * 8);
                    Some((start, start.checked_add(width)?))
                };
                let (start, end) = range(&field)?;
                if members.iter().any(|other| range(other).is_none_or(|(a, b)| start < b && a < end)) { return None; }
                members.push(field);
            }
            if members.is_empty() { return None; }
            let name = if members.len() == 1 { members[0].name.clone() } else {
                child.attr_value(gimli::DW_AT_name).ok().flatten().and_then(|v| attr_string(c, unit, v))
                    .filter(|name| !name.is_empty()).unwrap_or_else(|| format!("variant_{variant_count}"))
            };
            if name == "__tag" || fields.iter().any(|field: &crate::types::Field| field.name == name)
                || values.iter().any(|value| value.name == name)
                || variant_values.iter().any(|value| values.iter().any(|v| v.value == *value)) { return None; }
            if members.len() == 1 && members[0].bit_width.is_none() {
                fields.push(members.remove(0));
            } else {
                members.sort_by_key(|field| (field.off, field.bit_offset.unwrap_or(0)));
                groups.push((name.clone(), members));
                fields.push(crate::types::Field { off: 0, name: name.clone(),
                    ty: String::new(), size, bit_offset: None, bit_width: None });
            }
            for (index, value) in variant_values.into_iter().enumerate() {
                let label = if index == 0 { name.clone() } else { format!("{name}__{index}") };
                if values.iter().any(|entry| entry.name == label) { return None; }
                values.push(crate::types::EnumValue { name: label, value });
            }
        } else {
            return None;
        }
    }
    let tag = fields.iter().find(|f| f.name == "__tag")?;
    if values.is_empty() || fields.len() != variant_count + 1 { return None; }
    let tag_size = tag.size;
    fields.sort_by_key(|field| field.name != "__tag");
    Some((fields, values, tag_size, default_variant, groups))
}

/// Translate reference spelling to the pointer representation used by C pseudocode.
pub(crate) fn abi_type(ty: &str) -> String {
    ty.replace("&&", "*").replace('&', "*")
}

fn tidy(t: &str) -> String {
    let mut t = t.replace("* *", "**");
    while t.contains("* *") {
        t = t.replace("* *", "**");
    }
    t
}

pub(crate) fn qualified_type(ty: &str, qualifier: &str) -> String {
    if let Some((start, end)) = abstract_pointer(ty) {
        let array = ty[start + 2..end].find('[').map_or(end, |i| start + 2 + i);
        format!("{}(*{} {qualifier}{}){}", &ty[..start], &ty[start + 2..array], &ty[array..end], &ty[end + 1..])
    } else if ty.ends_with('*') || [" const", " volatile", " restrict"].iter().any(|q| ty.ends_with(q)) {
        format!("{ty} {qualifier}")
    } else {
        format!("{qualifier} {ty}")
    }
}

/// Locate an unnamed pointer declarator such as `(*)` or `(* const *)`.
fn abstract_pointer(ty: &str) -> Option<(usize, usize)> {
    let start = ty.find("(*")?;
    let end = start + 2 + ty[start + 2..].find(')')?;
    let qualifiers = &ty[start + 2..end];
    let qualifiers = qualifiers.split('[').next().unwrap_or_default();
    qualifiers.replace(['*', '&'], " ").split_whitespace().all(|q| matches!(q, "const" | "volatile" | "restrict"))
        .then_some((start, end))
}

pub(crate) fn named_type(ty: &str, name: &str) -> String {
    if let Some(end) = ty.find("::*)") {
        return format!("{}{name}{}", &ty[..end + 3], &ty[end + 3..]);
    }
    if let Some(start) = ty.find("(&") {
        if let Some(end) = ty[start..].find(')').map(|n| start + n) {
            return format!("{}{}{name}{}", &ty[..start], &ty[start..end], &ty[end..]);
        }
    }
    if let Some((start, end)) = abstract_pointer(ty) {
        let array = ty[start + 2..end].find('[').map_or(end, |i| start + 2 + i);
        let qualifiers = &ty[start + 2..array];
        let space = if qualifiers.is_empty() || qualifiers.ends_with(['*', '&']) { "" } else { " " };
        return format!("{}(*{qualifiers}{space}{name}{}){}", &ty[..start], &ty[array..end], &ty[end + 1..]);
    }
    if let Some(array) = ty.find('[') {
        format!("{} {name}{}", ty[..array].trim_end(), &ty[array..])
    } else if ty.ends_with('*') || ty.ends_with('&') {
        format!("{ty}{name}")
    } else {
        format!("{ty} {name}")
    }
}

/// Place a function declarator inside a returned function or array pointer.
pub(crate) fn function_declaration(ret: &str, name: &str, params: &str) -> String {
    let declarator = format!("{name}({params})");
    if abstract_pointer(ret).is_some() || ret.contains("(&") {
        named_type(ret, &declarator)
    } else {
        format!("{ret} {declarator}")
    }
}

fn member_declaration(ty: &str, name: &str, bit_width: Option<u8>) -> String {
    let declaration = named_type(ty, name);
    match bit_width {
        Some(width) => format!("  {declaration} : {width};"),
        None => format!("  {declaration};"),
    }
}

// DW_AT_alignment is expressed in bytes. Reject malformed values before
// passing them to layout arithmetic.
fn die_alignment(entry: &gimli::DebuggingInformationEntry<'_, '_, R<'_>>) -> u32 {
    entry.attr_value(gimli::DW_AT_alignment).ok().flatten()
        .and_then(|value| value.udata_value())
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| value.is_power_of_two())
        .unwrap_or(0)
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
    CallFrameCfa,
}

fn frame_base(entry: &gimli::DebuggingInformationEntry<'_, '_, R<'_>>, encoding: gimli::Encoding) -> Option<FrameBase> {
    let AttributeValue::Exprloc(expression) = entry.attr_value(gimli::DW_AT_frame_base).ok().flatten()? else { return None; };
    let mut operations = expression.operations(encoding);
    let base = match operations.next().ok()?? {
        gimli::Operation::Register { register } => FrameBase::Register(register.0),
        gimli::Operation::CallFrameCFA => FrameBase::CallFrameCfa,
        _ => return None,
    };
    operations.next().ok()?.is_none().then_some(base)
}

fn global_address(
    dwarf: &gimli::Dwarf<R<'_>>,
    unit: &gimli::Unit<R<'_>>,
    entry: &gimli::DebuggingInformationEntry<'_, '_, R<'_>>,
) -> Option<u64> {
    let AttributeValue::Exprloc(expression) = entry.attr_value(gimli::DW_AT_location).ok()?? else { return None; };
    let mut operations = expression.operations(unit.encoding());
    let address = match operations.next().ok()?? {
        gimli::Operation::Address { address } => address,
        gimli::Operation::AddressIndex { index } => dwarf.address(unit, index).ok()?,
        _ => return None,
    };
    operations.next().ok()?.is_none().then_some(address)
}

/// Recover a subprogram entry from its range list when no low PC is emitted.
fn subprogram_entry(
    dwarf: &gimli::Dwarf<R<'_>>, unit: &gimli::Unit<R<'_>>,
    entry: &gimli::DebuggingInformationEntry<'_, '_, R<'_>>,
) -> Option<u64> {
    for attribute in [gimli::DW_AT_entry_pc, gimli::DW_AT_low_pc] {
        if let Some(value) = entry.attr_value(attribute).ok().flatten() {
            if let Some(address) = dwarf.attr_address(unit, value).ok().flatten().filter(|a| *a != 0) {
                return Some(address);
            }
        }
    }
    entry.attr_value(gimli::DW_AT_ranges).ok().flatten()?;
    let mut ranges = dwarf.die_ranges(unit, entry).ok()?;
    let mut first = None;
    for _ in 0..256 {
        let Some(range) = ranges.next().ok()? else { return first; };
        if range.begin != 0 && range.end > range.begin {
            first = Some(first.map_or(range.begin, |previous: u64| previous.min(range.begin)));
        }
    }
    None
}

fn frame_local_expression_location(
    expression: gimli::Expression<R<'_>>,
    encoding: gimli::Encoding,
    frame_base: Option<FrameBase>,
) -> Option<DebugLocalLocation> {
    let mut operations = expression.operations(encoding);
    let mut location = match operations.next().ok()?? {
        gimli::Operation::CallFrameCFA => DebugLocalLocation::CfaStack(0),
        gimli::Operation::FrameOffset { offset } => match frame_base? {
            FrameBase::Register(register) => DebugLocalLocation::FrameStack { register, offset },
            FrameBase::CallFrameCfa => DebugLocalLocation::CfaStack(offset),
        },
        gimli::Operation::RegisterOffset { register, offset, .. } => {
            // A direct register-relative address does not depend on
            // DW_AT_frame_base. The decompiler accepts known frame/stack
            // registers and checks the resulting slot.
            DebugLocalLocation::FrameStack { register: register.0, offset }
        }
        gimli::Operation::Register { register } => DebugLocalLocation::Register(register.0),
        _ => return None,
    };
    // Some producers express a stack address as a base operation followed
    // by constant arithmetic. A register location itself is a value location,
    // so arithmetic on it cannot be treated as a stack slot.
    while let Some(operation) = operations.next().ok()? {
        // Equivalent constant/plus and constant/minus expressions occur in
        // some producers. Only accept a single constant operand.
        let delta = match operation {
            gimli::Operation::PlusConstant { value } => i64::try_from(value).ok()?,
            gimli::Operation::UnsignedConstant { value } => {
                let value = i64::try_from(value).ok()?;
                match operations.next().ok()?? {
                    gimli::Operation::Plus => value,
                    gimli::Operation::Minus => value.checked_neg()?,
                    _ => return None,
                }
            }
            gimli::Operation::SignedConstant { value } => match operations.next().ok()?? {
                gimli::Operation::Plus => value,
                gimli::Operation::Minus => value.checked_neg()?,
                _ => return None,
            },
            _ => return None,
        };
        location = match location {
            DebugLocalLocation::Stack(offset) => DebugLocalLocation::Stack(offset.checked_add(delta)?),
            DebugLocalLocation::CfaStack(offset) => DebugLocalLocation::CfaStack(offset.checked_add(delta)?),
            DebugLocalLocation::FrameStack { register, offset } =>
                DebugLocalLocation::FrameStack { register, offset: offset.checked_add(delta)? },
            DebugLocalLocation::CodeViewVirtualFrame(_) => return None,
            DebugLocalLocation::Register(_) | DebugLocalLocation::EntryRegister(_) | DebugLocalLocation::EntryRegisterOffset { .. } | DebugLocalLocation::Constant { .. }
                | DebugLocalLocation::Composite => return None,
        };
    }
    Some(location)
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

/// Decode a register value at function entry without treating it as the
/// register's current contents or as a memory address.
/// Evaluate only self-contained integer expressions that explicitly describe
/// a value. Branch targets must be instruction boundaries and execution is
/// bounded. Memory, registers and typed operations require runtime state.
fn constant_location(expression: gimli::Expression<R<'_>>, encoding: gimli::Encoding)
    -> Option<DebugLocalLocation>
{
    use gimli::Operation as Op;
    let bits = encoding.address_size.checked_mul(8)?;
    if bits == 0 || bits > 64 { return None; }
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let signed = |value: u64| ((value << (64 - bits)) as i64) >> (64 - bits);
    let mut ops = expression.operations(encoding);
    let mut instructions = Vec::new();
    loop {
        let offset = ops.offset_from(&expression);
        let Some(op) = ops.next().ok()? else { break; };
        if instructions.len() >= 256 { return None; }
        instructions.push((offset, op));
    }
    let mut stack: Vec<u64> = Vec::new();
    let mut pc = 0usize;
    for _ in 0..128 {
        let (_, op) = *instructions.get(pc)?;
        pc += 1;
        match op {
            Op::Bra { target } | Op::Skip { target } => {
                let taken = if matches!(op, Op::Bra { .. }) { stack.pop()? != 0 } else { true };
                if taken {
                    let next = instructions.get(pc).map_or_else(
                        || ops.offset_from(&expression), |(offset, _)| *offset);
                    let destination = i64::try_from(next).ok()?.checked_add(i64::from(target))?;
                    let destination = usize::try_from(destination).ok()?;
                    pc = instructions.binary_search_by_key(&destination, |(offset, _)| *offset).ok()?;
                }
            }
            Op::UnsignedConstant { value } => stack.push(value & mask),
            Op::SignedConstant { value } => stack.push(value as u64 & mask),
            Op::PlusConstant { value } => {
                let top = stack.last_mut()?;
                *top = top.wrapping_add(value) & mask;
            }
            Op::Drop => { stack.pop()?; }
            Op::Pick { index } => {
                let at = stack.len().checked_sub(usize::from(index) + 1)?;
                stack.push(*stack.get(at)?);
            }
            Op::Swap => {
                let n = stack.len();
                if n < 2 { return None; }
                stack.swap(n - 1, n - 2);
            }
            Op::Rot => {
                let n = stack.len();
                if n < 3 { return None; }
                stack[n - 3..].rotate_right(1);
            }
            Op::Abs => {
                let top = stack.last_mut()?;
                *top = signed(*top).wrapping_abs() as u64 & mask;
            }
            Op::Neg | Op::Not => {
                let top = stack.last_mut()?;
                *top = if matches!(op, Op::Neg) { top.wrapping_neg() } else { !*top } & mask;
            }
            Op::Plus | Op::Minus | Op::Mul | Op::Div | Op::Mod | Op::And | Op::Or | Op::Xor
                | Op::Shl | Op::Shr | Op::Shra | Op::Eq | Op::Ne | Op::Lt | Op::Le | Op::Gt | Op::Ge => {
                let right = stack.pop()?;
                let left = stack.pop()?;
                let result = match op {
                    Op::Plus => left.wrapping_add(right),
                    Op::Minus => left.wrapping_sub(right),
                    Op::Mul => left.wrapping_mul(right),
                    Op::Div if right != 0 => signed(left).wrapping_div(signed(right)) as u64,
                    Op::Mod if right != 0 => left % right,
                    Op::Eq => u64::from(left == right),
                    Op::Ne => u64::from(left != right),
                    Op::Lt => u64::from(signed(left) < signed(right)),
                    Op::Le => u64::from(signed(left) <= signed(right)),
                    Op::Gt => u64::from(signed(left) > signed(right)),
                    Op::Ge => u64::from(signed(left) >= signed(right)),
                    Op::And => left & right,
                    Op::Or => left | right,
                    Op::Xor => left ^ right,
                    Op::Shl | Op::Shr | Op::Shra if right >= u64::from(bits) => return None,
                    Op::Shl => left << right,
                    Op::Shr => left >> right,
                    Op::Shra => (((left << (64 - bits)) as i64 >> (64 - bits)) >> right) as u64,
                    _ => return None,
                };
                stack.push(result & mask);
            }
            Op::Nop => {}
            Op::StackValue => {
                if stack.len() != 1 || pc != instructions.len() { return None; }
                return Some(DebugLocalLocation::Constant { value: stack[0], bits });
            }
            _ => return None,
        }
        if stack.len() > 32 { return None; }
    }
    None
}

fn variable_expression_location(
    expression: gimli::Expression<R<'_>>, encoding: gimli::Encoding, frame_base: Option<FrameBase>,
) -> Option<DebugLocalLocation> {
    if let Some(location) = frame_local_expression_location(expression, encoding, frame_base) {
        return Some(location);
    }
    if let Some(location) = constant_location(expression, encoding) {
        return Some(location);
    }
    let mut operations = expression.operations(encoding);
    let first = operations.next().ok()??;
    if let gimli::Operation::ImplicitValue { data } = first {
        let bytes = data.to_slice().ok()?;
        if bytes.is_empty() || bytes.len() > 8 || operations.next().ok()?.is_some() { return None; }
        let mut value = 0u64;
        if data.endian() == gimli::RunTimeEndian::Little {
            for (i, byte) in bytes.iter().enumerate() { value |= u64::from(*byte) << (i * 8); }
        } else {
            for byte in bytes.iter() { value = (value << 8) | u64::from(*byte); }
        }
        return Some(DebugLocalLocation::Constant { value, bits: (bytes.len() * 8) as u8 });
    }
    let gimli::Operation::EntryValue { expression } = first else { return None };
    let bits = encoding.address_size.checked_mul(8)?;
    if bits == 0 || bits > 64 { return None; }
    let mut entry = gimli::Expression(expression).operations(encoding);
    let gimli::Operation::Register { register } = entry.next().ok()?? else { return None };
    if entry.next().ok()?.is_some() { return None; }
    let mut offset = 0i64;
    for _ in 0..32 {
        match operations.next().ok()?? {
            gimli::Operation::PlusConstant { value } => {
                offset = offset.checked_add(i64::try_from(value).ok()?)?;
            }
            gimli::Operation::UnsignedConstant { value } => {
                let value = i64::try_from(value).ok()?;
                offset = match operations.next().ok()?? {
                    gimli::Operation::Plus => offset.checked_add(value)?,
                    gimli::Operation::Minus => offset.checked_sub(value)?,
                    _ => return None,
                };
            }
            gimli::Operation::SignedConstant { value } => {
                offset = match operations.next().ok()?? {
                    gimli::Operation::Plus => offset.checked_add(value)?,
                    gimli::Operation::Minus => offset.checked_sub(value)?,
                    _ => return None,
                };
            }
            gimli::Operation::StackValue => {
                if operations.next().ok()?.is_some() { return None; }
                return Some(if offset == 0 { DebugLocalLocation::EntryRegister(register.0) }
                    else { DebugLocalLocation::EntryRegisterOffset { register: register.0, offset, bits } });
            }
            _ => return None,
        }
    }
    None
}

fn variable_expression(
    expression: gimli::Expression<R<'_>>, encoding: gimli::Encoding, frame_base: Option<FrameBase>,
) -> Option<DebugVariableLocation> {
    let mut operations = expression.operations(encoding);
    let mut start = 0;
    let mut pieces = Vec::new();
    loop {
        let before = operations.offset_from(&expression);
        let Some(operation) = operations.next().ok()? else { break; };
        if let gimli::Operation::Piece { size_in_bits, bit_offset } = operation {
            if pieces.len() >= 64 || size_in_bits == 0 { return None; }
            let mut reader = expression.0;
            reader.skip(start).ok()?;
            let fragment = gimli::Expression(reader.split(before.checked_sub(start)?).ok()?);
            let storage = variable_expression_location(fragment, encoding, frame_base);
            pieces.push(DebugLocationPiece { size_bits: size_in_bits, bit_offset, storage });
            start = operations.offset_from(&expression);
        }
    }
    if pieces.is_empty() {
        return Some(DebugVariableLocation { range: None,
            storage: variable_expression_location(expression, encoding, frame_base)?, pieces });
    }
    if start != operations.offset_from(&expression) || !pieces.iter().any(|piece| piece.storage.is_some()) {
        return None;
    }
    Some(DebugVariableLocation { range: None, storage: DebugLocalLocation::Composite, pieces })
}

fn inherited_integer_type<'a>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, offset: gimli::UnitOffset, depth: u8,
) -> Option<(u32, bool)> {
    if depth >= 8 { return None; }
    let entry = unit.entry(offset).ok()?;
    if let Some(ty) = entry.attr_value(gimli::DW_AT_type).ok().flatten() {
        return Some((type_size_ref(c, unit, Some(ty), 0)?, integer_unsigned(c, unit, ty, 0)?));
    }
    for attribute in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Some(reference) = entry.attr_value(attribute).ok().flatten() {
            if let Some(ty) = with_die_ref(c, unit, reference, |c, unit, target|
                inherited_integer_type(c, unit, target, depth + 1)) { return Some(ty); }
        }
    }
    None
}

/// Retain supported location-list entries without treating changing storage
/// as a single decompiler variable. Unsupported expressions are omitted.
fn variable_locations<'a>(
    c: &Ctx<'a>,
    dwarf: &gimli::Dwarf<R<'a>>, unit: &gimli::Unit<R<'a>>,
    entry: &gimli::DebuggingInformationEntry<'_, '_, R<'a>>,
    encoding: gimli::Encoding, frame_base: Option<FrameBase>,
) -> Vec<DebugVariableLocation> {
    let Some(location) = entry.attr_value(gimli::DW_AT_location).ok().flatten() else {
        let constant = || {
            let value = entry.attr_value(gimli::DW_AT_const_value).ok().flatten()?;
            let (size, unsigned) = inherited_integer_type(c, unit, entry.offset(), 0)?;
            if !(1..=8).contains(&size) { return None; }
            let bits = (size * 8) as u8;
            let value = enum_constant_value(value, unsigned)? as u64;
            let value = if bits < 64 { value & ((1u64 << bits) - 1) } else { value };
            Some(DebugVariableLocation { range: None, storage: DebugLocalLocation::Constant { value, bits }, pieces: vec![] })
        };
        return constant().into_iter().collect();
    };
    match location {
        AttributeValue::Exprloc(expression) => variable_expression(expression, encoding, frame_base)
            .map(|location| vec![location]).unwrap_or_default(),
        location @ (AttributeValue::LocationListsRef(_) | AttributeValue::DebugLocListsIndex(_)) => {
            let Some(mut locations) = dwarf.attr_locations(unit, location).ok().flatten() else { return vec![] };
            let mut result = Vec::new();
            for _ in 0..256 {
                let Some(location) = locations.next().ok().flatten() else { break };
                if location.range.begin >= location.range.end { continue; }
                if let Some(mut decoded) = variable_expression(location.data, encoding, frame_base) {
                    decoded.range = Some((location.range.begin, location.range.end));
                    result.push(decoded);
                }
            }
            result
        }
        _ => vec![],
    }
}

/// Intersect location lists with enclosing lexical or inline scopes.
/// A fixed expression is valid only where its containing scope is active.
fn scoped_locations(
    locations: Vec<DebugVariableLocation>, ranges: &[(u64, u64)],
) -> Vec<DebugVariableLocation> {
    let mut result = Vec::new();
    for location in locations {
        for &(start, end) in ranges {
            let (start, end) = match location.range {
                Some((a, b)) => (start.max(a), end.min(b)),
                None => (start, end),
            };
            if start < end {
                result.push(DebugVariableLocation { range: Some((start, end)), ..location.clone() });
            }
            if result.len() >= 256 { return result; }
        }
    }
    result
}

fn lexical_ranges(
    dwarf: &gimli::Dwarf<R<'_>>, unit: &gimli::Unit<R<'_>>,
    entry: &gimli::DebuggingInformationEntry<'_, '_, R<'_>>,
) -> Option<Vec<(u64, u64)>> {
    if entry.attr_value(gimli::DW_AT_low_pc).ok().flatten().is_none()
        && entry.attr_value(gimli::DW_AT_ranges).ok().flatten().is_none()
    { return None; }
    let mut ranges = dwarf.die_ranges(unit, entry).ok()?;
    let mut result = Vec::new();
    loop {
        let Some(range) = ranges.next().ok()? else { return Some(result); };
        if result.len() >= 256 { return None; }
        if range.begin < range.end { result.push((range.begin, range.end)); }
    }
}

fn inherited_frame_base<'a>(
    c: &Ctx<'a>,
    unit: &gimli::Unit<R<'a>>,
    offset: gimli::UnitOffset,
    depth: u8,
) -> Option<FrameBase> {
    if depth >= 8 { return None; }
    let entry = unit.entry(offset).ok()?;
    if let Some(base) = frame_base(&entry, unit.encoding()) { return Some(base); }
    for attribute in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Some(value) = entry.attr_value(attribute).ok().flatten() {
            if let Some(base) = with_die_ref(c, unit, value, |c, other, target|
                inherited_frame_base(c, other, target, depth + 1)) { return Some(base); }
        }
    }
    None
}

/// Render anonymous aggregate declarations without inventing member names.
fn anonymous_declaration<'a>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, reference: AttributeValue<R<'a>>, depth: u8,
) -> Option<String> {
    if depth >= 16 { return None; }
    with_die_ref(c, unit, reference, |c, unit, offset| {
        let entry = unit.entry(offset).ok()?;
        let kind = match entry.tag() {
            gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type => "struct",
            gimli::DW_TAG_union_type => "union",
            _ => return None,
        };
        if entry.attr_value(gimli::DW_AT_name).ok().flatten().and_then(|v| attr_string(c, unit, v)).is_some_and(|n| !n.is_empty()) {
            return None;
        }
        let mut tree = unit.entries_at_offset(offset).ok()?;
        tree.next_dfs().ok()??;
        let mut level = 0isize;
        let mut declarations = Vec::new();
        while let Some((delta, member)) = tree.next_dfs().ok()? {
            level += delta;
            if level < 1 { break; }
            if level != 1 || member.tag() != gimli::DW_TAG_member { continue; }
            let name = member.attr_value(gimli::DW_AT_name).ok().flatten().and_then(|v| attr_string(c, unit, v)).unwrap_or_default();
            let reference = member.attr_value(gimli::DW_AT_type).ok().flatten()?;
            let width = member.attr_value(gimli::DW_AT_bit_size).ok().flatten()
                .and_then(|v| v.udata_value()).and_then(|n| u8::try_from(n).ok());
            if name.is_empty() && width.is_none() {
                declarations.push(anonymous_declaration(c, unit, reference, depth + 1)?);
            } else {
                declarations.push(member_declaration(&tidy(&type_name_ref(c, unit, Some(reference), 0)), &name, width));
            }
        }
        Some(format!("  {kind} {{\n{}\n  }};", declarations.join("\n")))
    })
}

/// Recognize a single unbounded array dimension without treating a dynamic
/// bound expression as a flexible member.
fn flexible_array<'a>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, reference: AttributeValue<R<'a>>,
) -> bool {
    with_die_ref(c, unit, reference, |c, unit, offset| {
        let array = unit.entry(offset).ok()?;
        if array.tag() != gimli::DW_TAG_array_type
            || array.attr_value(gimli::DW_AT_byte_size).ok()?.is_some()
            || array.attr_value(gimli::DW_AT_byte_stride).ok()?.is_some()
            || array.attr_value(gimli::DW_AT_bit_stride).ok()?.is_some()
        { return Some(false); }
        type_size_ref(c, unit, array.attr_value(gimli::DW_AT_type).ok()?, 0)?;
        let mut tree = unit.entries_at_offset(offset).ok()?;
        tree.next_dfs().ok()??;
        let mut depth = 0isize;
        let mut dimensions = 0;
        while let Some((delta, child)) = tree.next_dfs().ok()? {
            depth += delta;
            if depth < 1 { break; }
            if depth != 1 { continue; }
            if child.tag() != gimli::DW_TAG_subrange_type { return Some(false); }
            dimensions += 1;
            for attr in [gimli::DW_AT_count, gimli::DW_AT_upper_bound, gimli::DW_AT_lower_bound,
                gimli::DW_AT_byte_stride, gimli::DW_AT_bit_stride] {
                if child.attr_value(attr).ok()?.is_some() { return Some(false); }
            }
        }
        Some(dimensions == 1)
    }).unwrap_or(false)
}

/// Resolve instance members, including C/C++ anonymous aggregates whose
/// members are promoted into the containing scope. Offsets remain relative
/// to the outer record. Overlapping union fields retain their identities.
fn member_layout<'a>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>,
    child: &gimli::DebuggingInformationEntry<'_, '_, R<'a>>,
    union: bool, record_size: Option<u32>, depth: u8,
) -> Option<Vec<crate::types::Field>> {
    if depth >= 16 { return None; }
    let name = child.attr_value(gimli::DW_AT_name).ok().flatten().and_then(|v| attr_string(c, unit, v)).unwrap_or_default();
    let reference = child.attr_value(gimli::DW_AT_type).ok().flatten()?;
    let size = type_size_ref(c, unit, Some(reference), 0)?;
    let member_offset = if union { Some(0) } else {
        child.attr_value(gimli::DW_AT_data_member_location).ok().flatten().and_then(|v| member_byte_offset(v, unit.encoding()))
    };
    let width_value = child.attr_value(gimli::DW_AT_bit_size).ok().flatten();
    let width = match width_value {
        Some(value) => Some(u8::try_from(value.udata_value()?).ok()?),
        None => None,
    };
    if name.is_empty() && width.is_none() {
        let base = u32::try_from(member_offset?).ok()?;
        if record_size.is_some_and(|total| base.checked_add(size).is_none_or(|end| end > total)) { return None; }
        return with_die_ref(c, unit, reference, |other_ctx, other, offset| {
            let aggregate = other.entry(offset).ok()?;
            if !matches!(aggregate.tag(), gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type)
                || aggregate.attr_value(gimli::DW_AT_name).ok().flatten().and_then(|v| attr_string(other_ctx, other, v)).is_some_and(|n| !n.is_empty())
            { return None; }
            let mut tree = other.entries_at_offset(offset).ok()?;
            tree.next_dfs().ok()??;
            let mut level = 0isize;
            let mut fields = Vec::new();
            while let Some((delta, entry)) = tree.next_dfs().ok()? {
                level += delta;
                if level < 1 { break; }
                if level != 1 || entry.tag() != gimli::DW_TAG_member { continue; }
                if matches!(entry.attr_value(gimli::DW_AT_external).ok().flatten(), Some(AttributeValue::Flag(true)))
                    && matches!(entry.attr_value(gimli::DW_AT_declaration).ok().flatten(), Some(AttributeValue::Flag(true)))
                    && entry.attr_value(gimli::DW_AT_data_member_location).ok().flatten().is_none()
                    && entry.attr_value(gimli::DW_AT_data_bit_offset).ok().flatten().is_none()
                    && entry.attr_value(gimli::DW_AT_bit_size).ok().flatten().is_none() { continue; }
                let mut nested = member_layout(other_ctx, other, entry, aggregate.tag() == gimli::DW_TAG_union_type, Some(size), depth + 1)?;
                for field in &mut nested { field.off = field.off.checked_add(base)?; }
                fields.append(&mut nested);
            }
            Some(fields)
        });
    }
    if let Some(width) = width {
        if u32::from(width) > size.saturating_mul(8) { return None; }
        if name.is_empty() { return Some(vec![]); }
        if width == 0 { return None; }
        let data_bits = child.attr_value(gimli::DW_AT_data_bit_offset).ok().flatten().and_then(|v| v.udata_value());
        let legacy = child.attr_value(gimli::DW_AT_bit_offset).ok().flatten().and_then(|v| v.udata_value());
        let (off, bit, span) = if let Some(bits) = data_bits {
            let bit = bits % 8;
            (u32::try_from(bits / 8).ok()?, u8::try_from(bit).ok()?, u32::try_from((bit + u64::from(width)).div_ceil(8)).ok()?)
        } else {
            let off = u32::try_from(member_offset?).ok()?;
            let bits = legacy?;
            let storage_bits = u64::from(size) * 8;
            if bits.checked_add(u64::from(width))? > storage_bits { return None; }
            let bit = if c.little_endian { storage_bits - bits - u64::from(width) } else { bits };
            (off, u8::try_from(bit).ok()?, size)
        };
        // Packed 64-bit fields can span nine bytes. The value reader uses
        // u128 for storage spans up to sixteen bytes.
        if span > 16 || record_size.is_some_and(|total| off.checked_add(span).is_none_or(|end| end > total)) { return None; }
        Some(vec![crate::types::Field { off, name, ty: tidy(&type_name_ref(c, unit, Some(reference), 0)), size: span, bit_offset: Some(bit), bit_width: Some(width) }])
    } else {
        let off = u32::try_from(member_offset?).ok()?;
        if record_size.is_some_and(|total| off.checked_add(size).is_none_or(|end| end > total)) { return None; }
        Some(vec![crate::types::Field { off, name, ty: tidy(&type_name_ref(c, unit, Some(reference), 0)), size, bit_offset: None, bit_width: None }])
    }
}

/// Full C text for struct / union / enum definitions.
fn type_defs<'a>(c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, out: &mut Vec<String>, parsed: &mut Vec<crate::types::StructDef>) -> gimli::Result<()> {
    let _ = scoped_name(c, unit, gimli::UnitOffset(0));
    let mut entries = unit.entries();
    while let Some((_, e)) = entries.next_dfs()? {
        let tag = e.tag();
        if tag == gimli::DW_TAG_typedef {
            let Some(name) = scoped_name(c, unit, e.offset()) else { continue };
            let type_off = e.attr_value(gimli::DW_AT_type)?;
            let Some(size) = type_size_ref(c, unit, type_off, 0) else { continue };
            let target = tidy(&type_name_ref(c, unit, type_off, 0));
            if target == "void" || target == name { continue; }
            out.push(format!("typedef {};", named_type(&target, &name)));
            parsed.push(crate::types::StructDef {
                name,
                fields: vec![],
                size,
                alignment: die_alignment(e),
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
        if e.attr_value(gimli::DW_AT_signature)?.is_some() { continue; }
        let Some(name) = scoped_name(c, unit, e.offset()) else { continue };
        let alignment = die_alignment(e);
        let unsigned_enum = tag == gimli::DW_TAG_enumeration_type && enum_is_unsigned(c, unit, e);
        let off = e.offset();
        let mut tree = unit.entries_at_offset(off)?;
        tree.next_dfs()?;
        let mut body = vec![];
        let mut fields = vec![];
        let mut enum_values = vec![];
        let mut layout_ok = true;
        let mut flexible_seen = false;
        let mut variant_values = None;
        let mut tagged_layout = None;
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
                        if variant_values.is_none() {
                            tagged_layout = record_size.and_then(|size| tagged_variant_layout(c, unit, child.offset(), size));
                        }
                        unsupported_variant_part = variant_values.is_none() && tagged_layout.is_none();
                    }
                }
                gimli::DW_TAG_inheritance => {
                    if flexible_seen { layout_ok = false; }
                    let type_off = child.attr_value(gimli::DW_AT_type)?;
                    let base_type = type_name_ref(c, unit, type_off, 0);
                    let Some(size) = type_size_ref(c, unit, type_off, 0) else {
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
                    body.push(format!("  {};", named_type(&tidy(&base_type), &base_name)));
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
                    // Some producers encode static data members as members
                    // rather than variables. Declarations with external
                    // linkage and no layout attributes occupy no instance
                    // storage. Do not discard the enclosing record for them.
                    if matches!(child.attr_value(gimli::DW_AT_external)?, Some(AttributeValue::Flag(true)))
                        && matches!(child.attr_value(gimli::DW_AT_declaration)?, Some(AttributeValue::Flag(true)))
                        && child.attr_value(gimli::DW_AT_data_member_location)?.is_none()
                        && child.attr_value(gimli::DW_AT_data_bit_offset)?.is_none()
                        && child.attr_value(gimli::DW_AT_bit_size)?.is_none()
                    { continue; }
                    if flexible_seen { layout_ok = false; }
                    let n = child.attr_value(gimli::DW_AT_name)?.and_then(|v| attr_string(c, unit, v)).unwrap_or_default();
                    let type_off = child.attr_value(gimli::DW_AT_type)?;
                    let t = type_name_ref(c, unit, type_off, 0);
                    let width = child.attr_value(gimli::DW_AT_bit_size)?.and_then(|v| v.udata_value()).and_then(|n| u8::try_from(n).ok());
                    if !n.is_empty() || width.is_some() {
                        let inline = if !n.is_empty() && width.is_none() {
                            type_off.and_then(|reference| anonymous_declaration(c, unit, reference, 0))
                                .and_then(|declaration| declaration.strip_suffix("};").map(|prefix| format!("{prefix}}} {n};")))
                        } else { None };
                        body.push(inline.unwrap_or_else(|| member_declaration(&tidy(&t), &n, width)));
                    } else {
                        // Anonymous aggregate members expose their children in
                        // the enclosing record's scope.
                        body.push(type_off.and_then(|reference| anonymous_declaration(c, unit, reference, 0))
                            .unwrap_or_else(|| format!("  /* anonymous {} */", tidy(&t))));
                    }
                    let flexible = tag != gimli::DW_TAG_union_type && !n.is_empty() && width.is_none()
                        && type_off.is_some_and(|reference| flexible_array(c, unit, reference));
                    if flexible {
                        let off = child.attr_value(gimli::DW_AT_data_member_location)?
                            .and_then(|v| member_byte_offset(v, unit.encoding()))
                            .and_then(|n| u32::try_from(n).ok());
                        if let Some(off) = off.filter(|off| record_size.is_some_and(|size| *off <= size)) {
                            fields.push(crate::types::Field { off, name: n, ty: tidy(&t), size: 0,
                                bit_offset: None, bit_width: None });
                            flexible_seen = true;
                        } else { layout_ok = false; }
                        continue;
                    }
                    match member_layout(c, unit, child, tag == gimli::DW_TAG_union_type, record_size, 0) {
                        Some(mut members) => fields.append(&mut members),
                        None => layout_ok = false,
                    }
                }
                gimli::DW_TAG_enumerator => {
                    let n = child.attr_value(gimli::DW_AT_name)?.and_then(|v| attr_string(c, unit, v)).unwrap_or_default();
                    let Some(v) = child.attr_value(gimli::DW_AT_const_value)?.and_then(|v| enum_constant_value(v, unsigned_enum)) else { continue };
                    body.push(format!("  {n} = {v},"));
                    if !n.is_empty() { enum_values.push(crate::types::EnumValue { name: n, value: v }); }
                }
                _ => {}
            }
        }
        if unsupported_variant_part {
            continue;
        }
        if let Some((mut variant_fields, discriminants, tag_size, has_default, groups)) = tagged_layout {
            // Payload views overlap the tag and one another. Keep the
            // original record name around a union of the fixed views.
            if !body.is_empty() { continue; }
            let Some(size) = record_size else { continue };
            let tag_name = format!("{name}__tag_type");
            let mut tag_lines = discriminants.iter().map(|value| format!("  {} = {},", value.name, value.value))
                .collect::<Vec<_>>();
            if has_default {
                if let Some(default) = variant_fields.iter().find(|field| field.name != "__tag"
                    && !discriminants.iter().any(|value| value.name == field.name)) {
                    tag_lines.push(format!("  /* All other values: {} */", default.name));
                }
            }
            let tag_body = tag_lines.join("\n");
            out.push(format!("enum {tag_name} {{\n{tag_body}\n}};"));
            parsed.push(crate::types::StructDef { name: tag_name.clone(), fields: vec![], size: tag_size,
                alignment: tag_size, long_size: c.long_size, wchar_size: c.wchar_size, is_union: false,
                is_enum: true, enum_values: discriminants, alias_of: None });
            // A default variant can occupy a range of bit patterns, including
            // pointer values. Preserve the raw discriminator view in that case.
            if !has_default {
                if let Some(tag) = variant_fields.iter_mut().find(|field| field.name == "__tag") {
                    tag.ty = format!("enum {tag_name}");
                }
            }
            // Niche discriminators can live inside a payload at a nonzero
            // offset. Preserve that offset in a separate union view.
            if let Some(index) = variant_fields.iter().position(|field| field.name == "__tag" && field.off != 0) {
                let tag = variant_fields.remove(index);
                let view_name = format!("{name}__tag_view");
                out.push(format!("struct {view_name} {{\n  uint8_t __padding[{}];\n  {};\n}};",
                    tag.off, named_type(&tag.ty, "__tag")));
                parsed.push(crate::types::StructDef { name: view_name.clone(), fields: vec![tag],
                    size, alignment, long_size: c.long_size, wchar_size: c.wchar_size,
                    is_union: false, is_enum: false, enum_values: vec![], alias_of: None });
                variant_fields.insert(0, crate::types::Field { off: 0, name: "__tag_view".into(),
                    ty: format!("struct {view_name}"), size, bit_offset: None, bit_width: None });
            }
            for (variant, members) in groups {
                let view_name = format!("{name}__{variant}_members");
                let mut declarations = Vec::new();
                let mut cursor = 0u64;
                for member in &members {
                    let start = u64::from(member.off) * 8 + u64::from(member.bit_offset.unwrap_or(0));
                    if start < cursor { continue; } // Layout validation rejects overlaps.
                    // Packed bitfields advance in bits. Fill gaps explicitly so
                    // the generated view retains the producer's offsets.
                    while cursor < start && cursor % 8 != 0 {
                        let width = (start - cursor).min(8 - cursor % 8);
                        declarations.push(format!("  uint8_t : {width};"));
                        cursor += width;
                    }
                    if start - cursor >= 8 {
                        let bytes = (start - cursor) / 8;
                        declarations.push(format!("  uint8_t __padding_{cursor}[{bytes}];"));
                        cursor += bytes * 8;
                    }
                    if cursor < start {
                        declarations.push(format!("  uint8_t : {};", start - cursor));
                    }
                    declarations.push(member_declaration(&member.ty, &member.name, member.bit_width));
                    cursor = start + member.bit_width.map(u64::from).unwrap_or(u64::from(member.size) * 8);
                }
                let total = u64::from(size) * 8;
                if cursor < total && cursor % 8 != 0 {
                    let width = (total - cursor).min(8 - cursor % 8);
                    declarations.push(format!("  uint8_t : {width};"));
                    cursor += width;
                }
                if cursor < total {
                    declarations.push(format!("  uint8_t __padding_{cursor}[{}];", (total - cursor) / 8));
                }
                out.push(format!("struct __attribute__((packed)) {view_name} {{\n{}\n}};", declarations.join("\n")));
                parsed.push(crate::types::StructDef { name: view_name.clone(), fields: members,
                    size, alignment: 1, long_size: c.long_size, wchar_size: c.wchar_size,
                    is_union: false, is_enum: false, enum_values: vec![], alias_of: None });
                if let Some(field) = variant_fields.iter_mut().find(|field| field.name == variant) {
                    field.ty = format!("struct {view_name}");
                }
            }
            // Some producers place a variant's payload after the tag.
            // Keep each such payload in its own offset-preserving union view.
            for field in &mut variant_fields {
                if field.off == 0 { continue; }
                let payload = field.clone();
                let view_name = format!("{name}__{}_view", payload.name);
                let trailing = size - payload.off - payload.size;
                let tail = if trailing > 0 { format!("  uint8_t __padding_end[{trailing}];\n") } else { String::new() };
                out.push(format!("struct __attribute__((packed)) {view_name} {{\n  uint8_t __padding[{}];\n  {};\n{tail}}};",
                    payload.off, named_type(&payload.ty, &payload.name)));
                parsed.push(crate::types::StructDef { name: view_name.clone(), fields: vec![payload.clone()],
                    size, alignment: 1, long_size: c.long_size, wchar_size: c.wchar_size,
                    is_union: false, is_enum: false, enum_values: vec![], alias_of: None });
                *field = crate::types::Field { off: 0, name: format!("__{}_view", payload.name),
                    ty: format!("struct {view_name}"), size, bit_offset: None, bit_width: None };
            }
            let union_name = format!("{name}__variants");
            let declarations = variant_fields.iter().map(|field|
                format!("  {};", named_type(&field.ty, &field.name))).collect::<Vec<_>>().join("\n");
            out.push(format!("union {union_name} {{\n{declarations}\n}};"));
            parsed.push(crate::types::StructDef { name: union_name.clone(), fields: variant_fields, size,
                alignment, long_size: c.long_size, wchar_size: c.wchar_size, is_union: true,
                is_enum: false, enum_values: vec![], alias_of: None });
            let union_ty = format!("union {union_name}");
            out.push(format!("struct {name} {{\n  {union_ty} __variants;\n}};"));
            parsed.push(crate::types::StructDef { name, fields: vec![crate::types::Field {
                off: 0, name: "__variants".into(), ty: union_ty, size, bit_offset: None, bit_width: None,
            }], size, alignment, long_size: c.long_size, wchar_size: c.wchar_size,
                is_union: false, is_enum: false, enum_values: vec![], alias_of: None });
            continue;
        }
        if variant_values.is_some() && !body.is_empty() {
            continue;
        }
        if body.is_empty() {
            // Complete empty records can be referenced by a variant view.
            // A byte size distinguishes them from forward declarations.
            if matches!(tag, gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type)
                && record_size.is_some_and(|size| size > 0)
                && !matches!(e.attr_value(gimli::DW_AT_declaration)?, Some(AttributeValue::Flag(true)))
            {
                let size = record_size.unwrap();
                let kw = if tag == gimli::DW_TAG_union_type { "union" } else { "struct" };
                out.push(format!("{kw} {name} {{ /* empty */ }};"));
                parsed.push(crate::types::StructDef { name, fields: vec![], size, alignment,
                    long_size: c.long_size, wchar_size: c.wchar_size, is_union: tag == gimli::DW_TAG_union_type,
                    is_enum: false, enum_values: vec![], alias_of: None });
                continue;
            }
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
                parsed.push(crate::types::StructDef { name, fields: vec![], size, alignment: if alignment != 0 { alignment } else { size.min(8).max(1) }, long_size: c.long_size, wchar_size: c.wchar_size, is_union: false, is_enum: true, enum_values, alias_of: None });
            }
        } else {
            let size = record_size;
            if layout_ok && !fields.is_empty() {
                if let Some(size) = size {
                    parsed.push(crate::types::StructDef { name, fields, size, alignment, long_size: c.long_size, wchar_size: c.wchar_size, is_union: tag == gimli::DW_TAG_union_type, is_enum: false, enum_values: vec![], alias_of: None });
                }
            }
        }
    }
    Ok(())
}

/// Follow imported partial units, which may live in a supplementary object.
/// Keep the visited set shared across compilation units to avoid repeated
/// layouts and cycles in malformed debug information.
fn imported_type_defs<'a>(
    c: &Ctx<'a>, unit: &gimli::Unit<R<'a>>, out: &mut Vec<String>,
    parsed: &mut Vec<crate::types::StructDef>, visited: &mut std::collections::HashSet<(usize, usize)>, depth: u8,
) {
    if depth >= 64 { return; }
    let Some(offset) = unit.header.offset().as_debug_info_offset() else { return };
    let key = (c.dwarf as *const _ as usize, offset.0);
    if !visited.insert(key) { return; }
    let mut entries = unit.entries();
    while let Ok(Some((_, entry))) = entries.next_dfs() {
        if entry.tag() != gimli::DW_TAG_imported_unit { continue; }
        let Some(reference) = entry.attr_value(gimli::DW_AT_import).ok().flatten() else { continue };
        let _ = with_die_ref(c, unit, reference, |other_ctx, other, target| {
            let tag = other.entry(target).ok()?.tag();
            if !matches!(tag, gimli::DW_TAG_partial_unit | gimli::DW_TAG_compile_unit) { return None; }
            let Some(offset) = other.header.offset().as_debug_info_offset() else { return None };
            let key = (other_ctx.dwarf as *const _ as usize, offset.0);
            if !visited.contains(&key) {
                let _ = type_defs(other_ctx, other, out, parsed);
                imported_type_defs(other_ctx, other, out, parsed, visited, depth + 1);
            }
            Some(())
        });
    }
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
    extract_internal(bytes, None, None, None, None)
}

fn extract_internal(
    bytes: &[u8], supplementary: Option<&[u8]>, parent: Option<(&gimli::Dwarf<R<'_>>, &gimli::Unit<R<'_>>)>,
    split_id: Option<gimli::DwoId>, path: Option<&std::path::Path>,
) -> Option<DebugInfo> {
    extract_internal_mode(bytes, supplementary, parent, split_id, path, false)
}

fn extract_internal_mode(
    bytes: &[u8], supplementary: Option<&[u8]>, parent: Option<(&gimli::Dwarf<R<'_>>, &gimli::Unit<R<'_>>)>,
    split_id: Option<gimli::DwoId>, path: Option<&std::path::Path>, packaged: bool,
) -> Option<DebugInfo> {
    let file = object::File::parse(bytes).ok()?;
    let ids = [
        gimli::SectionId::DebugAbbrev, gimli::SectionId::DebugInfo, gimli::SectionId::DebugStr, gimli::SectionId::DebugLine,
        gimli::SectionId::DebugLineStr, gimli::SectionId::DebugStrOffsets, gimli::SectionId::DebugAddr, gimli::SectionId::DebugRanges,
        gimli::SectionId::DebugRngLists, gimli::SectionId::DebugTypes, gimli::SectionId::DebugLoc, gimli::SectionId::DebugLocLists,
        gimli::SectionId::DebugCuIndex, gimli::SectionId::DebugTuIndex,
    ];
    let mut data: HashMap<String, Cow<[u8]>> = HashMap::new();
    for id in ids {
        let name = if parent.is_some() { id.dwo_name().unwrap_or(id.name()) } else { id.name() };
        data.insert(id.name().to_string(), section(&file, name));
    }
    if std::env::var("LENS_TRACE3").is_ok() {
        eprintln!("dwarf sections: {:?}", data.iter().map(|(k, v)| (k.clone(), v.len())).collect::<Vec<_>>());
    }
    if data.get(".debug_info").map(|d| d.is_empty()).unwrap_or(true) {
        return None;
    }
    let sup_file = supplementary.map(object::File::parse).transpose().ok()?;
    let mut sup_data = HashMap::new();
    if let Some(sup_file) = sup_file.as_ref() {
        if sup_file.is_little_endian() != file.is_little_endian() { return None; }
        for id in ids { sup_data.insert(id.name().to_string(), section(sup_file, id.name())); }
    }
    let package = if packaged {
        let endian = if file.is_little_endian() { gimli::RunTimeEndian::Little } else { gimli::RunTimeEndian::Big };
        let empty = gimli::EndianSlice::new(&[], endian);
        Some(gimli::DwarfPackage::load(|id| -> Result<_, gimli::Error> {
            Ok(gimli::EndianSlice::new(data.get(id.name()).map(|v| &**v).unwrap_or(&[]), endian))
        }, empty).ok()?)
    } else { None };
    let mut dwarf = if let Some(package) = package.as_ref() {
        package.find_cu(split_id?, parent?.0).ok()??
    } else {
        let mut dwarf = read_all(&file, &data)?;
        if let Some((parent, _)) = parent { dwarf.make_dwo(parent); }
        dwarf
    };
    if let Some(sup_file) = sup_file.as_ref() {
        let sup = read_all(sup_file, &sup_data)?;
        dwarf.set_sup(sup);
    }
    // Cross-unit references may revisit a unit many times.
    dwarf.populate_abbreviations_cache(gimli::AbbreviationsCacheStrategy::Duplicates);
    let is_windows = file.format() == object::BinaryFormat::Pe;
    let headers = unit_headers(&dwarf);
    let package_types = package.as_ref().map(|package| {
        let index = data.get(".debug_tu_index").map(|v| &**v).unwrap_or(&[]);
        PackageTypes { package, entries: package_signatures(index, file.is_little_endian())
            .into_iter().map(|id| (id, std::cell::OnceCell::new())).collect() }
    });
    let c = Ctx { stride_types: Default::default(), dwarf: &dwarf, headers, supplementary_headers: Default::default(), type_headers: Default::default(),
        package_types: package_types.as_ref(), scoped_names: Default::default(), signature_scopes: Default::default(), little_endian: file.is_little_endian(),
        long_size: if is_windows || !file.is_64() { 4 } else { 8 }, wchar_size: if is_windows { 2 } else { 4 },
        itanium_member_pointers: !is_windows && file.format() != object::BinaryFormat::Coff };
    let mut functions = vec![];
    let mut protos = vec![];
    let mut function_protos = HashMap::new();
    let mut types = vec![];
    let mut parsed_types = vec![];
    let mut debug_locals = vec![];
    let mut variables = vec![];
    let mut lines = vec![];
    let mut globals = vec![];
    let mut units = dwarf.units();
    let mut visited_type_units = std::collections::HashSet::new();
    let mut split_files = Vec::new();
    while let Ok(Some(header)) = units.next() {
        let Ok(mut unit) = dwarf.unit(header) else { continue };
        if split_id.is_some() && unit.dwo_id != split_id { continue; }
        if let Some((_, skeleton)) = parent { unit.copy_relocated_attributes(skeleton); }
        if parent.is_some() && std::env::var_os("LENS_TRACE3").is_some() {
            eprintln!("split unit {:?}: addr_base {:?}, low_pc {:#x}", unit.dwo_id, unit.addr_base, unit.low_pc);
        }
        if parent.is_none() {
            if let (Some(path), Some(id)) = (path, unit.dwo_id) {
                if let Some(name) = unit.dwo_name().ok().flatten().and_then(|v| attr_string(&c, &unit, v)) {
                    let directory = path.parent().unwrap_or_else(|| std::path::Path::new("."));
                    let comp_dir = unit.comp_dir.as_ref().map(|dir| dir.to_string_lossy().to_string()).unwrap_or_default();
                    let candidate = directory.join(comp_dir).join(&name);
                    split_files.push((candidate, directory.join(name), id, header));
                }
            }
        }
        source_lines(&c, &unit, &mut lines);
        let key = unit.header.offset().as_debug_info_offset().map(|offset| (&dwarf as *const _ as usize, offset.0));
        if key.is_some_and(|key| !visited_type_units.contains(&key)) {
            let _ = type_defs(&c, &unit, &mut types, &mut parsed_types);
            imported_type_defs(&c, &unit, &mut types, &mut parsed_types, &mut visited_type_units, 0);
        }
        let mut entries = unit.entries();
        let mut cur: Option<(u64, String, String, Vec<(String, String)>, bool)> = None;
        let mut local_frame_base = None;
        let mut has_declaration_parameters = false;
        let mut depth = 0isize;
        let mut fdepth = 0isize;
        let mut scopes: Vec<(isize, Vec<(u64, u64)>)> = Vec::new();
        while let Ok(Some((d, e))) = entries.next_dfs() {
            depth += d;
            while scopes.last().is_some_and(|(level, _)| depth <= *level) { scopes.pop(); }
            if cur.is_some() {
                if depth <= fdepth {
                    let (a, n, r, ps, var) = cur.take().unwrap();
                    functions.push((a, n.clone()));
                    function_protos.insert(a, crate::protos::Proto {
                        name: n.clone(), ret: abi_type(&tidy(&r)), params: ps.iter().map(|(ty, name)| (abi_type(ty), name.clone())).collect(), variadic: var, noreturn: false,
                    });
                    let plist: Vec<String> = ps.iter().map(|(t, nm)| named_type(t, nm)).collect();
                    let mut all = plist;
                    if var { all.push("...".into()); }
                    protos.push(format!("{};", function_declaration(&tidy(&r), &n, &if all.is_empty() { "void".to_string() } else { all.join(", ") })));
                    local_frame_base = None;
                }
            }
            if cur.is_some() && matches!(e.tag(), gimli::DW_TAG_lexical_block | gimli::DW_TAG_inlined_subroutine) {
                if let Some(mut ranges) = lexical_ranges(&dwarf, &unit, e) {
                    if let Some((_, parent)) = scopes.last() {
                        ranges = ranges.iter().flat_map(|&(a, b)| parent.iter().filter_map(move |&(c, d)| {
                            let (start, end) = (a.max(c), b.min(d));
                            (start < end).then_some((start, end))
                        })).take(256).collect();
                    }
                    scopes.push((depth, ranges));
                }
            }
            match e.tag() {
                gimli::DW_TAG_subprogram => {
                    if std::env::var("LENS_TRACE3").is_ok() {
                        eprintln!("subprogram attrs: {:?}", e.attr_value(gimli::DW_AT_low_pc).ok().flatten());
                    }
                    let low = subprogram_entry(&dwarf, &unit, e);
                    let name = inherited_scoped_name(&c, &unit, e.offset(), 0);
                    if let (Some(low), Some(name)) = (low, name) {
                        if low != 0 {
                            let ret = inherited_type_name(&c, &unit, e.offset(), 0)
                                .unwrap_or_else(|| "void".into());
                            cur = Some((low, name, ret, vec![], false));
                            has_declaration_parameters = false;
                            for attribute in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
                                let params = e.attr_value(attribute).ok().flatten().and_then(|value|
                                    with_die_ref(&c, &unit, value, |c, other, target|
                                        declaration_parameters(&c, other, target, 0)));
                                if let Some((mut params, variadic)) = params {
                                    // Concrete DIEs often supply names absent
                                    // from the declaration. Match by position
                                    // only when the full lists have equal arity.
                                    if let Some((concrete, _)) = direct_parameters(&c, &unit, e.offset()) {
                                        if concrete.len() == params.len() {
                                            for ((_, name), (_, concrete_name)) in params.iter_mut().zip(concrete) {
                                                if !concrete_name.is_empty() { *name = concrete_name; }
                                            }
                                        }
                                    }
                                    if let Some(function) = cur.as_mut() {
                                        function.3 = params;
                                        function.4 = variadic;
                                    }
                                    has_declaration_parameters = true;
                                    break;
                                }
                            }
                            fdepth = depth;
                            local_frame_base = inherited_frame_base(&c, &unit, e.offset(), 0);
                        }
                    }
                }
                gimli::DW_TAG_formal_parameter if cur.is_some() && depth == fdepth + 1 && !has_declaration_parameters => {
                    let n = inherited_name(&c, &unit, e.offset(), 0).unwrap_or_default();
                    let t = inherited_type_name(&c, &unit, e.offset(), 0)
                        .unwrap_or_else(|| "void".into());
                    let mut locations = variable_locations(&c, &dwarf, &unit, e, unit.encoding(), local_frame_base);
                    if let Some((_, ranges)) = scopes.last() { locations = scoped_locations(locations, ranges); }
                    if !n.is_empty() && t != "void" && !locations.is_empty() {
                        variables.push(DebugVariable { function: cur.as_ref().unwrap().0,
                            name: n.clone(), ty: tidy(&t), source: "DWARF", parameter: true, locations });
                    }
                    if let Some(f) = cur.as_mut() { f.3.push((tidy(&t), n)); }
                }
                gimli::DW_TAG_unspecified_parameters if cur.is_some() && depth == fdepth + 1 && !has_declaration_parameters => {
                    if let Some(f) = cur.as_mut() { f.4 = true; }
                }
                gimli::DW_TAG_variable if cur.is_some() && depth > fdepth => {
                    if matches!(e.attr_value(gimli::DW_AT_artificial).ok().flatten(), Some(AttributeValue::Flag(true))) {
                        continue;
                    }
                    let Some(name) = inherited_name(&c, &unit, e.offset(), 0) else { continue; };
                    if name.is_empty() { continue; }
                    let mut locations = variable_locations(&c, &dwarf, &unit, e, unit.encoding(), local_frame_base);
                    if let Some((_, ranges)) = scopes.last() { locations = scoped_locations(locations, ranges); }
                    if !locations.is_empty() {
                        if let Some(ty) = inherited_type_name(&c, &unit, e.offset(), 0) {
                            if ty != "void" {
                                variables.push(DebugVariable { function: cur.as_ref().unwrap().0,
                                    name: name.clone(), ty: tidy(&ty), source: "DWARF", parameter: false, locations });
                            }
                        }
                    }
                    let Some(location) = frame_local_location(&dwarf, &unit, e, unit.encoding(), local_frame_base) else { continue; };
                    // Frame-base registers can point below the entry stack
                    // pointer, so positive offsets can still describe locals.
                    if matches!(location, DebugLocalLocation::Stack(offset) | DebugLocalLocation::CfaStack(offset) if offset >= 0) { continue; }
                    let Some(ty) = inherited_type_name(&c, &unit, e.offset(), 0) else { continue; };
                    let ty = tidy(&ty);
                    if ty == "void" { continue; }
                    let function = cur.as_ref().unwrap().0;
                    debug_locals.push(DebugLocal { function, location, name, ty });
                }
                gimli::DW_TAG_variable if cur.is_none() => {
                    if matches!(e.attr_value(gimli::DW_AT_artificial).ok().flatten(), Some(AttributeValue::Flag(true))) { continue; }
                    let Some(address) = global_address(&dwarf, &unit, e) else { continue; };
                    let Some(name) = inherited_scoped_name(&c, &unit, e.offset(), 0) else { continue; };
                    let Some(ty) = inherited_type_name(&c, &unit, e.offset(), 0) else { continue; };
                    let ty = tidy(&ty);
                    if !name.is_empty() && ty != "void" { globals.push((address, name, ty)); }
                }
                _ => {}
            }
        }
        if let Some((a, n, r, ps, var)) = cur.take() {
            functions.push((a, n.clone()));
            function_protos.insert(a, crate::protos::Proto {
                name: n.clone(), ret: abi_type(&tidy(&r)), params: ps.iter().map(|(ty, name)| (abi_type(ty), name.clone())).collect(), variadic: var, noreturn: false,
            });
            let mut all: Vec<String> = ps.iter().map(|(t, nm)| named_type(t, nm)).collect();
            if var { all.push("...".into()); }
            protos.push(format!("{} {}({});", tidy(&r), n, all.join(", ")));
        }
    }
    // DWARF 4 stores type units outside .debug_info.
    let mut type_units = dwarf.type_units();
    while let Ok(Some(header)) = type_units.next() {
        if let Ok(unit) = dwarf.unit(header) {
            let _ = type_defs(&c, &unit, &mut types, &mut parsed_types);
        }
    }
    // Type units can themselves reference further signatures. Import only the
    // contributions reached from this compilation unit and their dependencies.
    if let Some(package_types) = package_types.as_ref() {
        let mut imported = std::collections::HashSet::new();
        loop {
            let mut progress = false;
            for (&signature, cell) in &package_types.entries {
                let Some(Some((unit_dwarf, header, _, headers))) = cell.get() else { continue };
                if !imported.insert(signature) { continue; }
                progress = true;
                let context = Ctx { stride_types: c.stride_types.clone(), dwarf: unit_dwarf, headers: headers.clone(), supplementary_headers: Default::default(),
                    type_headers: Default::default(), package_types: Some(package_types), scoped_names: Default::default(), signature_scopes: c.signature_scopes.clone(), little_endian: c.little_endian,
                    long_size: c.long_size, wchar_size: c.wchar_size, itanium_member_pointers: c.itanium_member_pointers };
                if let Ok(unit) = unit_dwarf.unit(*header) {
                    let _ = type_defs(&context, &unit, &mut types, &mut parsed_types);
                }
            }
            if !progress { break; }
        }
    }
    // Load the package only if a loose companion cannot satisfy a skeleton.
    let package_bytes = std::cell::OnceCell::new();
    for (candidate, fallback, id, header) in split_files {
        let Ok(skeleton) = dwarf.unit(header) else { continue };
        let mut split = [candidate, fallback].into_iter().find_map(|candidate| {
            let bytes = std::fs::read(candidate).ok()?;
            extract_internal(&bytes, None, Some((&dwarf, &skeleton)), Some(id), None)
        });
        if split.is_none() {
            let bytes = package_bytes.get_or_init(|| path.and_then(|path| {
                let mut name = path.as_os_str().to_os_string();
                name.push(".dwp");
                std::fs::read(std::path::PathBuf::from(name)).ok()
                    .or_else(|| std::fs::read(path.with_extension("dwp")).ok())
            }));
            split = bytes.as_ref().and_then(|bytes|
                extract_internal_mode(bytes, None, Some((&dwarf, &skeleton)), Some(id), None, true));
        }
        if let Some(mut split) = split {
                functions.append(&mut split.functions);
                protos.push(split.protos);
                function_protos.extend(split.function_protos);
                types.push(split.types);
                parsed_types.append(&mut split.parsed_types);
                debug_locals.append(&mut split.locals);
                variables.append(&mut split.variables);
                globals.append(&mut split.globals);
                lines.append(&mut split.source_lines);
        }
    }
    let _ = c.dwarf.units().next();
    if functions.is_empty() && types.is_empty() && globals.is_empty() && lines.is_empty() && variables.is_empty() {
        return None;
    }
    types.sort();
    types.dedup();
    for layout in c.stride_types.borrow().values() {
        let field = &layout.fields[0];
        let padding = layout.size - field.size;
        types.push(format!("struct {} {{ {}; uint8_t __padding[{}]; }} __attribute__((packed));",
            layout.name, named_type(&field.ty, &field.name), padding));
        parsed_types.push(layout.clone());
    }
    parsed_types.sort_by(|a, b| a.name.cmp(&b.name));
    parsed_types.dedup_by(|a, b| a.name == b.name);
    lines.sort_unstable_by_key(|line| (line.start, line.end));
    lines.dedup_by(|a, b| a.start == b.start && a.end == b.end && a.file == b.file && a.line == b.line);
    Some(DebugInfo { functions, protos: protos.join("\n"), function_protos, types: types.join("\n"), parsed_types, locals: debug_locals, variables, globals, source_lines: lines })
}

/// Parse the DWARF 5 supplementary-object header and its ULEB128 identifier.
fn supplementary_link(bytes: &[u8], little: bool) -> Option<(bool, &str, &[u8])> {
    let version = if little { u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?) }
        else { u16::from_be_bytes(bytes.get(..2)?.try_into().ok()?) };
    if version != 5 { return None; }
    let supplementary = match *bytes.get(2)? { 0 => false, 1 => true, _ => return None };
    let tail = bytes.get(3..)?;
    let end = tail.iter().position(|byte| *byte == 0)?;
    let name = std::str::from_utf8(&tail[..end]).ok()?;
    if supplementary != name.is_empty() { return None; }
    let mut rest = &tail[end + 1..];
    let mut length = 0usize;
    for shift in (0..usize::BITS).step_by(7) {
        let (&byte, next) = rest.split_first()?;
        rest = next;
        let part = usize::from(byte & 0x7f);
        if part > (usize::MAX >> shift) { return None; }
        length |= part << shift;
        if byte & 0x80 == 0 { return Some((supplementary, name, rest.get(..length)?)); }
    }
    None
}

/// Load a DWARF 5 companion when its supplementary header identifies it.
fn dwarf5_supplementary(bytes: &[u8], path: &std::path::Path) -> Option<DebugInfo> {
    let file = object::File::parse(bytes).ok()?;
    let primary_section = section(&file, ".debug_sup");
    let (is_sup, name, id) = supplementary_link(&primary_section, file.is_little_endian())?;
    if is_sup || name.is_empty() { return None; }
    let candidate = path.parent().unwrap_or_else(|| std::path::Path::new(".")).join(name);
    let shared = std::fs::read(candidate).ok()?;
    let other = object::File::parse(&*shared).ok()?;
    if other.format() != file.format() || other.is_little_endian() != file.is_little_endian()
        || other.is_64() != file.is_64() { return None; }
    let section = section(&other, ".debug_sup");
    let (is_sup, _, other_id) = supplementary_link(&section, other.is_little_endian())?;
    if !is_sup || id != other_id { return None; }
    extract_internal(bytes, Some(&shared), None, None, Some(path))
}

/// Load a GNU supplementary object only when its build ID matches the link.
fn extract_with_companions(bytes: &[u8], path: &std::path::Path) -> Option<DebugInfo> {
    if let Some(info) = dwarf5_supplementary(bytes, path) { return Some(info); }
    let file = object::File::parse(bytes).ok()?;
    if file.format() == object::BinaryFormat::Elf {
        if let Some((name, id)) = file.gnu_debugaltlink().ok().flatten() {
            if !id.is_empty() {
                if let Ok(name) = std::str::from_utf8(name) {
                    let candidate = path.parent().unwrap_or_else(|| std::path::Path::new(".")).join(name);
                    if let Ok(sup) = std::fs::read(candidate) {
                        if let Ok(object) = object::File::parse(&*sup) {
                            if object.format() == object::BinaryFormat::Elf && object.build_id().ok().flatten() == Some(id) {
                                if let Some(info) = extract_internal(bytes, Some(&sup), None, None, Some(path)) { return Some(info); }
                            }
                        }
                    }
                }
            }
        }
    }
    extract_internal(bytes, None, None, None, Some(path))
}

/// Resolve a GNU separate-debug file using its checksum or build ID.
fn elf_separate_debug(bytes: &[u8], path: &std::path::Path) -> Option<DebugInfo> {
    let file = object::File::parse(bytes).ok()?;
    if file.format() != object::BinaryFormat::Elf { return None; }
    let directory = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    if let Some((name, checksum)) = file.gnu_debuglink().ok().flatten() {
        let name = std::str::from_utf8(name).ok()?;
        let mut components = std::path::Path::new(name).components();
        if matches!(components.next(), Some(std::path::Component::Normal(_))) && components.next().is_none() {
            let mut candidates = vec![directory.join(name), directory.join(".debug").join(name)];
            if let Ok(absolute) = std::fs::canonicalize(directory) {
                if let Ok(relative) = absolute.strip_prefix(std::path::Path::new("/")) {
                    candidates.push(std::path::Path::new("/usr/lib/debug").join(relative).join(name));
                }
            }
            for candidate in candidates {
                let Ok(debug) = std::fs::read(&candidate) else { continue };
                if crc32fast::hash(&debug) != checksum { continue; }
                if let Some(info) = extract_with_companions(&debug, &candidate) { return Some(info); }
            }
        }
    }
    let id = file.build_id().ok().flatten()?;
    if id.len() < 2 { return None; }
    let hex: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
    let candidate = std::path::Path::new("/usr/lib/debug/.build-id").join(&hex[..2]).join(format!("{}.debug", &hex[2..]));
    let debug = std::fs::read(&candidate).ok()?;
    let debug_object = object::File::parse(&*debug).ok()?;
    if debug_object.build_id().ok().flatten()? != id { return None; }
    extract_with_companions(&debug, &candidate)
}

/// Looks for DWARF in the program, GNU separate debug files, and adjacent dSYM bundles.
pub fn load(bin: &Binary) -> Option<DebugInfo> {
    let bytes = std::fs::read(&bin.path).ok()?;
    let mine = bytes.get(bin.file_base as usize..).unwrap_or(&bytes);
    let p = std::path::Path::new(&bin.path);
    if let Some(d) = extract_with_companions(mine, p) {
        return Some(d);
    }
    if let Some(d) = elf_separate_debug(mine, p) { return Some(d); }
    let name = p.file_name()?.to_string_lossy().to_string();
    let dsym = p.parent()?.join(format!("{name}.dSYM/Contents/Resources/DWARF/{name}"));
    let db = std::fs::read(dsym).ok()?;
    extract_macho_debug(&db, bin.arch)
}

/// Select the matching CPU in either form of universal dSYM.
fn extract_macho_debug(bytes: &[u8], arch: crate::loader::Arch) -> Option<DebugInfo> {
    use crate::loader::Arch;
    use object::read::macho::FatArch;
    let cpu = match arch {
        Arch::Arm64 => object::macho::CPU_TYPE_ARM64,
        Arch::Arm32 | Arch::Thumb => object::macho::CPU_TYPE_ARM,
        Arch::X64 => object::macho::CPU_TYPE_X86_64,
        Arch::X86 => object::macho::CPU_TYPE_X86,
        _ => return None,
    };
    if let Ok(fat) = object::read::macho::MachOFatFile64::parse(bytes) {
        let slice = fat.arches().iter().find(|slice| slice.cputype() == cpu)?;
        return extract(slice.data(bytes).ok()?);
    }
    if let Ok(fat) = object::read::macho::MachOFatFile32::parse(bytes) {
        let slice = fat.arches().iter().find(|slice| slice.cputype() == cpu)?;
        return extract(slice.data(bytes).ok()?);
    }
    extract(bytes)
}

fn prototype_name(prototype: &str) -> Option<&str> {
    prototype
        .split_once('(')
        .and_then(|(declaration, _)| declaration.split_whitespace().last())
}

/// Names the functions found in the debug info and keeps their prototypes for the decompiler.
pub fn apply(bin: &mut Binary) {
    if let Some(d) = load(bin) {
        bin.debug_function_protos = d.function_protos.clone();
        for (address, name, ty) in &d.globals {
            if !bin.is_mapped(*address) || bin.is_exec(*address) { continue; }
            if let Some((_, symbol)) = bin.symbols.iter_mut().find(|(known, _)| known == address) {
                // Prefer the scoped source spelling for Itanium-mangled data,
                // while preserving existing user-facing unmangled names.
                if symbol.starts_with("_Z") || symbol.starts_with("__Z") {
                    *symbol = name.clone();
                }
            } else {
                bin.symbols.push((*address, name.clone()));
            }
            if let Some((_, symbol)) = bin.data_symbols.iter_mut().find(|(known, _)| known == address) {
                if symbol.starts_with("_Z") || symbol.starts_with("__Z") {
                    *symbol = name.clone();
                }
            } else {
                bin.data_symbols.push((*address, name.clone()));
            }
            if !bin.debug_data_types.iter().any(|(known, _)| known == address) {
                bin.debug_data_types.push((*address, ty.clone()));
            }
        }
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
        bin.debug_variables = d.variables;
        bin.debug_source_lines = d.source_lines;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_self_contained_dwarf_value_expressions() {
        let encoding = gimli::Encoding { format: gimli::Format::Dwarf32, version: 4, address_size: 4 };
        let eval = |bytes: &[u8]| constant_location(
            gimli::Expression(R::new(bytes, gimli::RunTimeEndian::Little)), encoding);
        // (3 + 5) * 2, followed by an explicit value marker.
        let expression = [gimli::DW_OP_lit3.0, gimli::DW_OP_lit5.0, gimli::DW_OP_plus.0,
            gimli::DW_OP_lit2.0, gimli::DW_OP_mul.0, gimli::DW_OP_stack_value.0];
        assert_eq!(eval(&expression), Some(DebugLocalLocation::Constant { value: 16, bits: 32 }));
        assert_eq!(variable_expression_location(gimli::Expression(R::new(&expression, gimli::RunTimeEndian::Little)), encoding, None),
            Some(DebugLocalLocation::Constant { value: 16, bits: 32 }));
        let negative = [gimli::DW_OP_consts.0, 0x7d, gimli::DW_OP_lit1.0,
            gimli::DW_OP_shra.0, gimli::DW_OP_stack_value.0];
        assert_eq!(eval(&negative), Some(DebugLocalLocation::Constant { value: 0xffff_fffe, bits: 32 }));
        let wrap = [gimli::DW_OP_lit0.0, gimli::DW_OP_not.0, gimli::DW_OP_plus_uconst.0, 2,
            gimli::DW_OP_stack_value.0];
        assert_eq!(eval(&wrap), Some(DebugLocalLocation::Constant { value: 1, bits: 32 }));
        let operations = [
            (gimli::DW_OP_div.0, 0xffff_fffe), // signed -5 / 2
            (gimli::DW_OP_mod.0, 1),           // unsigned 0xfffffffb % 2
            (gimli::DW_OP_lt.0, 1),
            (gimli::DW_OP_ge.0, 0),
        ];
        for (op, expected) in operations {
            let bytes = [gimli::DW_OP_consts.0, 0x7b, gimli::DW_OP_lit2.0, op, gimli::DW_OP_stack_value.0];
            assert_eq!(eval(&bytes), Some(DebugLocalLocation::Constant { value: expected, bits: 32 }));
        }
        for (condition, expected) in [(gimli::DW_OP_lit0.0, 2), (gimli::DW_OP_lit1.0, 3)] {
            let branch = [condition, gimli::DW_OP_bra.0, 4, 0, gimli::DW_OP_lit2.0,
                gimli::DW_OP_skip.0, 1, 0, gimli::DW_OP_lit3.0, gimli::DW_OP_stack_value.0];
            assert_eq!(eval(&branch), Some(DebugLocalLocation::Constant { value: expected, bits: 32 }));
        }
        assert!(eval(&[gimli::DW_OP_skip.0, 0xfd, 0xff]).is_none()); // bounded loop
        assert!(eval(&[gimli::DW_OP_skip.0, 0xff, 0xff]).is_none()); // inside operand
        let abs = [gimli::DW_OP_consts.0, 0x7b, gimli::DW_OP_abs.0, gimli::DW_OP_stack_value.0];
        assert_eq!(eval(&abs), Some(DebugLocalLocation::Constant { value: 5, bits: 32 }));
        assert!(eval(&[gimli::DW_OP_lit1.0, gimli::DW_OP_lit0.0, gimli::DW_OP_div.0,
            gimli::DW_OP_stack_value.0]).is_none());
        for invalid in [
            vec![gimli::DW_OP_lit1.0, gimli::DW_OP_deref.0, gimli::DW_OP_stack_value.0],
            vec![gimli::DW_OP_lit1.0, gimli::DW_OP_lit2.0],
            vec![gimli::DW_OP_plus.0, gimli::DW_OP_stack_value.0],
            vec![gimli::DW_OP_lit1.0, gimli::DW_OP_constu.0, 32, gimli::DW_OP_shl.0, gimli::DW_OP_stack_value.0],
            vec![gimli::DW_OP_lit1.0, gimli::DW_OP_stack_value.0, gimli::DW_OP_nop.0],
        ] { assert!(eval(&invalid).is_none(), "{invalid:?}"); }
    }

    #[test]
    fn discriminant_lists_decode_labels_ranges_and_reject_invalid_data() {
        let decode = |bytes: &[u8], unsigned| discriminant_list(R::new(bytes, gimli::RunTimeEndian::Little), unsigned);
        assert_eq!(decode(&[0, 0x7d, 1, 0x7e, 1], false), Some(vec![-3, -2, -1, 0, 1]));
        assert_eq!(decode(&[0, 0xc8, 1, 1, 0xac, 2, 0xae, 2], true), Some(vec![200, 300, 301, 302]));
        for bytes in [&[][..], &[2, 0], &[0, 0x80], &[1, 5, 4], &[0, 1, 0, 1], &[1, 0, 0x80, 2]] {
            assert_eq!(decode(bytes, true), None, "{bytes:?}");
        }
    }

    #[test]
    fn unsigned_fixed_width_constants_keep_the_high_bit() {
        assert_eq!(enum_constant_value(AttributeValue::Data1(200), true), Some(200));
        assert_eq!(enum_constant_value(AttributeValue::Data1(200), false), Some(-56));
        assert_eq!(enum_constant_value(AttributeValue::Data8(u64::MAX), true), Some(i128::from(u64::MAX)));
    }

    #[test]
    fn tagged_payloads_accept_discriminant_lists() {
        let abbrev: &[u8] = &[
            1, 0x11, 1, 0, 0,
            2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0,
            3, 0x33, 1, 0x15, 0x13, 0, 0,
            4, 0x0d, 0, 3, 8, 0x49, 0x13, 0x38, 0x0b, 0, 0,
            5, 0x19, 1, 0x3d, 0x0a, 0, 0,
            0,
        ];
        let mut info = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1];
        let base = info.len() as u32;
        info.extend_from_slice(b"\x02int\0\x04\x05"); // DW_ATE_signed
        let part = info.len();
        info.push(3);
        let discr = (info.len() + 4) as u32;
        info.extend_from_slice(&discr.to_le_bytes());
        info.push(4);
        info.extend_from_slice(b"tag\0");
        info.extend_from_slice(&base.to_le_bytes());
        info.push(0);
        info.extend_from_slice(&[5, 5, 0, 0x7d, 1, 0x7e, 1]);
        info.push(4);
        info.extend_from_slice(b"payload\0");
        info.extend_from_slice(&base.to_le_bytes());
        info.extend_from_slice(&[0, 0, 0, 0]);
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
        let ctx = Ctx { stride_types: Default::default(), dwarf: &dwarf, headers: Default::default(), supplementary_headers: Default::default(), type_headers: Default::default(), package_types: None, scoped_names: Default::default(), signature_scopes: Default::default(), little_endian: true, long_size: 8, wchar_size: 4, itanium_member_pointers: true };
        let (fields, values, _, default, _) = tagged_variant_layout(&ctx, &unit, gimli::UnitOffset(part), 4).unwrap();
        assert!(!default);
        assert_eq!(fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["__tag", "payload"]);
        assert_eq!(values.iter().map(|v| v.value).collect::<Vec<_>>(), [-3, -2, -1, 0, 1]);
    }

    #[test]
    fn tagged_payloads_preserve_shared_byte_bitfields() {
        let abbrev: &[u8] = &[
            1, 0x11, 1, 0, 0,
            2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0,
            3, 0x13, 1, 3, 8, 0x0b, 0x0b, 0, 0,
            4, 0x33, 1, 0x15, 0x13, 0, 0,
            5, 0x0d, 0, 3, 8, 0x49, 0x13, 0x38, 0x0b, 0, 0,
            6, 0x19, 1, 0x16, 0x0b, 0, 0,
            7, 0x0d, 0, 3, 8, 0x49, 0x13, 0x0d, 0x0b, 0x6b, 0x0b, 0, 0,
            0,
        ];
        for little in [true, false] {
        let endian = if little { gimli::RunTimeEndian::Little } else { gimli::RunTimeEndian::Big };
        let encode = |n: u32| if little { n.to_le_bytes() } else { n.to_be_bytes() };
        let mut info = if little { vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1] }
            else { vec![0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 8, 1] };
        let base = info.len() as u32;
        info.extend_from_slice(b"\x02byte\0\x01\x07");
        info.extend_from_slice(b"\x03Tagged\0\x02");
        info.push(4);
        let reference = info.len();
        info.extend_from_slice(&[0; 4]);
        info.extend_from_slice(&[6, 1]);
        for (name, width, offset) in [("low", 3, 8), ("high", 5, 11)] {
            info.push(7);
            info.extend_from_slice(name.as_bytes());
            info.push(0);
            info.extend_from_slice(&encode(base));
            info.extend_from_slice(&[width, offset]);
        }
        info.push(0);
        let tag = info.len() as u32;
        info.push(5);
        info.extend_from_slice(b"tag\0");
        info.extend_from_slice(&encode(base));
        info.extend_from_slice(&[0, 0, 0, 0]);
        info[reference..reference + 4].copy_from_slice(&encode(tag));
        let length = (info.len() - 4) as u32;
        info[..4].copy_from_slice(&encode(length));
        let dwarf = gimli::Dwarf::load(|id| {
            let bytes = match id {
                gimli::SectionId::DebugInfo => info.as_slice(),
                gimli::SectionId::DebugAbbrev => abbrev,
                _ => &[],
            };
            Ok::<_, gimli::Error>(R::new(bytes, endian))
        }).unwrap();
        let unit = dwarf.unit(dwarf.units().next().unwrap().unwrap()).unwrap();
        let ctx = Ctx { stride_types: Default::default(), dwarf: &dwarf, headers: Default::default(), supplementary_headers: Default::default(), type_headers: Default::default(), package_types: None, scoped_names: Default::default(), signature_scopes: Default::default(), little_endian: little, long_size: 8, wchar_size: 4, itanium_member_pointers: true };
        let mut declarations = Vec::new();
        let mut records = Vec::new();
        type_defs(&ctx, &unit, &mut declarations, &mut records).unwrap();
        let group = records.iter().find(|r| r.name.ends_with("_members")).unwrap();
        assert_eq!(group.fields.iter().map(|f| (f.off, f.bit_offset, f.bit_width)).collect::<Vec<_>>(),
            [(1, Some(0), Some(3)), (1, Some(3), Some(5))]);
        let text = declarations.join("\n");
        assert!(text.contains("low : 3;") && text.contains("high : 5;"), "{text}");
        }
    }

    #[test]
    fn tagged_payloads_resolve_unsigned_discriminator_after_variants() {
        let mut abbrev = vec![
            1, 0x11, 1, 0, 0,
            2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0,
            3, 0x33, 1, 0x15, 0x13, 0, 0,
            4, 0x0d, 0, 3, 8, 0x49, 0x13, 0x38, 0x0b, 0, 0,
            5, 0x19, 1, 0x3d, 0x0a, 0, 0, 0,
        ];
        let form = abbrev.windows(5).position(|w| w == [3, 0x33, 1, 0x15, 0x13]).unwrap() + 4;
        // A unit-local reference can be encoded as either ref4 or ref_addr.
        for (reference_form, payload_offset) in [(0x13, 0), (0x10, 0), (0x13, 1), (0x10, 1), (0x13, 2)] {
            abbrev[form] = reference_form;
            let mut info = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1];
            let base = info.len() as u32;
            info.extend_from_slice(b"\x02uint\0\x01\x07"); // unsigned byte
            let part = info.len();
            info.push(3);
            let reference = info.len();
            info.extend_from_slice(&[0; 4]);
            info.extend_from_slice(&[5, 3, 0, 0xc8, 1]); // unsigned label 200
            info.push(4);
            info.extend_from_slice(b"payload\0");
            info.extend_from_slice(&base.to_le_bytes());
            info.extend_from_slice(&[payload_offset, 0]); // member offset, end variant
            let tag = info.len() as u32;
            info.push(4);
            info.extend_from_slice(b"tag\0");
            info.extend_from_slice(&base.to_le_bytes());
            info.extend_from_slice(&[0, 0, 0]); // offset, end part, end unit
            let prefix: &[u8] = if reference_form == 0x10 {
                // A preceding compilation unit makes ref_addr section-relative.
                &[9, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1, 0]
            } else { &[] };
            let encoded_tag = tag + prefix.len() as u32;
            info[reference..reference + 4].copy_from_slice(&encoded_tag.to_le_bytes());
            let length = (info.len() - 4) as u32;
            info[..4].copy_from_slice(&length.to_le_bytes());
            let section = [prefix, info.as_slice()].concat();
            let dwarf = gimli::Dwarf::load(|id| {
                let bytes = match id {
                    gimli::SectionId::DebugInfo => section.as_slice(),
                    gimli::SectionId::DebugAbbrev => abbrev.as_slice(),
                    _ => &[],
                };
                Ok::<_, gimli::Error>(R::new(bytes, gimli::RunTimeEndian::Little))
            }).unwrap();
            let mut units = dwarf.units();
            if !prefix.is_empty() { units.next().unwrap().unwrap(); }
            let unit = dwarf.unit(units.next().unwrap().unwrap()).unwrap();
            let ctx = Ctx { stride_types: Default::default(), dwarf: &dwarf, headers: Default::default(), supplementary_headers: Default::default(), type_headers: Default::default(), package_types: None, scoped_names: Default::default(), signature_scopes: Default::default(), little_endian: true, long_size: 8, wchar_size: 4, itanium_member_pointers: true };
            let layout = tagged_variant_layout(&ctx, &unit, gimli::UnitOffset(part), 2);
            if payload_offset == 2 {
                assert!(layout.is_none());
                continue;
            }
            let (fields, values, _, _, _) = layout.unwrap();
            assert_eq!(fields[1].off, u32::from(payload_offset));
            assert_eq!(fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["__tag", "payload"]);
            assert_eq!(values.iter().map(|v| v.value).collect::<Vec<_>>(), [200]);
        }
    }

    #[test]
    fn tagged_payloads_preserve_multiple_members() {
        let mut abbrev = vec![
            1, 0x11, 1, 0, 0,
            2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0,
            3, 0x33, 1, 0x15, 0x13, 0, 0,
            4, 0x0d, 0, 3, 8, 0x49, 0x13, 0x38, 0x0b, 0, 0,
            5, 0x19, 1, 0x3d, 0x0a, 0, 0, 0,
        ];
        let form = abbrev.windows(5).position(|w| w == [3, 0x33, 1, 0x15, 0x13]).unwrap() + 4;
        // A unit-local reference can be encoded as either ref4 or ref_addr.
        for (reference_form, payload_offset) in [(0x13, 0), (0x10, 0), (0x13, 1), (0x10, 1), (0x13, 2)] {
            abbrev[form] = reference_form;
            let mut info = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1];
            let base = info.len() as u32;
            info.extend_from_slice(b"\x02uint\0\x01\x07"); // unsigned byte
            let part = info.len();
            info.push(3);
            let reference = info.len();
            info.extend_from_slice(&[0; 4]);
            info.extend_from_slice(&[5, 3, 0, 0xc8, 1]); // unsigned label 200
            info.push(4);
            info.extend_from_slice(b"payload\0");
            info.extend_from_slice(&base.to_le_bytes());
            info.push(payload_offset);
            info.push(4);
            info.extend_from_slice(b"second\0");
            info.extend_from_slice(&base.to_le_bytes());
            info.extend_from_slice(&[1, 0]); // second member offset, end variant
            let tag = info.len() as u32;
            info.push(4);
            info.extend_from_slice(b"tag\0");
            info.extend_from_slice(&base.to_le_bytes());
            info.extend_from_slice(&[0, 0, 0]); // offset, end part, end unit
            let prefix: &[u8] = if reference_form == 0x10 {
                // A preceding compilation unit makes ref_addr section-relative.
                &[9, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1, 0]
            } else { &[] };
            let encoded_tag = tag + prefix.len() as u32;
            info[reference..reference + 4].copy_from_slice(&encoded_tag.to_le_bytes());
            let length = (info.len() - 4) as u32;
            info[..4].copy_from_slice(&length.to_le_bytes());
            let section = [prefix, info.as_slice()].concat();
            let dwarf = gimli::Dwarf::load(|id| {
                let bytes = match id {
                    gimli::SectionId::DebugInfo => section.as_slice(),
                    gimli::SectionId::DebugAbbrev => abbrev.as_slice(),
                    _ => &[],
                };
                Ok::<_, gimli::Error>(R::new(bytes, gimli::RunTimeEndian::Little))
            }).unwrap();
            let mut units = dwarf.units();
            if !prefix.is_empty() { units.next().unwrap().unwrap(); }
            let unit = dwarf.unit(units.next().unwrap().unwrap()).unwrap();
            let ctx = Ctx { stride_types: Default::default(), dwarf: &dwarf, headers: Default::default(), supplementary_headers: Default::default(), type_headers: Default::default(), package_types: None, scoped_names: Default::default(), signature_scopes: Default::default(), little_endian: true, long_size: 8, wchar_size: 4, itanium_member_pointers: true };
            let layout = tagged_variant_layout(&ctx, &unit, gimli::UnitOffset(part), 2);
            if payload_offset >= 1 {
                assert!(layout.is_none());
                continue;
            }
            let (fields, values, _, _, groups) = layout.unwrap();
            assert_eq!(groups.len(), 1);
            assert_eq!(groups[0].1.len(), 2);
            assert_eq!(groups[0].1[1].off, 1);
            assert_eq!(fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["__tag", "variant_1"]);
            assert_eq!(values.iter().map(|v| v.value).collect::<Vec<_>>(), [200]);
        }
    }

    #[test]
    fn fieldless_variants_accept_discriminant_lists() {
        let abbrev: &[u8] = &[
            1, 0x11, 1, 0, 0,
            2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0,
            3, 0x33, 1, 0x15, 0x13, 0, 0,
            4, 0x0d, 0, 3, 8, 0x49, 0x13, 0x38, 0x0b, 0, 0,
            5, 0x19, 0, 3, 8, 0x3d, 0x0a, 0, 0,
            6, 0x16, 0, 3, 8, 0x49, 0x13, 0, 0, // typedef
            7, 0x26, 0, 0x49, 0x13, 0, 0, // const
            8, 0x04, 0, 0x49, 0x13, 0, 0, // enumeration
            0,
        ];
        let mut info = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1];
        let base = info.len() as u32;
        info.extend_from_slice(b"\x02byte\0\x01\x07"); // DW_ATE_unsigned
        let alias = info.len() as u32;
        info.extend_from_slice(b"\x06ByteAlias\0");
        info.extend_from_slice(&base.to_le_bytes());
        let qualified = info.len() as u32;
        info.push(7);
        info.extend_from_slice(&alias.to_le_bytes());
        let enumeration = info.len();
        info.push(8);
        info.extend_from_slice(&qualified.to_le_bytes());
        let part = info.len();
        info.push(3);
        let discr = (info.len() + 4) as u32;
        info.extend_from_slice(&discr.to_le_bytes());
        info.extend_from_slice(b"\x04tag\0");
        info.extend_from_slice(&qualified.to_le_bytes());
        info.extend_from_slice(&[0, 5]);
        info.extend_from_slice(b"Choice\0");
        info.extend_from_slice(&[8, 0, 0xc8, 1, 1, 0xc9, 1, 0xca, 1, 0, 0]);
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
        let ctx = Ctx { stride_types: Default::default(), dwarf: &dwarf, headers: Default::default(), supplementary_headers: Default::default(), type_headers: Default::default(), package_types: None, scoped_names: Default::default(), signature_scopes: Default::default(), little_endian: true, long_size: 8, wchar_size: 4, itanium_member_pointers: true };
        assert!(enum_is_unsigned(&ctx, &unit, &unit.entry(gimli::UnitOffset(enumeration)).unwrap()));
        let values = fieldless_variant_values(&ctx, &unit, gimli::UnitOffset(part)).unwrap().unwrap();
        assert_eq!(values.iter().map(|v| (v.name.as_str(), v.value)).collect::<Vec<_>>(),
            [("Choice", 200), ("Choice__1", 201), ("Choice__2", 202)]);
    }

    #[test]
    fn multidimensional_array_strides_follow_storage_order() {
        let abbrev: &[u8] = &[
            1, 0x11, 1, 0, 0,
            2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0, 0,
            3, 0x01, 1, 0x49, 0x13, 0x09, 0x0b, 0, 0,
            4, 0x21, 0, 0x37, 0x0f, 0x51, 0x0f, 0, 0,
            0,
        ];
        for (order, strides, expected) in [
            (0u8, [12u8, 4], "int[2][3]"),
            (1, [4, 8], "int[3][2]"),
            (0, [16, 4], "uint8_t[]"),
            (1, [4, 12], "uint8_t[]"),
        ] {
            let mut info = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1];
            let base_offset = info.len() as u32;
            info.extend_from_slice(b"\x02int\0\x04");
            let array_offset = info.len();
            info.push(3);
            info.extend_from_slice(&base_offset.to_le_bytes());
            info.extend_from_slice(&[order, 4, 2, strides[0], 4, 3, strides[1], 0, 0]);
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
            let ctx = Ctx { stride_types: Default::default(), dwarf: &dwarf, headers: Default::default(), supplementary_headers: Default::default(), type_headers: Default::default(), package_types: None, scoped_names: Default::default(), signature_scopes: Default::default(), little_endian: true, long_size: 8, wchar_size: 4, itanium_member_pointers: true };
            let off = gimli::UnitOffset(array_offset);
            assert_eq!(type_name(&ctx, &unit, Some(off), 0), expected);
            assert_eq!(type_size(&ctx, &unit, Some(off), 0), expected.starts_with("int").then_some(24));
        }
    }

    #[test]
    fn padded_multidimensional_axes_retain_layout() {
        let abbrev: &[u8] = &[
            1, 0x11, 1, 0, 0,
            2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0, 0,
            3, 0x01, 1, 0x49, 0x13, 0x0b, 0x0b, 0, 0,
            4, 0x21, 0, 0x37, 0x0f, 0x51, 0x0f, 0, 0,
            0,
        ];
        for (outer_stride, inner_stride, extent, wrappers) in [
            (16u8, 4u8, 32u8, 1),
            (20, 4, 40, 1),
            (24, 8, 48, 1),
            (32, 8, 64, 2),
            (16, 8, 32, 0),
            (16, 4, 31, 0),
        ] {
            let mut info = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1];
            let base_offset = info.len() as u32;
            info.extend_from_slice(b"\x02int\0\x04");
            let array_offset = info.len();
            info.push(3);
            info.extend_from_slice(&base_offset.to_le_bytes());
            info.extend_from_slice(&[extent, 4, 2, outer_stride, 4, 3, inner_stride, 0, 0]);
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
            let ctx = Ctx { stride_types: Default::default(), dwarf: &dwarf, headers: Default::default(),
                supplementary_headers: Default::default(), type_headers: Default::default(), package_types: None,
                scoped_names: Default::default(), signature_scopes: Default::default(), little_endian: true,
                long_size: 8, wchar_size: 4, itanium_member_pointers: true };
            let name = type_name(&ctx, &unit, Some(gimli::UnitOffset(array_offset)), 0);
            let layouts = ctx.stride_types.borrow();
            if wrappers > 0 {
                assert!(name.starts_with("struct __lens_stride_"), "{name}");
                assert_eq!(layouts.len(), wrappers);
                if inner_stride == 8 {
                    assert!(layouts.values().any(|layout| layout.size == 8 && layout.fields[0].ty == "int"));
                    if wrappers == 2 {
                        assert!(name.ends_with("[2]"));
                        assert!(layouts.values().any(|layout| layout.size == 32 && layout.fields[0].size == 24));
                    } else {
                        assert!(name.ends_with("[2][3]"), "{name}");
                    }
                } else {
                    assert!(name.ends_with("[2]"));
                    let layout = layouts.values().next().unwrap();
                    assert_eq!(layout.size, u32::from(outer_stride));
                    assert_eq!(layout.fields[0].ty, "int[3]");
                    assert_eq!(layout.fields[0].size, 12);
                }
            } else {
                assert_eq!(name, format!("uint8_t[{extent}]"));
                assert!(layouts.is_empty());
            }
        }
    }

    #[test]
    fn padded_array_stride_retains_explicit_element_layout() {
        let abbrev: &[u8] = &[
            1, 0x11, 1, 0, 0, // compile unit
            2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0, 0, // base type
            3, 0x01, 1, 0x49, 0x13, 0x0b, 0x0b, 0x51, 0x0f, 0, 0, // array type
            4, 0x21, 0, 0x37, 0x0f, 0, 0, // subrange count
            0,
        ];
        for (stride, extent, expected) in [(4u8, 12u8, "int[3]"), (8, 24, "padded"), (8, 20, "uint8_t[20]")] {
            let mut info = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1];
            let base_offset = info.len() as u32;
            info.extend_from_slice(b"\x02int\0\x04");
            let array_offset = info.len() as u32;
            info.push(3);
            info.extend_from_slice(&base_offset.to_le_bytes());
            info.extend_from_slice(&[extent, stride, 4, 3, 0, 0]);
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
            let ctx = Ctx { stride_types: Default::default(), dwarf: &dwarf, headers: Default::default(), supplementary_headers: Default::default(), type_headers: Default::default(), package_types: None, scoped_names: Default::default(), signature_scopes: Default::default(), little_endian: true, long_size: 8, wchar_size: 4, itanium_member_pointers: true };
            let off = gimli::UnitOffset(array_offset as usize);
            let name = type_name(&ctx, &unit, Some(off), 0);
            if expected == "padded" {
                assert!(name.starts_with("struct __lens_stride_") && name.ends_with("[3]"), "{name}");
                let layouts = ctx.stride_types.borrow();
                assert_eq!(layouts.len(), 1);
                let layout = layouts.values().next().unwrap();
                assert_eq!(layout.size, 8);
                assert_eq!(layout.fields[0].ty, "int");
                assert_eq!(layout.fields[0].size, 4);
                assert_eq!(layout.fields[0].off, 0);
            } else {
                assert_eq!(name, expected);
                assert!(ctx.stride_types.borrow().is_empty());
            }
            assert_eq!(type_size(&ctx, &unit, Some(off), 0), Some(extent as u32));
        }
    }

    #[test]
    fn array_extents_use_language_default_lower_bound() {
        let abbrev: &[u8] = &[
            1, 0x11, 1, 0x13, 0x05, 0, 0, // compile unit, language
            2, 0x01, 1, 0, 0, // array
            3, 0x21, 0, 0x2f, 0x0b, 0, 0, // upper bound
            4, 0x21, 0, 0x22, 0x0d, 0x2f, 0x0b, 0, 0, // explicit bounds
            5, 0x21, 0, 0x37, 0x0b, 0, 0, // count
            6, 0x01, 1, 0x09, 0x0b, 0, 0, // explicitly ordered array
            0,
        ];
        for (language, expected) in [(0x0cu16, 5), (0x08u16, 4)] {
            let mut info = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1];
            info.extend_from_slice(&language.to_le_bytes());
            info.extend_from_slice(&[2, 3, 4, 4, 0x7e, 4, 5, 3, 0,
                6, 0, 5, 2, 5, 3, 0, 6, 1, 5, 2, 5, 3, 0, 0]);
            let length = (info.len() - 4) as u32;
            info[..4].copy_from_slice(&length.to_le_bytes());
            let dwarf = gimli::Dwarf::load(|id| {
                let bytes = match id {
                    gimli::SectionId::DebugInfo => info.as_slice(),
                    gimli::SectionId::DebugAbbrev => abbrev,
                    _ => &[],
                };
                Ok::<_, gimli::Error>(super::R::new(bytes, gimli::RunTimeEndian::Little))
            }).unwrap();
            let unit = dwarf.unit(dwarf.units().next().unwrap().unwrap()).unwrap();
            let mut dimensions = vec![Some(expected), Some(7), Some(3)];
            if language == 0x08 { dimensions.reverse(); }
            assert_eq!(super::array_dimensions(&unit, gimli::UnitOffset(14)), dimensions);
            assert_eq!(super::array_dimensions(&unit, gimli::UnitOffset(23)), vec![Some(2), Some(3)]);
            assert_eq!(super::array_dimensions(&unit, gimli::UnitOffset(30)), vec![Some(3), Some(2)]);
        }
    }

    #[test]
    fn static_member_declarations_do_not_invalidate_instance_layout() {
        // DWARF producers may use DW_TAG_member for static declarations.
        let abbrev: &[u8] = &[
            1, 0x11, 1, 0, 0,
            2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0, 0,
            3, 0x13, 1, 3, 8, 0x0b, 0x0b, 0, 0,
            4, 0x0d, 0, 3, 8, 0x49, 0x13, 0x38, 0x0b, 0, 0,
            5, 0x0d, 0, 3, 8, 0x49, 0x13, 0x3f, 0x19, 0x3c, 0x19, 0, 0,
            0,
        ];
        let mut info = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8];
        info.extend_from_slice(b"\x01\x02int\0\x04\x03Widget\0\x04");
        info.extend_from_slice(b"\x05total\0\x0c\0\0\0");
        info.extend_from_slice(b"\x04value\0\x0c\0\0\0\x00\x00\x00");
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
        type_defs(&Ctx { stride_types: Default::default(), dwarf: &dwarf, headers: Default::default(), supplementary_headers: Default::default(), type_headers: Default::default(), package_types: None, scoped_names: Default::default(), signature_scopes: Default::default(), little_endian: true, long_size: 8, wchar_size: 4, itanium_member_pointers: true },
            &unit, &mut Vec::new(), &mut layouts).unwrap();
        assert_eq!(layouts.len(), 1);
        assert_eq!(layouts[0].fields.len(), 1);
        assert_eq!(layouts[0].fields[0].name, "value");
        assert_eq!(layouts[0].fields[0].off, 0);
    }

    #[test]
    fn frame_relative_locations_preserve_cfa_and_register_bases() {
        use super::*;
        let encoding = gimli::Encoding { format: gimli::Format::Dwarf32, version: 4, address_size: 8 };
        let expression = gimli::Expression(R::new(&[gimli::DW_OP_fbreg.0, 0x78], gimli::RunTimeEndian::Little));
        assert_eq!(frame_local_expression_location(expression, encoding, Some(FrameBase::CallFrameCfa)),
            Some(DebugLocalLocation::CfaStack(-8)));
        assert_eq!(frame_local_expression_location(expression, encoding, Some(FrameBase::Register(6))),
            Some(DebugLocalLocation::FrameStack { register: 6, offset: -8 }));
        assert_eq!(frame_local_expression_location(expression, encoding, None), None);
        let direct = gimli::Expression(R::new(&[gimli::DW_OP_breg0.0 + 31, 0x08], gimli::RunTimeEndian::Little));
        assert_eq!(frame_local_expression_location(direct, encoding, None),
            Some(DebugLocalLocation::FrameStack { register: 31, offset: 8 }));
        let cfa = gimli::Expression(R::new(&[gimli::DW_OP_call_frame_cfa.0, gimli::DW_OP_consts.0,
            0x78, gimli::DW_OP_plus.0], gimli::RunTimeEndian::Little));
        assert_eq!(frame_local_expression_location(cfa, encoding, None), Some(DebugLocalLocation::CfaStack(-8)));
        let adjusted = gimli::Expression(R::new(
            &[gimli::DW_OP_fbreg.0, 0x78, gimli::DW_OP_plus_uconst.0, 0x04],
            gimli::RunTimeEndian::Little));
        assert_eq!(frame_local_expression_location(adjusted, encoding, Some(FrameBase::CallFrameCfa)),
            Some(DebugLocalLocation::CfaStack(-4)));
        for (constant, operand, operator, expected) in [
            (gimli::DW_OP_constu.0, 4, gimli::DW_OP_plus.0, -4),
            (gimli::DW_OP_constu.0, 4, gimli::DW_OP_minus.0, -12),
            (gimli::DW_OP_consts.0, 0x7c, gimli::DW_OP_plus.0, -12),
            (gimli::DW_OP_consts.0, 0x7c, gimli::DW_OP_minus.0, -4),
        ] {
            let bytes = [gimli::DW_OP_fbreg.0, 0x78, constant, operand, operator];
            let expression = gimli::Expression(R::new(&bytes, gimli::RunTimeEndian::Little));
            assert_eq!(frame_local_expression_location(expression, encoding, Some(FrameBase::CallFrameCfa)),
                Some(DebugLocalLocation::CfaStack(expected)));
        }
        let invalid = gimli::Expression(R::new(
            &[gimli::DW_OP_fbreg.0, 0x78, gimli::DW_OP_lit1.0, gimli::DW_OP_deref.0],
            gimli::RunTimeEndian::Little));
        assert_eq!(frame_local_expression_location(invalid, encoding, Some(FrameBase::CallFrameCfa)), None);
        let register_value = gimli::Expression(R::new(
            &[gimli::DW_OP_reg0.0, gimli::DW_OP_plus_uconst.0, 0x04],
            gimli::RunTimeEndian::Little));
        assert_eq!(frame_local_expression_location(register_value, encoding, None), None);
    }

    #[test]
    fn constant_locations_require_value_semantics_and_preserve_width() {
        let encoding = gimli::Encoding { format: gimli::Format::Dwarf32, version: 5, address_size: 4 };
        let decode = |bytes, endian| variable_expression_location(
            gimli::Expression(R::new(bytes, endian)), encoding, None);
        assert_eq!(decode(&[gimli::DW_OP_lit7.0, gimli::DW_OP_stack_value.0], gimli::RunTimeEndian::Little),
            Some(DebugLocalLocation::Constant { value: 7, bits: 32 }));
        assert_eq!(decode(&[gimli::DW_OP_consts.0, 0x7f, gimli::DW_OP_stack_value.0], gimli::RunTimeEndian::Little),
            Some(DebugLocalLocation::Constant { value: u32::MAX as u64, bits: 32 }));
        assert_eq!(decode(&[gimli::DW_OP_lit7.0], gimli::RunTimeEndian::Little), None);
        for endian in [gimli::RunTimeEndian::Little, gimli::RunTimeEndian::Big] {
            let expected = if endian == gimli::RunTimeEndian::Little { 0x1234 } else { 0x3412 };
            assert_eq!(decode(&[gimli::DW_OP_implicit_value.0, 2, 0x34, 0x12], endian),
                Some(DebugLocalLocation::Constant { value: expected, bits: 16 }));
        }
    }

    #[test]
    fn composite_locations_preserve_piece_sizes_and_unavailable_ranges() {
        let encoding = gimli::Encoding { format: gimli::Format::Dwarf32, version: 5, address_size: 8 };
        let bytes = [gimli::DW_OP_reg0.0 + 1, gimli::DW_OP_piece.0, 8,
            gimli::DW_OP_piece.0, 4, gimli::DW_OP_reg0.0 + 2, gimli::DW_OP_bit_piece.0, 3, 5];
        let decode = |bytes| variable_expression(gimli::Expression(R::new(bytes, gimli::RunTimeEndian::Little)), encoding, None);
        let location = decode(&bytes).unwrap();
        assert_eq!(location.storage, DebugLocalLocation::Composite);
        assert_eq!(location.pieces.len(), 3);
        assert_eq!(location.pieces[0].storage, Some(DebugLocalLocation::Register(1)));
        assert_eq!(location.pieces[0].size_bits, 64);
        assert_eq!(location.pieces[1].storage, None);
        assert_eq!(location.pieces[2].storage, Some(DebugLocalLocation::Register(2)));
        assert_eq!(location.pieces[2].bit_offset, Some(5));
        assert!(decode(&bytes[..bytes.len() - 3]).is_none());
    }

    #[test]
    fn entry_register_values_are_not_current_register_locations() {
        use super::*;
        let encoding = gimli::Encoding { format: gimli::Format::Dwarf32, version: 5, address_size: 8 };
        let bytes = [gimli::DW_OP_entry_value.0, 1, gimli::DW_OP_reg0.0 + 5, gimli::DW_OP_stack_value.0];
        let expression = gimli::Expression(R::new(&bytes, gimli::RunTimeEndian::Little));
        assert_eq!(variable_expression_location(expression, encoding, None), Some(DebugLocalLocation::EntryRegister(5)));
        assert_eq!(frame_local_expression_location(expression, encoding, None), None);
        let adjusted = [gimli::DW_OP_entry_value.0, 1, gimli::DW_OP_reg0.0 + 5,
            gimli::DW_OP_plus_uconst.0, 12, gimli::DW_OP_consts.0, 0x7c,
            gimli::DW_OP_plus.0, gimli::DW_OP_stack_value.0];
        let adjusted = gimli::Expression(R::new(&adjusted, gimli::RunTimeEndian::Little));
        assert_eq!(variable_expression_location(adjusted, encoding, None),
            Some(DebugLocalLocation::EntryRegisterOffset { register: 5, offset: 8, bits: 64 }));
        assert_eq!(frame_local_expression_location(adjusted, encoding, None), None);
        for bytes in [
            vec![gimli::DW_OP_entry_value.0, 1, gimli::DW_OP_reg0.0 + 5],
            vec![gimli::DW_OP_entry_value.0, 2, gimli::DW_OP_reg0.0 + 5, gimli::DW_OP_deref.0, gimli::DW_OP_stack_value.0],
        ] {
            let expression = gimli::Expression(R::new(&bytes, gimli::RunTimeEndian::Little));
            assert_eq!(variable_expression_location(expression, encoding, None), None);
        }
    }

    #[test]
    fn member_declarations_preserve_arrays_callbacks_and_bit_widths() {
        assert_eq!(super::member_declaration("int[3]", "values", None), "  int values[3];");
        assert_eq!(super::member_declaration("int (*)(int)", "callback", None), "  int (*callback)(int);");
        assert_eq!(super::member_declaration("unsigned int", "flags", Some(3)), "  unsigned int flags : 3;");
    }

    #[test]
    fn nested_pointer_declarators_preserve_the_identifier_position() {
        assert_eq!(named_type("int (**)(int)", "slot"), "int (**slot)(int)");
        assert_eq!(named_type("const int (**)[4]", "rows"), "const int (**rows)[4]");
        assert_eq!(named_type("int (* const *)(int)", "slot"), "int (* const *slot)(int)");
        assert_eq!(qualified_type("int (**)(int)", "const"), "int (** const)(int)");
        assert_eq!(named_type("int (*[2][3])(int)", "callbacks"), "int (*callbacks[2][3])(int)");
        assert_eq!(named_type("int (&&)[4]", "rows"), "int (&&rows)[4]");
        assert_eq!(named_type("int (&)(int)", "callback"), "int (&callback)(int)");
        assert_eq!(qualified_type("int (*[2])(int)", "const"), "int (* const[2])(int)");
    }

    #[test]
    fn recovers_subprogram_entry_from_range_list() {
        let abbrev = [
            1, 0x11, 1, 0, 0,
            2, 0x2e, 0, 3, 8, 0x55, 0x17, 0, 0,
            0,
        ];
        let mut info = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 4];
        info.extend_from_slice(b"\x01\x02split\0\0\0\0\0\0");
        let length = (info.len() - 4) as u32;
        info[..4].copy_from_slice(&length.to_le_bytes());
        let mut ranges = Vec::new();
        for value in [0x2000u32, 0x2010, 0x1000, 0x1010, 0, 0] {
            ranges.extend_from_slice(&value.to_le_bytes());
        }
        let dwarf = gimli::Dwarf::load(|id| {
            let bytes = match id {
                gimli::SectionId::DebugInfo => info.as_slice(),
                gimli::SectionId::DebugAbbrev => &abbrev,
                gimli::SectionId::DebugRanges => ranges.as_slice(),
                _ => &[],
            };
            Ok::<_, gimli::Error>(R::new(bytes, gimli::RunTimeEndian::Little))
        }).unwrap();
        let unit = dwarf.unit(dwarf.units().next().unwrap().unwrap()).unwrap();
        let mut entries = unit.entries();
        entries.next_dfs().unwrap().unwrap();
        let (_, subprogram) = entries.next_dfs().unwrap().unwrap();
        assert_eq!(subprogram_entry(&dwarf, &unit, subprogram), Some(0x1000));
    }

    #[test]
    fn preserves_qualifier_level_in_declarators() {
        assert_eq!(super::qualified_type("int *", "const"), "int * const");
        let callback = super::qualified_type("int (*)(int)", "const");
        assert_eq!(callback, "int (* const)(int)");
        assert_eq!(super::named_type(&callback, "callback"), "int (* const callback)(int)");
        assert_eq!(super::qualified_type("int", "volatile"), "volatile int");
    }

    #[test]
    fn resolves_type_references_across_compilation_units() {
        let abbrev: &[u8] = &[
            1, 0x11, 1, 0, 0,                         // compile unit
            2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0, 0,     // base type
            3, 0x13, 1, 3, 8, 0x0b, 0x0b, 0, 0,     // structure
            4, 0x0d, 0, 3, 8, 0x49, 0x10, 0x38, 0x0b, 0, 0, // member, ref_addr
            0,
        ];
        let mut info = Vec::new();
        let mut append_unit = |entries: &[u8]| {
            let start = info.len();
            info.extend_from_slice(&[0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 4]);
            info.extend_from_slice(entries);
            let length = (info.len() - start - 4) as u32;
            info[start..start + 4].copy_from_slice(&length.to_le_bytes());
        };
        append_unit(b"\x01\x02int\0\x04\0");
        append_unit(b"\x01\x03Pair\0\x04\x04value\0\x0c\0\0\0\0\0\0");
        let dwarf = gimli::Dwarf::load(|id| {
            let bytes = match id {
                gimli::SectionId::DebugInfo => info.as_slice(),
                gimli::SectionId::DebugAbbrev => abbrev,
                _ => &[],
            };
            Ok::<_, gimli::Error>(R::new(bytes, gimli::RunTimeEndian::Little))
        }).unwrap();
        let mut iter = dwarf.units();
        let first = iter.next().unwrap().unwrap();
        let second = iter.next().unwrap().unwrap();
        let headers = vec![
            (first.offset().as_debug_info_offset().unwrap().0, first),
            (second.offset().as_debug_info_offset().unwrap().0, second),
        ];
        let unit = dwarf.unit(second).unwrap();
        let c = Ctx { stride_types: Default::default(), dwarf: &dwarf, headers: std::sync::Arc::new(headers), supplementary_headers: Default::default(), type_headers: Default::default(), package_types: None, scoped_names: Default::default(), signature_scopes: Default::default(), little_endian: true, long_size: 4, wchar_size: 4, itanium_member_pointers: true };
        let mut layouts = Vec::new();
        type_defs(&c, &unit, &mut Vec::new(), &mut layouts).unwrap();
        assert_eq!(layouts.len(), 1);
        assert_eq!(layouts[0].fields[0].ty, "int");
        assert_eq!(layouts[0].fields[0].size, 4);
    }
    use super::*;

    #[test]
    fn supplementary_headers_validate_flags_lengths_and_endianness() {
        assert_eq!(supplementary_link(b"\x05\0\0shared\0\x02ab", true), Some((false, "shared", &b"ab"[..])));
        assert_eq!(supplementary_link(b"\0\x05\x01\0\0", false), Some((true, "", &b""[..])));
        for invalid in [&b"\x04\0\0shared\0\0"[..], &b"\x05\0\x02x\0\0"[..],
            &b"\x05\0\x01name\0\0"[..], &b"\x05\0\0x\0\x03ab"[..],
            &b"\x05\0\0x\0\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"[..]] {
            assert!(supplementary_link(invalid, true).is_none());
        }
    }

    #[test]
    fn resolves_supplementary_strings_and_nested_die_references() {
        fn info(entries: &[u8]) -> Vec<u8> {
            let mut bytes = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 4];
            bytes.extend_from_slice(entries);
            let len = (bytes.len() - 4) as u32;
            bytes[..4].copy_from_slice(&len.to_le_bytes());
            bytes
        }
        let abbrev = [1, 0x11, 1, 0, 0, 2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0, 0,
            3, 0x0f, 0, 0x49, 0x13, 0, 0, 0];
        let primary_info = info(b"\x01\0");
        let shared_info = info(b"\x01\x02int\0\x04\x03\x0c\0\0\0\0");
        let load = |shared: bool| {
            gimli::Dwarf::load(|id| {
                let bytes = match id {
                    gimli::SectionId::DebugInfo => if shared { shared_info.as_slice() } else { primary_info.as_slice() },
                    gimli::SectionId::DebugAbbrev => &abbrev,
                    gimli::SectionId::DebugStr if shared => b"shared_name\0",
                    _ => &[],
                };
                Ok::<_, gimli::Error>(R::new(bytes, gimli::RunTimeEndian::Little))
            }).unwrap()
        };
        let mut dwarf = load(false);
        dwarf.set_sup(load(true));
        let header = dwarf.units().next().unwrap().unwrap();
        let unit = dwarf.unit(header).unwrap();
        let c = Ctx { stride_types: Default::default(), dwarf: &dwarf, headers: std::sync::Arc::new(vec![(0, header)]), supplementary_headers: Default::default(), type_headers: Default::default(), package_types: None, scoped_names: Default::default(), signature_scopes: Default::default(), little_endian: true,
            long_size: 4, wchar_size: 4, itanium_member_pointers: true };
        let target = AttributeValue::DebugInfoRefSup(gimli::DebugInfoOffset(18));
        assert_eq!(type_name_ref(&c, &unit, Some(target), 0), "int *");
        assert_eq!(attr_string(&c, &unit, AttributeValue::DebugStrRefSup(gimli::DebugStrOffset(0))).as_deref(), Some("shared_name"));
        assert!(type_name_ref(&c, &unit, Some(AttributeValue::DebugInfoRefSup(gimli::DebugInfoOffset(999))), 0) == "void");
    }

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
        for form in [gimli::DW_FORM_ref4.0 as u8, gimli::DW_FORM_ref_addr.0 as u8] {
          let mut abbrev = abbrev.to_vec();
          let type_form = abbrev.windows(2).position(|pair| pair == [0x49, 0x13]).unwrap() + 1;
          abbrev[type_form] = form;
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
                    gimli::SectionId::DebugAbbrev => abbrev.as_slice(),
                    _ => &[],
                };
                Ok::<_, gimli::Error>(R::new(bytes, gimli::RunTimeEndian::Little))
            }).unwrap();
            let unit = dwarf.unit(dwarf.units().next().unwrap().unwrap()).unwrap();
            let mut layouts = Vec::new();
            type_defs(&Ctx { stride_types: Default::default(), dwarf: &dwarf, headers: Default::default(), supplementary_headers: Default::default(), type_headers: Default::default(), package_types: None, scoped_names: Default::default(), signature_scopes: Default::default(), little_endian: true, long_size: 8, wchar_size: 4, itanium_member_pointers: true }, &unit, &mut Vec::new(), &mut layouts).unwrap();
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
    }

    #[test]
    fn no_dwarf_in_garbage() {
        assert!(extract(b"not an object file").is_none());
    }
}
