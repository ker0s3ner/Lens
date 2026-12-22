//! Reads a program file (ELF, PE, Mach-O, or plain bytes) into a simple memory image.

use goblin::Object;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

mod coff;

// ELF for Arm defines these Thumb-16 relocation numbers.
const ARM_THM_JUMP11: u32 = 102;
const ARM_THM_JUMP8: u32 = 103;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Arch {
    X16,
    X86,
    X64,
    Arm64,
    Arm32,
    Thumb,
    RiscV32,
    RiscV64,
    Mips32,
    Mips64,
    Ppc32,
    Ppc64,
    M68k,
    /// Motorola 6809 CPU family for raw firmware/code analysis.
    M680x,
    Sparc32,
    Sparc64,
    SysZ64,
    /// 64-bit extended Berkeley Packet Filter bytecode in ELF objects.
    Bpf,
    Other,
}

impl Arch {
    pub fn is_x86(self) -> bool {
        matches!(self, Arch::X16 | Arch::X86 | Arch::X64)
    }
    pub fn bits(self) -> u32 {
        match self {
            Arch::X16 | Arch::M680x => 16,
            Arch::X86 | Arch::Arm32 | Arch::Thumb | Arch::RiscV32 | Arch::Mips32 | Arch::Ppc32 | Arch::M68k | Arch::Sparc32 => 32,
            _ => 64,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Arch::X16 => "x86 (16-bit)",
            Arch::X86 => "x86 (32-bit)",
            Arch::X64 => "x86-64",
            Arch::Arm64 => "ARM64",
            Arch::Arm32 => "ARM (32-bit)",
            Arch::Thumb => "ARM Thumb",
            Arch::RiscV32 => "RISC-V 32",
            Arch::RiscV64 => "RISC-V 64",
            Arch::Mips32 => "MIPS32",
            Arch::Mips64 => "MIPS64",
            Arch::Ppc32 => "PowerPC",
            Arch::Ppc64 => "PowerPC 64",
            Arch::M68k => "Motorola 68000",
            Arch::M680x => "Motorola 6809",
            Arch::Sparc32 => "SPARC V8",
            Arch::Sparc64 => "SPARC V9",
            Arch::SysZ64 => "IBM SystemZ 64",
            Arch::Bpf => "eBPF",
            Arch::Other => "unknown",
        }
    }
    pub fn all() -> [Arch; 18] {
        [Arch::X64, Arch::X86, Arch::X16, Arch::Arm64, Arch::Arm32, Arch::Thumb, Arch::RiscV64, Arch::RiscV32, Arch::Mips32, Arch::Mips64, Arch::Ppc32, Arch::Ppc64, Arch::M68k, Arch::M680x, Arch::Sparc64, Arch::Sparc32, Arch::SysZ64, Arch::Bpf]
    }
    /// Fixed instruction size, when the architecture has one.
    pub fn fixed_width(self) -> Option<u64> {
        match self {
            Arch::Arm64 | Arch::Arm32 | Arch::Mips32 | Arch::Mips64 | Arch::Ppc32 | Arch::Ppc64 | Arch::Sparc32 | Arch::Sparc64 => Some(4),
            Arch::Bpf => Some(8),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Segment {
    pub name: String,
    pub start: u64,
    /// Owned or edited bytes. Parsed file-backed sections read from `Binary::file_data` until edited.
    pub data: Arc<Vec<u8>>,
    /// Size in memory (may exceed file-backed bytes for zero-filled sections).
    pub size: u64,
    /// Number of bytes backed by the source file (may be smaller than `size`).
    pub file_len: u64,
    pub exec: bool,
    pub write: bool,
    pub file_offset: Option<u64>,
}

impl Segment {
    pub fn end(&self) -> u64 {
        self.start.saturating_add(self.size)
    }
    pub fn contains(&self, a: u64) -> bool {
        a >= self.start && a < self.end()
    }
}

// Zero-filled memory (BSS and virtual padding) is represented by the segment's
// logical size. Reads from it use this shared chunk instead of allocating up
// to MAX_ZERO_FILL bytes for every section.
static ZERO_FILL: [u8; 1024 * 1024] = [0; 1024 * 1024];
const MAX_MATERIALIZED_ZERO_FILL: usize = 64 * 1024 * 1024;

/// Return a file-backed range only when the complete declared extent exists.
/// Truncating to EOF makes malformed section tables look like valid short data
/// and can hide corruption in large inputs.
fn checked_file_range(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    let end = start.checked_add(len)?;
    bytes.get(start..end)
}

fn note_invalid_file_range(bin: &mut Binary, message: String) {
    const LIMIT: usize = 64;
    const SUPPRESSED: &str = "Additional invalid file ranges were omitted from the loader notes.";
    if bin.notes.len() < LIMIT {
        bin.notes.push(message);
    } else if !bin.notes.iter().any(|note| note == SUPPRESSED) {
        bin.notes.push(SUPPRESSED.into());
    }
}

#[derive(Clone, Debug)]
pub struct Import {
    /// Address of the pointer slot (GOT / IAT / lazy pointer).
    pub slot: u64,
    pub name: String,
    pub library: String,
    /// GNU ELF symbol version, when recorded in the dynamic version tables.
    pub version: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Export {
    pub addr: u64,
    pub name: String,
    pub version: Option<String>,
    /// GNU versioned exports distinguish the default (@@) from non-default (@).
    pub default_version: Option<bool>,
    /// PE export forwarder target, such as `KERNEL32.Sleep` or `OTHER.#12`.
    /// The address then points to a forwarder string in the export directory.
    pub forwarder: Option<String>,
    /// PE export ordinal, including entries without an exported name.
    pub ordinal: Option<u32>,
}

#[derive(Clone)]
pub struct Binary {
    pub path: String,
    /// Metadata identity of the source when it was loaded.
    pub source_stamp: Option<String>,
    pub file_name: String,
    pub format: String,
    pub arch: Arch,
    pub arch_name: String,
    pub entry: Option<u64>,
    pub segments: Vec<Segment>,
    /// Ranges inside executable sections that Mach-O marks as embedded data.
    pub data_ranges: Vec<(u64, u64)>,
    /// ELF ARM mapping-symbol ranges. Each range has its own instruction state.
    pub arm_modes: Vec<(u64, u64, Arch)>,
    /// Function-like symbols (address, name).
    pub symbols: Vec<(u64, String)>,
    /// Data symbols (address, name).
    pub data_symbols: Vec<(u64, String)>,
    /// Validated debug-info global data types from CodeView/PDB, DWARF/BTF, and related formats.
    pub debug_data_types: Vec<(u64, String)>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub libraries: Vec<String>,
    pub file_size: u64,
    /// Shared source image for parsed formats; file-backed segments refer into it by offset.
    pub file_data: Arc<Vec<u8>>,
    pub notes: Vec<String>,
    /// CPU parts found in a universal (fat) Mach-O, e.g. ["x86_64", "arm64"].
    pub slices: Vec<String>,
    pub big_endian: bool,
    /// RISC-V ELF EF_RISCV_FLOAT_ABI bits (0=soft, 2=single, 4=double, 6=quad).
    pub riscv_float_abi: u8,
    /// AArch32 ELF hard-float ABI flag; zero keeps base AAPCS core-register passing.
    pub arm_float_abi: u8,
    /// Name of the part opened from a universal file ("" otherwise).
    pub slice: String,
    /// Where this program starts inside its file (non-zero for one part of a universal Mach-O).
    pub file_base: u64,
    /// Function starts found in unwind / function-start tables (no names).
    pub func_hints: Vec<u64>,
    /// C prototypes taken from DWARF debug info (one per line).
    pub debug_protos: String,
    /// DWARF signatures keyed by entry address, including overloaded methods.
    pub debug_function_protos: HashMap<u64, crate::protos::Proto>,
    /// Procedure names marked never-returning by CodeView/PDB.
    pub debug_noreturn: Vec<String>,
    /// struct / union / enum definitions from DWARF, as C text.
    pub debug_types: String,
    /// Struct/union/enum layouts reconstructed from DWARF member offsets.
    pub debug_structs: Vec<crate::types::StructDef>,
    /// DWARF/PDB locals with supported x86 stack and architecture-mapped register locations.
    pub debug_locals: Vec<crate::dwarf::DebugLocal>,
    pub debug_variables: Vec<crate::dwarf::DebugVariable>,
    pub debug_source_lines: Vec<crate::dwarf::DebugSourceLine>,
}

fn is_elf_function_type(ty: u8) -> bool {
    ty == goblin::elf::sym::STT_FUNC || ty == goblin::elf::sym::STT_GNU_IFUNC
}

/// Read GNU version metadata through PT_DYNAMIC when section headers are absent.
#[derive(Default)]
struct DynamicElfVersions {
    symbols: Option<u64>,
    required: std::collections::HashMap<u16, (String, String)>,
    defined: std::collections::HashMap<u16, String>,
}

fn dynamic_elf_versions(bin: &Binary, elf: &goblin::elf::Elf) -> DynamicElfVersions {
    use goblin::elf::dynamic::{DT_VERDEF, DT_VERDEFNUM, DT_VERNEED, DT_VERNEEDNUM, DT_VERSYM};
    let mut result = DynamicElfVersions::default();
    let Some(dynamic) = &elf.dynamic else { return result };
    let tag = |key| dynamic.dyns.iter().find(|entry| entry.d_tag == key).map(|entry| entry.d_val);
    result.symbols = tag(DT_VERSYM);
    let u16_at = |address: u64| -> Option<u16> {
        let bytes: [u8; 2] = bin.read(address, 2).try_into().ok()?;
        Some(if bin.big_endian { u16::from_be_bytes(bytes) } else { u16::from_le_bytes(bytes) })
    };
    let u32_at = |address: u64| -> Option<u32> {
        let bytes: [u8; 4] = bin.read(address, 4).try_into().ok()?;
        Some(if bin.big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) })
    };
    if let Some(mut address) = tag(DT_VERNEED) {
        let count = tag(DT_VERNEEDNUM).unwrap_or(0).min(65_536);
        let mut budget = 65_536usize;
        for _ in 0..count {
            if u16_at(address) != Some(1) { break; }
            let Some(count) = address.checked_add(2).and_then(u16_at) else { break };
            let Some(file) = address.checked_add(4).and_then(u32_at) else { break };
            let Some(aux) = address.checked_add(8).and_then(u32_at) else { break };
            let Some(next) = address.checked_add(12).and_then(u32_at) else { break };
            let library = elf.dynstrtab.get_at(file as usize);
            let mut cursor = address.checked_add(u64::from(aux));
            for _ in 0..count {
                if budget == 0 { break; }
                budget -= 1;
                let Some(at) = cursor else { break };
                let Some(index) = at.checked_add(6).and_then(u16_at) else { break };
                let Some(name) = at.checked_add(8).and_then(u32_at).and_then(|n| elf.dynstrtab.get_at(n as usize)) else { break };
                if let Some(library) = library {
                    result.required.insert(index & 0x7fff, (library.to_string(), name.to_string()));
                }
                let Some(next) = at.checked_add(12).and_then(u32_at) else { break };
                if next == 0 { break; }
                cursor = at.checked_add(u64::from(next));
            }
            if next == 0 || budget == 0 { break; }
            let Some(next_address) = address.checked_add(u64::from(next)) else { break };
            address = next_address;
        }
    }
    if let Some(mut address) = tag(DT_VERDEF) {
        for _ in 0..tag(DT_VERDEFNUM).unwrap_or(0).min(65_536) {
            if u16_at(address) != Some(1) { break; }
            let Some(index) = address.checked_add(4).and_then(u16_at) else { break };
            let Some(aux) = address.checked_add(12).and_then(u32_at) else { break };
            let Some(next) = address.checked_add(16).and_then(u32_at) else { break };
            if index > 1 {
                if let Some(name) = address.checked_add(u64::from(aux)).and_then(u32_at)
                    .and_then(|n| elf.dynstrtab.get_at(n as usize))
                { result.defined.insert(index & 0x7fff, name.to_string()); }
            }
            if next == 0 { break; }
            let Some(next_address) = address.checked_add(u64::from(next)) else { break };
            address = next_address;
        }
    }
    result
}

fn elf_symbol_version(
    bin: &Binary, elf: &goblin::elf::Elf, dynamic: &DynamicElfVersions, index: usize,
) -> Option<(u16, bool)> {
    if let Some(version) = elf.versym.as_ref().and_then(|versions| versions.get_at(index)) {
        return Some((version.version(), version.is_hidden()));
    }
    let address = dynamic.symbols?.checked_add(u64::try_from(index).ok()?.checked_mul(2)?)?;
    let bytes: [u8; 2] = bin.read(address, 2).try_into().ok()?;
    let raw = if bin.big_endian { u16::from_be_bytes(bytes) } else { u16::from_le_bytes(bytes) };
    Some((raw & 0x7fff, raw & 0x8000 != 0))
}

impl Binary {
    pub fn arch_at(&self, address: u64) -> Arch {
        let end = self.arm_modes.partition_point(|(start, _, _)| *start <= address);
        end.checked_sub(1).and_then(|i| self.arm_modes.get(i))
            .filter(|(_, limit, _)| address < *limit).map(|(_, _, arch)| *arch).unwrap_or(self.arch)
    }

    pub fn source_line(&self, address: u64) -> Option<&crate::dwarf::DebugSourceLine> {
        let end = self.debug_source_lines.partition_point(|line| line.start <= address);
        self.debug_source_lines[..end].iter().rev().take(64).find(|line| address < line.end)
    }
    pub fn segment_of(&self, a: u64) -> Option<&Segment> {
        // Segments are address-sorted after loading. Start at the last segment
        // whose base is not above `a`; reverse scanning handles overlapping
        // sections while avoiding a full scan for every decoded instruction.
        let end = self.segments.partition_point(|s| s.start <= a);
        self.segments[..end].iter().rev().find(|s| s.contains(a))
    }
    /// Returns the currently visible file-backed bytes for a segment. Unmodified
    /// parsed segments borrow the shared source image; edited/raw segments use
    /// their copy-on-write storage.
    pub fn segment_bytes<'a>(&'a self, segment: &'a Segment) -> &'a [u8] {
        if !segment.data.is_empty() || segment.file_len == 0 {
            return &segment.data;
        }
        let Some(offset) = segment.file_offset
            .and_then(|offset| self.file_base.checked_add(offset))
            .and_then(|offset| usize::try_from(offset).ok()) else {
            return &[];
        };
        let Some(length) = usize::try_from(segment.file_len).ok() else { return &[]; };
        let Some(end) = offset.checked_add(length) else { return &[]; };
        self.file_data.get(offset..end).unwrap_or(&[])
    }
    pub fn read(&self, a: u64, len: usize) -> &[u8] {
        if let Some(s) = self.segment_of(a) {
            let Some(off) = a.checked_sub(s.start).and_then(|off| usize::try_from(off).ok()) else {
                return &[];
            };
            let data = self.segment_bytes(s);
            if off < data.len() {
                let end = off.saturating_add(len).min(data.len());
                return &data[off..end];
            }
            if off < usize::try_from(s.size).unwrap_or(usize::MAX) {
                let remaining = usize::try_from(s.size).unwrap_or(usize::MAX) - off;
                return &ZERO_FILL[..len.min(remaining).min(ZERO_FILL.len())];
            }
        }
        &[]
    }
    /// Read up to `len` bytes from a virtual segment, joining file-backed data
    /// and zero-fill into one owned buffer. The result stops at the segment end.
    pub fn read_bytes(&self, a: u64, len: usize) -> Vec<u8> {
        let Some(segment) = self.segment_of(a) else { return Vec::new() };
        let Some(offset) = a.checked_sub(segment.start).and_then(|n| usize::try_from(n).ok()) else {
            return Vec::new();
        };
        let Ok(size) = usize::try_from(segment.size) else { return Vec::new() };
        if offset >= size { return Vec::new(); }
        let count = len.min(size - offset);
        let mut bytes = vec![0; count];
        let data = self.segment_bytes(segment);
        if offset < data.len() {
            let backed = count.min(data.len() - offset);
            bytes[..backed].copy_from_slice(&data[offset..offset + backed]);
        }
        bytes
    }
    /// Write bytes into the mapped image, materializing virtual zero-fill only
    /// when edited and preserving the loader's former 64 MiB materialization cap.
    pub fn write(&mut self, a: u64, bytes: &[u8]) -> bool {
        if bytes.is_empty() { return true; }
        let end = self.segments.partition_point(|segment| segment.start <= a);
        let Some(index) = self.segments[..end].iter().rposition(|segment| segment.contains(a)) else {
            return false;
        };
        let Some(offset) = a.checked_sub(self.segments[index].start).and_then(|n| usize::try_from(n).ok()) else {
            return false;
        };
        let Some(write_end) = offset.checked_add(bytes.len()) else { return false };
        let source = self.file_data.clone();
        let file_base = self.file_base;
        let segment = &mut self.segments[index];
        if u64::try_from(write_end).map_or(true, |end| end > segment.size) { return false; }
        let old_len = segment.data.len().max(usize::try_from(segment.file_len).unwrap_or(usize::MAX));
        if write_end > old_len && write_end > MAX_MATERIALIZED_ZERO_FILL { return false; }
        if segment.data.is_empty() && segment.file_len > 0 {
            let Some(source_offset) = segment.file_offset
                .and_then(|offset| file_base.checked_add(offset))
                .and_then(|offset| usize::try_from(offset).ok()) else { return false; };
            let Some(file_len) = usize::try_from(segment.file_len).ok() else { return false; };
            let Some(source_end) = source_offset.checked_add(file_len) else { return false; };
            let Some(initial) = source.get(source_offset..source_end) else { return false; };
            let new_len = file_len.max(write_end);
            let mut materialized = Vec::with_capacity(new_len);
            materialized.extend_from_slice(initial);
            materialized.resize(new_len, 0);
            segment.data = Arc::new(materialized);
        }
        let data = Arc::make_mut(&mut segment.data);
        if write_end > data.len() {
            data.resize(write_end, 0);
        }
        data[offset..write_end].copy_from_slice(bytes);
        true
    }
    pub fn byte(&self, a: u64) -> Option<u8> {
        self.read(a, 1).first().copied()
    }
    pub fn is_mapped(&self, a: u64) -> bool {
        self.segment_of(a).is_some()
    }
    pub fn is_exec(&self, a: u64) -> bool {
        self.segment_of(a).map(|s| s.exec).unwrap_or(false)
            && !self.is_marked_data(a)
    }
    pub fn is_marked_data(&self, a: u64) -> bool {
        let ix = self.data_ranges.partition_point(|(start, _)| *start <= a);
        ix.checked_sub(1).and_then(|i| self.data_ranges.get(i)).is_some_and(|(_, end)| a < *end)
    }
    pub fn read_ptr(&self, a: u64) -> Option<u64> {
        let w = (self.arch.bits() / 8) as usize;
        if w == 0 || w > 8 { return None; }
        let segment = self.segment_of(a)?;
        let offset = usize::try_from(a.checked_sub(segment.start)?).ok()?;
        let size = usize::try_from(segment.size).ok()?;
        if offset.checked_add(w)? > size { return None; }
        let mut bytes = [0; 8];
        let data = self.segment_bytes(segment);
        if offset < data.len() {
            let backed = w.min(data.len() - offset);
            bytes[..backed].copy_from_slice(&data[offset..offset + backed]);
        }
        self.read_ptr_bytes(&bytes[..w])
    }
    pub(crate) fn read_ptr_bytes(&self, b: &[u8]) -> Option<u64> {
        let w = (self.arch.bits() / 8) as usize;
        if b.len() < w {
            return None;
        }
        Some(match (w, self.big_endian) {
            (2, false) => u16::from_le_bytes(b[..2].try_into().ok()?) as u64,
            (2, true) => u16::from_be_bytes(b[..2].try_into().ok()?) as u64,
            (4, false) => u32::from_le_bytes(b.try_into().ok()?) as u64,
            (4, true) => u32::from_be_bytes(b.try_into().ok()?) as u64,
            (_, false) => u64::from_le_bytes(b.try_into().ok()?),
            (_, true) => u64::from_be_bytes(b.try_into().ok()?),
        })
    }
    pub fn bitness(&self) -> u32 {
        self.arch.bits()
    }
    pub fn min_addr(&self) -> u64 {
        self.segments.iter().map(|s| s.start).min().unwrap_or(0)
    }
    pub fn max_addr(&self) -> u64 {
        self.segments.iter().map(|s| s.end()).max().unwrap_or(0)
    }
}

/// Which part of a universal (fat) Mach-O to open, e.g. "arm64". Set before calling `load`.
pub static SLICE_PREF: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn clean_symbol(name: &str) -> String {
    name.to_string()
}

/// Value of `<key>CFBundleExecutable</key><string>…</string>` in an XML Info.plist.
fn bundle_executable(plist: &Path) -> Option<String> {
    let text = std::fs::read_to_string(plist).ok()?;
    let k = text.find("<key>CFBundleExecutable</key>")?;
    let rest = &text[k..];
    let s = rest.find("<string>")? + "<string>".len();
    let e = rest[s..].find("</string>")?;
    Some(rest[s..s + e].trim().to_string())
}

fn looks_like_program(p: &Path) -> bool {
    use std::io::Read;
    let mut b = [0u8; 4];
    let Ok(mut f) = std::fs::File::open(p) else { return false };
    if f.read_exact(&mut b).is_err() {
        return false;
    }
    matches!(
        b,
        [0x7f, b'E', b'L', b'F'] | [b'M', b'Z', _, _] | [0xcf, 0xfa, 0xed, 0xfe] | [0xce, 0xfa, 0xed, 0xfe] | [0xca, 0xfe, 0xba, 0xbe]
    )
}

/// The biggest program file in a folder (a few levels deep).
fn biggest_program(dir: &Path, depth: u32, best: &mut Option<(u64, PathBuf)>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
        if md.is_dir() {
            if depth > 0 {
                biggest_program(&p, depth - 1, best);
            }
        } else if md.is_file() && md.len() > 1024 && best.as_ref().map(|b| md.len() > b.0).unwrap_or(true) && looks_like_program(&p) {
            *best = Some((md.len(), p));
        }
    }
}

/// Turns a folder (a macOS .app bundle or an install folder) into the program file inside it.
fn resolve_program(path: &Path, depth: u32) -> Result<PathBuf, String> {
    if !path.is_dir() {
        return Ok(path.to_path_buf());
    }
    if depth > 4 {
        return Err("This folder nests too many apps inside each other.".into());
    }
    let contents = path.join("Contents");
    if let Some(exe) = bundle_executable(&contents.join("Info.plist")) {
        // Usually Contents/MacOS/<name>; some apps point at a path relative to Contents.
        for cand in [contents.join("MacOS").join(&exe), contents.join(&exe)] {
            if cand.exists() {
                return resolve_program(&cand, depth + 1);
            }
        }
    }
    let mut best = None;
    let macos = contents.join("MacOS");
    if macos.is_dir() {
        biggest_program(&macos, 1, &mut best);
    }
    if best.is_none() {
        biggest_program(path, 4, &mut best);
    }
    best.map(|b| b.1).ok_or_else(|| {
        "This is a folder, and no program file (Windows, Linux or Mac) was found inside it. Pick the program file itself.".into()
    })
}

pub fn source_stamp(path: &str) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    let modified = metadata.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(format!("{}:{}", metadata.len(), modified.as_nanos()))
}

pub fn load(path: &str) -> Result<Binary, String> {
    let picked = Path::new(path);
    let real = resolve_program(picked, 0)?;
    let resolved_note = (real != picked).then(|| {
        let inside = picked.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let shown = real.strip_prefix(picked).unwrap_or(&real).display().to_string();
        format!("{inside} is a folder; opened the main program inside it: {shown}")
    });
    let path = real.to_str().ok_or("The file's path can't be read as text.")?;
    let source_stamp = source_stamp(path);
    let bytes = Arc::new(std::fs::read(path).map_err(|e| format!("Couldn't read the file: {e}"))?);
    if source_stamp != self::source_stamp(path) {
        return Err("The file changed while it was being read. Open it again.".into());
    }
    let file_size = bytes.len() as u64;
    let file_name = std::path::Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string());
    let mut bin = Binary {
        path: path.to_string(),
        source_stamp,
        file_name,
        format: String::new(),
        arch: Arch::Other,
        arch_name: String::new(),
        entry: None,
        segments: vec![],
        data_ranges: vec![],
        arm_modes: vec![],
        symbols: vec![],
        data_symbols: vec![],
        debug_data_types: vec![],
        imports: vec![],
        exports: vec![],
        libraries: vec![],
        file_size,
        file_data: bytes.clone(),
        notes: resolved_note.into_iter().collect(),
        slices: vec![],
        big_endian: false,
        riscv_float_abi: 0,
        arm_float_abi: 0,
        slice: String::new(),
        file_base: 0,
        func_hints: vec![],
        debug_protos: String::new(),
        debug_function_protos: HashMap::new(),
        debug_noreturn: vec![],
        debug_types: String::new(),
        debug_structs: vec![],
        debug_locals: vec![],
        debug_variables: vec![],
        debug_source_lines: vec![],
    };
    match Object::parse(bytes.as_slice()) {
        _ if matches!(object::FileKind::parse(bytes.as_slice()), Ok(object::FileKind::CoffBig)) => {
            coff::load(&mut bin, bytes.as_slice())?;
        }
        Ok(Object::Elf(elf)) => {
            load_elf(&mut bin, &elf, bytes.as_slice());
        }
        Ok(Object::PE(pe)) => {
            load_pe(&mut bin, &pe, bytes.as_slice());
            if matches!(bin.arch, Arch::X64 | Arch::Arm64 | Arch::Arm32 | Arch::Thumb) {
                let directory = pe.header.optional_header.as_ref()
                    .and_then(|header| header.data_directories.get_exception_table())
                    .filter(|entry| entry.virtual_address != 0 && entry.size != 0)
                    .map(|entry| (entry.virtual_address, entry.size));
                let starts = crate::hints::pe_pdata(&bin, pe.image_base as u64, directory);
                bin.func_hints.extend(starts);
                bin.func_hints.sort_unstable();
                bin.func_hints.dedup();
            }
        }
        Ok(Object::COFF(_)) => coff::load(&mut bin, bytes.as_slice())?,
        Ok(Object::Mach(mach)) => load_mach(&mut bin, mach, bytes.as_slice())?,
        _ => {}
    }
    if bin.format.is_empty() {
        // Retain raw inputs directly in their segment without copying the source image.
        load_raw(&mut bin);
    } else {
        // Parsed segments refer to the shared source image by file offset.
    }
    crate::dwarf::apply(&mut bin);
    bin.symbols.sort();
    bin.symbols.dedup_by_key(|s| s.0);
    bin.segments.sort_by_key(|s| s.start);
    Ok(bin)
}

/// CPU, endianness and base address to use for files that aren't a known program format.
pub static RAW_PREF: std::sync::Mutex<Option<(Arch, bool, u64)>> = std::sync::Mutex::new(None);
pub static RAW_ENTRY_PREF: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);

fn load_raw(bin: &mut Binary) {
    let pref = RAW_PREF.lock().ok().and_then(|g| *g);
    let entry = RAW_ENTRY_PREF.lock().ok().and_then(|g| *g);
    let (arch, big, base) = pref.unwrap_or((Arch::X64, false, 0));
    bin.format = "Raw binary".into();
    bin.arch = arch;
    bin.big_endian = big;
    bin.arch_name = if pref.is_some() { arch.name().to_string() } else { "x86-64 (assumed)".into() };
    let requested_entry = entry.unwrap_or(base);
    // Thumb function pointers carry bit 0 as the instruction-set mode flag;
    // it is not part of the byte address used to read or decode the code.
    bin.entry = Some(if arch == Arch::Thumb { requested_entry & !1 } else { requested_entry });
    bin.notes.push(if pref.is_some() {
        format!("Loaded as raw {} code at {base:X}, entry at {:X}{}.", arch.name(), requested_entry, if arch == Arch::Thumb && requested_entry & 1 != 0 { " (Thumb mode bit normalized)" } else { "" })
    } else {
        "The file format wasn't recognised; it was loaded as raw x86-64 code at address 0. Use Tools > Hex to Code to pick another CPU.".into()
    });
    let raw_data = bin.file_data.clone();
    let raw_size = raw_data.len() as u64;
    bin.segments.push(Segment {
        name: "RAW".into(),
        start: base,
        size: raw_size,
        file_len: raw_size,
        data: raw_data,
        exec: true,
        write: false,
        file_offset: Some(0),
    });
    bin.segments.sort_by_key(|s| s.start);
}

fn load_elf(bin: &mut Binary, elf: &goblin::elf::Elf, bytes: &[u8]) {
    use goblin::elf::header::*;
    use goblin::elf::section_header::*;
    let relocatable = elf.header.e_type == ET_REL;
    // ELF psABI EF_RISCV_FLOAT_ABI mask: 0 is soft-float, nonzero is a
    // floating-point register calling convention (single/double/quad).
    bin.riscv_float_abi = if elf.header.e_machine == EM_RISCV { (elf.header.e_flags & 0x6) as u8 } else { 0 };
    // EF_ARM_ABI_FLOAT_HARD selects the VFP variant of AAPCS32.
    bin.arm_float_abi = if elf.header.e_machine == EM_ARM && elf.header.e_flags & 0x400 != 0 { 1 } else { 0 };
    bin.format = format!(
        "ELF{} {}",
        if elf.is_64 { "64" } else { "32" },
        match elf.header.e_type {
            ET_EXEC => "executable",
            ET_DYN => "shared object",
            ET_REL => "object file",
            ET_CORE => "core dump",
            _ => "file",
        }
    );
    match elf.header.e_machine {
        EM_X86_64 => {
            bin.arch = Arch::X64;
            bin.arch_name = "x86-64".into()
        }
        EM_386 => {
            bin.arch = Arch::X86;
            bin.arch_name = "x86 (32-bit)".into()
        }
        EM_AARCH64 => bin.arch = Arch::Arm64,
        EM_ARM => bin.arch = Arch::Arm32,
        EM_RISCV => bin.arch = if elf.is_64 { Arch::RiscV64 } else { Arch::RiscV32 },
        EM_MIPS => bin.arch = if elf.is_64 { Arch::Mips64 } else { Arch::Mips32 },
        EM_PPC => bin.arch = Arch::Ppc32,
        EM_PPC64 => bin.arch = Arch::Ppc64,
        goblin::elf::header::EM_68K => { bin.arch = Arch::M68k; bin.arch_name = "Motorola 68000".into(); },
        goblin::elf::header::EM_SPARC | goblin::elf::header::EM_SPARC32PLUS => bin.arch = Arch::Sparc32,
        goblin::elf::header::EM_SPARCV9 => bin.arch = Arch::Sparc64,
        goblin::elf::header::EM_S390 if elf.is_64 => bin.arch = Arch::SysZ64,
        247 => { bin.arch = Arch::Bpf; bin.arch_name = "eBPF".into(); },
        _ => {}
    }
    bin.big_endian = !elf.little_endian;
    if elf.header.e_machine == EM_ARM {
        // ELF mapping symbols identify instruction state. Use Thumb decoding
        // only when all mapped code is Thumb.
        let mut arm = false;
        let mut thumb = false;
        for sym in &elf.syms {
            let Some(section) = elf.section_headers.get(sym.st_shndx as usize) else { continue };
            if section.sh_flags as u32 & SHF_EXECINSTR == 0 { continue; }
            let name = elf.strtab.get_at(sym.st_name).unwrap_or("");
            arm |= name == "$a" || name.starts_with("$a.");
            thumb |= name == "$t" || name.starts_with("$t.");
        }
        if thumb && !arm { bin.arch = Arch::Thumb; }
    }
    if bin.arch != Arch::X64 && bin.arch != Arch::X86 {
        bin.arch_name = if bin.arch == Arch::Other {
            goblin::elf::header::machine_to_str(elf.header.e_machine).to_string()
        } else {
            bin.arch.name().to_string()
        };
    }
    bin.entry = if elf.entry != 0 {
        Some(if matches!(bin.arch, Arch::Arm32 | Arch::Thumb) { elf.entry & !1 } else { elf.entry })
    } else { None };
    let mut section_bases = vec![None; elf.section_headers.len()];
    let mut next_object_addr = 0x1000_0000u64;
    for (section_index, sh) in elf.section_headers.iter().enumerate() {
        if sh.sh_flags as u32 & SHF_ALLOC == 0 || sh.sh_size == 0 || (!relocatable && sh.sh_addr == 0) {
            continue;
        }
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
        let start_addr = if relocatable {
            let alignment = sh.sh_addralign.max(1).checked_next_power_of_two().unwrap_or(1 << 20).min(1 << 20);
            let start = next_object_addr.saturating_add(alignment - 1) & !(alignment - 1);
            section_bases[section_index] = Some(start);
            next_object_addr = start.saturating_add(sh.sh_size).saturating_add(0x1000);
            start
        } else { sh.sh_addr };
        let (file_len, foff) = if sh.sh_type == SHT_NOBITS {
            (0, None)
        } else {
            let Some(_) = checked_file_range(bytes, sh.sh_offset, sh.sh_size) else {
                note_invalid_file_range(bin, format!("Skipped ELF section `{name}` because its declared file range is outside the input."));
                continue;
            };
            (sh.sh_size, Some(sh.sh_offset))
        };
        bin.segments.push(Segment {
            name,
            start: start_addr,
            size: sh.sh_size,
            file_len,
            data: Arc::new(Vec::new()),
            exec: sh.sh_flags as u32 & SHF_EXECINSTR != 0,
            write: sh.sh_flags as u32 & SHF_WRITE != 0,
            file_offset: foff,
        });
    }
    if elf.header.e_machine == EM_ARM {
        // Mapping symbols delimit ARM instructions, Thumb instructions and
        // literal data within a single executable section.
        let mut mappings: HashMap<usize, Vec<(u64, Arch)>> = HashMap::new();
        for sym in &elf.syms {
            let index = sym.st_shndx as usize;
            let Some(section) = elf.section_headers.get(index) else { continue };
            if section.sh_flags as u32 & SHF_EXECINSTR == 0 { continue; }
            let name = elf.strtab.get_at(sym.st_name).unwrap_or("");
            let state = match name.split('.').next().unwrap_or("") {
                "$a" => Arch::Arm32, "$t" => Arch::Thumb, "$d" => Arch::Other, _ => continue,
            };
            let base = if relocatable { section_bases.get(index).copied().flatten() } else { Some(section.sh_addr) };
            let Some(address) = base.and_then(|base| if relocatable { base.checked_add(sym.st_value) } else { Some(sym.st_value) }) else { continue };
            mappings.entry(index).or_default().push((address, state));
        }
        for (index, mut entries) in mappings {
            let section = &elf.section_headers[index];
            let base = if relocatable { section_bases[index].unwrap_or(0) } else { section.sh_addr };
            let Some(end) = base.checked_add(section.sh_size) else { continue };
            entries.sort_unstable_by_key(|(address, _)| *address);
            entries.dedup_by_key(|(address, _)| *address);
            for (i, &(start, state)) in entries.iter().enumerate() {
                let limit = entries.get(i + 1).map(|entry| entry.0).unwrap_or(end).min(end);
                if start < base || start >= limit { continue; }
                if state == Arch::Other { bin.data_ranges.push((start, limit)); }
                else { bin.arm_modes.push((start, limit, state)); }
            }
        }
        bin.arm_modes.sort_unstable_by_key(|range| range.0);
        bin.data_ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, end) in bin.data_ranges.drain(..) {
            if let Some(last) = merged.last_mut().filter(|last| start <= last.1) { last.1 = last.1.max(end); }
            else { merged.push((start, end)); }
        }
        bin.data_ranges = merged;
    }
    if bin.segments.is_empty() {
        // No sections: fall back to program headers.
        for ph in &elf.program_headers {
            if ph.p_type != goblin::elf::program_header::PT_LOAD {
                continue;
            }
            if ph.p_filesz > ph.p_memsz {
                note_invalid_file_range(bin, format!("Skipped ELF load segment at 0x{:x} because its file size exceeds its memory size.", ph.p_vaddr));
                continue;
            }
            let Some(_) = checked_file_range(bytes, ph.p_offset, ph.p_filesz) else {
                note_invalid_file_range(bin, format!("Skipped ELF load segment at 0x{:x} because its declared file range is outside the input.", ph.p_vaddr));
                continue;
            };
            bin.segments.push(Segment {
                name: format!("LOAD{}", bin.segments.len()),
                start: ph.p_vaddr,
                size: ph.p_memsz,
                file_len: ph.p_filesz,
                data: Arc::new(Vec::new()),
                exec: ph.is_executable(),
                write: ph.is_write(),
                file_offset: Some(ph.p_offset),
            });
        }
    }
    bin.segments.sort_by_key(|s| s.start);
    if matches!(elf.header.e_type, ET_EXEC | ET_DYN) {
        let applied = apply_elf_relative_relocations(bin, elf);
        if applied != 0 {
            bin.notes.push(format!("Applied {applied} ELF relative relocations at the image's link-time addresses."));
        }
        let (resolved, preemptible) = apply_elf_defined_symbol_relocations(bin, elf);
        if resolved != 0 {
            bin.notes.push(format!("Resolved {resolved} ELF defined-symbol relocations at link-time addresses, including {preemptible} potentially interposed references."));
        }
    }
    if relocatable {
        bin.entry = bin.segments.iter().find(|s| s.exec).map(|s| s.start);
        let (applied, skipped) = apply_elf_object_relocations(bin, elf, &section_bases);
        bin.notes.push(format!("Relocatable ELF object: alloc sections are mapped at synthetic addresses; applied {applied} supported relocations and skipped {skipped} unresolved or unsupported relocations."));
    } else if let Some(dynamic) = &elf.dynamic {
        for (addr, name) in [(dynamic.info.init as u64, "__elf_init"), (dynamic.info.fini as u64, "__elf_fini")] {
            if addr != 0 && bin.is_exec(addr) && !bin.symbols.iter().any(|(a, _)| *a == addr) {
                bin.symbols.push((addr, name.to_string()));
            }
        }
        let width = (bin.bitness() / 8) as u64;
        let arrays = [
            (dynamic.info.init_array as u64, dynamic.info.init_arraysz as u64, "__elf_init_array"),
            (dynamic.info.fini_array as u64, dynamic.info.fini_arraysz as u64, "__elf_fini_array"),
        ];
        let preinit_base = dynamic.dyns.iter().find(|d| d.d_tag == goblin::elf::dynamic::DT_PREINIT_ARRAY).map(|d| d.d_val).unwrap_or(0);
        let preinit_size = dynamic.dyns.iter().find(|d| d.d_tag == goblin::elf::dynamic::DT_PREINIT_ARRAYSZ).map(|d| d.d_val).unwrap_or(0);
        let arrays = arrays.into_iter().chain([(preinit_base, preinit_size, "__elf_preinit_array")]);
        let mut dynamic_roots = 0usize;
        for (base, size, prefix) in arrays {
            if base == 0 || width == 0 { continue; }
            for index in 0..(size / width).min(4096) {
                let slot = base.saturating_add(index * width);
                let Some(addr) = bin.read_ptr(slot) else { continue };
                if addr != 0 && bin.is_exec(addr) && !bin.symbols.iter().any(|(a, _)| *a == addr) {
                    bin.symbols.push((addr, format!("{prefix}_{index}")));
                    dynamic_roots += 1;
                }
            }
        }
        if dynamic_roots > 0 {
            bin.notes.push(format!("ELF dynamic init/fini arrays: {dynamic_roots} executable function root(s) discovered."));
        }
    }
    for sym in elf.syms.iter().chain(elf.dynsyms.iter()) {
        if sym.st_shndx == 0 {
            continue;
        }
        let sym_addr = if relocatable {
            section_bases.get(sym.st_shndx as usize).and_then(|base| *base).map(|base| base.saturating_add(sym.st_value))
        } else { Some(sym.st_value) };
        let Some(mut sym_addr) = sym_addr else { continue };
        if matches!(bin.arch, Arch::Arm32 | Arch::Thumb) && sym.st_type() == goblin::elf::sym::STT_FUNC { sym_addr &= !1; }
        if sym_addr == 0 { continue; }
        let name = elf
            .strtab
            .get_at(sym.st_name)
            .or_else(|| elf.dynstrtab.get_at(sym.st_name))
            .unwrap_or("");
        if name.is_empty() || name.starts_with('$') {
            continue;
        }
        // GNU IFUNC symbols resolve to executable implementations at runtime and
        // should seed the same function discovery path as ordinary STT_FUNC symbols.
        if is_elf_function_type(sym.st_type()) {
            bin.symbols.push((sym_addr, clean_symbol(name)));
        } else if sym.st_type() == goblin::elf::sym::STT_OBJECT {
            bin.data_symbols.push((sym_addr, clean_symbol(name)));
        }
    }
    let dynamic_versions = dynamic_elf_versions(bin, elf);
    let mut defined_versions = dynamic_versions.defined.clone();
    if let Some(definitions) = &elf.verdef {
        for definition in definitions.iter() {
            if definition.vd_ndx <= 1 { continue; }
            if let Some(name) = definition.iter().next().and_then(|aux| elf.dynstrtab.get_at(aux.vda_name)) {
                defined_versions.insert(definition.vd_ndx & 0x7fff, name.to_string());
            }
        }
    }
    for (index, sym) in elf.dynsyms.iter().enumerate() {
        if sym.st_value != 0 && sym.st_shndx != 0 && sym.st_bind() != goblin::elf::sym::STB_LOCAL
            && matches!(sym.st_visibility(), goblin::elf::sym::STV_DEFAULT | goblin::elf::sym::STV_PROTECTED)
        {
            if let Some(n) = elf.dynstrtab.get_at(sym.st_name) {
                if !n.is_empty() {
                    let versym = elf_symbol_version(bin, elf, &dynamic_versions, index);
                    let version = versym.and_then(|(index, _)| defined_versions.get(&index)).cloned();
                    let default_version = version.as_ref().and_then(|_| versym.map(|(_, hidden)| !hidden));
                    bin.exports.push(Export { addr: sym.st_value, name: n.to_string(), version, default_version, forwarder: None, ordinal: None });
                }
            }
        }
    }
    bin.libraries = elf.libraries.iter().map(|s| s.to_string()).collect();
    let mut required_versions = dynamic_versions.required.clone();
    if let Some(needs) = &elf.verneed {
        for need in needs.iter() {
            let Some(library) = elf.dynstrtab.get_at(need.vn_file) else { continue };
            for aux in need.iter() {
                if let Some(version) = elf.dynstrtab.get_at(aux.vna_name) {
                    required_versions.insert(aux.vna_other & 0x7fff, (library.to_string(), version.to_string()));
                }
            }
        }
    }
    for rel in elf.pltrelocs.iter().chain(elf.dynrelas.iter()).chain(elf.dynrels.iter()) {
        if rel.r_sym == 0 {
            continue;
        }
        if let Some(sym) = elf.dynsyms.get(rel.r_sym) {
            if sym.st_shndx != 0 {
                continue; // defined locally
            }
            if let Some(n) = elf.dynstrtab.get_at(sym.st_name) {
                if !n.is_empty() {
                    let version = elf_symbol_version(bin, elf, &dynamic_versions, rel.r_sym)
                        .and_then(|(index, _)| required_versions.get(&index));
                    let library = version.map(|(library, _)| library.clone())
                        .or_else(|| (bin.libraries.len() == 1).then(|| bin.libraries[0].clone())).unwrap_or_default();
                    let n = n.split('@').next().unwrap_or(n).to_string();
                    bin.imports.push(Import { slot: rel.r_offset, name: n, library,
                        version: version.map(|(_, version)| version.clone()) });
                }
            }
        }
    }
    bin.imports.sort_by_key(|i| i.slot);
    bin.imports.dedup_by_key(|i| i.slot);
    if !relocatable {
        let mut function_hints = crate::hints::eh_frame(bin);
        function_hints.extend(elf_dynamic_function_hints(bin, elf));
        for header in &elf.program_headers {
            if header.p_type == goblin::elf::program_header::PT_GNU_EH_FRAME {
                function_hints.extend(crate::hints::eh_frame_header(bin, header.p_vaddr, header.p_filesz));
            }
            if matches!(bin.arch, Arch::Arm32 | Arch::Thumb) && header.p_type == goblin::elf::program_header::PT_ARM_EXIDX {
                function_hints.extend(crate::hints::arm_exidx(bin, header.p_vaddr, header.p_filesz));
            }
        }
        for section in &elf.section_headers {
            if matches!(bin.arch, Arch::Arm32 | Arch::Thumb) && elf.shdr_strtab.get_at(section.sh_name) == Some(".ARM.exidx") {
                function_hints.extend(crate::hints::arm_exidx(bin, section.sh_addr, section.sh_size));
            }
            if elf.shdr_strtab.get_at(section.sh_name) != Some(".debug_frame")
                || section.sh_size == 0
                || section.sh_flags as u32 & SHF_COMPRESSED != 0
            {
                continue;
            }
            let (Ok(start), Ok(size)) = (
                usize::try_from(section.sh_offset),
                usize::try_from(section.sh_size),
            ) else { continue };
            let Some(end) = start.checked_add(size) else { continue };
            if let Some(blob) = bytes.get(start..end) {
                function_hints.extend(crate::hints::debug_frame(blob, bin));
            }
        }
        function_hints.sort_unstable();
        function_hints.dedup();
        bin.func_hints = function_hints;
    }
    crate::btf::apply(bin, elf, bytes, &section_bases);
}

/// Recover entry points referenced by ELF dynamic initialization metadata.
/// Read arrays from the mapped image after relative relocations have been applied.
fn elf_dynamic_function_hints(bin: &Binary, elf: &goblin::elf::Elf) -> Vec<u64> {
    let Some(dynamic) = &elf.dynamic else { return Vec::new() };
    let mut hints = Vec::new();
    let mut arrays = [(0u64, 0u64); 3];
    for tag in &dynamic.dyns {
        match tag.d_tag {
            12 | 13 if bin.is_exec(tag.d_val) => hints.push(tag.d_val), // DT_INIT, DT_FINI
            25 => arrays[0].0 = tag.d_val, // DT_INIT_ARRAY
            27 => arrays[0].1 = tag.d_val,
            26 => arrays[1].0 = tag.d_val, // DT_FINI_ARRAY
            28 => arrays[1].1 = tag.d_val,
            32 => arrays[2].0 = tag.d_val, // DT_PREINIT_ARRAY
            33 => arrays[2].1 = tag.d_val,
            _ => {}
        }
    }
    let width = if elf.is_64 { 8 } else { 4 };
    for (base, size) in arrays {
        if base == 0 || size % width != 0 { continue; }
        // Bound work on malformed files with untrusted dynamic sizes.
        for i in 0..(size / width).min(65536) {
            let Some(address) = base.checked_add(i * width) else { break };
            let Some(raw) = read_elf_word(bin, address, width as usize) else { break };
            let value = if width == 4 { raw as u32 as u64 } else { raw as u64 };
            if value != 0 && bin.is_exec(value) { hints.push(value); }
        }
    }
    hints
}

/// Map RELA relative pointers at the image's link-time virtual addresses.
/// The analysis image has zero load bias, so REL and packed RELR entries
/// already contain their final values. Defined-symbol relocations are handled
/// separately; resolver relocations remain unresolved.
fn apply_elf_relative_relocations(bin: &mut Binary, elf: &goblin::elf::Elf) -> usize {
    use goblin::elf::{header::*, reloc::*};
    let relative = match elf.header.e_machine {
        EM_X86_64 => R_X86_64_RELATIVE,
        EM_386 => R_386_RELATIVE,
        EM_AARCH64 => R_AARCH64_RELATIVE,
        EM_ARM => R_ARM_RELATIVE,
        EM_RISCV => R_RISCV_RELATIVE,
        EM_PPC => R_PPC_RELATIVE,
        EM_PPC64 => R_PPC64_RELATIVE,
        _ => return 0,
    };
    let width = if elf.is_64 { 8 } else { 4 };
    let mut applied = 0;
    for relocation in elf.dynrelas.iter().chain(elf.pltrelocs.iter()) {
        if relocation.r_type != relative || relocation.r_sym != 0 { continue; }
        let Some(addend) = relocation.r_addend else { continue };
        if write_elf_word(bin, relocation.r_offset, width, addend) { applied += 1; }
    }
    applied
}

/// Resolve ordinary defined dynamic symbols in the static analysis image.
/// Default-visible shared-library definitions may be interposed at runtime.
/// IFUNCs, TLS, undefined symbols and resolver relocations remain unresolved.
fn apply_elf_defined_symbol_relocations(bin: &mut Binary, elf: &goblin::elf::Elf) -> (usize, usize) {
    use goblin::elf::{header::*, reloc::*, sym::*};
    let (absolute, global) = match elf.header.e_machine {
        EM_X86_64 => (R_X86_64_64, Some(R_X86_64_GLOB_DAT)),
        EM_386 => (R_386_32, Some(R_386_GLOB_DAT)),
        EM_AARCH64 => (R_AARCH64_ABS64, Some(R_AARCH64_GLOB_DAT)),
        EM_ARM => (R_ARM_ABS32, Some(R_ARM_GLOB_DAT)),
        EM_RISCV => (if elf.is_64 { R_RISCV_64 } else { R_RISCV_32 }, None),
        EM_PPC64 => (R_PPC64_ADDR64, None),
        _ => return (0, 0),
    };
    let width = if elf.is_64 { 8 } else { 4 };
    let (mut resolved, mut preemptible) = (0, 0);
    for relocation in elf.dynrelas.iter().chain(elf.dynrels.iter()) {
        let is_absolute = relocation.r_type == absolute;
        if !is_absolute && Some(relocation.r_type) != global { continue; }
        let Some(symbol) = elf.dynsyms.get(relocation.r_sym) else { continue; };
        if relocation.r_sym == 0 || symbol.st_shndx == 0
            || !matches!(symbol.st_type(), STT_NOTYPE | STT_OBJECT | STT_FUNC) { continue; }
        let addend = if is_absolute {
            let Some(addend) = relocation.r_addend.or_else(|| read_elf_word(bin, relocation.r_offset, width)) else { continue; };
            addend
        } else { relocation.r_addend.unwrap_or(0) };
        let value = symbol.st_value.wrapping_add(addend as u64);
        if write_elf_word(bin, relocation.r_offset, width, value as i64) {
            resolved += 1;
            if elf.header.e_type == ET_DYN && elf.interpreter.is_none()
                && symbol.st_bind() != STB_LOCAL && symbol.st_visibility() == STV_DEFAULT {
                preemptible += 1;
            }
        }
    }
    (resolved, preemptible)
}

fn read_elf_word(bin: &Binary, addr: u64, width: usize) -> Option<i64> {
    let b = bin.read(addr, width);
    if b.len() != width { return None; }
    Some(match (width, bin.big_endian) {
        (1, _) => b[0] as i8 as i64,
        (2, false) => i16::from_le_bytes(b.try_into().ok()?) as i64,
        (2, true) => i16::from_be_bytes(b.try_into().ok()?) as i64,
        (4, false) => i32::from_le_bytes(b.try_into().ok()?) as i64,
        (4, true) => i32::from_be_bytes(b.try_into().ok()?) as i64,
        (8, false) => i64::from_le_bytes(b.try_into().ok()?),
        (8, true) => i64::from_be_bytes(b.try_into().ok()?),
        _ => return None,
    })
}

fn write_elf_word(bin: &mut Binary, addr: u64, width: usize, value: i64) -> bool {
    let bytes = match (width, bin.big_endian) {
        (1, _) => vec![value as u8],
        (2, false) => (value as i16).to_le_bytes().to_vec(),
        (2, true) => (value as i16).to_be_bytes().to_vec(),
        (4, false) => (value as i32).to_le_bytes().to_vec(),
        (4, true) => (value as i32).to_be_bytes().to_vec(),
        (8, false) => value.to_le_bytes().to_vec(),
        (8, true) => value.to_be_bytes().to_vec(),
        _ => return false,
    };
    bin.write(addr, &bytes)
}

fn object_symbol_addr(sym: &goblin::elf::sym::Sym, bases: &[Option<u64>]) -> Option<u64> {
    if sym.st_shndx == goblin::elf::section_header::SHN_ABS as usize {
        Some(sym.st_value)
    } else {
        bases.get(sym.st_shndx as usize).and_then(|base| *base).map(|base| base.saturating_add(sym.st_value))
    }
}

/// Applies common static relocations to the synthetic memory image for ET_REL objects.
/// Relocations that need a linker-created GOT/PLT or paired instruction sequence are left intact.
fn s390_relocation_width_formula(r_type: u32) -> Option<(usize, u8)> {
    Some(match r_type {
        1 => (1, 0),  // R_390_8
        3 => (2, 0),  // R_390_16
        4 => (4, 0),  // R_390_32
        5 => (4, 1),  // R_390_PC32
        16 => (2, 1), // R_390_PC16
        17 => (2, 3), // R_390_PC16DBL
        19 => (4, 4), // R_390_PC32DBL
        22 => (8, 0), // R_390_64
        23 => (8, 1), // R_390_PC64
        _ => return None,
    })
}

/// Apply RISC-V instruction relocations in a relocatable object. Paired
/// PC-relative lows use the address of their matching AUIPC relocation.
fn riscv_object_relocation(
    bin: &mut Binary, place: u64, symbol: u64, kind: u32, addend: i64,
    pcrel_highs: &std::collections::HashMap<u64, i128>,
) -> bool {
    use goblin::elf::reloc::*;
    if bin.big_endian { return false; }
    let absolute = symbol as i128 + addend as i128;
    let relative = absolute - place as i128;
    if matches!(kind, R_RISCV_RVC_BRANCH | R_RISCV_RVC_JUMP) {
        let Some(raw) = read_elf_word(bin, place, 2) else { return false };
        let old = raw as u16;
        if relative & 1 != 0 { return false; }
        let imm = relative as u16;
        let patched = if kind == R_RISCV_RVC_BRANCH {
            if old & 3 != 1 || !matches!(old >> 13, 6 | 7) || !(-256..256).contains(&relative) { return false; }
            (old & !0x1c7c) | ((imm >> 8 & 1) << 12) | ((imm >> 3 & 3) << 10)
                | ((imm >> 6 & 3) << 5) | ((imm >> 1 & 3) << 3) | ((imm >> 5 & 1) << 2)
        } else {
            if old & 3 != 1 || !matches!(old >> 13, 1 | 5) || !(-2048..2048).contains(&relative) { return false; }
            (old & !0x1ffc) | ((imm >> 11 & 1) << 12) | ((imm >> 4 & 1) << 11)
                | ((imm >> 8 & 3) << 9) | ((imm >> 10 & 1) << 8) | ((imm >> 6 & 1) << 7)
                | ((imm >> 7 & 1) << 6) | ((imm >> 1 & 7) << 3) | ((imm >> 5 & 1) << 2)
        };
        return write_elf_word(bin, place, 2, patched as i64);
    }
    let Some(raw) = read_elf_word(bin, place, 4) else { return false };
    let old = raw as u32;
    // On RV64 AUIPC/LUI sign-extend the rounded 20-bit high part.
    let signed32 = |v: i128| (i32::MIN as i128..=0x7fff_f7ff).contains(&v);
    let high = |v: i128| (((v + 0x800) >> 12) as u32 & 0xfffff) << 12;
    let low_i = |ins: u32, v: i128| (ins & 0x000f_ffff) | ((v as u32 & 0xfff) << 20);
    let patched = match kind {
        R_RISCV_BRANCH if old & 0x7f == 0x63 && relative & 1 == 0 && (-4096..4096).contains(&relative) => {
            let v = relative as u32;
            (old & !0xfe00_0f80) | ((v >> 12 & 1) << 31) | ((v >> 5 & 0x3f) << 25)
                | ((v >> 1 & 0xf) << 8) | ((v >> 11 & 1) << 7)
        }
        R_RISCV_JAL if old & 0x7f == 0x6f && relative & 1 == 0 && (-(1 << 20)..(1 << 20)).contains(&relative) => {
            let v = relative as u32;
            (old & 0xfff) | ((v >> 20 & 1) << 31) | ((v >> 1 & 0x3ff) << 21)
                | ((v >> 11 & 1) << 20) | ((v >> 12 & 0xff) << 12)
        }
        R_RISCV_CALL | R_RISCV_CALL_PLT if old & 0x7f == 0x17 && signed32(relative) && relative & 1 == 0 => {
            let Some(second) = read_elf_word(bin, place.saturating_add(4), 4).map(|v| v as u32) else { return false };
            if second & 0x707f != 0x67 || (old >> 7 & 31) != (second >> 15 & 31) { return false; }
            let first = (old & 0xfff) | high(relative);
            return write_elf_word(bin, place, 4, first as i64)
                && write_elf_word(bin, place + 4, 4, low_i(second, relative) as i64);
        }
        R_RISCV_PCREL_HI20 if old & 0x7f == 0x17 && signed32(relative) => (old & 0xfff) | high(relative),
        R_RISCV_HI20 if old & 0x7f == 0x37 && signed32(absolute) => (old & 0xfff) | high(absolute),
        R_RISCV_LO12_I | R_RISCV_LO12_S | R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S => {
            let value = if matches!(kind, R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S) {
                if addend != 0 { return false; }
                let Some(value) = pcrel_highs.get(&symbol) else { return false };
                *value
            } else { absolute };
            if matches!(kind, R_RISCV_LO12_S | R_RISCV_PCREL_LO12_S) {
                if !matches!(old & 0x7f, 0x23 | 0x27) { return false; }
                let v = value as u32;
                (old & !0xfe00_0f80) | ((v >> 5 & 0x7f) << 25) | ((v & 31) << 7)
            } else {
                if !matches!(old & 0x7f, 0x03 | 0x07 | 0x13 | 0x1b | 0x67) { return false; }
                low_i(old, value)
            }
        }
        _ => return false,
    };
    write_elf_word(bin, place, 4, patched as i64)
}

/// Apply ARM-state instruction and PREL31 relocations without a linker.
/// Interworking branches and out-of-range targets require linker veneers.
fn arm_object_relocation(bin: &mut Binary, place: u64, symbol: u64, kind: u32, explicit: Option<i64>) -> bool {
    use goblin::elf::reloc::*;
    let Some(raw) = read_elf_word(bin, place, 4) else { return false };
    let instruction = raw as u32;
    let patched = match kind {
        R_ARM_PC24 | R_ARM_CALL | R_ARM_JUMP24 => {
            if symbol & 1 != 0 || instruction & 0x0e00_0000 != 0x0a00_0000
                || instruction >> 28 == 15 { return false; }
            let implicit = (((instruction & 0x00ff_ffff) << 8) as i32 >> 6) as i64;
            let value = symbol as i128 + explicit.unwrap_or(implicit) as i128 - place as i128;
            if value % 4 != 0 || !(-(1i128 << 25)..(1i128 << 25)).contains(&value) { return false; }
            (instruction & 0xff00_0000) | ((value >> 2) as u32 & 0x00ff_ffff)
        }
        R_ARM_PREL31 => {
            let implicit = ((instruction << 1) as i32 >> 1) as i64;
            let value = symbol as i128 + explicit.unwrap_or(implicit) as i128 - place as i128;
            if !(-(1i128 << 30)..(1i128 << 30)).contains(&value) { return false; }
            (instruction & 0x8000_0000) | (value as u32 & 0x7fff_ffff)
        }
        R_ARM_MOVW_ABS_NC | R_ARM_MOVT_ABS | R_ARM_MOVW_PREL_NC | R_ARM_MOVT_PREL => {
            let high = matches!(kind, R_ARM_MOVT_ABS | R_ARM_MOVT_PREL);
            let opcode = if high { 0x0340_0000 } else { 0x0300_0000 };
            if instruction & 0x0ff0_0000 != opcode { return false; }
            let literal = ((instruction >> 4) & 0xf000) | (instruction & 0xfff);
            let addend = explicit.unwrap_or(literal as i16 as i64);
            let mut value = symbol as i128 + addend as i128;
            if matches!(kind, R_ARM_MOVW_PREL_NC | R_ARM_MOVT_PREL) { value -= place as i128; }
            let imm = if high { (value >> 16) as u32 & 0xffff } else { value as u32 & 0xffff };
            (instruction & !0x000f_0fff) | ((imm & 0xf000) << 4) | (imm & 0xfff)
        }
        _ => return false,
    };
    write_elf_word(bin, place, 4, patched as i32 as i64)
}

/// Relocate Thumb-2 instructions as two ordered halfwords.
fn thumb_object_relocation(bin: &mut Binary, place: u64, symbol: u64, kind: u32,
    explicit: Option<i64>, thumb_target: bool) -> bool
{
    use goblin::elf::reloc::*;
    if matches!(kind, ARM_THM_JUMP11 | ARM_THM_JUMP8) {
        if !thumb_target { return false; }
        let Some(raw) = read_elf_word(bin, place, 2) else { return false };
        let insn = raw as u16;
        let (mask, bits) = if kind == ARM_THM_JUMP11 {
            if insn & 0xf800 != 0xe000 { return false; }
            (0x7ffu16, 12u32)
        } else {
            if insn & 0xf000 != 0xd000 || insn & 0x0f00 >= 0x0e00 { return false; }
            (0xffu16, 9u32)
        };
        let encoded = u32::from(insn & mask) << 1;
        let implicit = ((encoded << (32 - bits)) as i32 >> (32 - bits)) as i64;
        let value = (symbol & !1) as i128 + explicit.unwrap_or(implicit) as i128 - place as i128;
        let limit = 1i128 << (bits - 1);
        if value & 1 != 0 || !(-limit..limit).contains(&value) { return false; }
        let patched = (insn & !mask) | ((value >> 1) as u16 & mask);
        return write_elf_word(bin, place, 2, patched as i64);
    }
    let Some(next) = place.checked_add(2) else { return false };
    let (Some(first), Some(second)) = (read_elf_word(bin, place, 2), read_elf_word(bin, next, 2))
        else { return false };
    let (first, second) = (first as u16, second as u16);
    let (a, b) = match kind {
        // Goblin names R_ARM_THM_CALL R_ARM_THM_PC22.
        R_ARM_THM_JUMP19 => {
            if !thumb_target || first & 0xf800 != 0xf000 || second & 0xd000 != 0x8000
                || first & 0x03c0 >= 0x0380 { return false; }
            let encoded = (((first as u32 >> 10) & 1) << 20)
                | (((second as u32 >> 11) & 1) << 19) | (((second as u32 >> 13) & 1) << 18)
                | ((first as u32 & 0x3f) << 12) | ((second as u32 & 0x7ff) << 1);
            let implicit = ((encoded << 11) as i32 >> 11) as i64;
            let value = (symbol & !1) as i128 + explicit.unwrap_or(implicit) as i128 - place as i128;
            if value & 1 != 0 || !(-(1i128 << 20)..(1i128 << 20)).contains(&value) { return false; }
            let value = value as u32;
            ((first & 0xfbc0) | ((value >> 10) as u16 & 0x400) | ((value >> 12) as u16 & 0x3f),
             (second & 0xd000) | ((value >> 5) as u16 & 0x2000)
                | ((value >> 8) as u16 & 0x800) | ((value >> 1) as u16 & 0x7ff))
        }
        R_ARM_THM_PC22 | R_ARM_THM_JUMP24 => {
            let opcode = if kind == R_ARM_THM_PC22 { 0xd000 } else { 0x9000 };
            if !thumb_target || first & 0xf800 != 0xf000 || second & 0xd000 != opcode {
                return false;
            }
            let sign = (first as u32 >> 10) & 1;
            let j1 = (second as u32 >> 13) & 1;
            let j2 = (second as u32 >> 11) & 1;
            let i1 = (!(j1 ^ sign)) & 1;
            let i2 = (!(j2 ^ sign)) & 1;
            let encoded = (sign << 24) | (i1 << 23) | (i2 << 22)
                | ((first as u32 & 0x3ff) << 12) | ((second as u32 & 0x7ff) << 1);
            let implicit = ((encoded << 7) as i32 >> 7) as i64;
            let value = (symbol & !1) as i128 + explicit.unwrap_or(implicit) as i128 - place as i128;
            if value & 1 != 0 || !(-(1i128 << 24)..(1i128 << 24)).contains(&value) { return false; }
            let value = value as u32;
            let sign = (value >> 24) & 1;
            let j1 = (!(value >> 23) ^ sign) & 1;
            let j2 = (!(value >> 22) ^ sign) & 1;
            ((first & 0xf800) | ((sign as u16) << 10) | ((value >> 12) as u16 & 0x3ff),
             (second & 0xd000) | ((j1 as u16) << 13) | ((j2 as u16) << 11) | ((value >> 1) as u16 & 0x7ff))
        }
        R_ARM_THM_MOVW_ABS_NC | R_ARM_THM_MOVT_ABS | R_ARM_THM_MOVW_PREL_NC | R_ARM_THM_MOVT_PREL => {
            let high = matches!(kind, R_ARM_THM_MOVT_ABS | R_ARM_THM_MOVT_PREL);
            if first & 0xfbf0 != if high { 0xf2c0 } else { 0xf240 } || second & 0x8000 != 0 {
                return false;
            }
            let literal = ((first & 0xf) << 12) | ((first & 0x400) << 1)
                | ((second & 0x7000) >> 4) | (second & 0xff);
            let mut value = symbol as i128 + explicit.unwrap_or(literal as i16 as i64) as i128;
            if matches!(kind, R_ARM_THM_MOVW_PREL_NC | R_ARM_THM_MOVT_PREL) { value -= place as i128; }
            let imm = if high { (value >> 16) as u16 } else { value as u16 };
            ((first & 0xfbf0) | ((imm >> 1) & 0x400) | (imm >> 12),
             (second & 0x8f00) | ((imm << 4) & 0x7000) | (imm & 0xff))
        }
        _ => return false,
    };
    write_elf_word(bin, place, 2, a as i64) && write_elf_word(bin, next, 2, b as i64)
}

fn apply_elf_object_relocations(bin: &mut Binary, elf: &goblin::elf::Elf, bases: &[Option<u64>]) -> (usize, usize) {
    use goblin::elf::header::*;
    use goblin::elf::reloc::*;
    let mut applied = 0usize;
    let mut skipped = 0usize;
    // PIC objects refer to linker-created GOT slots. Provide an analysis
    // image of those slots without changing the instructions or pretending
    // that an undefined symbol's runtime address is known.
    let mut got_slots = HashMap::<usize, u64>::new();
    if matches!(elf.header.e_machine, EM_X86_64 | EM_AARCH64) {
        let mut symbols = std::collections::BTreeSet::new();
        for (index, relocs) in &elf.shdr_relocs {
            let Some(section) = elf.section_headers.get(*index) else { continue };
            let symtab = elf.section_headers.get(section.sh_link as usize)
                .and_then(|sh| elf.shdr_strtab.get_at(sh.sh_name));
            if symtab != Some(".symtab") || bases.get(section.sh_info as usize).copied().flatten().is_none() { continue; }
            for rel in relocs.iter().filter(|rel| match elf.header.e_machine {
                EM_X86_64 => matches!(rel.r_type, 9 | 41 | 42),
                EM_AARCH64 => matches!(rel.r_type, 311 | 312),
                _ => false,
            }) {
                if symbols.len() < 65_536 { symbols.insert(rel.r_sym); }
            }
        }
        let start = bin.segments.iter().map(Segment::end).max().unwrap_or(0)
            .checked_add(0x1fff).map(|address| address & !0xfff);
        if let Some(start) = start {
            let mut data = Vec::new();
            for index in symbols {
                let Some(sym) = elf.syms.get(index) else { continue };
                let name = elf.strtab.get_at(sym.st_name).unwrap_or("");
                let target = object_symbol_addr(&sym, bases);
                let undefined = sym.st_shndx == 0 && !name.is_empty();
                if target.is_none() && !undefined { continue; }
                let Some(slot) = start.checked_add(data.len() as u64) else { break };
                got_slots.insert(index, slot);
                data.extend_from_slice(&target.unwrap_or(0).to_le_bytes());
                if undefined {
                    bin.imports.push(Import { slot, name: name.into(), library: String::new(), version: None });
                } else if !name.is_empty() {
                    bin.data_symbols.push((slot, format!("__got_{name}")));
                }
            }
            if !data.is_empty() {
                bin.segments.push(Segment { name: ".got (analysis)".into(), start,
                    size: data.len() as u64, file_len: 0, data: Arc::new(data),
                    exec: false, write: true, file_offset: None });
            }
        }
    }
    for (relsec_index, relocs) in &elf.shdr_relocs {
        let Some(relsec) = elf.section_headers.get(*relsec_index) else { continue };
        let target_index = relsec.sh_info as usize;
        let Some(target_base) = bases.get(target_index).and_then(|b| *b) else { skipped += relocs.len(); continue };
        let symtab_name = elf.section_headers.get(relsec.sh_link as usize)
            .and_then(|sh| elf.shdr_strtab.get_at(sh.sh_name)).unwrap_or("");
        let symtab = match symtab_name { ".symtab" => &elf.syms, ".dynsym" => &elf.dynsyms, _ => { skipped += relocs.len(); continue } };
        let mut riscv_highs = std::collections::HashMap::new();
        if elf.header.e_machine == EM_RISCV {
            for rel in relocs.iter().filter(|rel| rel.r_type == R_RISCV_PCREL_HI20) {
                let Some(symbol) = symtab.get(rel.r_sym).and_then(|sym| object_symbol_addr(&sym, bases)) else { continue };
                let Some(addend) = rel.r_addend else { continue };
                let Some(place) = target_base.checked_add(rel.r_offset) else { continue };
                let delta = symbol as i128 + addend as i128 - place as i128;
                if (i32::MIN as i128..=0x7fff_f7ff).contains(&delta)
                    && read_elf_word(bin, place, 4).is_some_and(|word| word as u32 & 0x7f == 0x17)
                {
                    riscv_highs.insert(place, delta);
                }
            }
        }
        for rel in relocs.iter() {
            if elf.header.e_machine == EM_RISCV && matches!(rel.r_type, R_RISCV_NONE | R_RISCV_RELAX) {
                // Relaxation hints do not change the unrelaxed instruction stream.
                continue;
            }
            let Some(sym) = symtab.get(rel.r_sym) else { skipped += 1; continue };
            let place = target_base.saturating_add(rel.r_offset);
            if elf.header.e_machine == EM_AARCH64 && matches!(rel.r_type, 311 | 312) && symtab_name == ".symtab" {
                let ok = got_slots.get(&rel.r_sym).zip(rel.r_addend).is_some_and(|(slot, addend)| {
                    let target = i128::from(*slot) + i128::from(addend);
                    if !(0..=u64::MAX as i128).contains(&target) { return false; }
                    let Some(word) = read_elf_word(bin, place, 4) else { return false; };
                    let word = word as u32;
                    let patched = if rel.r_type == 311 {
                        // ADRP encodes a signed 21-bit page displacement.
                        let pages = (target >> 12) - (i128::from(place) >> 12);
                        if word & 0x9f00_0000 != 0x9000_0000 || !(-(1 << 20)..(1 << 20)).contains(&pages) { return false; }
                        let imm = pages as u32 & 0x1f_ffff;
                        (word & !0x60ff_ffe0) | ((imm & 3) << 29) | ((imm >> 2) << 5)
                    } else {
                        // LDR Xn, [Xm, #imm] scales its immediate by eight.
                        if word & 0xffc0_0000 != 0xf940_0000 || target & 7 != 0 { return false; }
                        (word & !0x003f_fc00) | (((target as u32 & 0xfff) >> 3) << 10)
                    };
                    write_elf_word(bin, place, 4, i64::from(patched))
                });
                if ok { applied += 1; } else { skipped += 1; }
                continue;
            }
            if elf.header.e_machine == EM_X86_64 && matches!(rel.r_type, 9 | 41 | 42) && symtab_name == ".symtab" {
                let value = got_slots.get(&rel.r_sym).zip(rel.r_addend)
                    .map(|(slot, addend)| i128::from(*slot) + i128::from(addend) - i128::from(place));
                if value.is_some_and(|value| i32::try_from(value).is_ok()
                    && write_elf_word(bin, place, 4, value as i64)) { applied += 1; }
                else { skipped += 1; }
                continue;
            }
            let Some(s) = object_symbol_addr(&sym, bases) else { skipped += 1; continue };
            if elf.header.e_machine == EM_RISCV && matches!(rel.r_type,
                R_RISCV_BRANCH | R_RISCV_JAL | R_RISCV_CALL | R_RISCV_CALL_PLT |
                R_RISCV_PCREL_HI20 | R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S |
                R_RISCV_HI20 | R_RISCV_LO12_I | R_RISCV_LO12_S | R_RISCV_RVC_BRANCH | R_RISCV_RVC_JUMP)
            {
                if rel.r_addend.is_some_and(|addend| riscv_object_relocation(bin, place, s, rel.r_type, addend, &riscv_highs)) {
                    applied += 1;
                } else { skipped += 1; }
                continue;
            }
            if elf.header.e_machine == EM_ARM && matches!(rel.r_type,
                R_ARM_THM_PC22 | R_ARM_THM_JUMP24 | R_ARM_THM_JUMP19 | ARM_THM_JUMP11 |
                ARM_THM_JUMP8 | R_ARM_THM_MOVW_ABS_NC |
                R_ARM_THM_MOVT_ABS | R_ARM_THM_MOVW_PREL_NC | R_ARM_THM_MOVT_PREL)
            {
                let thumb_target = s & 1 != 0 || (sym.st_type() == goblin::elf::sym::STT_SECTION && bin.arch == Arch::Thumb);
                if thumb_object_relocation(bin, place, s, rel.r_type, rel.r_addend, thumb_target) { applied += 1; }
                else { skipped += 1; }
                continue;
            }
            if elf.header.e_machine == EM_ARM && matches!(rel.r_type,
                R_ARM_PC24 | R_ARM_CALL | R_ARM_JUMP24 | R_ARM_PREL31 |
                R_ARM_MOVW_ABS_NC | R_ARM_MOVT_ABS | R_ARM_MOVW_PREL_NC | R_ARM_MOVT_PREL)
            {
                if arm_object_relocation(bin, place, s, rel.r_type, rel.r_addend) { applied += 1; }
                else { skipped += 1; }
                continue;
            }
            if elf.header.e_machine == 247 {
                match rel.r_type {
                    // R_BPF_64_64 relocates the two immediate halves of an
                    // LDDW instruction, commonly used for global data addresses.
                    1 => {
                        let Some(lo) = read_elf_word(bin, place.saturating_add(4), 4) else { skipped += 1; continue };
                        let Some(hi) = read_elf_word(bin, place.saturating_add(12), 4) else { skipped += 1; continue };
                        let addend = rel.r_addend.unwrap_or_else(|| (((hi as u32 as u64) << 32) | lo as u32 as u64) as i64);
                        let value = (s as i128) + (addend as i128);
                        let instruction = bin.read(place, 16);
                        if !(0..=u64::MAX as i128).contains(&value)
                            || instruction.len() < 16
                            || instruction[0] != 0x18
                            || instruction[8..12] != [0; 4]
                        {
                            skipped += 1;
                            continue;
                        }
                        let value = value as u64;
                        let (lo, hi) = (value as u32 as i64, (value >> 32) as u32 as i64);
                        let ok = write_elf_word(bin, place.saturating_add(4), 4, lo)
                            && write_elf_word(bin, place.saturating_add(12), 4, hi);
                        if ok { applied += 1; } else { skipped += 1; }
                    }
                    // R_BPF_64_32 stores the relative instruction count in a
                    // CALL's imm field: target = next instruction + imm * 8.
                    10 => {
                        let Some(encoded_addend) = read_elf_word(bin, place.saturating_add(4), 4) else { skipped += 1; continue };
                        // A global function's -1 imm is a placeholder. For a
                        // section-symbol relocation, imm instead carries the
                        // target function's section-relative instruction offset.
                        let implicit_addend = if sym.st_type() == goblin::elf::sym::STT_SECTION {
                            (encoded_addend as i128 + 1) * 8
                        } else { 0 };
                        let addend = rel.r_addend.map(i128::from).unwrap_or(implicit_addend);
                        let delta = (s as i128) + addend - (place as i128) - 8;
                        if delta % 8 != 0 || !(i32::MIN as i128..=i32::MAX as i128).contains(&(delta / 8))
                            || !bin.read(place, 1).first().is_some_and(|opcode| *opcode == 0x85)
                        {
                            skipped += 1;
                            continue;
                        }
                        let ok = write_elf_word(bin, place.saturating_add(4), 4, (delta / 8) as i64);
                        if ok { applied += 1; } else { skipped += 1; }
                    }
                    _ => skipped += 1,
                }
                continue;
            }
            let relocation = if elf.header.e_machine == EM_S390 {
                s390_relocation_width_formula(rel.r_type)
            } else {
                Some(match (elf.header.e_machine, rel.r_type) {
                (EM_X86_64, R_X86_64_64) => (8, 0),
                (EM_X86_64, R_X86_64_PC32 | R_X86_64_PLT32) => (4, 1),
                (EM_X86_64, R_X86_64_32 | R_X86_64_32S) => (4, 0),
                (EM_386, R_386_32) => (4, 0),
                (EM_386, R_386_PC32) => (4, 1),
                (EM_AARCH64, R_AARCH64_ABS64) => (8, 0),
                (EM_AARCH64, R_AARCH64_ABS32) => (4, 0),
                (EM_AARCH64, R_AARCH64_PREL32) => (4, 1),
                (EM_AARCH64, R_AARCH64_ABS16) => (2, 0),
                (EM_AARCH64, R_AARCH64_PREL16) => (2, 1),
                (EM_AARCH64, R_AARCH64_CALL26 | R_AARCH64_JUMP26) if rel.r_addend.is_some() => (4, 2),
                (EM_ARM, R_ARM_ABS32) => (4, 0),
                (EM_ARM, R_ARM_REL32) => (4, 1),
                (EM_68K, 1) => (4, 0), // R_68K_32
                (EM_68K, 2) => (2, 0), // R_68K_16
                (EM_68K, 3) => (1, 0), // R_68K_8
                (EM_68K, 4) => (4, 1), // R_68K_PC32
                (EM_68K, 5) => (2, 1), // R_68K_PC16
                (EM_68K, 6) => (1, 1), // R_68K_PC8
                (EM_RISCV, R_RISCV_32) => (4, 0),
                (EM_RISCV, R_RISCV_64) => (8, 0),
                (EM_MIPS, R_MIPS_32) => (4, 0),
                (EM_MIPS, R_MIPS_64) => (8, 0),
                (EM_MIPS, R_MIPS_REL32) => (4, 1),
                (EM_PPC, R_PPC_ADDR32) => (4, 0),
                (EM_PPC, R_PPC_REL32) => (4, 1),
                (EM_PPC64, R_PPC64_ADDR32) => (4, 0),
                (EM_PPC64, R_PPC64_ADDR64) => (8, 0),
                (EM_PPC64, R_PPC64_REL32) => (4, 1),
                    _ => { skipped += 1; continue; }
                })
            };
            let Some((width, formula)) = relocation else { skipped += 1; continue; };
            let addend = if formula == 2 { rel.r_addend.unwrap_or(0) }
                else { rel.r_addend.or_else(|| read_elf_word(bin, place, width)).unwrap_or(0) };
            let value = if formula == 0 || formula == 2 { (s as i128) + (addend as i128) }
                else { (s as i128) + (addend as i128) - (place as i128) };
            let ok = if formula == 2 {
                let aligned = value % 4 == 0;
                let in_range = (-(1i128 << 27)..(1i128 << 27)).contains(&value);
                if aligned && in_range {
                    if let Some(old) = read_elf_word(bin, place, 4) {
                        let instruction = old as u32;
                        let patched = (instruction & 0xfc00_0000) | (((value >> 2) as u32) & 0x03ff_ffff);
                        write_elf_word(bin, place, 4, patched as i32 as i64)
                    } else { false }
                } else { false }
            } else if matches!(formula, 3 | 4) {
                let bits = if formula == 3 { 16 } else { 32 };
                let shifted = value >> 1;
                value % 2 == 0
                    && (-(1i128 << (bits - 1))..(1i128 << (bits - 1))).contains(&shifted)
                    && write_elf_word(bin, place, width, shifted as i64)
            } else {
                write_elf_word(bin, place, width, value as i64)
            };
            if ok { applied += 1; } else { skipped += 1; }
        }
    }
    (applied, skipped)
}

fn load_pe(bin: &mut Binary, pe: &goblin::pe::PE, bytes: &[u8]) {
    let base = pe.image_base as u64;
    bin.format = format!(
        "PE{} {}",
        if pe.is_64 { "32+" } else { "32" },
        if pe.is_lib { "DLL" } else { "executable" }
    );
    match pe.header.coff_header.machine {
        goblin::pe::header::COFF_MACHINE_X86_64 => {
            bin.arch = Arch::X64;
            bin.arch_name = "x86-64".into()
        }
        goblin::pe::header::COFF_MACHINE_X86 => {
            bin.arch = Arch::X86;
            bin.arch_name = "x86 (32-bit)".into()
        }
        0xAA64 => {
            bin.arch = Arch::Arm64;
            bin.arch_name = "ARM64".into()
        }
        0x1C4 => {
            bin.arch = Arch::Thumb;
            bin.arch_name = "ARM Thumb-2".into()
        }
        m => bin.arch_name = format!("machine 0x{m:x}"),
    }
    if pe.entry != 0 {
        bin.entry = Some(base + pe.entry as u64);
    }
    for s in &pe.sections {
        let name = s.name().unwrap_or("?").to_string();
        let vsize = (s.virtual_size.max(s.size_of_raw_data)) as u64;
        if s.size_of_raw_data != 0 && checked_file_range(bytes, s.pointer_to_raw_data as u64, s.size_of_raw_data as u64).is_none() {
            note_invalid_file_range(bin, format!("Skipped PE section `{name}` because its declared file range is outside the input."));
            continue;
        }
        let ch = s.characteristics;
        bin.segments.push(Segment {
            name,
            start: base + s.virtual_address as u64,
            size: vsize,
            file_len: s.size_of_raw_data as u64,
            data: Arc::new(Vec::new()),
            exec: ch & goblin::pe::section_table::IMAGE_SCN_MEM_EXECUTE != 0,
            write: ch & goblin::pe::section_table::IMAGE_SCN_MEM_WRITE != 0,
            file_offset: Some(s.pointer_to_raw_data as u64),
        });
    }
    bin.segments.sort_by_key(|s| s.start);
    // TLS callbacks execute before the PE entry point and are often used for
    // runtime initialization or packer logic. Treat them as function starts.
    if let Some(tls) = &pe.tls_data {
        for &callback in &tls.callbacks {
            if callback >= base && bin.is_exec(callback) {
                bin.func_hints.push(callback);
            }
        }
        if !tls.callbacks.is_empty() {
            bin.notes.push(format!("PE TLS callbacks: {} function-start hint(s).", tls.callbacks.len()));
        }
    }
    for imp in &pe.imports {
        bin.imports.push(Import {
            slot: base + imp.rva as u64,
            name: imp.name.to_string(),
            library: imp.dll.to_string(),
            version: None,
        });
    }
    bin.libraries = pe.libraries.iter().map(|s| s.to_string()).collect();
    for library in add_pe_delay_imports(bin, pe, base) {
        if !bin.libraries.iter().any(|known| known.eq_ignore_ascii_case(&library)) {
            bin.libraries.push(library);
        }
    }
    let mut named_ordinals = HashMap::new();
    let mut named_indices = std::collections::HashSet::new();
    if let Some(data) = &pe.export_data {
        for (&name_rva, &index) in data.export_name_pointer_table.iter().zip(&data.export_ordinal_table) {
            let bytes = bin.read(base.saturating_add(name_rva as u64), 4096);
            let Some(end) = bytes.iter().position(|b| *b == 0) else { continue };
            let name = String::from_utf8_lossy(&bytes[..end]).into_owned();
            if let Some(ordinal) = data.export_directory_table.ordinal_base.checked_add(u32::from(index)) {
                named_ordinals.insert(name, ordinal);
                named_indices.insert(usize::from(index));
            }
        }
    }
    for e in &pe.exports {
        if e.rva == 0 { continue; }
        if let Some(n) = e.name {
            let forwarder = e.reexport.as_ref().map(|target| match target {
                goblin::pe::export::Reexport::DLLName { export, lib } => format!("{lib}.{export}"),
                goblin::pe::export::Reexport::DLLOrdinal { ordinal, lib } => format!("{lib}.#{ordinal}"),
            });
            bin.exports.push(Export { addr: base + e.rva as u64, name: n.to_string(), version: None, default_version: None, forwarder: forwarder.clone(), ordinal: named_ordinals.get(n).copied() });
            if forwarder.is_none() { bin.symbols.push((base + e.rva as u64, n.to_string())); }
        }
    }
    if let Some(data) = &pe.export_data {
        use goblin::pe::export::ExportAddressTableEntry;
        for (index, entry) in data.export_address_table.iter().enumerate() {
            if named_indices.contains(&index) { continue; }
            let Some(ordinal) = u32::try_from(index).ok().and_then(|i| data.export_directory_table.ordinal_base.checked_add(i)) else { continue };
            let (rva, forward) = match *entry {
                ExportAddressTableEntry::ExportRVA(rva) => (rva, false),
                ExportAddressTableEntry::ForwarderRVA(rva) => (rva, true),
            };
            if rva == 0 { continue; } // Empty address-table slot.
            let addr = base.saturating_add(rva as u64);
            let forwarder = if forward {
                let bytes = bin.read(addr, 4096);
                let Some(end) = bytes.iter().position(|b| *b == 0) else { continue };
                Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
            } else { None };
            let name = format!("ordinal_{ordinal}");
            bin.exports.push(Export { addr, name: name.clone(), version: None, default_version: None, forwarder: forwarder.clone(), ordinal: Some(ordinal) });
            if forwarder.is_none() { bin.symbols.push((addr, name)); }
        }
    }
    let mut pdb_candidates = vec![PathBuf::from(&bin.path).with_extension("pdb")];
    if let Some(debug) = &pe.debug_data {
        if let Some(cv) = &debug.codeview_pdb70_debug_info {
            if let Ok(raw) = std::str::from_utf8(cv.filename) {
                let embedded = Path::new(raw.trim_end_matches('\0'));
                if embedded.is_absolute() {
                    pdb_candidates.insert(0, embedded.to_path_buf());
                }
                if let Some(name) = embedded.file_name() {
                    pdb_candidates.push(Path::new(&bin.path).parent().unwrap_or(Path::new(".")).join(name));
                }
            }
        }
    }
    for candidate in pdb_candidates {
        let Some((symbols, data_symbols, protos, noreturn, enum_decls, pdb_structs, pdb_locals, pdb_variables)) = crate::pdb::symbols(&candidate, (bin.bitness() / 8) as u32) else { continue };
        let mut added = 0;
        let mut added_data = 0;
        for (rva, name) in symbols {
            let addr = base.saturating_add(rva as u64);
            if bin.is_exec(addr) && !bin.symbols.iter().any(|(a, _)| *a == addr) {
                bin.symbols.push((addr, name));
                added += 1;
            }
        }
        let mut added_data_types = 0;
        for (rva, name, ty) in data_symbols {
            let addr = base.saturating_add(rva as u64);
            if bin.is_mapped(addr) && !bin.is_exec(addr) {
                if !bin.data_symbols.iter().any(|(a, _)| *a == addr) {
                    bin.data_symbols.push((addr, name));
                    added_data += 1;
                }
                if !ty.is_empty() && !bin.debug_data_types.iter().any(|(a, _)| *a == addr) {
                    bin.debug_data_types.push((addr, ty));
                    added_data_types += 1;
                }
            }
        }
        if !protos.is_empty() {
            if !bin.debug_protos.is_empty() { bin.debug_protos.push('\n'); }
            bin.debug_protos.push_str(&protos);
        }
        bin.debug_noreturn.extend(noreturn);
        bin.debug_noreturn.sort();
        bin.debug_noreturn.dedup();
        let added_locals = pdb_locals.len();
        bin.debug_locals.extend(pdb_locals.into_iter().map(|mut local| {
            local.function = base.saturating_add(local.function);
            local
        }));
        bin.debug_variables.extend(pdb_variables.into_iter().map(|mut variable| {
            variable.function = base.saturating_add(variable.function);
            for location in &mut variable.locations {
                if let Some((start, end)) = location.range {
                    location.range = Some((base.saturating_add(start), base.saturating_add(end)));
                }
            }
            variable
        }));
        // Prefer CodeView's recorded layouts and enum widths to parsed C text.
        for def in pdb_structs {
            if !bin.debug_structs.iter().any(|existing| existing.name == def.name) { bin.debug_structs.push(def); }
        }
        for decl in enum_decls.iter().filter(|decl| !decl.starts_with("typedef ")) {
            if let Ok(def) = crate::types::parse_c_for_binary(decl, bin, &bin.debug_structs) {
                if !bin.debug_structs.iter().any(|existing| existing.name == def.name) { bin.debug_structs.push(def); }
            }
        }
        for decl in enum_decls.iter().filter(|decl| decl.starts_with("typedef ")) {
            if let Ok(def) = crate::types::parse_c_for_binary(decl, bin, &bin.debug_structs) {
                if !bin.debug_structs.iter().any(|existing| existing.name == def.name) { bin.debug_structs.push(def); }
            }
        }
        if added > 0 {
            bin.notes.push(format!("PDB symbols: {added} function name(s) imported from {}.", candidate.display()));
        }
        if added_data > 0 {
            bin.notes.push(format!("PDB symbols: {added_data} global data name(s) imported from {}.", candidate.display()));
        }
        if added_data_types > 0 {
            bin.notes.push(format!("PDB types: {added_data_types} global data type(s) imported from {}.", candidate.display()));
        }
        if added_locals > 0 {
            bin.notes.push(format!("PDB locals: {added_locals} frame-relative local name(s) and type(s) imported from {}.", candidate.display()));
        }
        if added > 0 || added_data > 0 || added_data_types > 0 || added_locals > 0 || !protos.is_empty() { break; }
    }
}

fn add_pe_delay_imports(bin: &mut Binary, pe: &goblin::pe::PE, base: u64) -> Vec<String> {
    let Some(opt) = pe.header.optional_header.as_ref() else { return Vec::new() };
    let Some(dir) = opt.data_directories.get_delay_import_descriptor() else { return Vec::new() };
    let descriptor_base = base.saturating_add(dir.virtual_address as u64);
    let ptr_size = (bin.bitness() / 8) as u64;
    let is_rva = |attrs: u32, raw: u64| if attrs & 1 != 0 { base.saturating_add(raw) } else { raw };
    let read_u32 = |addr: u64| -> Option<u32> {
        let b = bin.read(addr, 4);
        if b.len() == 4 { Some(u32::from_le_bytes(b.try_into().ok()?)) } else { None }
    };
    let read_string = |addr: u64| -> Option<String> {
        let b = bin.read(addr, 512);
        let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
        (!b[..end].is_empty()).then(|| String::from_utf8_lossy(&b[..end]).into_owned())
    };
    let mut discovered = Vec::new();
    let mut libraries = Vec::new();
    for index in 0..1024u64 {
        let d = descriptor_base.saturating_add(index * 32);
        let attrs = match read_u32(d) { Some(v) => v, None => break };
        let fields = [
            read_u32(d + 4).unwrap_or(0) as u64,
            read_u32(d + 8).unwrap_or(0) as u64,
            read_u32(d + 12).unwrap_or(0) as u64,
            read_u32(d + 16).unwrap_or(0) as u64,
            read_u32(d + 20).unwrap_or(0) as u64,
        ];
        if attrs == 0 && fields.iter().all(|v| *v == 0) { break; }
        let name_addr = is_rva(attrs, fields[0]);
        let library = read_string(name_addr).unwrap_or_else(|| "delay-import".into());
        if !libraries.iter().any(|known: &String| known.eq_ignore_ascii_case(&library)) {
            libraries.push(library.clone());
        }
        let int_addr = is_rva(attrs, fields[3]);
        let iat_addr = is_rva(attrs, fields[2]);
        if int_addr == 0 || iat_addr == 0 { continue; }
        for slot in 0..65536u64 {
            let entry_addr = int_addr.saturating_add(slot * ptr_size);
            let Some(raw) = bin.read_ptr(entry_addr) else { break };
            if raw == 0 { break; }
            let ordinal_mask = if ptr_size == 8 { 1u64 << 63 } else { 1u64 << 31 };
            let name = if raw & ordinal_mask != 0 {
                format!("ordinal_{}", raw & 0xffff)
            } else {
                read_string(is_rva(attrs, raw & 0x7fff_ffff).saturating_add(2)).unwrap_or_else(|| "<unnamed>".into())
            };
            discovered.push(Import { slot: iat_addr.saturating_add(slot * ptr_size), name, library: library.clone(), version: None });
        }
    }
    bin.imports.extend(discovered);
    bin.imports.sort_by_key(|i| i.slot);
    bin.imports.dedup_by_key(|i| i.slot);
    libraries
}

fn load_mach(bin: &mut Binary, mach: goblin::mach::Mach, bytes: &[u8]) -> Result<(), String> {
    use goblin::mach::{Mach, SingleArch};
    match mach {
        Mach::Binary(m) => {
            load_macho(bin, &m, bytes);
            Ok(())
        }
        Mach::Fat(fat) => {
            let arches = fat.arches().map_err(|e| e.to_string())?;
            let mut names = vec![];
            let mut pick = None;
            for (i, a) in arches.iter().enumerate() {
                let n = goblin::mach::constants::cputype::get_arch_name_from_types(a.cputype, a.cpusubtype)
                    .unwrap_or(match a.cputype {
                        goblin::mach::constants::cputype::CPU_TYPE_ARM64 => "arm64",
                        goblin::mach::constants::cputype::CPU_TYPE_X86_64 => "x86_64",
                        goblin::mach::constants::cputype::CPU_TYPE_X86 => "i386",
                        _ => "unknown",
                    });
                names.push(n.to_string());
                if a.cputype == goblin::mach::constants::cputype::CPU_TYPE_X86_64 && pick.is_none() {
                    pick = Some(i);
                }
            }
            for (i, a) in arches.iter().enumerate() {
                if a.cputype == goblin::mach::constants::cputype::CPU_TYPE_X86 && pick.is_none() {
                    pick = Some(i);
                }
            }
            let want = SLICE_PREF.lock().ok().and_then(|g| g.clone());
            if let Some(w) = want {
                if let Some(i) = names.iter().position(|n| *n == w) {
                    pick = Some(i);
                }
            }
            let idx = pick.unwrap_or(0);
            bin.slice = names[idx].clone();
            bin.file_base = arches.get(idx).map(|a| a.offset as u64).unwrap_or(0);
            bin.slices = names.clone();
            bin.notes.push(format!(
                "Universal program with {} parts ({}); showing the {} part.",
                names.len(),
                names.join(", "),
                names[idx]
            ));
            let _ = bytes;
            match fat.get(idx).map_err(|e| e.to_string())? {
                SingleArch::MachO(m) => {
                    let Some(fb) = usize::try_from(bin.file_base).ok().filter(|offset| *offset <= bytes.len()) else {
                        return Err("The selected Mach-O slice starts outside the input file.".into());
                    };
                    load_macho(bin, &m, &bytes[fb..]);
                    Ok(())
                }
                SingleArch::Archive(_) => Err("This universal file holds a static library archive.".into()),
            }
        }
    }
}

fn load_macho(bin: &mut Binary, m: &goblin::mach::MachO, slice: &[u8]) {
    if m.header.filetype == goblin::mach::header::MH_FILESET {
        let wanted = SLICE_PREF.lock().ok().and_then(|g| g.clone());
        let mut fallback: Option<(String, usize)> = None;
        for command in &m.load_commands {
            let goblin::mach::load_command::CommandVariant::FilesetEntry(entry) = command.command else { continue };
            let id_start = command.offset.saturating_add(entry.entry_id as usize);
            let id = slice.get(id_start..).and_then(|b| b.iter().position(|x| *x == 0).map(|end| &b[..end])).and_then(|b| std::str::from_utf8(b).ok()).unwrap_or("");
            if let Some(want) = wanted.as_deref() {
                if id != want { continue; }
            }
            let Some(offset) = usize::try_from(entry.fileoff).ok().filter(|offset| *offset < slice.len()) else {
                note_invalid_file_range(bin, format!("Skipped Mach-O fileset entry `{id}` because its file offset is outside the input."));
                continue;
            };
            let child_slice = &slice[offset..];
            let Ok(child) = goblin::mach::MachO::parse(child_slice, 0) else { continue };
            if wanted.as_deref().is_some_and(|want| id != want) {
                if fallback.is_none() { fallback = Some((id.to_string(), offset)); }
                continue;
            }
            bin.slice = id.to_string();
            bin.file_base = bin.file_base.saturating_add(offset as u64);
            bin.notes.push(format!("Mach-O fileset: opened embedded entry '{id}' at file offset 0x{offset:X}."));
            load_macho(bin, &child, child_slice);
            return;
        }
        if let Some((id, offset)) = fallback {
            let Some(child_slice) = slice.get(offset..) else { return };
            let Ok(child) = goblin::mach::MachO::parse(child_slice, 0) else { return };
            bin.slice = id.clone();
            bin.file_base = bin.file_base.saturating_add(offset as u64);
            bin.notes.push(format!("Mach-O fileset: requested entry unavailable; opened fallback '{id}' at file offset 0x{offset:X}."));
            load_macho(bin, &child, child_slice);
            return;
        }
        bin.notes.push("Mach-O fileset contains no parseable embedded entry.".into());
        return;
    }
    use goblin::mach::constants::cputype::*;
    let object_file = m.header.filetype == goblin::mach::header::MH_OBJECT;
    bin.big_endian = !m.little_endian;
    bin.format = format!(
        "Mach-O {}",
        match m.header.filetype {
            goblin::mach::header::MH_EXECUTE => "executable",
            goblin::mach::header::MH_DYLIB => "dynamic library",
            goblin::mach::header::MH_BUNDLE => "bundle",
            goblin::mach::header::MH_OBJECT => "object file",
            _ => "file",
        }
    );
    match m.header.cputype {
        CPU_TYPE_X86_64 => {
            bin.arch = Arch::X64;
            bin.arch_name = "x86-64".into()
        }
        CPU_TYPE_X86 => {
            bin.arch = Arch::X86;
            bin.arch_name = "x86 (32-bit)".into()
        }
        CPU_TYPE_ARM64 => {
            bin.arch = Arch::Arm64;
            bin.arch_name = "ARM64".into()
        }
        CPU_TYPE_ARM => {
            bin.arch = Arch::Arm32;
            bin.arch_name = "ARM (32-bit)".into()
        }
        6 => { // CPU_TYPE_MC680x0
            bin.arch = Arch::M68k;
            bin.arch_name = "Motorola 68000".into();
            bin.big_endian = true;
        }
        18 => { // CPU_TYPE_POWERPC
            bin.arch = Arch::Ppc32;
            bin.arch_name = "PowerPC".into();
            bin.big_endian = true;
        }
        0x0100_0012 => { // CPU_TYPE_POWERPC64
            bin.arch = Arch::Ppc64;
            bin.arch_name = "PowerPC 64".into();
            bin.big_endian = true;
        }
        c => bin.arch_name = get_arch_name_from_types(c, m.header.cpusubtype).unwrap_or("unknown").to_string(),
    }
    let mut text_base = 0u64;
    let mut section_bases = vec![None; 1];
    let mut section_ordinal = 0usize;
    let mut next_object_addr = 0x1000_0000u64;
    for seg in m.segments.iter() {
        let segname = seg.name().unwrap_or("").to_string();
        if segname == "__TEXT" {
            text_base = seg.vmaddr;
        }
        if segname == "__PAGEZERO" {
            continue;
        }
        if let Ok(sections) = seg.sections() {
            for (sec, data) in sections {
                section_ordinal += 1;
                if section_bases.len() <= section_ordinal { section_bases.resize(section_ordinal + 1, None); }
                if sec.size == 0 {
                    continue;
                }
                let sname = sec.name().unwrap_or("").to_string();
                let start_addr = if object_file {
                    let align = 1u64.checked_shl(sec.align).unwrap_or(1).min(1 << 20);
                    let start = next_object_addr.saturating_add(align - 1) & !(align - 1);
                    section_bases[section_ordinal] = Some(start);
                    next_object_addr = start.saturating_add(sec.size).saturating_add(0x1000);
                    start
                } else { sec.addr };
                let zerofill = matches!(sec.flags & 0xff, 0x1 | 0xc | 0x12);
                let file_len = if zerofill { 0 } else { data.len() as u64 };
                let exec = sec.flags & 0x8000_0000 != 0 || sec.flags & 0x400 != 0;
                bin.segments.push(Segment {
                    name: format!("{segname},{sname}"),
                    start: start_addr,
                    size: sec.size,
                    file_len,
                    data: Arc::new(Vec::new()),
                    exec,
                    write: seg.initprot & 2 != 0,
                    file_offset: if zerofill { None } else { Some(sec.offset as u64) },
                });
            }
        }
    }
    bin.segments.sort_by_key(|s| s.start);
    if !object_file {
        for lc in &m.load_commands {
            let goblin::mach::load_command::CommandVariant::DataInCode(c) = &lc.command else { continue };
            let Some(table) = checked_file_range(slice, c.dataoff as u64, c.datasize as u64) else {
                note_invalid_file_range(bin, "Skipped Mach-O LC_DATA_IN_CODE because its declared file range is outside the input.".into());
                continue;
            };
            let start = c.dataoff as usize;
            let end = start + table.len();
            let mut off = start;
            while off.saturating_add(8) <= end {
                let u32_at = |p: usize| -> u32 {
                    let b = &slice[p..p + 4];
                    if m.little_endian { u32::from_le_bytes(b.try_into().unwrap()) } else { u32::from_be_bytes(b.try_into().unwrap()) }
                };
                let u16_at = |p: usize| -> u16 {
                    let b = &slice[p..p + 2];
                    if m.little_endian { u16::from_le_bytes(b.try_into().unwrap()) } else { u16::from_be_bytes(b.try_into().unwrap()) }
                };
                let file_offset = u32_at(off) as u64;
                let length = u16_at(off + 4) as u64;
                if length != 0 {
                    if let Some(seg) = m.segments.iter().find(|seg| file_offset >= seg.fileoff && file_offset < seg.fileoff.saturating_add(seg.filesize)) {
                        let delta = file_offset - seg.fileoff;
                        let Some(addr) = seg.vmaddr.checked_add(delta) else { off += 8; continue };
                        let bounded_length = length.min(seg.filesize - delta);
                        if let Some(end) = addr.checked_add(bounded_length).filter(|end| *end > addr) {
                            bin.data_ranges.push((addr, end));
                        }
                    }
                }
                off += 8;
            }
        }
        if !bin.data_ranges.is_empty() {
            bin.data_ranges.sort_unstable();
            let mut merged: Vec<(u64, u64)> = Vec::with_capacity(bin.data_ranges.len());
            for (start, end) in bin.data_ranges.drain(..) {
                if start >= end { continue; }
                if let Some((_, last_end)) = merged.last_mut().filter(|(_, last_end)| start <= *last_end) {
                    *last_end = (*last_end).max(end);
                } else {
                    merged.push((start, end));
                }
            }
            bin.data_ranges = merged;
            bin.notes.push(format!("Mach-O LC_DATA_IN_CODE: {} embedded-data range(s) excluded from code discovery.", bin.data_ranges.len()));
        }
    }
    for lc in &m.load_commands {
        if let goblin::mach::load_command::CommandVariant::FunctionStarts(c) = &lc.command {
            if let Some(blob) = checked_file_range(slice, c.dataoff as u64, c.datasize as u64) {
                bin.func_hints = crate::hints::macho_starts(blob, text_base);
            } else {
                note_invalid_file_range(bin, "Skipped Mach-O function-start data because its declared file range is outside the input.".into());
            }
        }
    }
    if let Some(unwind) = bin.segments.iter().find(|s| s.name.ends_with(",__unwind_info")) {
        let mut starts = crate::hints::macho_unwind_info(bin.segment_bytes(unwind), text_base, bin);
        bin.func_hints.append(&mut starts);
        bin.func_hints.sort_unstable();
        bin.func_hints.dedup();
    }
    if m.entry != 0 {
        // goblin already turns LC_MAIN's file offset into a virtual address.
        bin.entry = Some(m.entry);
    } else if object_file {
        bin.entry = bin.segments.iter().find(|s| s.exec).map(|s| s.start);
        let (applied, skipped) = apply_macho_object_relocations(bin, m, &section_bases);
        bin.notes.push(format!("Relocatable Mach-O object: sections and defined symbols are mapped at synthetic addresses; applied {applied} supported x86-64/ARM64 relocations and skipped {skipped} others."));
    }
    if let Some(syms) = &m.symbols {
        for (name, nl) in syms.iter().flatten() {
            if nl.is_stab() || nl.is_undefined() || (!object_file && nl.n_value == 0) || name.is_empty() {
                continue;
            }
            let a = if object_file {
                section_bases.get(nl.n_sect).and_then(|base| *base).map(|base| base.saturating_add(nl.n_value))
            } else { Some(nl.n_value) };
            let Some(a) = a else { continue };
            if bin.segments.iter().any(|s| s.exec && s.contains(a)) {
                bin.symbols.push((a, name.to_string()));
            } else {
                bin.data_symbols.push((a, name.to_string()));
            }
        }
    }
    if let Ok(imps) = m.imports() {
        for i in imps {
            bin.imports.push(Import {
                slot: i.address,
                name: i.name.to_string(),
                library: i.dylib.to_string(),
                version: None,
            });
        }
    }
    chained_fixups(bin, m);
    if let Ok(exps) = m.exports() {
        for e in exps {
            bin.exports.push(Export { addr: text_base + e.offset, name: e.name.clone(), version: None, default_version: None, forwarder: None, ordinal: None });
        }
    }
    bin.libraries = m.libs.iter().filter(|l| **l != "self").map(|s| s.to_string()).collect();
    bin.imports.sort_by_key(|i| i.slot);
    bin.imports.dedup_by_key(|i| i.slot);
}

fn apply_macho_object_relocations(
    bin: &mut Binary,
    macho: &goblin::mach::MachO<'_>,
    section_bases: &[Option<u64>],
) -> (usize, usize) {
    use goblin::mach::relocation::*;
    let Ok(relocation_sections) = macho.relocations() else { return (0, 0) };
    let mut applied = 0usize;
    let mut skipped = 0usize;
    for (_, relocs, section) in relocation_sections {
        let seg_name = section.segname().unwrap_or("");
        let sec_name = section.name().unwrap_or("");
        let source_name = format!("{seg_name},{sec_name}");
        let Some(source_base) = bin.segments.iter().find(|s| s.name == source_name).map(|s| s.start) else {
            skipped += section.nreloc as usize;
            continue;
        };
        for item in relocs {
            let Ok(reloc) = item else { skipped += 1; continue };
            if reloc.r_address < 0 { skipped += 1; continue; }
            let place = source_base.saturating_add(reloc.r_address as u64);
            let target = if reloc.is_extern() {
                let Some(symbols) = &macho.symbols else { skipped += 1; continue };
                let Ok((_, symbol)) = symbols.get(reloc.r_symbolnum()) else { skipped += 1; continue };
                if symbol.is_undefined() { skipped += 1; continue; }
                if symbol.n_sect == 0 { Some(symbol.n_value) }
                else { section_bases.get(symbol.n_sect).and_then(|base| *base).map(|base| base.saturating_add(symbol.n_value)) }
            } else {
                section_bases.get(reloc.r_symbolnum()).and_then(|base| *base)
            };
            let Some(target) = target else { skipped += 1; continue };
            let width = 1usize << reloc.r_length();
            let (formula, branch26) = match (macho.header.cputype, reloc.r_type()) {
                (0x0100_0007, X86_64_RELOC_UNSIGNED) if matches!(width, 4 | 8) => (0, false),
                (0x0100_0007, X86_64_RELOC_SIGNED | X86_64_RELOC_BRANCH) if width == 4 => (1, false),
                (0x0100_000c, ARM64_RELOC_UNSIGNED) if matches!(width, 4 | 8) => (0, false),
                (0x0100_000c, ARM64_RELOC_BRANCH26) if width == 4 => (1, true),
                _ => { skipped += 1; continue; }
            };
            let addend = if branch26 {
                let Some(raw) = read_elf_word(bin, place, 4) else { skipped += 1; continue };
                let imm = (raw as u32 & 0x03ff_ffff) as i32;
                ((imm << 6) >> 4) as i64
            } else {
                let Some(a) = read_elf_word(bin, place, width) else { skipped += 1; continue };
                a
            };
            let value = if formula == 0 { (target as i128) + (addend as i128) }
                else { (target as i128) + (addend as i128) - (place as i128) };
            let ok = if branch26 {
                if value % 4 != 0 || !(-(1i128 << 27)..(1i128 << 27)).contains(&value) { false }
                else if let Some(old) = read_elf_word(bin, place, 4) {
                    let insn = old as u32;
                    let patched = (insn & 0xfc00_0000) | (((value >> 2) as u32) & 0x03ff_ffff);
                    write_elf_word(bin, place, 4, patched as i32 as i64)
                } else { false }
            } else {
                write_elf_word(bin, place, width, value as i64)
            };
            if ok { applied += 1; } else { skipped += 1; }
        }
    }
    (applied, skipped)
}

/// Decode imports and image-relative pointers from `LC_DYLD_CHAINED_FIXUPS`.
/// Authenticated pointers are represented as their unsigned analysis addresses.
fn chained_fixups(bin: &mut Binary, m: &goblin::mach::MachO) {
    use goblin::mach::load_command::CommandVariant;
    let Some((off, size)) = m.load_commands.iter().find_map(|lc| match &lc.command {
        CommandVariant::DyldChainedFixups(c) => Some((c.dataoff as usize, c.datasize as usize)),
        _ => None,
    }) else { return };
    let Some(le) = m.segments.iter().find(|s| s.name().map(|n| n == "__LINKEDIT").unwrap_or(false)) else { return };
    let Some(rel) = off.checked_sub(le.fileoff as usize) else { return };
    let Some(rel_end) = rel.checked_add(size) else { return };
    let Some(blob) = le.data.get(rel..rel_end) else { return };
    let u32_at = |o: usize| {
        let end = o.checked_add(4)?;
        blob.get(o..end).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let u16_at = |o: usize| {
        let end = o.checked_add(2)?;
        blob.get(o..end).map(|b| u16::from_le_bytes(b.try_into().unwrap()))
    };
    let u64_at = |o: usize| {
        let end = o.checked_add(8)?;
        blob.get(o..end).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    };
    let (Some(starts_off), Some(imports_off), Some(syms_off), Some(count), Some(fmt), Some(symbols_fmt)) =
        (u32_at(4), u32_at(8), u32_at(12), u32_at(16), u32_at(20), u32_at(24)) else { return };
    if symbols_fmt != 0 { return; }
    let (starts_off, imports_off, syms_off, count) = (starts_off as usize, imports_off as usize, syms_off as usize, count as usize);
    let sym = |name_off: usize| -> String {
        let Some(s) = syms_off.checked_add(name_off).filter(|s| *s < blob.len()) else { return String::new() };
        let end = blob[s..].iter().position(|b| *b == 0).and_then(|e| s.checked_add(e)).unwrap_or(blob.len());
        String::from_utf8_lossy(&blob[s..end]).to_string()
    };
    let mut imps: Vec<(String, String)> = vec![];
    for i in 0..count.min(200_000) {
        let (ord, name_off) = match fmt {
            1 | 2 => {
                let stride = if fmt == 1 { 4 } else { 8 };
                let Some(offset) = i.checked_mul(stride).and_then(|offset| imports_off.checked_add(offset)) else { break };
                let Some(v) = u32_at(offset) else { break };
                ((v & 0xFF) as usize, (v >> 9) as usize)
            }
            3 => {
                let Some(offset) = i.checked_mul(16).and_then(|offset| imports_off.checked_add(offset)) else { break };
                let Some(v) = u64_at(offset) else { break };
                ((v & 0xFFFF) as usize, (v >> 32) as usize)
            }
            _ => return,
        };
        let lib = match ord {
            0xFF..=0xFFFF if ord >= 0xFE => String::new(),
            n => m.libs.get(n).map(|s| s.to_string()).unwrap_or_default(),
        };
        imps.push((sym(name_off), lib));
    }
    let Some(seg_count) = u32_at(starts_off) else { return };
    for si in 0..(seg_count as usize).min(m.segments.len()) {
        let Some(offset) = si.checked_mul(4).and_then(|offset| starts_off.checked_add(4)?.checked_add(offset)) else { break };
        let Some(so) = u32_at(offset) else { break };
        if so == 0 { continue; }
        let Some(seg) = starts_off.checked_add(so as usize) else { continue };
        let (Some(seg_size), Some(page_size), Some(ptr_fmt), Some(seg_off), Some(pages)) = (
            u32_at(seg),
            seg.checked_add(4).and_then(u16_at),
            seg.checked_add(6).and_then(u16_at),
            seg.checked_add(8).and_then(u64_at),
            seg.checked_add(20).and_then(u16_at),
        ) else { continue };
        if page_size == 0 { continue; }
        let Some(seg_end) = seg.checked_add(seg_size as usize).filter(|end| *end <= blob.len()) else { continue };
        let Some(page_starts) = seg.checked_add(22) else { continue };
        let Some(extra_starts) = (pages as usize).checked_mul(2).and_then(|size| page_starts.checked_add(size)) else { continue };
        if extra_starts > seg_end { continue; }
        let extra_count = (seg_end - extra_starts) / 2;
        // find the segment this belongs to (offset is relative to the image's first segment address)
        let Some(base) = m.segments.iter().find(|s| s.name().map(|n| n == "__TEXT").unwrap_or(false)).map(|s| s.vmaddr) else { continue };
        let max_valid_pointer = seg.checked_add(16).and_then(u32_at).unwrap_or(0);
        let Some(vm) = base.checked_add(seg_off) else { continue };
        let Some(sg) = m.segments.iter().find(|s| s.vmaddr == vm) else { continue };
        let (stride, next_shift, next_bits, pointer_width) = match ptr_fmt {
            1 | 9 | 12 => (8u64, 51u32, 11u32, 8usize),
            2 | 6 => (4, 51, 12, 8),
            3 => (4, 26, 5, 4),
            _ => continue,
        };
        for p in 0..pages as usize {
            let Some(page_offset) = p.checked_mul(2).and_then(|offset| page_starts.checked_add(offset)) else { break };
            let Some(start) = u16_at(page_offset) else { break };
            if start == 0xFFFF { continue; }
            let chain_starts = if start & 0x8000 == 0 {
                vec![start]
            } else {
                let mut starts = Vec::new();
                let mut index = (start & 0x7FFF) as usize;
                let mut terminated = false;
                for _ in 0..extra_count.min(page_size as usize / 4 + 1) {
                    if index >= extra_count { break; }
                    let Some(offset) = index.checked_mul(2).and_then(|offset| extra_starts.checked_add(offset)) else { break };
                    let Some(extra) = u16_at(offset) else { break };
                    starts.push(extra & 0x7FFF);
                    if extra & 0x8000 != 0 {
                        terminated = true;
                        break;
                    }
                    index += 1;
                }
                if !terminated { continue; }
                starts
            };
            let Some(page_base) = u64::try_from(p).ok()
                .and_then(|page| page.checked_mul(page_size as u64))
                .and_then(|offset| vm.checked_add(offset)) else { continue };
            let Some(page_end) = page_base.checked_add(page_size as u64) else { continue };
            for chain_start in chain_starts {
                if chain_start >= page_size { continue; }
                let Some(mut addr) = page_base.checked_add(chain_start as u64) else { continue };
                for _ in 0..(page_size as usize / 4 + 1) {
                    let Some(o) = addr.checked_sub(sg.vmaddr).and_then(|offset| usize::try_from(offset).ok()) else { break };
                    let Some(end) = o.checked_add(pointer_width) else { break };
                    let Some(raw) = sg.data.get(o..end) else { break };
                    let v = if pointer_width == 4 {
                        u32::from_le_bytes(raw.try_into().unwrap()) as u64
                    } else {
                        u64::from_le_bytes(raw.try_into().unwrap())
                    };
                    let (bind, ord) = match ptr_fmt {
                        3 => ((v >> 31) & 1 == 1, (v & 0xF_FFFF) as usize),
                        1 | 9 => ((v >> 62) & 1 == 1, (v & 0xFFFF) as usize),
                        12 => ((v >> 62) & 1 == 1, (v & 0xFF_FFFF) as usize),
                        _ => ((v >> 63) & 1 == 1, (v & 0xFF_FFFF) as usize),
                    };
                    if bind {
                        if let Some((name, lib)) = imps.get(ord) {
                            bin.imports.push(Import { slot: addr, name: name.clone(), library: lib.clone(), version: None });
                        }
                    } else if ptr_fmt == 3 {
                        if let Some(value) = macho_chained_32_value(v as u32, max_valid_pointer) {
                            bin.write(addr, &value.to_le_bytes());
                        }
                    } else if let Some(target) = macho_chained_rebase(ptr_fmt, v, base) {
                        // Read chain links from the original segment bytes above.
                        // The mapped image receives the decoded link-time address.
                        if pointer_width == 8 {
                            bin.write(addr, &target.to_le_bytes());
                        }
                    }
                    let next = (v >> next_shift) & ((1u64 << next_bits) - 1);
                    if next == 0 { break; }
                    let Some(next_addr) = next.checked_mul(stride).and_then(|delta| addr.checked_add(delta)) else { break };
                    if next_addr >= page_end { break; }
                    addr = next_addr;
                }
            }
        }
    }
}

/// Decode a DYLD_CHAINED_PTR_32 rebase or an in-chain non-pointer value.
fn macho_chained_32_value(value: u32, max_valid_pointer: u32) -> Option<u32> {
    if value >> 31 != 0 { return None; }
    let target = value & 0x03FF_FFFF;
    if target > max_valid_pointer {
        let bias = (0x0400_0000u64 + u64::from(max_valid_pointer)) / 2;
        Some(target.wrapping_sub(bias as u32))
    } else {
        Some(target)
    }
}

/// Decode non-bind 64-bit chained pointers. The high byte is restored after
/// adding the image base for offset formats. Authentication metadata is omitted.
fn macho_chained_rebase(format: u16, value: u64, base: u64) -> Option<u64> {
    match format {
        2 | 6 => {
            if value >> 63 != 0 { return None; }
            let target = value & ((1u64 << 36) - 1);
            let high = (value >> 36) & 0xFF;
            let target = if format == 6 { base.checked_add(target)? } else { target };
            Some(target | (high << 56))
        }
        1 | 9 | 12 => {
            if (value >> 62) & 1 != 0 { return None; }
            if value >> 63 != 0 {
                return base.checked_add(value & 0xFFFF_FFFF);
            }
            let target = value & ((1u64 << 43) - 1);
            let high = (value >> 43) & 0xFF;
            let target = if format == 1 { target } else { base.checked_add(target)? };
            Some(target | (high << 56))
        }
        _ => None,
    }
}

// ------------------------------------------------------------ raw bytes / hex input

/// A block of machine code that isn't wrapped in a program file (firmware, shellcode, pasted bytes).
#[derive(Clone)]
pub struct RawSpec {
    pub path: String,
    pub name: String,
    pub arch: Arch,
    pub big: bool,
    pub segs: Vec<(u64, Vec<u8>)>,
    pub entry: Option<u64>,
    pub format: String,
}

pub fn raw_binary(spec: &RawSpec) -> Binary {
    let total: u64 = spec.segs.iter().fold(0u64, |total, segment| {
        total.saturating_add(segment.1.len() as u64)
    });
    let mut bin = Binary {
        path: spec.path.clone(),
        source_stamp: source_stamp(&spec.path),
        file_name: spec.name.clone(),
        format: spec.format.clone(),
        arch: spec.arch,
        arch_name: spec.arch.name().to_string(),
        entry: spec.entry.or_else(|| spec.segs.first().map(|s| s.0)),
        segments: vec![],
        data_ranges: vec![],
        arm_modes: vec![],
        symbols: vec![],
        data_symbols: vec![],
        debug_data_types: vec![],
        imports: vec![],
        exports: vec![],
        libraries: vec![],
        file_size: total,
        file_data: Arc::new(Vec::new()),
        notes: vec![format!("Raw code loaded as {}{}.", spec.arch.name(), if spec.big { " (big-endian)" } else { "" })],
        slices: vec![],
        big_endian: spec.big,
        riscv_float_abi: 0,
        arm_float_abi: 0,
        slice: String::new(),
        file_base: 0,
        func_hints: vec![],
        debug_protos: String::new(),
        debug_function_protos: HashMap::new(),
        debug_noreturn: vec![],
        debug_types: String::new(),
        debug_structs: vec![],
        debug_locals: vec![],
        debug_variables: vec![],
        debug_source_lines: vec![],
    };
    for (i, (start, data)) in spec.segs.iter().enumerate() {
        bin.segments.push(Segment {
            name: if spec.segs.len() == 1 { "RAW".into() } else { format!("RAW{}", i + 1) },
            start: *start,
            size: data.len() as u64,
            file_len: data.len() as u64,
            data: Arc::new(data.clone()),
            exec: true,
            write: false,
            file_offset: Some(0),
        });
    }
    bin.segments.sort_by_key(|s| s.start);
    bin
}

/// Pulls bytes out of pasted text: "48 8B EC", "0x48, 0x8b", "\x48\x8b", "488bec", or objdump-style columns.
pub fn parse_hex_text(text: &str) -> Vec<u8> {
    let cleaned = text.replace("0x", " ").replace("0X", " ").replace("\\x", " ");
    let mut digits = String::new();
    for tok in cleaned.split(|c: char| !c.is_ascii_hexdigit()) {
        digits.push_str(tok);
    }
    if digits.len() % 2 == 1 {
        digits.pop();
    }
    digits.as_bytes().chunks(2).filter_map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect()
}

fn hexbyte(s: &str, i: usize) -> Option<u8> {
    u8::from_str_radix(s.get(i..i + 2)?, 16).ok()
}

/// Intel HEX (`:10010000214601360121470136007EFE09D2190140`), as (address, bytes) runs.
pub fn parse_ihex(text: &str) -> Option<Vec<(u64, Vec<u8>)>> {
    if !text.trim_start().starts_with(':') {
        return None;
    }
    let mut base = 0u64;
    let mut runs: Vec<(u64, Vec<u8>)> = vec![];
    for line in text.lines() {
        let l = line.trim();
        let Some(l) = l.strip_prefix(':') else { continue };
        let n = hexbyte(l, 0)? as usize;
        let addr = ((hexbyte(l, 2)? as u64) << 8) | hexbyte(l, 4)? as u64;
        let ty = hexbyte(l, 6)?;
        let data: Option<Vec<u8>> = (0..n).map(|i| hexbyte(l, 8 + i * 2)).collect();
        let data = data?;
        match ty {
            0 => {
                let a = base + addr;
                match runs.last_mut() {
                    Some((s, d)) if *s + d.len() as u64 == a => d.extend(data),
                    _ => runs.push((a, data)),
                }
            }
            1 => break,
            2 => base = (((data.first().copied()? as u64) << 8) | data.get(1).copied()? as u64) << 4,
            4 => base = (((data.first().copied()? as u64) << 8) | data.get(1).copied()? as u64) << 16,
            _ => {}
        }
    }
    (!runs.is_empty()).then_some(runs)
}

/// Motorola S-records (S1/S2/S3 data lines).
pub fn parse_srec(text: &str) -> Option<Vec<(u64, Vec<u8>)>> {
    let t = text.trim_start();
    if !(t.starts_with("S0") || t.starts_with("S1") || t.starts_with("S2") || t.starts_with("S3")) {
        return None;
    }
    let mut runs: Vec<(u64, Vec<u8>)> = vec![];
    for line in text.lines() {
        let l = line.trim();
        let b = l.as_bytes();
        if b.len() < 10 || b[0] != b'S' {
            continue;
        }
        let alen = match b[1] { b'1' => 2, b'2' => 3, b'3' => 4, _ => continue };
        let count = hexbyte(l, 2)? as usize;
        let mut addr = 0u64;
        for i in 0..alen {
            addr = (addr << 8) | hexbyte(l, 4 + i * 2)? as u64;
        }
        let dlen = count.checked_sub(alen + 1)?;
        let data: Option<Vec<u8>> = (0..dlen).map(|i| hexbyte(l, 4 + alen * 2 + i * 2)).collect();
        let data = data?;
        match runs.last_mut() {
            Some((s, d)) if *s + d.len() as u64 == addr => d.extend(data),
            _ => runs.push((addr, data)),
        }
    }
    (!runs.is_empty()).then_some(runs)
}

#[cfg(test)]
mod raw_tests {
    use super::*;
    #[test]
    fn chained_rebase_formats_preserve_targets_and_reject_binds() {
        let base = 0x1_0000_0000;
        assert_eq!(macho_chained_rebase(2, 0x1234 | (3 << 51), base), Some(0x1234));
        assert_eq!(macho_chained_rebase(6, 0x1234 | (3 << 51), base), Some(base + 0x1234));
        assert_eq!(macho_chained_rebase(9, 0x1234 | (0xAB << 43), base), Some(0xAB00_0001_0000_1234));
        assert_eq!(macho_chained_rebase(1, 0x1234, base), Some(0x1234));
        for format in [1, 9, 12] {
            assert_eq!(macho_chained_rebase(format, (1 << 63) | 0x1234, base), Some(base + 0x1234));
            assert_eq!(macho_chained_rebase(format, 1 << 62, base), None);
        }
        assert_eq!(macho_chained_rebase(6, 1 << 63, base), None);
        assert_eq!(macho_chained_rebase(6, 1, u64::MAX), None);
        assert_eq!(macho_chained_rebase(3, 1, base), None);
    }
    #[test]
    fn chained_32_restores_pointers_and_non_pointer_values() {
        assert_eq!(macho_chained_32_value(0x1234 | (3 << 26), 0x200000), Some(0x1234));
        assert_eq!(macho_chained_32_value(0x200000, 0x200000), Some(0x200000));
        assert_eq!(macho_chained_32_value(0x2100000, 0x200000), Some(0));
        assert_eq!(macho_chained_32_value(0x20FFFFF, 0x200000), Some(u32::MAX));
        assert_eq!(macho_chained_32_value(0x80000001, 0x200000), None);
    }
    #[test]
    fn hex_forms() {
        assert_eq!(parse_hex_text("48 8B EC"), vec![0x48, 0x8b, 0xec]);
        assert_eq!(parse_hex_text("{0x48, 0x8b, 0xec}"), vec![0x48, 0x8b, 0xec]);
        assert_eq!(parse_hex_text("\\x48\\x8b\\xec"), vec![0x48, 0x8b, 0xec]);
        assert_eq!(parse_hex_text("488bec"), vec![0x48, 0x8b, 0xec]);
    }
    #[test]
    fn ihex() {
        let r = parse_ihex(":0300300002337A1E\n:00000001FF\n").unwrap();
        assert_eq!(r, vec![(0x30, vec![0x02, 0x33, 0x7a])]);
    }
    #[test]
    fn ifunc_symbols_are_function_like() {
        assert!(is_elf_function_type(goblin::elf::sym::STT_FUNC));
        assert!(is_elf_function_type(goblin::elf::sym::STT_GNU_IFUNC));
        assert!(!is_elf_function_type(goblin::elf::sym::STT_OBJECT));
    }

    #[test]
    fn systemz_static_relocations_have_the_expected_fields() {
        for (kind, expected) in [(1, (1, 0)), (3, (2, 0)), (4, (4, 0)), (5, (4, 1)), (16, (2, 1)), (17, (2, 3)), (19, (4, 4)), (22, (8, 0)), (23, (8, 1))] {
            assert_eq!(s390_relocation_width_formula(kind), Some(expected), "R_390_{kind}");
        }
        assert_eq!(s390_relocation_width_formula(6), None); // GOT requires a linker-created entry.
    }
}
