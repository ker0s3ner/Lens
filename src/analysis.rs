//! Auto-analysis: decodes x86/x64 code by following control flow, finds functions,
//! basic blocks, cross-references, strings, and builds the listing lines.
//! Rules come from MECHANICS.md (naming prefixes, no-return names, string length, xref count).

use crate::loader::{Arch, Binary};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flow {
    Normal,
    Call,
    IndirectCall,
    CondCall,
    Jump,
    IndirectJump,
    CondJump,
    CondRet,
    Ret,
    Stop,
}

#[derive(Clone, Copy, Debug)]
pub struct Insn {
    pub len: u8,
    pub flow: Flow,
    /// Direct branch / call target (0 if none).
    pub target: u64,
    /// Memory operand address (RIP-relative or absolute), 0 if none.
    pub mem: u64,
    /// Size in bytes of the memory operand (0 if none).
    pub mem_size: u8,
    /// Immediate operand that points into the program, 0 if none.
    pub imm: u64,
    pub is_lea: bool,
    pub is_write: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EdgeKind {
    /// Conditional branch taken (green in the graph).
    Taken,
    /// Conditional branch not taken (red in the graph).
    NotTaken,
    /// Unconditional flow (blue in the graph).
    Always,
}

#[derive(Clone, Debug)]
pub struct Block {
    pub start: u64,
    pub end: u64,
    pub insns: Vec<u64>,
    pub succs: Vec<(u64, EdgeKind)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FuncKind {
    Normal,
    /// A stub that only jumps to an imported function.
    Import,
}

#[derive(Clone, Debug)]
pub struct Function {
    pub start: u64,
    pub end: u64,
    pub blocks: Vec<Block>,
    pub insn_count: usize,
    pub kind: FuncKind,
    pub noreturn: bool,
    pub calls: Vec<u64>,
    pub has_symbol: bool,
    /// Resolved forwarding target for a small thunk, when known.
    pub thunk_target: Option<u64>,
}

impl Function {
    pub fn size(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }
    pub fn block_of(&self, a: u64) -> Option<usize> {
        self.blocks.iter().position(|b| b.insns.contains(&a))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum XrefKind {
    Call,
    Jump,
    Switch,
    Read,
    Write,
    Offset,
    Data,
}

impl XrefKind {
    /// One-letter mark as IDA shows it (p = procedure call, j = jump, r/w = read/write, o = offset).
    pub fn mark(self) -> &'static str {
        match self {
            XrefKind::Call => "p",
            XrefKind::Jump => "j",
            XrefKind::Switch => "j",
            XrefKind::Read => "r",
            XrefKind::Write => "w",
            XrefKind::Offset => "o",
            XrefKind::Data => "o",
        }
    }
    pub fn is_code(self) -> bool {
        matches!(self, XrefKind::Call | XrefKind::Jump | XrefKind::Switch)
    }
    pub fn label(self) -> &'static str {
        match self {
            XrefKind::Call => "call",
            XrefKind::Jump => "jump",
            XrefKind::Switch => "switch case",
            XrefKind::Read => "read",
            XrefKind::Write => "write",
            XrefKind::Offset => "address taken",
            XrefKind::Data => "pointer",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Xref {
    pub from: u64,
    pub kind: XrefKind,
}

#[derive(Clone, Debug)]
pub struct StrLit {
    pub addr: u64,
    /// Bytes including terminator.
    pub len: u32,
    pub wide: bool,
    pub text: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LineKind {
    Segment,
    Blank,
    FuncSep,
    FuncStart,
    Label,
    Insn,
    FuncEnd,
    Str,
    Ptr,
    Data,
    Bytes,
    Zeros,
}

#[derive(Clone, Copy, Debug)]
pub struct Line {
    pub addr: u64,
    pub kind: LineKind,
    pub len: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NameKind {
    Function,
    Import,
    Label,
    String,
    Data,
}

pub struct Analysis {
    pub insns: BTreeMap<u64, Insn>,
    pub functions: BTreeMap<u64, Function>,
    function_ranges: FunctionRangeIndex,
    pub xrefs_to: HashMap<u64, Vec<Xref>>,
    pub strings: Vec<StrLit>,
    pub string_at: HashMap<u64, usize>,
    pub names: HashMap<u64, (String, NameKind)>,
    pub import_slot: HashMap<u64, usize>,
    /// Compact records; unexplored byte ranges are expanded only for visible rows.
    pub lines: Vec<Line>,
    /// Prefix sums mapping compact records to virtual display-row indexes.
    line_prefix: Vec<usize>,
    pub data_size: HashMap<u64, u8>,
    pub stats: String,
    /// Recovered jump tables: address of the indirect jump -> its case targets.
    pub switches: HashMap<u64, Vec<u64>>,
    /// Zero-based case indices aligned with each recovered switch target.
    pub switch_case_indices: HashMap<u64, Vec<i64>>,
    /// Function-level callers indexed once from the canonical call edges.
    pub callers: HashMap<u64, Vec<u64>>,
    /// Switch-table addresses grouped by their owning function for call-graph lookup.
    pub switches_by_function: HashMap<u64, Vec<u64>>,
    /// Conservative vtable-like tables: table address -> consecutive code pointers.
    /// Only runs with at least two executable, mapped targets are reported.
    pub vtables: HashMap<u64, Vec<u64>>,
    /// Optional RTTI/typeinfo symbol associated with an Itanium vtable.
    pub vtable_names: HashMap<u64, String>,
    /// Validated pointer tables in non-executable data, including data and code pointers.
    pub pointer_tables: HashMap<u64, Vec<u64>>,
}

/// An interval index for function blocks, including noncontiguous and shared
/// blocks. Prefix maxima let lookup stop as soon as earlier ranges cannot
/// contain the address.
struct FunctionRangeIndex {
    ranges: Vec<(u64, u64, u64)>,
    max_end: Vec<u64>,
}

impl FunctionRangeIndex {
    fn new(functions: &BTreeMap<u64, Function>) -> Self {
        let mut ranges: Vec<_> = functions.iter().flat_map(|(&owner, function)| {
            function.blocks.iter().filter(|block| block.start < block.end)
                .map(move |block| (block.start, block.end, owner))
        }).collect();
        ranges.sort_unstable();
        let mut end = 0;
        let max_end = ranges.iter().map(|&(_, stop, _)| {
            end = end.max(stop);
            end
        }).collect();
        Self { ranges, max_end }
    }

    fn owner(&self, address: u64) -> Option<u64> {
        let mut i = self.ranges.partition_point(|&(start, _, _)| start <= address);
        let mut best = None;
        while i > 0 && self.max_end[i - 1] > address {
            i -= 1;
            let (_, end, owner) = self.ranges[i];
            if address < end {
                // Prefer a preceding entry point, then the nearest entry.
                let rank = (owner > address, owner.abs_diff(address));
                if best.is_none_or(|(old, _)| rank < old) { best = Some((rank, owner)); }
            }
        }
        best.map(|(_, owner)| owner)
    }
}

pub struct Settings {
    pub min_string_len: usize,
    pub extra_functions: Vec<u64>,
    /// The person's own data definitions: address -> byte size (1/2/4/8, `| 0x80` for a pointer),
    /// `DEF_STRING` for a C string, `DEF_UNDEFINE` to drop whatever was guessed there.
    pub data_defs: HashMap<u64, u8>,
}

pub const DEF_STRING: u8 = 0x7E;
pub const DEF_UNDEFINE: u8 = 0x7F;

/// Names of functions that never return (from IDA's cfg/noret.cfg, leading underscores and dots stripped).
pub const NORETURN: &[&str] = &[
    "exit", "xexit", "abort", "errx", "err", "std::terminate", "std::unexpected", "terminate",
    "GI__exit", "GI_abort", "GI__assert_fail", "GI__libc_fatal", "invoke_watson",
    "invalid_parameter_noinfo_noreturn", "longjmp", "longjmp_chk", "siglongjmp", "ExitProcess",
    "ExitThread", "assert", "wassert", "assert_fail", "stack_chk_fail", "stack_chk_fail_local",
    "stack_smash_handler", "report_gsfailure", "report_rangecheckfailure", "report_securityfailure",
    "CxxThrowException", "Unwind_Resume", "Unwind_SjLj_Resume", "cxa_throw", "cxa_rethrow",
    "Exit", "exit_group", "pthread_exit", "assert_rtn", "libc_fatal", "fortify_fail", "chk_fail",
    "rust_begin_unwind", "rust_start_panic", "panic", "panic_fmt", "panic_nounwind", "panic_cannot_unwind",
    "swift_fatalError", "fatalError", "fatal", "builtin_trap", "__builtin_trap", "builtin_unreachable", "std::unreachable", "trap", "cxa_pure_virtual",
    "ubsan_handle_builtin_unreachable", "ubsan_handle_type_mismatch_v1",
    "runtime.gopanic", "runtime.throw", "runtime.fatalpanic", "runtime.fatal", "runtime.panichandler",
    "runtime.panicSliceB", "runtime.panicSlice3", "runtime.panicIndex", "runtime.panicdivide",
    "__rustc::rust_begin_unwind", "core::panicking::panic_nounwind_fmt", "core::panicking::panic_bounds_check",
    "core::panicking::panic_display", "std::panicking::begin_panic", "std::panicking::panic_any",
    "__cxa_bad_cast", "__cxa_bad_typeid", "objc_exception_throw", "swift_unexpectedError",
    "fatalErrorMessage", "__assert_rtn", "__stack_chk_fail",
];

fn strip_rust_hash(name: &str) -> &str {
    let Some((base, hash)) = name.rsplit_once("::h") else { return name };
    if hash.len() >= 8 && hash.bytes().all(|b| b.is_ascii_hexdigit()) { base } else { name }
}

pub fn is_noreturn_name(name: &str) -> bool {
    let mut n = name.trim();
    // Strip common symbol decoration from Mach-O/COFF and ELF versioning.
    n = n.trim_start_matches(['_', '.']);
    n = n.split("@@").next().unwrap_or(n);
    n = n.split('@').next().unwrap_or(n);
    n = n.strip_suffix(".cold").unwrap_or(n);
    n = n.strip_suffix("() ").unwrap_or(n).trim_end_matches("()").trim();
    n = strip_rust_hash(n);
    let short = n.rsplit("::").next().unwrap_or(n);
    NORETURN.iter().any(|x| *x == n || *x == short)
        || n == "runtime.goexit"
        || n.starts_with("runtime.panic")
        || n.starts_with("runtime.throw")
        || short.starts_with("panic_")
        || short.starts_with("unreachable")
}

fn function_may_return(
    function: &Function,
    insns: &BTreeMap<u64, Insn>,
    known_noreturn: &HashSet<u64>,
) -> bool {
    let block_index: HashMap<u64, usize> = function.blocks.iter().enumerate().map(|(i, block)| (block.start, i)).collect();
    let Some(&entry) = block_index.get(&function.start) else { return true };
    let mut pending = vec![entry];
    let mut visited = HashSet::new();
    while let Some(index) = pending.pop() {
        if !visited.insert(index) { continue; }
        let block = &function.blocks[index];
        let has_terminal_call = block.insns.iter().filter_map(|address| insns.get(address)).any(|insn| {
            match insn.flow {
                Flow::Call => known_noreturn.contains(&insn.target),
                Flow::IndirectCall => known_noreturn.contains(&insn.mem),
                _ => false,
            }
        });
        if has_terminal_call { continue; }
        let last = block.insns.last().and_then(|address| insns.get(address));
        match last.map(|insn| insn.flow) {
            Some(Flow::Ret | Flow::CondRet) => return true,
            Some(Flow::Stop) => continue,
            Some(Flow::Call) if block.succs.is_empty() => {
                let target = last.map(|insn| insn.target).unwrap_or(0);
                if !known_noreturn.contains(&target) { return true; }
            }
            Some(Flow::IndirectCall) if block.succs.is_empty() => {
                let target = last.map(|insn| insn.mem).unwrap_or(0);
                if !known_noreturn.contains(&target) { return true; }
            }
            Some(Flow::Jump) if block.succs.is_empty() => {
                let target = last.map(|insn| insn.target).unwrap_or(0);
                if !known_noreturn.contains(&target) { return true; }
            }
            Some(Flow::IndirectJump) if block.succs.is_empty() => {
                let target = last.map(|insn| insn.mem).unwrap_or(0);
                if !known_noreturn.contains(&target) { return true; }
            }
            _ if block.succs.is_empty() => return true,
            _ => {
                for (target, _) in &block.succs {
                    if let Some(&successor) = block_index.get(target) { pending.push(successor); }
                    else { return true; }
                }
            }
        }
    }
    false
}

fn propagate_noreturn(functions: &mut BTreeMap<u64, Function>, insns: &BTreeMap<u64, Insn>, external_noreturn: &HashSet<u64>) {
    let mut callers: HashMap<u64, Vec<u64>> = HashMap::new();
    for function in functions.values() {
        for &target in &function.calls {
            callers.entry(target).or_default().push(function.start);
        }
    }
    let mut known = external_noreturn.clone();
    known.extend(functions.values().filter(|function| function.noreturn).map(|function| function.start));
    let mut pending: VecDeque<u64> = functions.keys().copied().collect();
    let mut queued: HashSet<u64> = pending.iter().copied().collect();
    while let Some(address) = pending.pop_front() {
        queued.remove(&address);
        let Some(function) = functions.get(&address) else { continue };
        if function.noreturn || function_may_return(function, insns, &known) { continue; }
        if let Some(function) = functions.get_mut(&address) { function.noreturn = true; }
        known.insert(address);
        if let Some(parents) = callers.get(&address) {
            for &parent in parents {
                if queued.insert(parent) { pending.push_back(parent); }
            }
        }
    }
}

fn resolve_x86_indirect_tail_target(
    bin: &Binary,
    block: &Block,
    import_slot: &HashMap<u64, usize>,
) -> Option<u64> {
    let (&jump_addr, preceding) = block.insns.split_last()?;
    let (jump, info) = decode_at(bin, jump_addr)?;
    if info.flow != Flow::IndirectJump || jump.op0_kind() != OpKind::Register { return None; }
    let mut wanted = jump.op0_register().full_register();
    for &address in preceding.iter().rev().take(16) {
        let (setup, setup_info) = decode_at(bin, address)?;
        if matches!(setup_info.flow, Flow::Call | Flow::Jump | Flow::IndirectJump | Flow::CondJump | Flow::CondRet | Flow::Ret | Flow::Stop) {
            return None;
        }
        if setup.op0_kind() != OpKind::Register || setup.op0_register().full_register() != wanted {
            continue;
        }
        if setup.mnemonic() == Mnemonic::Lea && setup.op1_kind() == OpKind::Memory && setup.is_ip_rel_memory_operand() {
            return Some(setup.ip_rel_memory_address());
        }
        if setup.mnemonic() != Mnemonic::Mov { return None; }
        match setup.op1_kind() {
            OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 => return Some(setup.immediate(1)),
            OpKind::Immediate8to16 => return Some((setup.immediate(1) as u8 as i8 as i16) as u16 as u64),
            OpKind::Immediate8to32 => return Some((setup.immediate(1) as u8 as i8 as i32) as u32 as u64),
            OpKind::Immediate8to64 => return Some((setup.immediate(1) as u8 as i8 as i64) as u64),
            OpKind::Immediate32to64 => return Some(setup.immediate32to64() as u64),
            OpKind::Immediate64 => return Some(setup.immediate64()),
            OpKind::Memory if import_slot.contains_key(&setup_info.mem) => return Some(setup_info.mem),
            OpKind::Register => wanted = setup.op1_register().full_register(),
            _ => return None,
        }
    }
    None
}

/// Recover an ARM64 import loaded by ADRP and an unsigned-offset LDR before BLR.
pub(crate) fn arm64_call_import(bin: &Binary, address: u64, slots: &HashMap<u64, usize>) -> Option<u64> {
    if bin.arch != Arch::Arm64 { return None; }
    let word = |a| -> Option<u32> { Some(u32::from_le_bytes(bin.read(a, 4).try_into().ok()?)) };
    let call = word(address)?;
    if call & 0xffff_fc1f != 0xd63f_0000 { return None; }
    let target = (call >> 5) & 31;
    let mentions = |a: u64, reg: u32| -> Option<bool> {
        let decoded = crate::multiarch::one(bin, a)?;
        let x = format!("x{reg}");
        let w = format!("w{reg}");
        Some(decoded.ops.split(|c: char| !c.is_ascii_alphanumeric()).any(|s| s == x || s == w)
            || decode_info(bin, a)?.flow != Flow::Normal)
    };
    let mut found = None;
    for distance in 1..=8 {
        let a = address.checked_sub(distance * 4)?;
        let ins = word(a)?;
        if ins & 0xffc0_0000 == 0xf940_0000 && ins & 31 == target {
            found = Some((a, ins));
            break;
        }
        if mentions(a, target)? { return None; }
    }
    let (load_addr, load) = found?;
    let base = (load >> 5) & 31;
    if base == 31 || target == 31 { return None; }
    let offset = u64::from((load >> 10) & 0xfff) * 8;
    for distance in 1..=8 {
        let a = load_addr.checked_sub(distance * 4)?;
        let ins = word(a)?;
        if ins & 0x9f00_0000 == 0x9000_0000 && ins & 31 == base {
            let imm = (((ins >> 5) & 0x7ffff) << 2) | ((ins >> 29) & 3);
            let signed = ((imm as i32) << 11 >> 11) as i64;
            let page = (a & !0xfff).wrapping_add((signed << 12) as u64);
            let slot = page.checked_add(offset)?;
            return slots.contains_key(&slot).then_some(slot);
        }
        // Stop at control flow or any instruction mentioning the base register.
        if mentions(a, base)? { return None; }
    }
    None
}

/// Resolve ARM/Thumb register branches through short address-setup sequences
/// commonly used by position-independent tail-call veneers.
fn resolve_arm_indirect_tail_target(
    bin: &Binary,
    block: &Block,
    import_slot: &HashMap<u64, usize>,
) -> Option<u64> {
    let (&jump_addr, preceding) = block.insns.split_last()?;
    let jump = crate::multiarch::one(bin, jump_addr)?;
    if crate::multiarch::decode_info(bin, jump_addr)?.flow != Flow::IndirectJump { return None; }
    let ops = jump.ops.to_ascii_lowercase();
    let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
    let mut wanted = match jump.mnemonic.as_str() {
        "bx" | "bxj" => parts.first()?.to_string(),
        mnemonic if mnemonic.starts_with("mov") && parts.first() == Some(&"pc") => parts.get(1)?.to_string(),
        mnemonic if mnemonic.starts_with("ldr") && parts.first() == Some(&"pc") => {
            let pointer = arm_literal_pointer(bin, jump_addr, &ops, import_slot)?;
            return Some(pointer & !1);
        }
        _ => return None,
    };
    if matches!(wanted.as_str(), "pc" | "lr" | "sp") { return None; }
    let mut offset = 0i64;
    let mut movt_high = None;
    for &address in preceding.iter().rev().take(16) {
        let instruction = crate::multiarch::one(bin, address)?;
        let operands = instruction.ops.to_ascii_lowercase();
        let fields: Vec<&str> = operands.split(',').map(str::trim).collect();
        let Some(destination) = fields.first() else { continue };
        if *destination != wanted { continue; }
        let immediate = |text: &str| parse_riscv_signed(text);
        match instruction.mnemonic.as_str() {
            "movw" | "movw.w" if fields.len() >= 2 => {
                let low = immediate(fields[1])? as u16 as u64;
                return Some((((movt_high.unwrap_or(0) | low) as u32) as u64) & !1);
            }
            "movt" | "movt.w" if fields.len() >= 2 => {
                movt_high = Some(((immediate(fields[1])? as u16 as u64) << 16) as u32 as u64);
            }
            "adr" | "adr.w" if fields.len() >= 2 => {
                let base = immediate(fields[1])? as u32 as u64;
                return Some((base.wrapping_add(offset as i32 as u32 as u64)) & !1);
            }
            "add" | "add.w" | "sub" | "sub.w" if fields.len() >= 3 => {
                let delta = immediate(fields[2])?;
                let delta = if instruction.mnemonic.starts_with("sub") { delta.checked_neg()? } else { delta };
                offset = offset.checked_add(delta)?;
                if fields[1] == "pc" {
                    let pc = if bin.arch == Arch::Thumb { address.saturating_add(4) & !3 } else { address.saturating_add(8) };
                    return Some((pc as u32).wrapping_add(offset as i32 as u32) as u64 & !1);
                }
                wanted = fields[1].to_string();
            }
            mnemonic if mnemonic.starts_with("ldr") => {
                let pointer = arm_literal_pointer(bin, address, &operands, import_slot)?;
                return Some(pointer & !1);
            }
            mnemonic if mnemonic.starts_with("mov") && fields.len() >= 2 => {
                if let Some(value) = immediate(fields[1]) {
                    return Some((value as u32 as u64).wrapping_add(offset as i32 as u32 as u64) & !1);
                }
                wanted = fields[1].to_string();
            }
            _ => return None,
        }
    }
    None
}

fn arm_literal_pointer(
    bin: &Binary,
    address: u64,
    operands: &str,
    import_slot: &HashMap<u64, usize>,
) -> Option<u64> {
    let memory = operands.split_once('[')?.1.split(']').next()?;
    let mut fields = memory.split(',').map(str::trim);
    if fields.next()? != "pc" { return None; }
    let offset = match fields.next() {
        Some(value) => parse_riscv_signed(value)?,
        None => 0,
    };
    let pc = if bin.arch == Arch::Thumb { address.checked_add(4)? & !3 } else { address.checked_add(8)? };
    let pointer_address = pc.checked_add_signed(offset)?;
    if import_slot.contains_key(&pointer_address) {
        Some(pointer_address)
    } else {
        bin.read_ptr(pointer_address)
    }
}

/// Resolve a BR register when a bounded ADR/ADRP + immediate ADD/SUB chain
/// materializes its address inside the same basic block.
fn resolve_arm64_indirect_tail_target(bin: &Binary, block: &Block) -> Option<u64> {
    let (&jump_addr, preceding) = block.insns.split_last()?;
    let jump = crate::multiarch::one(bin, jump_addr)?;
    if !matches!(jump.mnemonic.as_str(), "br" | "braa" | "braaz" | "brab" | "brabz") { return None; }
    let normalize_reg = |register: &str| {
        register.trim().to_ascii_lowercase().trim_start_matches('w').trim_start_matches('x').to_string()
    };
    let mut wanted = normalize_reg(jump.ops.split(',').next()?);
    if wanted.is_empty() || wanted == "zr" || wanted == "sp" { return None; }
    let mut offset = 0i64;
    for &address in preceding.iter().rev().take(16) {
        let instruction = crate::multiarch::one(bin, address)?;
        let parts: Vec<&str> = instruction.ops.split(',').map(str::trim).collect();
        let Some(destination) = parts.first() else { continue };
        if normalize_reg(destination) != wanted { continue; }
        match instruction.mnemonic.as_str() {
            "adr" | "adrp" => {
                let literal = parts.last()?.trim_start_matches('#');
                let base = if let Some(hex) = literal.strip_prefix("0x") {
                    u64::from_str_radix(hex, 16).ok()?
                } else {
                    literal.parse::<u64>().ok()?
                };
                return base.checked_add_signed(offset);
            }
            "add" | "sub" if parts.len() >= 3 => {
                let source = normalize_reg(parts[1]);
                let mut immediate = parse_riscv_signed(parts[2])?;
                if parts.len() >= 4 {
                    let shift = parts[3].strip_prefix("lsl")?.trim();
                    let shift = u32::try_from(parse_riscv_signed(shift)?).ok()?;
                    immediate = immediate.checked_shl(shift)?;
                }
                if instruction.mnemonic == "sub" { immediate = immediate.checked_neg()?; }
                offset = offset.checked_add(immediate)?;
                wanted = source;
            }
            "mov" if parts.len() >= 2 => wanted = normalize_reg(parts[1]),
            _ => return None,
        }
    }
    None
}

/// Resolve the standard unrelaxed AUIPC/JALR call sequence.
pub(crate) fn riscv_direct_call_target(bin: &Binary, address: u64) -> Option<u64> {
    if !matches!(bin.arch, Arch::RiscV32 | Arch::RiscV64) || bin.big_endian { return None; }
    let high_address = address.checked_sub(4)?;
    if !bin.is_exec(high_address) { return None; }
    let high = u32::from_le_bytes(bin.read(high_address, 4).try_into().ok()?);
    let low = u32::from_le_bytes(bin.read(address, 4).try_into().ok()?);
    let base_register = (high >> 7) & 31;
    if high & 0x7f != 0x17 || low & 0x707f != 0x67
        || !matches!((low >> 7) & 31, 1 | 5)
        || base_register == 0 || (low >> 15) & 31 != base_register
    { return None; }
    let upper = (high & 0xffff_f000) as i32 as i64;
    let lower = (low as i32 >> 20) as i64;
    let delta = upper.checked_add(lower)?;
    let target = if bin.arch == Arch::RiscV32 {
        (high_address as u32).wrapping_add(delta as u32) as u64
    } else {
        high_address.checked_add_signed(delta)?
    } & !1;
    bin.is_exec(target).then_some(target)
}

/// Resolve a RISC-V `jr`/`jalr x0` target formed by a bounded AUIPC/ADDI or
/// LUI/ADDI sequence in the same basic block.
fn resolve_riscv_indirect_tail_target(bin: &Binary, block: &Block) -> Option<u64> {
    let (&jump_addr, preceding) = block.insns.split_last()?;
    if crate::multiarch::decode_info(bin, jump_addr)?.flow != Flow::IndirectJump { return None; }
    let jump = crate::multiarch::one(bin, jump_addr)?;
    let parts: Vec<&str> = jump.ops.split(',').map(str::trim).collect();
    let (mut wanted, jump_offset) = match jump.mnemonic.as_str() {
        "jr" | "c.jr" => (parts.first()?.to_string(), 0),
        "jalr" if parts.len() >= 3 && matches!(parts[0], "zero" | "x0") => (parts[1].to_string(), parse_riscv_signed(parts[2])?),
        "jalr" if parts.len() == 2 && matches!(parts[0], "zero" | "x0") => {
            let (immediate, base) = parts[1].split_once('(')?;
            (base.trim_end_matches(')').to_string(), parse_riscv_signed(immediate)?)
        }
        _ => return None,
    };
    if matches!(wanted.as_str(), "zero" | "x0" | "ra" | "x1") { return None; }
    let mut offset = jump_offset;
    let add_address = |base: u64, delta: i64| {
        if bin.arch == Arch::RiscV32 {
            Some((base as u32).wrapping_add(delta as i32 as u32) as u64)
        } else {
            base.checked_add_signed(delta)
        }
    };
    for &address in preceding.iter().rev().take(16) {
        let instruction = crate::multiarch::one(bin, address)?;
        let ops: Vec<&str> = instruction.ops.split(',').map(str::trim).collect();
        let Some(destination) = ops.first() else { continue };
        if *destination != wanted.as_str() { continue; }
        match instruction.mnemonic.as_str() {
            "auipc" | "lui" => {
                let bytes = bin.read(address, 4);
                if bytes.len() != 4 { return None; }
                let word = if bin.big_endian { u32::from_be_bytes(bytes.try_into().ok()?) } else { u32::from_le_bytes(bytes.try_into().ok()?) };
                let upper = (word & 0xffff_f000) as i32 as i64;
                let base = if instruction.mnemonic == "auipc" { add_address(address, upper)? } else if bin.arch == Arch::RiscV32 { upper as u32 as u64 } else { upper as u64 };
                return add_address(base, offset).map(|target| target & !1);
            }
            "addi" if ops.len() >= 3 => {
                offset = offset.checked_add(parse_riscv_signed(ops[2])?)?;
                wanted = ops[1].to_string();
            }
            "mv" if ops.len() >= 2 => wanted = ops[1].to_string(),
            _ => return None,
        }
    }
    None
}

/// Resolve MIPS `jr` veneers whose target is materialized by a bounded
/// `lui`/`addiu`, `lui`/`ori`, or register-copy sequence in the same block.
fn resolve_mips_indirect_tail_target(bin: &Binary, block: &Block) -> Option<u64> {
    let (&jump_addr, preceding) = block.insns.split_last()?;
    if crate::multiarch::decode_info(bin, jump_addr)?.flow != Flow::IndirectJump { return None; }
    let jump = crate::multiarch::one(bin, jump_addr)?;
    let jump_operands: Vec<&str> = jump.ops.split(',').map(str::trim).collect();
    let mut wanted = match jump.mnemonic.as_str() {
        "jr" | "jr.hb" => jump_operands.first()?.to_ascii_lowercase(),
        "jalr" | "jalr.hb" if matches!(jump_operands.first().copied(), Some("$zero" | "$0")) => jump_operands.get(1)?.to_ascii_lowercase(),
        _ => return None,
    };
    if matches!(wanted.as_str(), "$ra" | "$31" | "$zero" | "$0") { return None; }
    let mut addend = 0i64;
    let mut arithmetic_count = 0u8;
    let mut addiu_32bit_result = false;
    let mut low_or = None::<u16>;
    for &address in preceding.iter().rev().take(16) {
        let instruction = crate::multiarch::one(bin, address)?;
        let operands: Vec<&str> = instruction.ops.split(',').map(str::trim).collect();
        let Some(destination) = operands.first() else { continue };
        if destination.to_ascii_lowercase() != wanted { continue; }
        match instruction.mnemonic.as_str() {
            "lui" if operands.len() >= 2 => {
                let high = (parse_riscv_signed(operands[1])? as u16 as u32).wrapping_shl(16);
                let base = if low_or.is_some() {
                    if addend != 0 { return None; }
                    let high = if bin.arch == Arch::Mips64 { high as i32 as i64 as u64 } else { u64::from(high) };
                    high | u64::from(low_or.unwrap())
                } else if bin.arch == Arch::Mips32 {
                    u64::from((high as i32 as u32).wrapping_add(addend as i32 as u32))
                } else if addiu_32bit_result {
                    (high.wrapping_add(addend as u32) as i32 as i64) as u64
                } else {
                    (high as i32 as i64 as u64).wrapping_add(addend as u64)
                };
                return Some(base);
            }
            "addiu" | "daddiu" if operands.len() >= 3 => {
                if low_or.is_some() { return None; }
                arithmetic_count = arithmetic_count.saturating_add(1);
                if arithmetic_count > 1 { return None; }
                addiu_32bit_result = instruction.mnemonic == "addiu";
                let immediate = parse_riscv_signed(operands[2])? as u16 as i16 as i64;
                if matches!(operands[1].to_ascii_lowercase().as_str(), "$zero" | "$0") {
                    let value = immediate.wrapping_add(addend);
                    return Some(if bin.arch == Arch::Mips32 { value as i32 as u32 as u64 } else { value as u64 });
                }
                addend = addend.checked_add(immediate)?;
                wanted = operands[1].to_ascii_lowercase();
            }
            "ori" if operands.len() >= 3 => {
                if addend != 0 { return None; }
                low_or = Some(parse_riscv_signed(operands[2])? as u16);
                if matches!(operands[1].to_ascii_lowercase().as_str(), "$zero" | "$0") {
                    return Some(u64::from(low_or.unwrap()));
                }
                wanted = operands[1].to_ascii_lowercase();
            }
            "move" if operands.len() >= 2 => wanted = operands[1].to_ascii_lowercase(),
            "addu" | "daddu" | "or" if operands.len() >= 3
                && (matches!(operands[2].to_ascii_lowercase().as_str(), "$zero" | "$0")
                    || matches!(operands[1].to_ascii_lowercase().as_str(), "$zero" | "$0")) =>
            {
                let source = if matches!(operands[2].to_ascii_lowercase().as_str(), "$zero" | "$0") { operands[1] } else { operands[2] };
                wanted = source.to_ascii_lowercase();
            }
            _ => return None,
        }
    }
    None
}

/// Resolve a PowerPC `bctr` whose CTR value comes from a bounded lis/addi
/// (or lis/ori) sequence in the same basic block.
fn resolve_ppc_indirect_tail_target(bin: &Binary, block: &Block) -> Option<u64> {
    let (&branch_addr, preceding) = block.insns.split_last()?;
    if crate::multiarch::decode_info(bin, branch_addr)?.flow != Flow::IndirectJump
        || crate::multiarch::one(bin, branch_addr)?.mnemonic != "bctr"
    {
        return None;
    }
    let mut wanted: Option<String> = None;
    let mut offset = 0i64;
    let mut used_ori = false;
    for &address in preceding.iter().rev().take(16) {
        let instruction = crate::multiarch::one(bin, address)?;
        let ops: Vec<&str> = instruction.ops.split(',').map(str::trim).collect();
        if wanted.is_none() {
            if instruction.mnemonic == "mtctr" { wanted = Some(ops.first()?.to_string()); }
            continue;
        }
        let target_reg = wanted.as_deref()?.to_string();
        let Some(destination) = ops.first() else { continue };
        if *destination != target_reg.as_str() { continue; }
        match instruction.mnemonic.as_str() {
            "lis" | "addis" if ops.len() >= 2 => {
                let bytes = bin.read(address, 4);
                if bytes.len() != 4 { return None; }
                let word = if bin.big_endian { u32::from_be_bytes(bytes.try_into().ok()?) } else { u32::from_le_bytes(bytes.try_into().ok()?) };
                let high = ((word & 0xffff) as u16 as i16 as i64) << 16;
                if instruction.mnemonic != "lis" && ops[1] != "r0" {
                    offset = offset.checked_add(high)?;
                    wanted = Some(ops[1].to_string());
                    continue;
                }
                let base = high as u64;
                let base = if bin.arch == Arch::Ppc32 { base as u32 as u64 } else { base };
                return if bin.arch == Arch::Ppc32 {
                    Some((base as u32).wrapping_add(offset as i32 as u32) as u64)
                } else {
                    base.checked_add_signed(offset)
                };
            }
            "addi" if ops.len() >= 3 => {
                if used_ori { return None; }
                let bytes = bin.read(address, 4);
                if bytes.len() != 4 { return None; }
                let word = if bin.big_endian { u32::from_be_bytes(bytes.try_into().ok()?) } else { u32::from_le_bytes(bytes.try_into().ok()?) };
                let immediate = (word as u16 as i16) as i64;
                offset = offset.checked_add(immediate)?;
                if ops[1] == "r0" {
                    return if bin.arch == Arch::Ppc32 {
                        Some((offset as i32 as u32) as u64)
                    } else {
                        Some(offset as u64)
                    };
                }
                wanted = Some(ops[1].to_string());
            }
            "ori" if ops.len() >= 3 && ops[1] == target_reg.as_str() => {
                let bytes = bin.read(address, 4);
                if bytes.len() != 4 { return None; }
                let word = if bin.big_endian { u32::from_be_bytes(bytes.try_into().ok()?) } else { u32::from_le_bytes(bytes.try_into().ok()?) };
                let immediate = (word as u16) as i64;
                if offset & 0xffff != 0 { return None; }
                offset |= immediate;
                used_ori = true;
            }
            "mr" if ops.len() >= 2 => wanted = Some(ops[1].to_string()),
            _ => return None,
        }
    }
    None
}

fn itanium_type_name(symbol: &str) -> Option<String> {
    let s = symbol.trim_start_matches('_');
    let mut rest = s.strip_prefix("ZTI")?;
    let nested = rest.starts_with('N');
    if nested { rest = &rest[1..]; }
    let mut parts = Vec::new();
    while !rest.is_empty() && (!nested || !rest.starts_with('E')) {
        let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 { return None; }
        let len = rest[..digits].parse::<usize>().ok()?;
        rest = &rest[digits..];
        if rest.len() < len { return None; }
        parts.push(rest[..len].to_string());
        rest = &rest[len..];
    }
    (!parts.is_empty()).then(|| parts.join("::"))
}

/// Recover the mangled type name from an Itanium `__class_type_info` object
/// when the loader did not retain a `_ZTI...` data symbol. The second word of
/// the object is a pointer to a NUL-terminated name in the mapped image.
fn itanium_typeinfo_name(bin: &Binary, typeinfo: u64) -> Option<String> {
    let name_ptr = bin.read_ptr(typeinfo.checked_add((bin.bitness() / 8) as u64)?)?;
    if !bin.is_mapped(name_ptr) || bin.is_exec(name_ptr) { return None; }
    let mut bytes = Vec::new();
    for i in 0..256u64 {
        let b = bin.byte(name_ptr.checked_add(i)?)?;
        if b == 0 { break; }
        bytes.push(b);
    }
    if bytes.is_empty() { return None; }
    let name = std::str::from_utf8(&bytes).ok()?;
    itanium_type_name(name).or_else(|| demangle(name))
}

fn msvc_rtti_class_name(name: &str) -> Option<String> {
    let body = name.strip_prefix(".?AV")
        .or_else(|| name.strip_prefix(".?AU"))?;
    let body = body.strip_suffix("@@")?;
    let mut parts = body.split('@').filter(|part| !part.is_empty()).collect::<Vec<_>>();
    if parts.is_empty() || parts.iter().any(|part| part.starts_with('?')) { return None; }
    parts.reverse();
    Some(parts.join("::"))
}

/// Read and validate an MSVC Complete Object Locator immediately before a
/// vftable. PE32+ uses image-relative locator fields; PE32 stores absolute VAs.
fn msvc_vftable_name(bin: &Binary, table: u64, ptr: u64) -> Option<String> {
    if !bin.format.starts_with("PE") { return None; }
    let locator = bin.read_ptr(table.checked_sub(ptr)?)?;
    if !bin.is_mapped(locator) || bin.is_exec(locator) { return None; }
    let read_u32 = |address: u64| -> Option<u32> {
        let bytes = bin.read(address, 4);
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    };
    let signature = read_u32(locator)?;
    let (image_base, type_descriptor, class_hierarchy) = if ptr == 8 {
        if signature != 1 { return None; }
        let self_rva = read_u32(locator.checked_add(20)?)? as u64;
        let image_base = locator.checked_sub(self_rva)?;
        let type_rva = read_u32(locator.checked_add(12)?)? as u64;
        let hierarchy_rva = read_u32(locator.checked_add(16)?)? as u64;
        (Some(image_base), image_base.checked_add(type_rva)?, image_base.checked_add(hierarchy_rva)?)
    } else {
        if signature != 0 { return None; }
        (None, read_u32(locator.checked_add(12)?)? as u64, read_u32(locator.checked_add(16)?)? as u64)
    };
    if !bin.is_mapped(type_descriptor) || bin.is_exec(type_descriptor) { return None; }
    if !bin.is_mapped(class_hierarchy) || bin.is_exec(class_hierarchy) { return None; }
    let base_count = read_u32(class_hierarchy.checked_add(8)?)?;
    let base_array_raw = read_u32(class_hierarchy.checked_add(12)?)? as u64;
    let base_array = image_base.map(|base| base.checked_add(base_array_raw)).unwrap_or(Some(base_array_raw))?;
    if base_count == 0 || base_count > 1024 || !bin.is_mapped(base_array) || bin.is_exec(base_array) { return None; }
    let type_vftable = bin.read_ptr(type_descriptor)?;
    let spare = bin.read_ptr(type_descriptor.checked_add(ptr)?)?;
    if type_vftable == 0 || spare != 0 { return None; }
    let name_address = type_descriptor.checked_add(ptr.checked_mul(2)?)?;
    let name_bytes = bin.read(name_address, 512);
    let end = name_bytes.iter().position(|byte| *byte == 0)?;
    let decorated = std::str::from_utf8(&name_bytes[..end]).ok()?;
    msvc_rtti_class_name(decorated)
}

/// Arch-neutral summary of the instruction at `addr` (any supported CPU).
/// Finds the targets of a compiler-generated switch: `cmp idx, N; ja default; lea base,[table]; movsxd; add; jmp reg`
/// (position independent, 4-byte offsets) or `jmp [table + idx*8]` (absolute pointers).
/// ARM64 switch: `cmp w, #N; b.hi default; adrp/add table; ldrsw|ldrb|ldrh idx; add/adr base; br x`.
/// Inclusive maximum table index for an unsigned guard branching to default.
fn arm64_guard_max_index(branch: &str, immediate: u64) -> Option<u64> {
    match branch {
        "b.hi" => Some(immediate),
        "b.hs" | "b.cs" => immediate.checked_sub(1),
        _ => None,
    }
}

fn arm64_switch_targets(bin: &Binary, insns: &BTreeMap<u64, Insn>, at: u64, fstart: u64) -> Vec<u64> {
    use std::collections::HashMap as M;
    let num = |t: &str| -> Option<u64> {
        let t = t.trim().trim_start_matches('#');
        if let Some(h) = t.strip_prefix("0x") { u64::from_str_radix(h, 16).ok() } else { t.parse().ok() }
    };
    let signed_num = |t: &str| -> Option<i64> {
        let t = t.trim().trim_start_matches('#');
        let (negative, digits) = t.strip_prefix('-').map_or((false, t), |digits| (true, digits));
        let value = if let Some(h) = digits.strip_prefix("0x") { i64::from_str_radix(h, 16).ok()? } else { digits.parse().ok()? };
        if negative { value.checked_neg() } else { Some(value) }
    };
    let reg = |t: &str| -> String { t.trim().trim_start_matches(['x', 'w']).to_string() };
    let mut back: Vec<u64> = insns.range(..at).rev().take(14).map(|(a, _)| *a).collect();
    back.reverse();
    let mut val: M<String, u64> = M::new();
    let mut table: Option<(u64, u8)> = None; // (table address, entry size; 4 = signed offsets from the table)
    let mut base: Option<u64> = None;
    let mut bound: Option<u64> = None;
    let mut shift = 2u32;
    let mut cmp_imm: Option<u64> = None;
    for a in back {
        let Some(i) = crate::multiarch::one(bin, a) else { continue };
        let ops: Vec<&str> = i.ops.split(", ").collect();
        match i.mnemonic.as_str() {
            "adrp" | "adr" => { if let Some(v) = ops.get(1).and_then(|o| signed_num(o)) { val.insert(reg(ops[0]), v as u64); } }
            "add" if ops.len() == 3 && ops[2].starts_with('#') => {
                if let (Some(b), Some(im)) = (val.get(&reg(ops[1])).copied(), signed_num(ops[2])) { val.insert(reg(ops[0]), b.wrapping_add_signed(im)); }
            }
            "add" if ops.len() == 3 => {
                // add xD, xBase, xOffset
                if let Some(b) = val.get(&reg(ops[1])).copied() { base = Some(b); }
            }
            "csel" => { if bound.is_none() { bound = cmp_imm; } }
            "add" if ops.len() >= 4 => {
                // add xB, xBase, xOff, lsl|sxtb|sxth #2
                if let Some(sh) = ops[3].rsplit('#').next().and_then(|x| x.trim().parse::<u32>().ok()) { shift = sh; }
                if let Some(b) = val.get(&reg(ops[1])).copied() { base = Some(b); }
            }
            "ldrsw" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh" | "ldr" => {
                // ldrsw x8, [x9, x8, lsl #2]
                let m = i.ops.split('[').nth(1).unwrap_or("").trim_end_matches(']');
                let parts: Vec<&str> = m.split(", ").collect();
                if let Some(t) = parts.first().and_then(|r| val.get(&reg(r)).copied()) {
                    let size = match i.mnemonic.as_str() {
                        "ldrsw" => 4,
                        "ldrb" | "ldrsb" => 1,
                        "ldr" if ops.first().is_some_and(|r| r.trim_start().starts_with('x')) => 8,
                        "ldr" => 9, // direct 32-bit pointer table (ldr wN)
                        _ => 2,
                    };
                    table = Some((t, size));
                }
            }
            "cmp" => { cmp_imm = ops.get(1).and_then(|o| num(o)); }
            m if m.starts_with("b.") && insns.get(&a).is_some_and(|decoded| decoded.target > at) => {
                if bound.is_none() {
                    bound = cmp_imm.and_then(|immediate| arm64_guard_max_index(m, immediate));
                }
                cmp_imm = None;
            }
            _ => {}
        }
    }
    let Some((tbl, size)) = table else { return vec![] };
    if !bin.is_mapped(tbl) { return vec![]; }
    let count = switch_count(bound);
    let mut out = vec![];
    for k in 0..count {
        let Some(t) = (match size {
            8 => {
                let Some(addr) = switch_entry_addr(tbl, k, 8) else { break };
                let b = bin.read(addr, 8);
                if b.len() < 8 { break; }
                Some(if bin.big_endian { u64::from_be_bytes(b.try_into().unwrap()) } else { u64::from_le_bytes(b.try_into().unwrap()) })
            }
            9 => {
                let Some(addr) = switch_entry_addr(tbl, k, 4) else { break };
                let b = bin.read(addr, 4);
                if b.len() < 4 { break; }
                Some(if bin.big_endian { u32::from_be_bytes(b.try_into().unwrap()) as u64 } else { u32::from_le_bytes(b.try_into().unwrap()) as u64 })
            }
            4 => {
                let Some(addr) = switch_entry_addr(tbl, k, 4) else { break };
                let b = bin.read(addr, 4);
                if b.len() < 4 { break; }
                let raw = if bin.big_endian { i32::from_be_bytes([b[0], b[1], b[2], b[3]]) } else { i32::from_le_bytes([b[0], b[1], b[2], b[3]]) };
                base.unwrap_or(tbl).checked_add_signed(raw as i64)
            }
            1 => {
                let Some(addr) = switch_entry_addr(tbl, k, 1) else { break };
                let Some(bs) = bin.byte(addr) else { break };
                (bs as u64).checked_shl(shift).and_then(|offset| base.unwrap_or(tbl).checked_add(offset))
            }
            _ => {
                let Some(addr) = switch_entry_addr(tbl, k, 2) else { break };
                let b = bin.read(addr, 2);
                if b.len() < 2 { break; }
                let raw = if bin.big_endian { u16::from_be_bytes([b[0], b[1]]) } else { u16::from_le_bytes([b[0], b[1]]) };
                (raw as u64).checked_shl(shift).and_then(|offset| base.unwrap_or(tbl).checked_add(offset))
            }
        }) else { break };
        if !bin.is_exec(t) || t.abs_diff(fstart) >= 0x40_0000 || decode_info(bin, t).is_none() { break; }
        out.push(t);
    }
    let uniq: HashSet<&u64> = out.iter().collect();
    if uniq.len() < 2 { vec![] } else { out }
}

/// Recover Thumb TBB/TBH tables. Those instructions encode each case as an
/// unsigned byte/halfword scaled by two and based from the instruction's PC.
fn arm_thumb_switch_targets(bin: &Binary, insns: &BTreeMap<u64, Insn>, at: u64, fstart: u64) -> Vec<u64> {
    let Some(raw) = crate::multiarch::one(bin, at) else { return vec![] };
    let raw_ops = raw.ops.to_ascii_lowercase();
    // Thumb-2 also dispatches through a register-indexed `ldr pc` table whose
    // base was materialized by ADR/ADD/SUB or loaded through a literal pool.
    if raw.mnemonic.starts_with("ldr") && raw_ops.starts_with("pc,") && raw_ops.contains("lsl #2") && !raw_ops.contains("[pc,") {
        let parse = |s: &str| -> Option<u64> {
            let s = s.trim().trim_start_matches('#');
            s.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()).or_else(|| s.parse().ok())
        };
        let mut bound = None;
        for (&addr, _) in insns.range(..at).rev().take(24) {
            let Some(prev) = crate::multiarch::one(bin, addr) else { continue };
            if prev.mnemonic == "cmp" {
                bound = prev.ops.rsplit(',').next().and_then(parse).map(|value| value.saturating_add(1));
                break;
            }
        }
        let base_register = raw_ops.split('[').nth(1).and_then(|s| s.split(',').next()).unwrap_or("").trim();
        let mut table = None;
        let mut movt_high = None;
        for (&addr, _) in insns.range(..at).rev().take(24) {
            let Some(prev) = crate::multiarch::one(bin, addr) else { continue };
            let operands = prev.ops.to_ascii_lowercase().split(", ").map(str::to_owned).collect::<Vec<_>>();
            if operands.first().is_none_or(|dst| dst.trim() != base_register) { continue; }
            if matches!(prev.mnemonic.as_str(), "adr" | "adr.w") && operands.len() >= 2 {
                table = operands[1].trim().trim_start_matches('#').strip_prefix("0x").and_then(|v| u64::from_str_radix(v, 16).ok()).or_else(|| operands[1].trim().trim_start_matches('#').parse().ok());
            } else if prev.mnemonic == "movt" && operands.len() >= 2 {
                movt_high = parse(&operands[1]).map(|value| (value & 0xffff) << 16);
                continue;
            } else if prev.mnemonic == "movw" && operands.len() >= 2 {
                table = parse(&operands[1]).map(|value| movt_high.unwrap_or(0) | (value & 0xffff));
            } else if matches!(prev.mnemonic.as_str(), "add" | "sub") && operands.len() >= 3 && operands[1].trim() == "pc" {
                if let Some(immediate) = parse(&operands[2]) {
                    let pc = addr.saturating_add(4) & !3;
                    table = Some(if prev.mnemonic == "sub" { pc.saturating_sub(immediate) } else { pc.saturating_add(immediate) });
                }
            } else if prev.mnemonic.starts_with("ldr") && operands.len() >= 2 && prev.ops.to_ascii_lowercase().contains("[pc") {
                if let Some(offset) = prev.ops.split('#').nth(1).map(|s| s.trim_end_matches(']')).and_then(parse) {
                    let literal = (addr.saturating_add(4) & !3).saturating_add(offset);
                    let bytes = bin.read(literal, 4);
                    if bytes.len() == 4 {
                        table = Some(if bin.big_endian { u32::from_be_bytes(bytes.try_into().unwrap()) as u64 } else { u32::from_le_bytes(bytes.try_into().unwrap()) as u64 });
                    }
                }
            }
            break;
        }
        let Some(table) = table else { return vec![] };
        let bound = bound.unwrap_or(256).clamp(2, 1024) as usize;
        let valid = |target: u64| {
            let target = target & !1;
            bin.is_exec(target) && target.abs_diff(fstart) < 0x40_0000 && decode_info(bin, target).is_some()
        };
        let mut entries = Vec::new();
        for index in 0..bound {
            let Some(entry) = switch_entry_addr(table, index, 4) else { break };
            let bytes = bin.read(entry, 4);
            if bytes.len() != 4 { break; }
            entries.push(if bin.big_endian { u32::from_be_bytes(bytes.try_into().unwrap()) } else { u32::from_le_bytes(bytes.try_into().unwrap()) });
        }
        let absolute = entries.iter().copied().map(|target| target as u64 & !1).take_while(|target| valid(*target)).collect::<Vec<_>>();
        let targets = if absolute.len() >= 2 { absolute } else {
            entries.into_iter().map(|entry| {
                let offset = entry as i32 as i64;
                let from_table = table.wrapping_add_signed(offset) & !1;
                if valid(from_table) { Some(from_table) } else {
                    let from_function = fstart.wrapping_add_signed(offset) & !1;
                    valid(from_function).then_some(from_function)
                }
            }).collect::<Option<Vec<_>>>().unwrap_or_default()
        };
        return if targets.iter().collect::<HashSet<_>>().len() >= 2 { targets } else { vec![] };
    }
    if raw.mnemonic.starts_with("ldr") && raw_ops.starts_with("pc,") && raw_ops.contains("lsl #2") {
        let mut bound = None;
        for (&addr, _) in insns.range(..at).rev().take(20) {
            let Some(prev) = crate::multiarch::one(bin, addr) else { continue };
            if prev.mnemonic == "cmp" {
                let n = prev.ops.rsplit(',').next().and_then(|s| s.trim().trim_start_matches('#').parse::<u64>().ok());
                bound = n.map(|v| v.saturating_add(1));
                break;
            }
        }
        let count = bound.unwrap_or(256).clamp(2, 1024) as usize;
        let table = if raw_ops.contains("[pc,") {
            at.saturating_add(4) & !3
        } else {
            let base = raw_ops.split('[').nth(1).and_then(|s| s.split(',').next()).unwrap_or("").trim();
            let mut found = None;
            for (&addr, _) in insns.range(..at).rev().take(24) {
                let Some(prev) = crate::multiarch::one(bin, addr) else { continue };
                let lowered = prev.ops.to_ascii_lowercase();
                let operands = lowered.split(", ").map(str::trim).collect::<Vec<_>>();
                if matches!(prev.mnemonic.as_str(), "add" | "sub") && operands.len() >= 3 && operands[0] == base && operands[1] == "pc" {
                    let imm = operands[2].trim_start_matches('#');
                    let (negative, digits) = imm.strip_prefix('-').map_or((false, imm), |digits| (true, digits));
                    let value = digits.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()).or_else(|| digits.parse().ok());
                    if let Some(value) = value {
                        let base = addr.saturating_add(4) & !3;
                        found = Some(if negative || prev.mnemonic == "sub" { base.saturating_sub(value) } else { base.saturating_add(value) });
                        break;
                    }
                }
            }
            let Some(table) = found else { return vec![] };
            table
        };
        let mut raw_entries = Vec::new();
        for k in 0..count {
            let Some(addr) = switch_entry_addr(table, k, 4) else { break };
            let b = bin.read(addr, 4);
            if b.len() != 4 { break; }
            raw_entries.push(if bin.big_endian { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64 } else { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64 });
        }
        let valid = |target: u64| bin.is_exec(target) && target.abs_diff(fstart) < 0x40_0000 && decode_info(bin, target).is_some();
        let absolute: Vec<u64> = raw_entries.iter().copied().take_while(|target| valid(*target)).collect();
        let out = if absolute.len() >= 2 {
            absolute
        } else {
            raw_entries.into_iter().map(|raw| {
                let offset = raw as u32 as i32 as i64;
                let from_table = table.wrapping_add_signed(offset);
                if valid(from_table) { Some(from_table) } else {
                    let from_function = fstart.wrapping_add_signed(offset);
                    valid(from_function).then_some(from_function)
                }
            }).collect::<Option<Vec<_>>>().unwrap_or_default()
        };
        return if out.iter().collect::<HashSet<_>>().len() >= 2 { out } else { vec![] };
    }
    if raw.mnemonic == "add" && raw_ops.starts_with("pc, pc,") && raw_ops.contains("lsl #2") {
        let mut bound = None;
        for (&addr, _) in insns.range(..at).rev().take(20) {
            let Some(prev) = crate::multiarch::one(bin, addr) else { continue };
            if prev.mnemonic == "cmp" {
                let n = prev.ops.rsplit(',').next().and_then(|s| s.trim().trim_start_matches('#').parse::<u64>().ok());
                bound = n.map(|v| v.saturating_add(1));
                break;
            }
        }
        let count = bound.unwrap_or(256).clamp(2, 1024) as usize;
        let base = at.saturating_add(4) & !3;
        let mut out = Vec::new();
        for k in 0..count {
            let target = base.saturating_add((k * 4) as u64);
            if !bin.is_exec(target) || target.abs_diff(fstart) >= 0x40_0000 || decode_info(bin, target).is_none() { break; }
            out.push(target);
        }
        return if out.iter().collect::<HashSet<_>>().len() >= 2 { out } else { vec![] };
    }
    let width = match raw.mnemonic.as_str() { "tbb" => 1usize, "tbh" => 2, _ => return vec![] };
    let parse = |s: &str| -> Option<u64> {
        let s = s.trim().trim_start_matches('#');
        s.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()).or_else(|| s.parse().ok())
    };
    let operands = raw.ops.to_ascii_lowercase();
    let memory = operands.split('[').nth(1).and_then(|s| s.split(']').next()).unwrap_or("");
    let base_register = memory.split(',').next().unwrap_or("").trim();
    let table_base = if base_register == "pc" {
        at.saturating_add(4) & !3
    } else {
        let mut resolved = None;
        let mut movt_high = None;
        for (&addr, _) in insns.range(..at).rev().take(24) {
            let Some(prev) = crate::multiarch::one(bin, addr) else { continue };
            let ops = prev.ops.to_ascii_lowercase().split(", ").map(str::to_owned).collect::<Vec<_>>();
            if ops.first().is_none_or(|dst| dst.trim() != base_register) { continue; }
            if matches!(prev.mnemonic.as_str(), "adr" | "adr.w") && ops.len() >= 2 {
                resolved = parse(&ops[1]);
            } else if prev.mnemonic == "movt" && ops.len() >= 2 {
                movt_high = parse(&ops[1]).map(|value| (value & 0xffff) << 16);
                continue;
            } else if prev.mnemonic == "movw" && ops.len() >= 2 {
                resolved = parse(&ops[1]).map(|value| movt_high.unwrap_or(0) | (value & 0xffff));
            } else if prev.mnemonic.starts_with("ldr") && ops.len() >= 2 && prev.ops.to_ascii_lowercase().contains("[pc") {
                let offset_text = prev.ops.split('#').nth(1).unwrap_or("").trim_end_matches(']').trim();
                if let Some(literal_offset) = parse(offset_text) {
                    let literal = (addr.saturating_add(4) & !3).saturating_add(literal_offset);
                    let bytes = bin.read(literal, 4);
                    if bytes.len() == 4 {
                        resolved = Some(if bin.big_endian {
                            u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64
                        } else {
                            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64
                        });
                    }
                }
            } else if matches!(prev.mnemonic.as_str(), "add" | "sub")
                && ops.len() >= 3 && ops[1].trim() == "pc"
            {
                let pc = addr.saturating_add(4) & !3;
                if let Some(immediate) = parse(&ops[2]) {
                    resolved = Some(if prev.mnemonic == "sub" { pc.saturating_sub(immediate) } else { pc.saturating_add(immediate) });
                }
            }
            break;
        }
        let Some(table) = resolved else { return vec![] };
        table
    };
    let mut bound = None;
    for (&addr, _) in insns.range(..at).rev().take(20) {
        let Some(prev) = crate::multiarch::one(bin, addr) else { continue };
        if prev.mnemonic == "cmp" {
            bound = prev.ops.rsplit(',').next().and_then(parse).map(|v| v.saturating_add(1));
        }
        if matches!(prev.mnemonic.as_str(), "bhi" | "bhs" | "bcs" | "bgt" | "bge") && bound.is_some() { break; }
    }
    let count = bound.unwrap_or(256).clamp(2, 1024) as usize;
    let mut targets = Vec::new();
    for index in 0..count {
        let addr = table_base.saturating_add((index * width) as u64);
        let bytes = bin.read(addr, width);
        if bytes.len() != width { break; }
        let value = if width == 1 { bytes[0] as u64 } else if bin.big_endian { u16::from_be_bytes([bytes[0], bytes[1]]) as u64 } else { u16::from_le_bytes([bytes[0], bytes[1]]) as u64 };
        let target = at.saturating_add(4).saturating_add(value.saturating_mul(2));
        if !bin.is_exec(target) || target.abs_diff(fstart) >= 0x40_0000 || decode_info(bin, target).is_none() { break; }
        targets.push(target);
    }
    let unique: HashSet<&u64> = targets.iter().collect();
    if unique.len() < 2 { vec![] } else { targets }
}

/// Recover the common ARM32 absolute jump table form:
/// `cmp rN, #bound; ...; ldr pc, [pc, rN, lsl #2]`.
fn arm32_switch_targets(bin: &Binary, insns: &BTreeMap<u64, Insn>, at: u64, fstart: u64) -> Vec<u64> {
    let Some(raw) = crate::multiarch::one(bin, at) else { return vec![] };
    let ops = raw.ops.to_ascii_lowercase();
    if raw.mnemonic == "add" && ops.starts_with("pc, pc,") && ops.contains("lsl #2") {
        let mut bound = None;
        for (&addr, _) in insns.range(..at).rev().take(24) {
            let Some(prev) = crate::multiarch::one(bin, addr) else { continue };
            if prev.mnemonic == "cmp" {
                let n = prev.ops.rsplit(',').next().unwrap_or("").trim().trim_start_matches('#');
                bound = n.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()).or_else(|| n.parse().ok()).and_then(|v| v.checked_add(1));
                break;
            }
        }
        let count = bound.unwrap_or(256).clamp(2, 1024) as usize;
        let mut out = Vec::new();
        for k in 0..count {
            let slot = at.saturating_add(8).saturating_add((k * 4) as u64);
            if !bin.is_exec(slot) || slot.abs_diff(fstart) >= 0x40_0000 || decode_info(bin, slot).is_none() { break; }
            // `add pc, pc, index, lsl #2` indexes inline ARM instructions.
            // Compilers commonly place one unconditional `b case` in each
            // slot; expose the real case block instead of the trampoline.
            let target = insns.get(&slot)
                .filter(|insn| insn.flow == Flow::Jump && insn.target != 0)
                .map(|insn| insn.target)
                .filter(|target| bin.is_exec(*target) && target.abs_diff(fstart) < 0x40_0000 && decode_info(bin, *target).is_some())
                .unwrap_or(slot);
            out.push(target);
        }
        return if out.iter().collect::<HashSet<_>>().len() >= 2 { out } else { vec![] };
    }
    if !raw.mnemonic.starts_with("ldr") || !raw.ops.to_ascii_lowercase().starts_with("pc,") {
        return vec![];
    }
    if !ops.contains("lsl #2") { return vec![]; }
    let mut bound = None;
    for (&addr, _) in insns.range(..at).rev().take(24) {
        let Some(prev) = crate::multiarch::one(bin, addr) else { continue };
        if prev.mnemonic == "cmp" {
            let n = prev.ops.rsplit(',').next().unwrap_or("").trim().trim_start_matches('#');
            bound = n.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()).or_else(|| n.parse().ok()).and_then(|v| v.checked_add(1));
            break;
        }
    }
    let count = bound.unwrap_or(256).clamp(2, 1024) as usize;
    // In ARM state the PC operand reads as address + 8. A table-base register
    // form is also common: `add r3, pc, #imm; ldr pc, [r3, rN, lsl #2]`.
    let table = if ops.contains("[pc,") {
        at.saturating_add(8)
    } else {
        let mem = ops.split('[').nth(1).and_then(|s| s.split(',').next()).unwrap_or("").trim();
        let mut found = None;
        let mut movt_high = None;
        for (&addr, _) in insns.range(..at).rev().take(24) {
            let Some(prev) = crate::multiarch::one(bin, addr) else { continue };
            let lower = prev.ops.to_ascii_lowercase();
            let p = lower.split(", ").map(str::to_owned).collect::<Vec<_>>();
            if p.first().is_none_or(|dst| dst.trim() != mem) { continue; }
            let parse = |s: &str| -> Option<u64> {
                let s = s.trim().trim_start_matches('#');
                s.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()).or_else(|| s.parse().ok())
            };
            if matches!(prev.mnemonic.as_str(), "adr" | "adr.w") && p.len() >= 2 {
                found = parse(&p[1]);
            } else if prev.mnemonic == "movt" && p.len() >= 2 {
                movt_high = parse(&p[1]).map(|value| (value & 0xffff) << 16);
                continue;
            } else if prev.mnemonic == "movw" && p.len() >= 2 {
                found = parse(&p[1]).map(|value| movt_high.unwrap_or(0) | (value & 0xffff));
            } else if matches!(prev.mnemonic.as_str(), "add" | "sub") && p.len() >= 3 && p[1].trim() == "pc" {
                let imm = p[2].trim().trim_start_matches('#');
                let (negative, digits) = imm.strip_prefix('-').map_or((false, imm), |digits| (true, digits));
                if let Some(v) = parse(digits) {
                    let base = addr.saturating_add(8);
                    found = Some(if negative || prev.mnemonic == "sub" { base.saturating_sub(v) } else { base.saturating_add(v) });
                }
            } else if prev.mnemonic.starts_with("ldr") && p.len() >= 2 && lower.contains("[pc") {
                let immediate = lower.split('#').nth(1).unwrap_or("").trim_end_matches(']').trim();
                let (negative, digits) = immediate.strip_prefix('-').map_or((false, immediate), |digits| (true, digits));
                if let Some(offset) = parse(digits) {
                    let literal = if negative { addr.saturating_add(8).saturating_sub(offset) } else { addr.saturating_add(8).saturating_add(offset) };
                    let bytes = bin.read(literal, 4);
                    if bytes.len() == 4 {
                        found = Some(if bin.big_endian { u32::from_be_bytes(bytes.try_into().unwrap()) as u64 } else { u32::from_le_bytes(bytes.try_into().unwrap()) as u64 });
                    }
                }
            }
            break;
        }
        let Some(table) = found else { return vec![] };
        table
    };
    let mut raw_entries = Vec::new();
    for k in 0..count {
        let Some(addr) = switch_entry_addr(table, k, 4) else { break };
        let b = bin.read(addr, 4);
        if b.len() != 4 { break; }
        raw_entries.push(if bin.big_endian { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64 } else { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64 });
    }
    let valid = |target: u64| bin.is_exec(target) && target.abs_diff(fstart) < 0x40_0000 && decode_info(bin, target).is_some();
    let absolute: Vec<u64> = raw_entries.iter().copied().take_while(|target| valid(*target)).collect();
    let out = if absolute.len() >= 2 {
        absolute
    } else {
        raw_entries.into_iter().map(|raw| {
            let offset = raw as u32 as i32 as i64;
            let from_table = table.wrapping_add_signed(offset);
            if valid(from_table) { Some(from_table) } else {
                let from_function = fstart.wrapping_add_signed(offset);
                valid(from_function).then_some(from_function)
            }
        }).collect::<Option<Vec<_>>>().unwrap_or_default()
    };
    if out.iter().collect::<HashSet<_>>().len() < 2 { vec![] } else { out }
}

/// Recover a common MIPS absolute jump table:
/// `lui t9, hi(table); addiu t9, t9, lo(table); lw t9, 0(t9); jr t9`.
fn mips_switch_targets(bin: &Binary, insns: &BTreeMap<u64, Insn>, at: u64, fstart: u64) -> Vec<u64> {
    let Some(last) = crate::multiarch::one(bin, at) else { return vec![] };
    if last.mnemonic != "jr" { return vec![]; }
    let reg = |s: &str| s.trim().trim_start_matches('$').to_ascii_lowercase();
    let target_reg = reg(last.ops.split(',').next().unwrap_or(""));
    if target_reg.is_empty() || target_reg == "ra" { return vec![]; }
    let num = |s: &str| -> Option<i64> {
        let s = s.trim().trim_start_matches('#');
        if let Some(h) = s.strip_prefix("0x") { i64::from_str_radix(h, 16).ok() }
        else { s.parse().ok() }
    };
    let mut table: Option<u64> = None;
    let mut bound: Option<usize> = None;
    let mut back: Vec<u64> = insns.range(..at).rev().take(18).map(|(addr, _)| *addr).collect();
    back.reverse();
    for addr in back {
        let Some(i) = crate::multiarch::one(bin, addr) else { continue };
        let ops: Vec<&str> = i.ops.split(',').map(str::trim).collect();
        match i.mnemonic.as_str() {
            "lui" if ops.len() >= 2 && reg(ops[0]) == target_reg => {
                if let Some(v) = num(ops[1]) { table = Some((v as u64) << 16); }
            }
            "addiu" | "daddiu" | "ori" if ops.len() >= 3 && reg(ops[0]) == target_reg && reg(ops[1]) == target_reg => {
                if let (Some(base), Some(delta)) = (table, num(ops[2])) { table = Some(base.wrapping_add(delta as u64)); }
            }
            "lw" | "ld" if ops.len() >= 2 && reg(ops[0]) == target_reg => {
                if let Some((off, base)) = ops[1].split_once('(') {
                    if reg(base.trim_end_matches(')')) == target_reg {
                        if let (Some(t), Some(d)) = (table, num(off)) { table = Some(t.wrapping_add(d as u64)); }
                    }
                }
            }
            "slti" | "sltiu" if ops.len() >= 3 => bound = num(ops[2]).and_then(|n| usize::try_from(n).ok()),
            _ => {}
        }
    }
    let Some(table) = table else { return vec![] };
    if !bin.is_mapped(table) { return vec![]; }
    let width = if bin.arch == Arch::Mips64 { 8 } else { 4 };
    let count = bound.unwrap_or(256).clamp(2, 1024);
    let mut raw_entries = Vec::new();
    for k in 0..count {
        let Some(addr) = switch_entry_addr(table, k, width) else { break };
        let b = bin.read(addr, width);
        if b.len() != width { break; }
        let raw = if width == 8 {
            if bin.big_endian { u64::from_be_bytes(b.try_into().unwrap()) } else { u64::from_le_bytes(b.try_into().unwrap()) }
        } else if bin.big_endian { u32::from_be_bytes(b.try_into().unwrap()) as u64 } else { u32::from_le_bytes(b.try_into().unwrap()) as u64 };
        raw_entries.push(raw);
    }
    let valid = |target: u64| bin.is_exec(target) && target.abs_diff(fstart) < 0x40_0000 && decode_info(bin, target).is_some();
    let absolute: Vec<u64> = raw_entries.iter().copied().take_while(|target| valid(*target)).collect();
    let out = if absolute.len() >= 2 {
        absolute
    } else {
        raw_entries.into_iter().map(|raw| {
            let offset = if width == 8 { raw as i64 } else { raw as u32 as i32 as i64 };
            let from_table = table.wrapping_add_signed(offset);
            if valid(from_table) { Some(from_table) } else {
                let from_function = fstart.wrapping_add_signed(offset);
                valid(from_function).then_some(from_function)
            }
        }).collect::<Option<Vec<_>>>().unwrap_or_default()
    };
    if out.iter().collect::<HashSet<_>>().len() < 2 { vec![] } else { out }
}

/// Recover a common PowerPC jump table:
/// `lis rX, hi(table); addi rX, rX, lo(table); lwz rY, 0(rX); mtctr rY; bctr`.
fn ppc_switch_targets(bin: &Binary, insns: &BTreeMap<u64, Insn>, at: u64, fstart: u64) -> Vec<u64> {
    let Some(last) = crate::multiarch::one(bin, at) else { return vec![] };
    if last.mnemonic != "bctr" { return vec![]; }
    let reg = |s: &str| s.trim().to_ascii_lowercase();
    let mut table_reg = String::new();
    let mut target_reg = String::new();
    let mut table = None;
    let mut bound = None;
    let mut back: Vec<u64> = insns.range(..at).rev().take(20).map(|(addr, _)| *addr).collect();
    back.reverse();
    for addr in back {
        let Some(i) = crate::multiarch::one(bin, addr) else { continue };
        let ops: Vec<&str> = i.ops.split(',').map(str::trim).collect();
        let num = |s: &str| -> Option<i64> {
            let s = s.trim().trim_start_matches('#');
            if let Some(h) = s.strip_prefix("0x") { i64::from_str_radix(h, 16).ok().or_else(|| u64::from_str_radix(h, 16).ok().map(|v| v as i64)) }
            else { s.parse().ok() }
        };
        match i.mnemonic.as_str() {
            "lis" if ops.len() >= 2 => {
                table_reg = reg(ops[0]);
                table = num(ops[1]).map(|v| (v as u64) << 16);
            }
            "addi" | "addis" if ops.len() >= 3 && reg(ops[0]) == table_reg && reg(ops[1]) == table_reg => {
                if let (Some(base), Some(delta)) = (table, num(ops[2])) { table = Some(base.wrapping_add(delta as u64)); }
            }
            "lwz" | "lwzu" if ops.len() >= 2 => {
                target_reg = reg(ops[0]);
                if let Some((off, base)) = ops[1].split_once('(') {
                    if reg(base.trim_end_matches(')')) == table_reg {
                        if let (Some(t), Some(d)) = (table, num(off)) { table = Some(t.wrapping_add(d as u64)); }
                    }
                }
            }
            "mtctr" if ops.first().map(|x| reg(x)) == Some(target_reg.clone()) => {}
            "cmpwi" | "cmplwi" if ops.len() >= 3 => bound = num(ops[2]).and_then(|n| usize::try_from(n).ok()),
            _ => {}
        }
    }
    let Some(table) = table else { return vec![] };
    if !bin.is_mapped(table) { return vec![]; }
    let count = bound.unwrap_or(256).clamp(2, 1024);
    let mut raw_entries = Vec::new();
    for k in 0..count {
        let Some(addr) = switch_entry_addr(table, k, 4) else { break };
        let b = bin.read(addr, 4);
        if b.len() != 4 { break; }
        raw_entries.push(if bin.big_endian { u32::from_be_bytes(b.try_into().unwrap()) as u64 } else { u32::from_le_bytes(b.try_into().unwrap()) as u64 });
    }
    let valid = |target: u64| bin.is_exec(target) && target.abs_diff(fstart) < 0x40_0000 && decode_info(bin, target).is_some();
    let absolute: Vec<u64> = raw_entries.iter().copied().take_while(|target| valid(*target)).collect();
    let out = if absolute.len() >= 2 {
        absolute
    } else {
        raw_entries.into_iter().map(|raw| {
            let offset = raw as u32 as i32 as i64;
            let from_table = table.wrapping_add_signed(offset);
            if valid(from_table) { Some(from_table) } else {
                let from_function = fstart.wrapping_add_signed(offset);
                valid(from_function).then_some(from_function)
            }
        }).collect::<Option<Vec<_>>>().unwrap_or_default()
    };
    if out.iter().collect::<HashSet<_>>().len() < 2 { vec![] } else { out }
}

/// Recover a RISC-V absolute table used by compiler switches:
/// `auipc t, table; ...; lw t, offset(t); jr t`.
fn riscv_switch_targets(bin: &Binary, insns: &BTreeMap<u64, Insn>, at: u64, fstart: u64) -> Vec<u64> {
    let Some(last) = crate::multiarch::one(bin, at) else { return vec![] };
    if !matches!(last.mnemonic.as_str(), "jr" | "jalr") { return vec![]; }
    let reg = last.ops.split(',').next().unwrap_or("").trim();
    if reg.is_empty() || reg == "ra" { return vec![]; }
    let mut table = None;
    let mut bound = None;
    let mut back: Vec<u64> = insns.range(..at).rev().take(16).map(|(addr, _)| *addr).collect();
    back.reverse();
    for addr in back {
        let Some(i) = crate::multiarch::one(bin, addr) else { continue };
        let ops: Vec<&str> = i.ops.split(',').map(str::trim).collect();
        match i.mnemonic.as_str() {
            "auipc" if ops.len() >= 2 && ops[0] == reg => {
                table = parse_riscv_signed(ops[1]).map(|value| value as u64);
            }
            "lw" | "ld" if ops.len() >= 2 && ops[0] == reg => {
                let mem = ops[1];
                if let Some((off, b)) = mem.split_once('(') {
                    if b.trim_end_matches(')') == reg {
                        if let (Some(base), Some(delta)) = (table, parse_riscv_signed(off)) { table = Some(base.wrapping_add_signed(delta)); }
                    }
                }
            }
            "sltiu" | "slti" if ops.len() >= 3 => bound = parse_riscv_num(ops[2]).map(|n| n as usize),
            _ => {}
        }
    }
    let Some(table) = table else { return vec![] };
    if !bin.is_mapped(table) { return vec![]; }
    let width = (bin.bitness() / 8) as usize;
    let count = bound.unwrap_or(256).clamp(2, 1024);
    let mut raw_entries = Vec::new();
    for k in 0..count {
        let Some(addr) = switch_entry_addr(table, k, width) else { break };
        let b = bin.read(addr, width);
        if b.len() != width { break; }
        let raw = if width == 8 {
            if bin.big_endian { u64::from_be_bytes(b.try_into().unwrap()) } else { u64::from_le_bytes(b.try_into().unwrap()) }
        } else if bin.big_endian { u32::from_be_bytes(b.try_into().unwrap()) as u64 } else { u32::from_le_bytes(b.try_into().unwrap()) as u64 };
        raw_entries.push(raw);
    }
    let valid = |target: u64| bin.is_exec(target) && target.abs_diff(fstart) < 0x40_0000 && decode_info(bin, target).is_some();
    let absolute: Vec<u64> = raw_entries.iter().copied().take_while(|target| valid(*target)).collect();
    let out = if absolute.len() >= 2 {
        absolute
    } else {
        raw_entries.into_iter().map(|raw| {
            let offset = raw as u32 as i32 as i64;
            let from_table = table.wrapping_add_signed(offset);
            if valid(from_table) { Some(from_table) } else {
                let from_function = fstart.wrapping_add_signed(offset);
                valid(from_function).then_some(from_function)
            }
        }).collect::<Option<Vec<_>>>().unwrap_or_default()
    };
    if out.iter().collect::<HashSet<_>>().len() < 2 { vec![] } else { out }
}

/// Recover a bounded SPARC absolute jump table:
/// `sethi %hi(table), %g1; or %g1, %lo(table), %g1; ld [%g1 + index], %g2; jmpl %g2, %g0`.
fn sparc_switch_targets(bin: &Binary, insns: &BTreeMap<u64, Insn>, at: u64, fstart: u64) -> Vec<u64> {
    let Some(last) = crate::multiarch::one(bin, at) else { return vec![] };
    if last.mnemonic != "jmpl" { return vec![]; }
    let operands: Vec<&str> = last.ops.split(',').map(str::trim).collect();
    if operands.len() < 2 || operands[1].trim_start_matches('%') != "g0" { return vec![]; }
    let target_reg = operands[0].trim().trim_start_matches('%');
    if !target_reg.starts_with(['g', 'o', 'l', 'i']) { return vec![]; }

    let mut constants = HashMap::<String, u64>::new();
    let mut loaded_offsets = HashSet::<String>::new();
    let mut table = None;
    let mut relative_base = None;
    let mut bound = None;
    let mut compare_at = None;
    let mut guarded = false;
    let mut load_width = 4usize;
    let back: Vec<(u64, Insn)> = insns.range(..at).rev().take(24).map(|(addr, insn)| (*addr, *insn)).collect();
    for (addr, _insn) in back.into_iter().rev() {
        let Some(raw) = crate::multiarch::one(bin, addr) else { continue };
        let ops: Vec<&str> = raw.ops.split(',').map(str::trim).collect();
        let reg = |name: &str| name.trim().trim_start_matches('%').to_string();
        let imm = |text: &str| parse_sparc_immediate(text);
        match raw.mnemonic.as_str() {
            "sethi" if ops.len() >= 2 => {
                if let Some(value) = imm(ops[0]) {
                    constants.insert(reg(ops[1]), (value as u64).wrapping_shl(10));
                }
            }
            "or" if ops.len() >= 3 && reg(ops[0]) == reg(ops[2]) => {
                if let (Some(base), Some(low)) = (constants.get(&reg(ops[0])).copied(), imm(ops[1])) {
                    constants.insert(reg(ops[2]), base | low as u64);
                }
            }
            "add" if ops.len() >= 3 => {
                let destination = reg(ops[2]);
                let left = reg(ops[0]);
                let right = reg(ops[1]);
                if destination == target_reg {
                    if loaded_offsets.contains(&left) {
                        relative_base = constants.get(&right).copied();
                    } else if loaded_offsets.contains(&right) {
                        relative_base = constants.get(&left).copied();
                    }
                }
                if relative_base.is_none() {
                    if destination == left {
                        if let (Some(base), Some(delta)) = (constants.get(&left).copied(), imm(ops[1])) {
                            constants.insert(destination.clone(), base.wrapping_add_signed(delta));
                        }
                    } else if destination == right {
                        if let (Some(base), Some(delta)) = (constants.get(&right).copied(), imm(ops[0])) {
                            constants.insert(destination.clone(), base.wrapping_add_signed(delta));
                        }
                    }
                }
            }
            "cmp" if ops.len() >= 2 => {
                if let Some(value) = imm(ops[1]).and_then(|value| u64::try_from(value).ok()) {
                    bound = Some(value);
                    compare_at = Some(addr);
                    guarded = false;
                }
            }
            _ if decode_info(bin, addr).is_some_and(|decoded| decoded.flow == Flow::CondJump)
                && compare_at.is_some_and(|compare| compare < addr) => guarded = true,
            "ld" | "ldx" | "lduw" | "ldsw" if ops.len() >= 2 && reg(ops[1]) == target_reg => {
                let Some(open) = ops[0].find('[') else { continue };
                let Some(close) = ops[0].find(']') else { continue };
                let address = &ops[0][open + 1..close];
                let mut base = None;
                let mut displacement = 0i64;
                for part in address.split(['+', '-']).map(str::trim).filter(|part| !part.is_empty()) {
                    if let Some(value) = constants.get(&reg(part)) {
                        if base.replace(*value).is_some() { base = None; break; }
                    } else if let Some(value) = imm(part) {
                        displacement = if address.contains(&format!("- {part}")) { displacement.saturating_sub(value) } else { displacement.saturating_add(value) };
                    }
                }
                if let Some(base) = base {
                    table = Some(base.wrapping_add_signed(displacement));
                    load_width = match raw.mnemonic.as_str() { "ldx" => 8, _ => 4 };
                    if raw.mnemonic == "ldsw" { loaded_offsets.insert(target_reg.to_string()); }
                }
            }
            _ => {}
        }
    }
    let Some(table) = table.filter(|table| bin.is_mapped(*table)) else { return vec![] };
    let count = if guarded { switch_count(bound) } else { 256 };
    let mut entries = Vec::new();
    for index in 0..count {
        let Some(address) = switch_entry_addr(table, index, load_width) else { break };
        let bytes = bin.read(address, load_width);
        if bytes.len() != load_width { break; }
        let value = match (load_width, bin.big_endian) {
            (8, true) => u64::from_be_bytes(bytes.try_into().unwrap()),
            (8, false) => u64::from_le_bytes(bytes.try_into().unwrap()),
            (_, true) => u32::from_be_bytes(bytes.try_into().unwrap()) as u64,
            (_, false) => u32::from_le_bytes(bytes.try_into().unwrap()) as u64,
        };
        entries.push(value);
    }
    let valid = |target: u64| bin.is_exec(target) && target.abs_diff(fstart) < 0x40_0000 && decode_info(bin, target).is_some();
    let targets: Vec<u64> = if let Some(base) = relative_base {
        entries.iter().map(|offset| base.wrapping_add_signed(*offset as u32 as i32 as i64)).collect()
    } else {
        entries
    };
    let valid_targets: Vec<u64> = targets.into_iter().take_while(|target| valid(*target)).collect();
    if valid_targets.len() >= 2 && valid_targets.iter().collect::<HashSet<_>>().len() >= 2 { valid_targets } else { vec![] }
}

fn parse_sparc_immediate(text: &str) -> Option<i64> {
    let mut value = text.trim().trim_start_matches('#');
    if let Some(inner) = value.strip_prefix("%hi(").or_else(|| value.strip_prefix("%lo(")) {
        value = inner.strip_suffix(')')?;
    }
    parse_riscv_signed(value)
}

fn parse_riscv_num(text: &str) -> Option<u64> {
    let t = text.trim().trim_start_matches('#');
    if let Some(h) = t.strip_prefix("0x") { u64::from_str_radix(h, 16).ok() } else { t.parse().ok() }
}

fn parse_riscv_signed(text: &str) -> Option<i64> {
    let t = text.trim().trim_start_matches('#');
    let (negative, digits) = t.strip_prefix('-').map_or((false, t), |digits| (true, digits));
    let value = if let Some(h) = digits.strip_prefix("0x") {
        i64::from_str_radix(h, 16).ok()?
    } else {
        digits.parse::<i64>().ok()?
    };
    if negative { value.checked_neg() } else { Some(value) }
}

fn switch_count(bound: Option<u64>) -> usize {
    bound.and_then(|value| value.checked_add(1))
        .filter(|count| (2..=1024).contains(count))
        .unwrap_or(256) as usize
}

fn switch_entry_addr(base: u64, index: usize, width: usize) -> Option<u64> {
    base.checked_add((index as u64).checked_mul(width as u64)?)
}

fn switch_targets(bin: &Binary, insns: &BTreeMap<u64, Insn>, at: u64, fstart: u64) -> Vec<u64> {
    if matches!(bin.arch, Arch::Sparc32 | Arch::Sparc64) {
        return sparc_switch_targets(bin, insns, at, fstart);
    }
    if bin.arch == Arch::Arm64 {
        return arm64_switch_targets(bin, insns, at, fstart);
    }
    if matches!(bin.arch, Arch::Arm32 | Arch::Thumb) {
        if bin.arch_at(at) == Arch::Arm32 {
            let targets = arm32_switch_targets(bin, insns, at, fstart);
            if !targets.is_empty() { return targets; }
        }
        return arm_thumb_switch_targets(bin, insns, at, fstart);
    }
    if matches!(bin.arch, Arch::RiscV32 | Arch::RiscV64) {
        return riscv_switch_targets(bin, insns, at, fstart);
    }
    if matches!(bin.arch, Arch::Mips32 | Arch::Mips64) {
        return mips_switch_targets(bin, insns, at, fstart);
    }
    if matches!(bin.arch, Arch::Ppc32 | Arch::Ppc64) {
        return ppc_switch_targets(bin, insns, at, fstart);
    }
    use iced_x86::Register;
    let Some((jmp, _)) = decode_at(bin, at) else { return vec![] };
    let ptr = (bin.bitness() / 8) as usize;
    let mut table = 0u64;
    let mut rel = false;
    let mut entry_width = ptr;
    let mut bound: Option<u64> = None;
    if jmp.op0_kind() == OpKind::Memory {
        if jmp.memory_index() == Register::None {
            return vec![];
        }
        entry_width = jmp.memory_index_scale() as usize;
        if !matches!(entry_width, 4 | 8) { return vec![]; }
        let displacement = jmp.memory_displacement64() as i64;
        table = if jmp.memory_base() == Register::None {
            jmp.memory_displacement64()
        } else if jmp.is_ip_rel_memory_operand() {
            jmp.ip_rel_memory_address()
        } else {
            let base = jmp.memory_base().full_register();
            let mut resolved = None;
            for (&previous, _) in insns.range(..at).rev().take(16) {
                let Some((setup, _)) = decode_at(bin, previous) else { continue };
                if setup.op0_kind() != OpKind::Register || setup.op0_register().full_register() != base { continue; }
                if setup.mnemonic() == Mnemonic::Lea && setup.op1_kind() == OpKind::Memory && setup.is_ip_rel_memory_operand() {
                    resolved = Some(setup.ip_rel_memory_address());
                } else if setup.mnemonic() == Mnemonic::Mov {
                    resolved = match setup.op1_kind() {
                        OpKind::Immediate8 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => Some(setup.immediate(1)),
                        OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate32to64 => Some(setup.immediate(1)),
                        OpKind::Immediate64 => Some(setup.immediate64()),
                        _ => None,
                    };
                }
                break;
            }
            let Some(base) = resolved else { return vec![] };
            let Some(base) = base.checked_add_signed(displacement) else { return vec![] };
            base
        };
    } else {
        let mut seen_idx_load = false;
        let mut prev: Vec<u64> = insns.range(..at).rev().take(16).map(|(a, _)| *a).collect();
        prev.sort_by(|a, b| b.cmp(a));
        let mut prev_cond = false;
        for pa in prev {
            let Some((i, _)) = decode_at(bin, pa) else { continue };
            match i.mnemonic() {
                Mnemonic::Lea if i.op1_kind() == OpKind::Memory && i.memory_base() == Register::RIP => {
                    if table == 0 {
                        table = i.memory_displacement64();
                        rel = true;
                    }
                }
                Mnemonic::Movsxd if i.op1_kind() == OpKind::Memory && i.memory_index() != Register::None => {
                    seen_idx_load = true;
                    rel = true;
                }
                Mnemonic::Mov if i.op1_kind() == OpKind::Memory && i.memory_index() != Register::None && i.memory_index_scale() == 8 && table == 0 => {
                    if i.memory_base() == Register::None {
                        table = i.memory_displacement64();
                        rel = false;
                    }
                }
                Mnemonic::Cmp if bound.is_none() && matches!(i.op1_kind(), OpKind::Immediate8 | OpKind::Immediate32 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64) && prev_cond => {
                    bound = Some(i.immediate(1));
                }
                _ => {}
            }
            prev_cond = matches!(i.mnemonic(), Mnemonic::Ja | Mnemonic::Jae | Mnemonic::Jb | Mnemonic::Jbe);
            if prev_cond {
                // the bound check sits just before this branch (we are walking backwards, so look at the next one we see)
            }
        }
        let _ = seen_idx_load;
        if table == 0 {
            return vec![];
        }
    }
    if !bin.is_mapped(table) {
        return vec![];
    }
    let count = switch_count(bound);
    let mut out: Vec<u64> = vec![];
    for k in 0..count {
        let Some(entry_addr) = switch_entry_addr(table, k, if rel { 4 } else { entry_width }) else { break };
        let t = if rel {
            let b = bin.read(entry_addr, 4);
            if b.len() < 4 {
                break;
            }
            let offset = i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64;
            let target = if offset >= 0 { table.checked_add(offset as u64) } else { table.checked_sub(offset.unsigned_abs()) };
            let Some(target) = target else { break };
            target
        } else {
            let b = bin.read(entry_addr, entry_width);
            if b.len() < entry_width {
                break;
            }
            if entry_width == 8 { u64::from_le_bytes(b.try_into().unwrap()) } else { u32::from_le_bytes(b.try_into().unwrap()) as u64 }
        };
        let near = t.abs_diff(fstart) < 0x40_0000;
        if !bin.is_exec(t) || !near || decode_info(bin, t).is_none() {
            break;
        }
        out.push(t);
    }
    let uniq: HashSet<&u64> = out.iter().collect();
    if uniq.len() < 2 { vec![] } else { out }
}

fn recovered_case_indices(bin: &Binary, insns: &BTreeMap<u64, Insn>, at: u64, count: usize) -> Vec<i64> {
    let mut base = 0i64;
    if bin.arch == Arch::Arm64 {
        base = arm64_switch_case_base(bin, insns, at).unwrap_or(0);
    } else if bin.arch.is_x86() {
        base = x86_switch_case_base(bin, insns, at).unwrap_or(0);
    }
    (0..count).map(|index| base + index as i64).collect()
}

/// Tie an x86 selector adjustment to the actual table index and range guard.
fn x86_switch_case_base(bin: &Binary, insns: &BTreeMap<u64, Insn>, at: u64) -> Option<i64> {
    use iced_x86::{InstructionInfoFactory, OpAccess, Register};
    let (jump, _) = decode_at(bin, at)?;
    let mut load_address = at;
    let mut info = InstructionInfoFactory::new();
    let writes = |info: &mut InstructionInfoFactory, ins: &iced_x86::Instruction, reg: Register| {
        info.info(ins).used_registers().iter().any(|used|
            used.register().full_register() == reg && matches!(used.access(),
                OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite))
    };
    let mut index = (jump.op0_kind() == OpKind::Memory).then(|| jump.memory_index())
        .filter(|reg| *reg != Register::None);
    if index.is_none() {
        if jump.op0_kind() != OpKind::Register { return None; }
        let target = jump.op0_register().full_register();
        for (&address, _) in insns.range(..at).rev().take(16) {
            let (ins, _) = decode_at(bin, address)?;
            if !writes(&mut info, &ins, target) { continue; }
            if matches!(ins.mnemonic(), Mnemonic::Mov | Mnemonic::Movsxd)
                && ins.op0_kind() == OpKind::Register && ins.op0_register().full_register() == target
                && ins.op1_kind() == OpKind::Memory && ins.memory_index() != Register::None {
                index = Some(ins.memory_index());
                load_address = address;
                break;
            }
            if ins.mnemonic() == Mnemonic::Add && ins.op0_kind() == OpKind::Register
                && ins.op0_register().full_register() == target && ins.op1_kind() == OpKind::Register
            { continue; }
            return None;
        }
    }
    let index = index?.full_register();
    let mut branch = false;
    let mut guarded = false;
    for (&address, _) in insns.range(..load_address).rev().take(20) {
        let (ins, _) = decode_at(bin, address)?;
        if matches!(ins.mnemonic(), Mnemonic::Ja | Mnemonic::Jae) {
            if ins.near_branch_target() <= at { return None; }
            branch = true;
            continue;
        }
        if branch && !guarded && ins.rflags_modified() != 0 {
            if ins.mnemonic() != Mnemonic::Cmp || ins.op0_kind() != OpKind::Register
                || ins.op0_register().full_register() != index
                || !matches!(ins.op1_kind(), OpKind::Immediate8 | OpKind::Immediate32 |
                    OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64)
            { return None; }
            guarded = true;
            continue;
        }
        if !writes(&mut info, &ins, index) { continue; }
        if guarded && ins.mnemonic() == Mnemonic::Lea && ins.op0_kind() == OpKind::Register
            && ins.op0_register().full_register() == index && ins.op0_register().size() >= 4
            && ins.op1_kind() == OpKind::Memory && ins.memory_base() != Register::None
            && !ins.is_ip_rel_memory_operand() && ins.memory_index() == Register::None
        {
            return (ins.memory_displacement64() as i64).checked_neg();
        }
        if !guarded || ins.op0_kind() != OpKind::Register || ins.op0_register().full_register() != index
            || ins.op0_register().size() < 4
            || !matches!(ins.mnemonic(), Mnemonic::Add | Mnemonic::Sub)
            || !matches!(ins.op1_kind(), OpKind::Immediate8 | OpKind::Immediate32 |
                OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64)
        { return None; }
        // Full-width immediates are returned as unsigned values for
        // Immediate32. Interpret their bit pattern at the operand width.
        let amount = match ins.op1_kind() {
            OpKind::Immediate32 => i64::from(ins.immediate(1) as u32 as i32),
            OpKind::Immediate8 => i64::from(ins.immediate(1) as u8 as i8),
            _ => ins.immediate(1) as i64,
        };
        return if ins.mnemonic() == Mnemonic::Add { amount.checked_neg() } else { Some(amount) };
    }
    None
}

/// Recover a selector adjustment only when the indexed table load and its
/// unsigned range check use the same register.
fn arm64_switch_case_base(bin: &Binary, insns: &BTreeMap<u64, Insn>, at: u64) -> Option<i64> {
    fn register(text: &str) -> Option<&str> {
        let text = text.trim();
        let number = text.strip_prefix('w').or_else(|| text.strip_prefix('x'))?;
        (number.parse::<u8>().ok()? < 31).then_some(number)
    }
    fn immediate(text: &str) -> Option<i64> {
        let text = text.trim().strip_prefix('#')?;
        if let Some(hex) = text.strip_prefix("0x") { i64::from_str_radix(hex, 16).ok() }
        else { text.parse().ok() }
    }
    let mut index = None;
    let mut guarded = false;
    let mut branch = false;
    for (&address, instruction) in insns.range(..at).rev().take(20) {
        let raw = crate::multiarch::one(bin, address)?;
        let ops: Vec<_> = raw.ops.split(", ").collect();
        let Some(index_reg) = index.as_ref() else {
            if matches!(raw.mnemonic.as_str(), "ldrb" | "ldrh" | "ldrsb" | "ldrsh" | "ldrsw" | "ldr") {
                if let Some(memory) = raw.ops.split('[').nth(1) {
                    let fields: Vec<_> = memory.trim_end_matches(']').split(", ").collect();
                    if fields.len() >= 2 {
                        if let Some(number) = register(fields[1]) { index = Some(number.to_string()); }
                    }
                }
            }
            continue;
        };
        if raw.mnemonic == "b.hi" || raw.mnemonic == "b.hs" {
            if instruction.target <= at { return None; }
            branch = true;
            continue;
        }
        if branch && !guarded && matches!(raw.mnemonic.as_str(), "cmp" | "cmn" | "tst" | "adds" | "subs" | "ands") {
            if raw.mnemonic != "cmp" || ops.first().and_then(|op| register(op)) != Some(index_reg.as_str())
                || ops.get(1).and_then(|op| immediate(op)).is_none() { return None; }
            guarded = true;
            continue;
        }
        if ops.first().and_then(|op| register(op)) != Some(index_reg.as_str()) { continue; }
        if guarded && ops.len() == 3 && matches!(raw.mnemonic.as_str(), "add" | "sub") {
            let amount = immediate(ops[2])?;
            if amount > 0 && amount <= i64::from(i32::MAX) {
                return if raw.mnemonic == "sub" { Some(amount) } else { amount.checked_neg() };
            }
        }
        return None;
    }
    None
}

pub fn decode_info(bin: &Binary, addr: u64) -> Option<Insn> {
    if !bin.is_exec(addr) {
        return None;
    }
    if bin.arch.is_x86() {
        decode_at(bin, addr).map(|x| x.1)
    } else {
        crate::multiarch::decode_info(bin, addr)
    }
}

pub fn decode_at(bin: &Binary, addr: u64) -> Option<(Instruction, Insn)> {
    if !bin.is_exec(addr) {
        return None;
    }
    let bytes = bin.read(addr, 16);
    if bytes.is_empty() {
        return None;
    }
    let mut dec = Decoder::with_ip(bin.bitness(), bytes, addr, DecoderOptions::NONE);
    let ins = dec.decode();
    if ins.is_invalid() {
        return None;
    }
    Some((ins, insn_info(bin, &ins)))
}

fn insn_info(bin: &Binary, ins: &Instruction) -> Insn {
    let mut target = 0;
    let flow = match ins.flow_control() {
        FlowControl::Next | FlowControl::XbeginXabortXend => Flow::Normal,
        FlowControl::UnconditionalBranch => {
            if matches!(ins.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64) {
                target = ins.near_branch_target();
                Flow::Jump
            } else {
                Flow::IndirectJump
            }
        }
        FlowControl::IndirectBranch => Flow::IndirectJump,
        FlowControl::ConditionalBranch => {
            target = ins.near_branch_target();
            Flow::CondJump
        }
        FlowControl::Return => Flow::Ret,
        FlowControl::Call => {
            target = ins.near_branch_target();
            Flow::Call
        }
        FlowControl::IndirectCall => Flow::IndirectCall,
        FlowControl::Interrupt => {
            if ins.mnemonic() == Mnemonic::Int3 {
                Flow::Stop
            } else {
                Flow::Normal
            }
        }
        FlowControl::Exception => Flow::Stop,
    };
    let flow = if ins.mnemonic() == Mnemonic::Hlt { Flow::Stop } else { flow };
    let mut mem = 0;
    let mut mem_size = 0;
    let mut imm = 0;
    for i in 0..ins.op_count() {
        match ins.op_kind(i) {
            OpKind::Memory => {
                let a = if ins.is_ip_rel_memory_operand() {
                    ins.ip_rel_memory_address()
                } else if ins.memory_base() == iced_x86::Register::None
                    && ins.memory_index() == iced_x86::Register::None
                {
                    ins.memory_displacement64()
                } else {
                    0
                };
                if a != 0 && bin.is_mapped(a) {
                    mem = a;
                    mem_size = ins.memory_size().size().min(255) as u8;
                }
            }
            OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => {
                let v = match ins.op_kind(i) {
                    OpKind::Immediate32 => ins.immediate32() as u64,
                    OpKind::Immediate32to64 => ins.immediate32to64() as u64,
                    _ => ins.immediate64(),
                };
                if v > 0x1000 && bin.is_mapped(v) {
                    imm = v;
                }
            }
            _ => {}
        }
    }
    let is_write = ins.op_count() > 0
        && ins.op0_kind() == OpKind::Memory
        && !matches!(ins.mnemonic(), Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push | Mnemonic::Call | Mnemonic::Jmp);
    Insn {
        len: ins.len() as u8,
        flow,
        target,
        mem,
        mem_size,
        imm,
        is_lea: ins.mnemonic() == Mnemonic::Lea,
        is_write,
    }
}

/// Typical function entry sequences on other CPUs (little-endian words).
fn other_prologue(arch: Arch, b: &[u8]) -> bool {
    if b.len() < 4 {
        return false;
    }
    let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    match arch {
        // stp x29, x30, [sp, #-N]!   |  sub sp, sp, #N   |  pacibsp  |  bti c
        Arch::Arm64 => (w & 0xFFC0_7FFF) == 0xA980_7BFD || (w & 0xFF00_03FF) == 0xD100_03FF || w == 0xD503_237F || w == 0xD503_245F,
        // push {.., lr}
        Arch::Arm32 => (w & 0xFFFF_4000) == 0xE92D_4000,
        // Thumb push {low registers, lr}; the 16-bit encoding is stored
        // little-endian in the raw bytes, with bit 8 selecting lr.
        Arch::Thumb => (w as u16 & 0xFE00) == 0xB400,
        Arch::RiscV64 | Arch::RiscV32 => (w & 0x000F_FFFF) == 0x0001_0113 && (w >> 31) == 1,
        _ => false,
    }
}

/// Recognize a short ARM64 leaf immediately after a return or known tail
/// branch. Require a straight-line path to another return.
fn arm64_leaf_after_terminator(bin: &Binary, insns: &BTreeMap<u64, Insn>, address: u64) -> bool {
    if bin.arch != Arch::Arm64 || bin.big_endian || address < 4 || address % 4 != 0
        || bin.is_marked_data(address) { return false; }
    let Some(previous) = bin.read(address - 4, 4).try_into().ok().map(u32::from_le_bytes) else { return false };
    // A known indirect tail branch also terminates a function. Restrict
    // this case to an already analyzed instruction.
    let tail = previous & 0xFFFF_FC1F == 0xD61F_0000 && insns.contains_key(&(address - 4));
    if previous != 0xD65F_03C0 && !tail { return false; }
    for index in 0..8u64 {
        let Some(pc) = address.checked_add(index * 4) else { return false };
        if bin.is_marked_data(pc) { return false; }
        let Some(ins) = decode_info(bin, pc) else { return false };
        match ins.flow {
            Flow::Ret => return index > 0,
            Flow::Normal if ins.len == 4 => {}
            _ => return false,
        }
    }
    false
}

fn looks_like_prologue(b: &[u8]) -> bool {
    b.starts_with(&[0xF3, 0x0F, 0x1E, 0xFA])
        || b.starts_with(&[0xF3, 0x0F, 0x1E, 0xFB])
        || b.starts_with(&[0x55, 0x48, 0x89, 0xE5])
        || b.starts_with(&[0x55, 0x89, 0xE5])
        || b.starts_with(&[0x55, 0x8B, 0xEC])
        || b.starts_with(&[0x48, 0x83, 0xEC])
        || b.starts_with(&[0x48, 0x81, 0xEC])
        || b.starts_with(&[0x48, 0x89, 0x5C, 0x24])
        || b.starts_with(&[0x40, 0x53])
        || b.starts_with(&[0x41, 0x57])
        || b.starts_with(&[0x41, 0x56])
        || b.starts_with(&[0x41, 0x55])
        || b.starts_with(&[0x41, 0x54])
}

pub fn demangle(name: &str) -> Option<String> {
    // Rust (legacy _ZN…17h<hash>E and v0 _R…) first; macOS adds one more underscore
    for cand in [name, name.strip_prefix('_').unwrap_or(name)] {
        if cand.starts_with("_R") || (cand.starts_with("_ZN") && cand.contains("17h")) {
            if let Ok(d) = rustc_demangle::try_demangle(cand) {
                return Some(format!("{d:#}"));
            }
        }
    }
    if let Some(d) = swift_demangle(name) {
        return Some(d);
    }
    let n = if name.starts_with("__Z") { &name[1..] } else { name };
    if n.starts_with("_Z") {
        let sym = cpp_demangle::Symbol::new(n).ok()?;
        let opts = cpp_demangle::DemangleOptions::new().no_params().no_return_type();
        return sym.demangle_with_options(&opts).ok();
    }
    None
}

/// Decode the readable component names from Swift's common `$s<length><name>…`
/// symbol form. The trailing type/signature encoding is intentionally omitted.
fn swift_demangle(name: &str) -> Option<String> {
    let mut rest = name.strip_prefix("$s").or_else(|| name.strip_prefix("$S"))?;
    let mut parts = Vec::new();
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 { break; }
        let len = rest[..digits].parse::<usize>().ok()?;
        rest = &rest[digits..];
        if len == 0 || rest.len() < len { break; }
        let part = &rest[..len];
        if !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') { break; }
        parts.push(part.to_string());
        rest = &rest[len..];
        if parts.len() >= 4 { break; }
    }
    (parts.len() >= 2).then(|| parts.join("."))
}

/// Short display form of a symbol: demangled when possible.
pub fn display_symbol(name: &str) -> String {
    demangle(name).unwrap_or_else(|| name.to_string())
}

/// IDA-style name for a string: "a" followed by the capitalised words of the text.
pub fn string_name(text: &str) -> String {
    let mut out = String::from("a");
    let mut cap = true;
    for ch in text.chars() {
        if out.len() >= 25 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            if cap {
                out.extend(ch.to_uppercase());
            } else {
                out.push(ch);
            }
            cap = false;
        } else {
            cap = true;
        }
    }
    if out.len() == 1 {
        out.push_str("Str");
    }
    out
}

fn data_prefix(size: u8) -> &'static str {
    match size {
        1 => "byte",
        2 => "word",
        4 => "dword",
        8 => "qword",
        10 => "tbyte",
        16 => "xmmword",
        32 => "ymmword",
        64 => "zmmword",
        _ => "unk",
    }
}

fn pdb_scalar_data_code(ty: &str, pointer_width: u8) -> Option<u8> {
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
    if ty.ends_with('*') || ty.contains("(*") {
        return Some(pointer_width | 0x80);
    }
    let size = match ty {
        "char" | "signed char" | "unsigned char" | "int8_t" | "uint8_t" | "bool" => 1,
        "short" | "unsigned short" | "int16_t" | "uint16_t" | "wchar_t" | "char16_t" => 2,
        "int" | "unsigned int" | "int32_t" | "uint32_t" | "float" | "HRESULT" | "char32_t" => 4,
        "long long" | "unsigned long long" | "int64_t" | "uint64_t" | "double" => 8,
        _ => return None,
    };
    Some(size)
}

pub fn analyze(bin: &Binary, settings: &Settings, progress: Arc<AtomicU32>) -> Analysis {
    analyze_cancellable(bin, settings, progress, &AtomicBool::new(false))
        .expect("uncancelled analysis")
}

pub fn analyze_cancellable(bin: &Binary, settings: &Settings, progress: Arc<AtomicU32>,
    cancelled: &AtomicBool) -> Option<Analysis> {
    let stopped = || cancelled.load(Ordering::Relaxed);
    if stopped() { return None; }
    let mut insns: BTreeMap<u64, Insn> = BTreeMap::new();
    let mut functions: BTreeMap<u64, Function> = BTreeMap::new();
    let supported = bin.arch != Arch::Other;

    let import_slot: HashMap<u64, usize> = bin.imports.iter().enumerate().map(|(i, im)| (im.slot, i)).collect();
    let sym_at: HashMap<u64, &str> = bin.symbols.iter().map(|(a, n)| (*a, n.as_str())).collect();

    // ---- function discovery (recursive descent) ----
    let mut queue: VecDeque<u64> = VecDeque::new();
    let mut queued: HashSet<u64> = HashSet::new();
    let mut push = |q: &mut VecDeque<u64>, a: u64| {
        if bin.is_exec(a) && queued.insert(a) {
            q.push_back(a);
        }
    };
    if supported {
        if let Some(e) = bin.entry {
            push(&mut queue, e);
        }
        for (a, _) in &bin.symbols {
            push(&mut queue, *a);
        }
        for e in &bin.exports {
            if e.forwarder.is_none() { push(&mut queue, e.addr); }
        }
        for a in &bin.func_hints {
            push(&mut queue, *a);
        }
        for a in &settings.extra_functions {
            push(&mut queue, *a);
        }
        // Pointers in init/fini arrays.
        for s in &bin.segments {
            let n = s.name.to_ascii_lowercase();
            if n.contains("init_array") || n.contains("fini_array") || n.contains("mod_init") || n.contains("ctors") {
                let w = (bin.bitness() / 8) as usize;
                for c in bin.segment_bytes(s).chunks_exact(w) {
                    if let Some(v) = bin.read_ptr_bytes(c) {
                        push(&mut queue, v);
                    }
                }
            }
        }
    }

    let coff_import = |t: u64| -> Option<usize> {
        if bin.arch != Arch::Arm64 || bin.segment_of(t)?.name != ".coff.extern" {
            return None;
        }
        if bin.read(t, 8) != [0x50, 0x00, 0x00, 0x58, 0x00, 0x02, 0x1f, 0xd6] {
            return None;
        }
        import_slot.get(&t.checked_add(8)?).copied()
    };
    let callee_name = |t: u64, insns_dec: &dyn Fn(u64) -> Option<Insn>| -> Option<String> {
        if let Some(n) = sym_at.get(&t) {
            return Some(n.to_string());
        }
        if let Some(ix) = coff_import(t) {
            return Some(bin.imports[ix].name.clone());
        }
        if let Some(i) = insns_dec(t) {
            if i.flow == Flow::IndirectJump && i.mem != 0 {
                if let Some(ix) = import_slot.get(&i.mem) {
                    return Some(bin.imports[*ix].name.clone());
                }
            }
        }
        None
    };
    let dec_only = |a: u64| decode_info(bin, a);

    let mut noret_cache: HashMap<u64, bool> = HashMap::new();
    let mut switches: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut switch_case_indices: HashMap<u64, Vec<i64>> = HashMap::new();
    let mut total = 0usize;
    let max_total = 6_000_000usize;
    let mut round = 0;
    loop {
        while let Some(fstart) = queue.pop_front() {
            if stopped() { return None; }
            if total > max_total {
                break;
            }
            if functions.contains_key(&fstart) {
                continue;
            }
            let mut local: BTreeSet<u64> = BTreeSet::new();
            let mut work = vec![fstart];
            let mut calls = vec![];
            let mut leaders: BTreeSet<u64> = BTreeSet::new();
            leaders.insert(fstart);
            while let Some(mut a) = work.pop() {
                loop {
                    if local.len() % 1024 == 0 && stopped() { return None; }
                    if local.contains(&a) || local.len() > 200_000 {
                        break;
                    }
                    if a != fstart && functions.contains_key(&a) && !local.is_empty() {
                        break;
                    }
                    let info = match insns.get(&a) {
                        Some(i) => *i,
                        None => match decode_info(bin, a) {
                            Some(i) => {
                                insns.insert(a, i);
                                total += 1;
                                i
                            }
                            None => break,
                        },
                    };
                    local.insert(a);
                    let Some(mut next) = a.checked_add(info.len as u64) else { break };
                    // Annulled unconditional SPARC branches suppress the delay
                    // instruction regardless of whether the branch always or
                    // never takes. Continue after the skipped slot and do not
                    // feed that address through the ordinary delay-slot path.
                    let annulled_unconditional_sparc = matches!(bin.arch, Arch::Sparc32 | Arch::Sparc64)
                        && crate::multiarch::one(bin, a).is_some_and(|instruction| {
                            instruction.mnemonic.contains(",a")
                                && (instruction.mnemonic.starts_with("ba,") || instruction.mnemonic.starts_with("bn,"))
                        });
                    if annulled_unconditional_sparc {
                        let Some(after_slot) = next.checked_add(info.len as u64) else { break };
                        next = after_slot;
                    }
                    // Non-annulled MIPS and SPARC transfers execute one
                    // instruction in the branch delay slot. Keep it in the
                    // current basic block and advance fallthrough past it.
                    if matches!(bin.arch, Arch::Mips32 | Arch::Mips64 | Arch::Sparc32 | Arch::Sparc64)
                        && !annulled_unconditional_sparc
                        && !matches!(info.flow, Flow::Normal | Flow::Stop)
                        && bin.is_exec(next)
                    {
                        if let Some(delay) = insns.get(&next).copied().or_else(|| {
                            let decoded = decode_info(bin, next)?;
                            insns.insert(next, decoded);
                            total += 1;
                            Some(decoded)
                        }) {
                            local.insert(next);
                            let Some(after_delay) = next.checked_add(delay.len as u64) else { break };
                            next = after_delay;
                        }
                    }
                    match info.flow {
                        Flow::Normal => a = next,
                        Flow::CondRet => {
                            leaders.insert(next);
                            a = next;
                        }
                        Flow::Ret | Flow::Stop => break,
                        Flow::IndirectJump => {
                            if let Some(ix) = import_slot.get(&info.mem) {
                                calls.push(bin.imports[*ix].slot);
                            }
                            if (bin.arch.is_x86() || matches!(bin.arch, Arch::Arm64 | Arch::Arm32 | Arch::Thumb | Arch::RiscV32 | Arch::RiscV64 | Arch::Mips32 | Arch::Mips64 | Arch::Ppc32 | Arch::Ppc64 | Arch::Sparc32 | Arch::Sparc64)) && (info.mem == 0 || !import_slot.contains_key(&info.mem)) {
                                let ts = switch_targets(bin, &insns, a, fstart);
                                for t in &ts {
                                    work.push(*t);
                                    leaders.insert(*t);
                                }
                                if !ts.is_empty() {
                                    switches.insert(a, ts);
                                    if let Some(targets) = switches.get(&a) {
                                        switch_case_indices.insert(a, recovered_case_indices(bin, &insns, a, targets.len()));
                                    }
                                } else if std::env::var("LENS_TRACE3").is_ok() && bin.arch == Arch::Arm64 {
                                    eprintln!("-- unresolved br at {a:X}");
                                    for (pa, _) in insns.range(..=a).rev().take(9).collect::<Vec<_>>().into_iter().rev() {
                                        if let Some(r) = crate::multiarch::one(bin, *pa) { eprintln!("   {pa:X} {} {}", r.mnemonic, r.ops); }
                                    }
                                }
                            }
                            break;
                        }
                        Flow::CondJump => {
                            if bin.is_exec(info.target) {
                                work.push(info.target);
                                leaders.insert(info.target);
                            }
                            leaders.insert(next);
                            a = next;
                        }
                        Flow::Jump => {
                            let t = info.target;
                            let is_func = functions.contains_key(&t) || sym_at.contains_key(&t) && t != fstart;
                            let is_stub = callee_name(t, &dec_only).is_some() && !sym_at.contains_key(&t);
                            // A jump to another known function has no return to this function:
                            // preserve it as a call-graph edge as well as a control-flow edge.
                            if t != fstart && (is_func || is_stub) {
                                calls.push(t);
                            }
                            if bin.is_exec(t) && !is_func && !is_stub {
                                work.push(t);
                                leaders.insert(t);
                            } else if bin.is_exec(t) {
                                push(&mut queue, t);
                            }
                            break;
                        }
                        Flow::Call => {
                            let t = info.target;
                            if bin.is_exec(t) {
                                calls.push(t);
                                push(&mut queue, t);
                            }
                            let nr = *noret_cache.entry(t).or_insert_with(|| {
                                callee_name(t, &dec_only).map(|n| is_noreturn_name(&n) || bin.debug_noreturn.iter().any(|p| p == &n)).unwrap_or(false)
                            });
                            if nr {
                                break;
                            }
                            a = next;
                        }
                        Flow::CondCall => {
                            if info.target != 0 && bin.is_exec(info.target) {
                                calls.push(info.target);
                                push(&mut queue, info.target);
                            }
                            a = next;
                        }
                        Flow::IndirectCall => {
                            if let Some(target) = riscv_direct_call_target(bin, a) {
                                calls.push(target);
                                push(&mut queue, target);
                                if callee_name(target, &dec_only).is_some_and(|name| is_noreturn_name(&name)) {
                                    break;
                                }
                            }
                            let slot = if info.mem != 0 { Some(info.mem) }
                                else { arm64_call_import(bin, a, &import_slot) };
                            if let Some(slot) = slot {
                                if let Some(ix) = import_slot.get(&slot) {
                                    calls.push(bin.imports[*ix].slot);
                                    if is_noreturn_name(&bin.imports[*ix].name) {
                                        break;
                                    }
                                }
                            }
                            a = next;
                        }
                    }
                }
            }
            if local.is_empty() {
                continue;
            }
            // Basic blocks.
            let addrs: Vec<u64> = local.iter().copied().collect();
            let mut blocks: Vec<Block> = vec![];
            let mut cur: Option<Block> = None;
            let mut prev_end = u64::MAX;
            let mut consumed_delay_slots = HashSet::new();
            for &a in &addrs {
                if consumed_delay_slots.contains(&a) { continue; }
                let i = insns[&a];
                if leaders.contains(&a) || a != prev_end {
                    if let Some(mut b) = cur.take() {
                        if b.succs.is_empty() {
                            let last = insns[b.insns.last().unwrap()];
                            if matches!(last.flow, Flow::Normal | Flow::Call | Flow::IndirectCall) && local.contains(&b.end) {
                                b.succs.push((b.end, EdgeKind::Always));
                            }
                        }
                        blocks.push(b);
                    }
                    cur = Some(Block { start: a, end: a, insns: vec![], succs: vec![] });
                }
                let b = cur.as_mut().unwrap();
                b.insns.push(a);
                b.end = a.saturating_add(i.len as u64);
                let annulled_unconditional_sparc = matches!(bin.arch, Arch::Sparc32 | Arch::Sparc64)
                    && crate::multiarch::one(bin, a).is_some_and(|instruction| {
                        instruction.mnemonic.contains(",a")
                            && (instruction.mnemonic.starts_with("ba,") || instruction.mnemonic.starts_with("bn,"))
                    });
                if annulled_unconditional_sparc {
                    b.end = b.end.saturating_add(i.len as u64);
                } else if matches!(bin.arch, Arch::Sparc32 | Arch::Sparc64)
                    && matches!(i.flow, Flow::CondJump | Flow::Jump | Flow::IndirectJump | Flow::Ret)
                    && local.contains(&b.end)
                    && !leaders.contains(&b.end)
                    && insns.get(&b.end).is_some_and(|slot| slot.flow == Flow::Normal)
                {
                    let slot_addr = b.end;
                    if let Some(slot) = insns.get(&slot_addr).copied() {
                        b.insns.push(slot_addr);
                        b.end = slot_addr.saturating_add(slot.len as u64);
                        consumed_delay_slots.insert(slot_addr);
                    }
                }
                prev_end = b.end;
                match i.flow {
                    Flow::CondJump => {
                        if local.contains(&i.target) {
                            b.succs.push((i.target, EdgeKind::Taken));
                        }
                        if local.contains(&b.end) {
                            b.succs.push((b.end, EdgeKind::NotTaken));
                        }
                        let done = cur.take().unwrap();
                        blocks.push(done);
                        prev_end = u64::MAX;
                    }
                    Flow::CondRet => {
                        if local.contains(&b.end) {
                            b.succs.push((b.end, EdgeKind::NotTaken));
                        }
                        let done = cur.take().unwrap();
                        blocks.push(done);
                        prev_end = u64::MAX;
                    }
                    Flow::Jump => {
                        if local.contains(&i.target) {
                            b.succs.push((i.target, EdgeKind::Always));
                        }
                        let done = cur.take().unwrap();
                        blocks.push(done);
                        prev_end = u64::MAX;
                    }
                    Flow::IndirectJump => {
                        if let Some(ts) = switches.get(&a) {
                            for t in ts {
                                if local.contains(t) && !b.succs.iter().any(|x| x.0 == *t) {
                                    b.succs.push((*t, EdgeKind::Always));
                                }
                            }
                        }
                        let done = cur.take().unwrap();
                        blocks.push(done);
                        prev_end = u64::MAX;
                    }
                    Flow::Ret | Flow::Stop => {
                        let done = cur.take().unwrap();
                        blocks.push(done);
                        prev_end = u64::MAX;
                    }
                    _ => {}
                }
            }
            if let Some(b) = cur.take() {
                blocks.push(b);
            }
            let first = insns[&fstart];
            let kind = if coff_import(fstart).is_some() || (addrs.len() == 1 && first.flow == Flow::IndirectJump && import_slot.contains_key(&first.mem)) {
                FuncKind::Import
            } else {
                FuncKind::Normal
            };
            let end = addrs.iter().map(|a| a.saturating_add(insns[a].len as u64)).max().unwrap_or(fstart);
            let noreturn = callee_name(fstart, &dec_only).map(|n| is_noreturn_name(&n) || bin.debug_noreturn.iter().any(|p| p == &n)).unwrap_or(false);
            calls.sort();
            calls.dedup();
            functions.insert(
                fstart,
                Function {
                    start: fstart,
                    end,
                    blocks,
                    insn_count: addrs.len(),
                    kind,
                    noreturn,
                    calls,
                    has_symbol: sym_at.contains_key(&fstart),
                    thunk_target: coff_import(fstart).map(|ix| bin.imports[ix].slot),
                },
            );
            progress.store(functions.len() as u32, Ordering::Relaxed);
        }
        // Look for typical function starts in code no one reached yet (once or twice).
        round += 1;
        if round > 2 || !supported {
            break;
        }
        let mut found = 0;
        for s in bin.segments.iter().filter(|s| s.exec) {
            // The very distinctive frame setups (endbr64; push rbp/mov rbp,rsp) are trusted at any
            // byte; the looser patterns only at 16-byte aligned spots.
            let mut a = s.start;
            let step = if matches!(bin.arch, Arch::Arm32 | Arch::Thumb) { 2 } else { bin.arch.fixed_width().unwrap_or(1) };
            while a < s.end() {
                if a % 4096 < step && stopped() { return None; }
                let b = bin.read(a, 8);
                let hit = if bin.arch.is_x86() {
                    let strong = b.starts_with(&[0xF3, 0x0F, 0x1E, 0xFA]) || b.starts_with(&[0x55, 0x48, 0x89, 0xE5]);
                    strong || (a % 16 == 0 && looks_like_prologue(b))
                } else {
                    let arch = bin.arch_at(a);
                    (arch != Arch::Arm32 || a % 4 == 0) && (other_prologue(arch, b)
                        || (!covered(&insns, a) && arm64_leaf_after_terminator(bin, &insns, a)))
                };
                // Mach-O can mark literal pools embedded in executable
                // sections. Never turn a recognizable byte sequence inside
                // one of those ranges into a guessed function start.
                let in_marked_data = bin.is_marked_data(a);
                if hit && !in_marked_data && !covered(&insns, a) {
                    push(&mut queue, a);
                    found += 1;
                }
                let Some(next) = a.checked_add(step) else { break };
                a = next;
            }
        }
        if found == 0 {
            break;
        }
    }

    // ---- strings ----
    if stopped() { return None; }
    let mut strings = find_strings(bin, settings.min_string_len.max(1), cancelled);
    if stopped() { return None; }
    // The person's string / undefine choices come first, so everything after sees them.
    for (&a, &d) in &settings.data_defs {
        if d == DEF_UNDEFINE || (d != DEF_STRING) {
            strings.retain(|s| s.addr != a);
        }
        if d == DEF_STRING && !strings.iter().any(|s| s.addr == a) {
            let raw = bin.read(a, 4096);
            if let Some(n) = raw.iter().position(|b| *b == 0) {
                if n > 0 {
                    let text = String::from_utf8_lossy(&raw[..n]).to_string();
                    strings.push(StrLit { addr: a, len: (n + 1) as u32, wide: false, text });
                }
            }
        }
    }
    strings.sort_by_key(|s| s.addr);
    let string_at: HashMap<u64, usize> = strings.iter().enumerate().map(|(i, s)| (s.addr, i)).collect();

    // ---- cross references ----
    let mut xrefs_to: HashMap<u64, Vec<Xref>> = HashMap::new();
    let mut external_noreturn: HashSet<u64> = sym_at.iter()
        .filter_map(|(&address, name)| (is_noreturn_name(name) || bin.debug_noreturn.iter().any(|known| known.as_str() == *name)).then_some(address))
        .collect();
    external_noreturn.extend(bin.imports.iter().filter_map(|import|
        (is_noreturn_name(&import.name) || bin.debug_noreturn.iter().any(|known| known == &import.name)).then_some(import.slot)));
    propagate_noreturn(&mut functions, &insns, &external_noreturn);
    let mut data_size: HashMap<u64, u8> = HashMap::new();
    let pointer_width = (bin.bitness() / 8) as u8;
    for (address, ty) in &bin.debug_data_types {
        if !bin.is_exec(*address) && bin.is_mapped(*address) {
            if let Some(code) = pdb_scalar_data_code(ty, pointer_width) {
                data_size.insert(*address, code);
            }
        }
    }
    for (index, (&a, i)) in insns.iter().enumerate() {
        if index % 4096 == 0 && stopped() { return None; }
        match i.flow {
            Flow::Call | Flow::CondCall if i.target != 0 => xrefs_to.entry(i.target).or_default().push(Xref { from: a, kind: XrefKind::Call }),
            Flow::IndirectCall if i.mem == 0 => {
                if let Some(target) = riscv_direct_call_target(bin, a) {
                    xrefs_to.entry(target).or_default().push(Xref { from: a, kind: XrefKind::Call });
                }
                if let Some(slot) = arm64_call_import(bin, a, &import_slot) {
                    xrefs_to.entry(slot).or_default().push(Xref { from: a, kind: XrefKind::Call });
                }
            }
            Flow::Jump | Flow::CondJump => {
                xrefs_to.entry(i.target).or_default().push(Xref { from: a, kind: XrefKind::Jump })
            }
            _ => {}
        }
        if i.mem != 0 {
            let import_flow = import_slot.contains_key(&i.mem);
            let k = if import_flow && matches!(i.flow, Flow::IndirectCall | Flow::CondCall) {
                XrefKind::Call
            } else if import_flow && i.flow == Flow::IndirectJump {
                XrefKind::Jump
            } else if i.is_lea {
                XrefKind::Offset
            } else if i.is_write {
                XrefKind::Write
            } else {
                XrefKind::Read
            };
            xrefs_to.entry(i.mem).or_default().push(Xref { from: a, kind: k });
            if !i.is_lea && i.mem_size > 0 && !bin.is_exec(i.mem) {
                data_size.entry(i.mem).or_insert(i.mem_size);
            }
        }
        if i.imm != 0 {
            xrefs_to.entry(i.imm).or_default().push(Xref { from: a, kind: XrefKind::Offset });
        }
    }
    // Pointers stored in data that point into mapped program data/code. This catches
    // references to globals and vtables as well as the common function/string cases.
    let w = (bin.bitness() / 8) as usize;
    let mut vtables: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut vtable_names: HashMap<u64, String> = HashMap::new();
    let mut pointer_tables: HashMap<u64, Vec<u64>> = HashMap::new();
    for s in bin.segments.iter().filter(|s| !s.exec && s.file_offset.is_some()) {
        let data = bin.segment_bytes(s);
        let mut off = 0usize;
        while off <= data.len().saturating_sub(w) {
            if off % 4096 == 0 && stopped() { return None; }
            let Some(from) = s.start.checked_add(off as u64) else { off += 1; continue };
            let v = data.get(off..off + w).and_then(|bytes| bin.read_ptr_bytes(bytes)).unwrap_or(0);
            if v != 0 && bin.is_mapped(v) {
                xrefs_to.entry(v).or_default().push(Xref { from, kind: XrefKind::Data });
                data_size.entry(from).or_insert(w as u8 | 0x80);
            }
            // Pointer fields can be packed or embedded at an unaligned offset;
            // validate every byte position instead of assuming native alignment.
            off += 1;
        }

        // Tables are runs of at least two mapped pointers. Keep the executable
        // subset separately as vtables; isolated callbacks never qualify.
        let mut run_start = 0usize;
        let mut run: Vec<u64> = Vec::new();
        let mut aligned_table_ranges = Vec::new();
        let flush = |start: &mut usize, entries: &mut Vec<u64>, all: &mut HashMap<u64, Vec<u64>>, code: &mut HashMap<u64, Vec<u64>>, seg_start: u64, ranges: &mut Vec<(usize, usize)>| {
            if entries.len() >= 2 {
                if let Some(addr) = seg_start.checked_add(*start as u64) {
                    all.insert(addr, entries.clone());
                    if entries.iter().all(|v| bin.is_exec(*v)) {
                        code.insert(addr, entries.clone());
                    }
                    if let Some(end) = start.checked_add(entries.len().saturating_mul(w)) {
                        ranges.push((*start, end));
                    }
                }
            }
            entries.clear();
        };
        for off in (0..=data.len().saturating_sub(w)).step_by(w) {
            if off % 4096 == 0 && stopped() { return None; }
            let v = data.get(off..off + w).and_then(|bytes| bin.read_ptr_bytes(bytes)).unwrap_or(0);
            if v != 0 && bin.is_mapped(v) {
                if run.is_empty() { run_start = off; }
                run.push(v);
            } else {
                flush(&mut run_start, &mut run, &mut pointer_tables, &mut vtables, s.start, &mut aligned_table_ranges);
            }
        }
        flush(&mut run_start, &mut run, &mut pointer_tables, &mut vtables, s.start, &mut aligned_table_ranges);

        // Packed tables may begin between native-word boundaries. Scan each
        // shifted alignment once; restarting a forward scan at every byte in
        // a long pointer run made this pass quadratic and emitted overlapping
        // duplicate tables.
        let last = data.len().saturating_sub(w);
        for residue in 1..w {
            if residue > last.saturating_sub(w) { continue; }
            let mut run_start = None;
            let mut entries = Vec::new();
            let mut flush_unaligned = |start: &mut Option<usize>, entries: &mut Vec<u64>| {
                if entries.len() >= 2 {
                    let offset = start.as_ref().copied();
                    let covered_by_aligned = offset.is_some_and(|offset| {
                        let range = aligned_table_ranges.partition_point(|(_, end)| *end <= offset);
                        let candidate_end = offset.saturating_add(entries.len().saturating_mul(w));
                        aligned_table_ranges.get(range).is_some_and(|(begin, _)| *begin < candidate_end)
                    });
                    if let Some(addr) = offset.filter(|_| !covered_by_aligned).and_then(|offset| s.start.checked_add(offset as u64)) {
                        pointer_tables.entry(addr).or_insert_with(|| entries.clone());
                        if entries.iter().all(|value| bin.is_exec(*value)) {
                            vtables.entry(addr).or_insert_with(|| entries.clone());
                        }
                    }
                }
                *start = None;
                entries.clear();
            };
            for pos in (residue..=last).step_by(w) {
                if pos % 4096 < w && stopped() { return None; }
                let value = data.get(pos..pos + w).and_then(|bytes| bin.read_ptr_bytes(bytes)).unwrap_or(0);
                if value != 0 && bin.is_mapped(value) {
                    if run_start.is_none() { run_start = Some(pos); }
                    entries.push(value);
                } else {
                    flush_unaligned(&mut run_start, &mut entries);
                }
            }
            flush_unaligned(&mut run_start, &mut entries);
        }

        // Itanium C++ vtables normally begin with two non-function metadata
        // slots: offset-to-top and a pointer to the typeinfo object. The
        // function-pointer run starts after that header, so the conservative
        // all-executable scan above intentionally cannot see these tables.
        for off in (0..=data.len().saturating_sub(4 * w)).step_by(w) {
            let Some(header) = s.start.checked_add(off as u64) else { break };
            let top = data.get(off..off + w).and_then(|bytes| bin.read_ptr_bytes(bytes)).unwrap_or(u64::MAX);
            let top_ok = top == 0 || (top as i64).unsigned_abs() <= 0x10_0000;
            let typeinfo = data.get(off + w..off + 2 * w).and_then(|bytes| bin.read_ptr_bytes(bytes)).unwrap_or(0);
            if !top_ok || !bin.is_mapped(typeinfo) || bin.is_exec(typeinfo) { continue; }
            let mut funcs = Vec::new();
            let mut pos = off + 2 * w;
            while pos <= data.len().saturating_sub(w) && funcs.len() < 256 {
                let target = data.get(pos..pos + w).and_then(|bytes| bin.read_ptr_bytes(bytes)).unwrap_or(0);
                if !bin.is_exec(target) || decode_info(bin, target).is_none() { break; }
                funcs.push(target);
                pos += w;
            }
            if funcs.len() >= 2 {
                vtables.entry(header).or_insert(funcs);
                let type_name = bin.data_symbols.iter()
                    .find(|(addr, _)| *addr == typeinfo)
                    .and_then(|(_, symbol)| itanium_type_name(symbol).or_else(|| Some(display_symbol(symbol))))
                    .or_else(|| itanium_typeinfo_name(bin, typeinfo));
                if let Some(type_name) = type_name {
                    vtable_names.entry(header).or_insert_with(|| format!("vtable for {type_name}"));
                }
            }
        }
    }
    if bin.format.starts_with("PE") {
        let ptr = w as u64;
        for table in vtables.keys().copied().collect::<Vec<_>>() {
            if vtable_names.contains_key(&table) { continue; }
            if let Some(class) = msvc_vftable_name(bin, table, ptr) {
                vtable_names.insert(table, format!("vtable for {class}"));
            }
        }
    }
    for (&a, &d) in &settings.data_defs {
        match d {
            DEF_UNDEFINE => {
                data_size.remove(&a);
            }
            DEF_STRING => {}
            n => {
                data_size.insert(a, n);
            }
        }
    }
    // Indirect switch targets are real code xrefs, but keeping them distinct
    // from ordinary direct jumps makes xref lists and exports explain why the
    // edge exists.
    for (&from, targets) in &switches {
        for &to in targets {
            xrefs_to.entry(to).or_default().push(Xref { from, kind: XrefKind::Switch });
        }
    }
    for v in xrefs_to.values_mut() {
        v.sort_by_key(|x| x.from);
        // A single instruction can refer to the same address in more than one
        // way (for example, an address-taking LEA that also has an immediate
        // operand). Keep the distinct relationship kinds while removing only
        // truly duplicated edges.
        v.dedup_by(|a, b| a.from == b.from && a.kind == b.kind);
    }

    // Mark small forwarding thunks after discovery is complete, so
    // targets reached later in the queue are visible too. Import-slot jumps
    // are also forwarding thunks even though their branch target is indirect.
    let function_starts: HashSet<u64> = functions.keys().copied().collect();
    let import_starts: HashSet<u64> = functions.values().filter(|f| f.kind == FuncKind::Import).map(|f| f.start).collect();
    let mut tail_calls: Vec<(u64, u64)> = vec![];
    for f in functions.values_mut() {
        if stopped() { return None; }
        let mut ordered: Vec<u64> = f.blocks.iter().flat_map(|b| b.insns.iter().copied()).collect();
        ordered.sort_unstable();
        let Some(&last_addr) = ordered.last() else { continue };
        let Some(last) = insns.get(&last_addr) else { continue };
        // Tail calls can leave from any terminal basic block. Do not infer
        // them from the last block visited during recursive discovery: that
        // order is not a reliable proxy for CFG exits.
        for block in &f.blocks {
            let Some(&addr) = block.insns.last() else { continue };
            let Some(insn) = insns.get(&addr) else { continue };
            if insn.flow == Flow::Jump && insn.target != f.start && function_starts.contains(&insn.target)
                && !f.blocks.iter().any(|b| b.insns.contains(&insn.target)) {
                if !f.calls.contains(&insn.target) {
                    f.calls.push(insn.target);
                    f.calls.sort_unstable();
                }
                tail_calls.push((addr, insn.target));
            }
        }
        for block in &f.blocks {
            let Some(&addr) = block.insns.last() else { continue };
            let target = if bin.arch.is_x86() {
                resolve_x86_indirect_tail_target(bin, block, &import_slot)
            } else if matches!(bin.arch, Arch::Arm32 | Arch::Thumb) {
                resolve_arm_indirect_tail_target(bin, block, &import_slot)
            } else if bin.arch == Arch::Arm64 {
                resolve_arm64_indirect_tail_target(bin, block)
            } else if matches!(bin.arch, Arch::RiscV32 | Arch::RiscV64) {
                resolve_riscv_indirect_tail_target(bin, block)
            } else if matches!(bin.arch, Arch::Mips32 | Arch::Mips64) {
                resolve_mips_indirect_tail_target(bin, block)
            } else if matches!(bin.arch, Arch::Ppc32 | Arch::Ppc64) {
                resolve_ppc_indirect_tail_target(bin, block)
            } else {
                None
            };
            let Some(target) = target else { continue };
            let known_code = function_starts.contains(&target) || (sym_at.contains_key(&target) && bin.is_exec(target));
            if target == f.start || !(known_code || import_slot.contains_key(&target)) {
                continue;
            }
            if !f.calls.contains(&target) {
                f.calls.push(target);
                f.calls.sort_unstable();
            }
            // The bounded register-chain resolver also finds optimized
            // forwarding stubs such as `mov rax, target; jmp rax`. Keep the
            // call edge for every tail call, but label a function as a thunk
            // only when its single block contains nothing except simple
            // address setup, recognized padding, and the terminal jump.
            let setup_only = |setup_addr: u64| {
                let Some(info) = insns.get(&setup_addr) else { return false };
                if info.flow != Flow::Normal { return false; }
                if bin.arch.is_x86() {
                    return decode_at(bin, setup_addr).is_some_and(|(setup, _)| match setup.mnemonic() {
                        Mnemonic::Nop | Mnemonic::Endbr32 | Mnemonic::Endbr64 => true,
                        Mnemonic::Mov => setup.op0_kind() == OpKind::Register
                            && matches!(setup.op1_kind(), OpKind::Register | OpKind::Memory
                                | OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32
                                | OpKind::Immediate64 | OpKind::Immediate8to16 | OpKind::Immediate8to32
                                | OpKind::Immediate8to64 | OpKind::Immediate32to64),
                        Mnemonic::Lea => setup.op0_kind() == OpKind::Register
                            && setup.op1_kind() == OpKind::Memory && setup.is_ip_rel_memory_operand(),
                        _ => false,
                    });
                }
                let Some(setup) = crate::multiarch::one(bin, setup_addr) else { return false };
                match bin.arch {
                    Arch::Arm64 => matches!(setup.mnemonic.as_str(), "adr" | "adrp" | "add" | "sub" | "ldr" | "mov" | "movz" | "movn" | "movk" | "nop"),
                    Arch::Arm32 | Arch::Thumb => matches!(setup.mnemonic.as_str(), "adr" | "adr.w" | "add" | "add.w" | "sub" | "sub.w" | "ldr" | "ldr.w" | "mov" | "movw" | "movt" | "nop"),
                    Arch::RiscV32 | Arch::RiscV64 => matches!(setup.mnemonic.as_str(), "auipc" | "lui" | "addi" | "mv" | "c.mv"),
                    Arch::Mips32 | Arch::Mips64 => matches!(setup.mnemonic.as_str(), "lui" | "addiu" | "daddiu" | "ori" | "move" | "addu" | "daddu" | "or"),
                    Arch::Ppc32 | Arch::Ppc64 => matches!(setup.mnemonic.as_str(), "lis" | "addis" | "addi" | "ori" | "mtctr" | "nop"),
                    _ => false,
                }
            };
            let has_only_mips_nop_delay_slot = matches!(bin.arch, Arch::Mips32 | Arch::Mips64)
                && f.blocks.len() == 2
                && insns.get(&addr).and_then(|instruction| addr.checked_add(instruction.len as u64)).is_some_and(|delay_addr| {
                    f.blocks.iter().any(|delay| delay.start == delay_addr && delay.insns.len() == 1
                        && crate::multiarch::one(bin, delay_addr).is_some_and(|instruction| {
                            let operands: Vec<&str> = instruction.ops.split(',').map(str::trim).collect();
                            instruction.mnemonic == "nop"
                                || (instruction.mnemonic == "sll"
                                    && matches!(operands.as_slice(), ["$zero", "$zero", "0"] | ["$0", "$0", "0"]))
                        }))
                });
            if (f.blocks.len() == 1 || has_only_mips_nop_delay_slot) && block.insns.len() <= 17
                && block.insns[..block.insns.len().saturating_sub(1)].iter().all(|&setup_addr| setup_only(setup_addr))
            {
                f.thunk_target = Some(target);
            }
            tail_calls.push((addr, target));
        }
        let padding = |addr: u64| {
            let Some((decoded, _)) = decode_at(bin, addr) else { return false };
            matches!(decoded.mnemonic(), Mnemonic::Nop | Mnemonic::Endbr32 | Mnemonic::Endbr64)
        };
        if f.blocks.len() == 1 {
            let padding_prefix = ordered[..ordered.len().saturating_sub(1)].iter().all(|a| padding(*a));
            if padding_prefix && last.flow == Flow::Jump
                && last.target != f.start
                && (function_starts.contains(&last.target) || sym_at.contains_key(&last.target) || import_starts.contains(&last.target))
            { f.thunk_target = Some(last.target); }
            else if padding_prefix && last.flow == Flow::IndirectJump && import_slot.contains_key(&last.mem)
            { f.thunk_target = Some(last.mem); }
            else if bin.arch.is_x86() && last.flow == Flow::IndirectJump && last.mem == 0 {
                // Optimized forwarding stubs sometimes materialize a fixed
                // target in a register immediately before `jmp reg`.
                if let (Some((jump, _)), Some(&move_addr)) = (decode_at(bin, last_addr), ordered.iter().rev().nth(1)) {
                    if jump.op0_kind() == OpKind::Register {
                        if let Some((mov, _)) = decode_at(bin, move_addr) {
                            let move_info = insns.get(&move_addr).copied().unwrap_or_else(|| insn_info(bin, &mov));
                            let target = match mov.op1_kind() {
                                OpKind::Immediate32 => Some(mov.immediate32() as u64),
                                OpKind::Immediate32to64 => Some(mov.immediate32to64() as u64),
                                OpKind::Immediate64 => Some(mov.immediate64()),
                                OpKind::Memory if import_slot.contains_key(&move_info.mem) => Some(move_info.mem),
                                _ => None,
                            };
                            let target = target.or_else(|| {
                                (mov.mnemonic() == Mnemonic::Lea
                                    && mov.op1_kind() == OpKind::Memory
                                    && mov.is_ip_rel_memory_operand())
                                    .then(|| mov.ip_rel_memory_address())
                            });
                            if matches!(mov.mnemonic(), Mnemonic::Mov | Mnemonic::Lea)
                                && mov.op0_kind() == OpKind::Register
                                && mov.op0_register() == jump.op0_register()
                                && target.is_some_and(|target| target != f.start
                                    && (function_starts.contains(&target) || sym_at.contains_key(&target) || import_starts.contains(&target)))
                            {
                                let target = target.unwrap();
                                f.thunk_target = Some(target);
                                if !f.calls.contains(&target) {
                                    f.calls.push(target);
                                    f.calls.sort_unstable();
                                    tail_calls.push((last_addr, target));
                                }
                            }
                        }
                    }
                }
            }
            // Older 32-bit x86 import veneers often encode an absolute target
            // as `push imm32; ret`, which is a tail transfer rather than a
            // function return when the pushed value names a known function.
            else if bin.arch.is_x86() && last.flow == Flow::Ret {
                if let Some(&push_addr) = ordered.iter().rev().nth(1) {
                    if let Some((push, _)) = decode_at(bin, push_addr) {
                        let target = match push.op0_kind() {
                            OpKind::Immediate8to32 => Some(push.immediate8to32() as u64),
                            OpKind::Immediate32 => Some(push.immediate32() as u64),
                            _ => None,
                        };
                        if push.mnemonic() == Mnemonic::Push
                            && target.is_some_and(|target| target != f.start
                                && (function_starts.contains(&target) || sym_at.contains_key(&target) || import_starts.contains(&target)))
                        {
                            let target = target.unwrap();
                            f.thunk_target = Some(target);
                            if !f.calls.contains(&target) {
                                f.calls.push(target);
                                f.calls.sort_unstable();
                                tail_calls.push((last_addr, target));
                            }
                        }
                    }
                }
            }
        }
    }
    for (from, to) in tail_calls {
        xrefs_to.entry(to).or_default().push(Xref { from, kind: XrefKind::Call });
    }
    for v in xrefs_to.values_mut() {
        v.sort_by_key(|x| x.from);
        v.dedup_by(|a, b| a.from == b.from && a.kind == b.kind);
    }
    propagate_noreturn(&mut functions, &insns, &external_noreturn);

    // ---- names ----
    let mut names: HashMap<u64, (String, NameKind)> = HashMap::new();
    for (i, im) in bin.imports.iter().enumerate() {
        let _ = i;
        names.insert(im.slot, (format!("__imp_{}", im.name.trim_start_matches('_')), NameKind::Import));
    }
    for (a, n) in &bin.data_symbols {
        names.insert(*a, (display_symbol(n), NameKind::Data));
    }
    let mut nullsub = 0usize;
    for (a, f) in &functions {
        let name = if let Some(n) = sym_at.get(a) {
            display_symbol(n)
        } else if f.kind == FuncKind::Import {
            let ix = coff_import(*a).unwrap_or_else(|| import_slot[&insns[a].mem]);
            bin.imports[ix].name.clone()
        } else if f.insn_count == 1 && insns[a].flow == Flow::Ret {
            nullsub += 1;
            format!("nullsub_{nullsub}")
        } else if Some(*a) == bin.entry {
            "start".to_string()
        } else {
            format!("sub_{:X}", a)
        };
        let k = if f.kind == FuncKind::Import { NameKind::Import } else { NameKind::Function };
        names.insert(*a, (name, k));
    }
    // Labels for jump targets inside functions.
    for (t, xs) in &xrefs_to {
        if functions.contains_key(t) || names.contains_key(t) {
            continue;
        }
        if xs.iter().any(|x| x.kind == XrefKind::Jump) && insns.contains_key(t) {
            let pre = if insns[t].flow == Flow::Ret { "locret" } else { "loc" };
            names.insert(*t, (format!("{pre}_{:X}", t), NameKind::Label));
        }
    }
    // Strings and other referenced data.
    let mut used: HashSet<String> = names.values().map(|(n, _)| n.clone()).collect();
    for s in &strings {
        if names.contains_key(&s.addr) {
            continue;
        }
        if !xrefs_to.contains_key(&s.addr) {
            continue;
        }
        let metadata_kind = bin.segments.iter().find(|seg| seg.contains(s.addr)).and_then(|seg| {
            if seg.name.contains("__objc_classname") { Some("objc_class") }
            else if seg.name.contains("__objc_methname") || seg.name.contains("__objc_propname") { Some("sel") }
            else if seg.name.contains("__swift5_reflstr") || seg.name.contains("__swift5_typeref") { Some("swift") }
            else { None }
        });
        let base = match metadata_kind {
            Some("objc_class") => format!("objc_class_{}", string_name(&s.text)),
            Some("sel") => format!("sel_{}", string_name(&s.text)),
            Some("swift") => format!("swift_{}", string_name(&s.text)),
            _ => string_name(&s.text),
        };
        let mut n = base.clone();
        let mut k = 0;
        while used.contains(&n) {
            n = format!("{base}_{k}");
            k += 1;
        }
        used.insert(n.clone());
        names.insert(s.addr, (n, NameKind::String));
    }
    for (t, xs) in &xrefs_to {
        if names.contains_key(t) || bin.is_exec(*t) || string_at.contains_key(t) {
            continue;
        }
        let _ = xs;
        let pre = match data_size.get(t) {
            Some(sz) if sz & 0x80 != 0 => "off",
            Some(sz) => data_prefix(*sz),
            None => "unk",
        };
        names.insert(*t, (format!("{pre}_{:X}", t), NameKind::Data));
    }

    let function_ranges = FunctionRangeIndex::new(&functions);
    let mut callers: HashMap<u64, Vec<u64>> = HashMap::new();
    for function in functions.values() {
        for &target in &function.calls {
            if functions.contains_key(&target) {
                callers.entry(target).or_default().push(function.start);
            }
        }
    }
    // Preserve jump xrefs that reach function entries even when the control
    // transfer was too unusual to become a canonical Function::calls edge.
    for (&target, refs) in &xrefs_to {
        if !functions.contains_key(&target) {
            continue;
        }
        for reference in refs.iter().filter(|reference| reference.kind == XrefKind::Jump) {
            let Some(source) = function_ranges.owner(reference.from) else { continue };
            if source != target {
                callers.entry(target).or_default().push(source);
            }
        }
    }
    for sources in callers.values_mut() {
        sources.sort_unstable();
        sources.dedup();
    }
    let mut switches_by_function: HashMap<u64, Vec<u64>> = HashMap::new();
    for &address in switches.keys() {
        if let Some(owner) = function_ranges.owner(address) {
            switches_by_function.entry(owner).or_default().push(address);
        }
    }
    for addresses in switches_by_function.values_mut() {
        addresses.sort_unstable();
        addresses.dedup();
    }
    let mut a = Analysis {
        insns,
        functions,
        function_ranges,
        xrefs_to,
        strings,
        string_at,
        names,
        import_slot,
        lines: vec![],
        line_prefix: vec![],
        data_size,
        stats: String::new(),
        switches,
        switch_case_indices,
        callers,
        switches_by_function,
        vtables,
        vtable_names,
        pointer_tables,
    };
    a.lines = build_lines(bin, &a, cancelled)?;
    a.line_prefix.reserve(a.lines.len() + 1);
    a.line_prefix.push(0);
    for line in &a.lines {
        let rows = if line.kind == LineKind::Bytes {
            let first = 32 - line.addr % 32;
            if line.len as u64 <= first { 1 } else { 1 + ((line.len as u64 - first).div_ceil(32) as usize) }
        } else { 1 };
        let next = a.line_prefix.last().copied().unwrap_or(0).saturating_add(rows);
        a.line_prefix.push(next);
    }
    a.stats = format!(
        "{} functions, {} instructions, {} strings, {} imports",
        a.functions.len(),
        a.insns.len(),
        a.strings.len(),
        bin.imports.len()
    );
    if !a.switches.is_empty() {
        a.stats.push_str(&format!(", {} switch tables", a.switches.len()));
    }
    if !a.vtables.is_empty() {
        a.stats.push_str(&format!(", {} vtable-like tables", a.vtables.len()));
    }
    if !a.pointer_tables.is_empty() {
        a.stats.push_str(&format!(", {} pointer tables", a.pointer_tables.len()));
    }
    if total > max_total {
        a.stats.push_str(" — very large program: analysis stopped early, so some code shows as unexplored (press P on it to make a function)");
    }
    if stopped() { None } else { Some(a) }
}

fn covered(insns: &BTreeMap<u64, Insn>, a: u64) -> bool {
    if insns.contains_key(&a) {
        return true;
    }
    if let Some((s, i)) = insns.range(..a).next_back() {
        return s.saturating_add(i.len as u64) > a;
    }
    false
}

fn find_strings(bin: &Binary, min_len: usize, cancelled: &AtomicBool) -> Vec<StrLit> {
    const MAX_STRING_BYTES: usize = 1 << 20;
    let mut out = vec![];
    let printable = |ch: char| !ch.is_control() || matches!(ch, '\t' | '\n' | '\r');
    for s in bin.segments.iter().filter(|s| !s.exec && s.file_offset.is_some()) {
        let d = bin.segment_bytes(s);
        // NUL-terminated UTF-8 (including ASCII) strings. Decode one scalar at
        // a time so malformed bytes cannot turn the remaining file into a
        // lossy, apparently printable string.
        let mut i = 0;
        while i < d.len() {
            if cancelled.load(Ordering::Relaxed) { return out; }
            let st = i;
            let mut chars = 0usize;
            let mut text = String::new();
            let mut too_long = false;
            while i < d.len() && d[i] != 0 {
                if i % 4096 < 4 && cancelled.load(Ordering::Relaxed) { return out; }
                let width = match d[i] {
                    0x00..=0x7f => 1,
                    0xc2..=0xdf => 2,
                    0xe0..=0xef => 3,
                    0xf0..=0xf4 => 4,
                    _ => break,
                };
                let Some(end) = i.checked_add(width).filter(|end| *end <= d.len()) else { break; };
                let Ok(scalar) = std::str::from_utf8(&d[i..end]) else { break; };
                let Some(ch) = scalar.chars().next().filter(|ch| printable(*ch)) else { break; };
                too_long |= i.saturating_add(width).saturating_sub(st) > MAX_STRING_BYTES;
                if !too_long { text.push(ch); }
                chars = chars.saturating_add(1);
                i = end;
            }
            if !too_long && chars >= min_len && i < d.len() && d[i] == 0 {
                if let (Ok(len), Some(addr)) = (u32::try_from(i - st + 1), s.start.checked_add(st as u64)) {
                    out.push(StrLit { addr, len, wide: false, text });
                }
            }
            i = i.saturating_add(1);
        }
        // NUL-terminated UTF-16 strings in the target's byte order.
        let mut i = 0;
        while i + 1 < d.len() {
            if cancelled.load(Ordering::Relaxed) { return out; }
            let unit_at = |offset: usize| -> u16 {
                if bin.big_endian {
                    u16::from_be_bytes([d[offset], d[offset + 1]])
                } else {
                    u16::from_le_bytes([d[offset], d[offset + 1]])
                }
            };
            let first = unit_at(i);
            if first != 0 {
                let st = i;
                let mut units = Vec::new();
                let mut too_long = false;
                while i + 1 < d.len() {
                    if i % 4096 < 2 && cancelled.load(Ordering::Relaxed) { return out; }
                    let unit = unit_at(i);
                    if unit == 0 { break; }
                    too_long |= i.saturating_add(2).saturating_sub(st) > MAX_STRING_BYTES;
                    if !too_long { units.push(unit); }
                    i += 2;
                }
                if !too_long && i + 1 < d.len() && unit_at(i) == 0 {
                    if let Ok(text) = String::from_utf16(&units) {
                        if text.chars().count() >= min_len && text.chars().all(printable) {
                            if let (Some(byte_len), Some(addr)) = (units.len().checked_add(1).and_then(|n| n.checked_mul(2)).and_then(|n| u32::try_from(n).ok()), s.start.checked_add(st as u64)) {
                                out.push(StrLit { addr, len: byte_len, wide: true, text });
                            }
                        }
                    }
                }
                i = i.saturating_add(2);
            } else {
                i += 2;
            }
        }
    }
    out
}

fn build_lines(bin: &Binary, a: &Analysis, cancelled: &AtomicBool) -> Option<Vec<Line>> {
    let mut lines = Vec::new();
    let ptr = (bin.bitness() / 8) as u64;
    // Addresses where something starts; unexplored byte rows stop there.
    let mut stops: BTreeSet<u64> = BTreeSet::new();
    stops.extend(a.string_at.keys());
    stops.extend(a.import_slot.keys());
    stops.extend(a.names.keys());
    stops.extend(a.functions.keys());
    for (k, _) in a.data_size.iter() {
        stops.insert(*k);
    }
    let mut func_end_at: HashMap<u64, u64> = HashMap::new();
    for f in a.functions.values() {
        func_end_at.insert(f.end, f.start);
    }
    for s in &bin.segments {
        if cancelled.load(Ordering::Relaxed) { return None; }
        let backing = bin.segment_bytes(s);
        let mut iterations = 0usize;
        lines.push(Line { addr: s.start, kind: LineKind::Segment, len: 0 });
        let mut addr = s.start;
        let end = s.end();
        while addr < end {
            iterations = iterations.wrapping_add(1);
            if iterations % 1024 == 0 && cancelled.load(Ordering::Relaxed) { return None; }
            if let Some(i) = a.insns.get(&addr) {
                if a.functions.contains_key(&addr) {
                    lines.push(Line { addr, kind: LineKind::FuncSep, len: 0 });
                    lines.push(Line { addr, kind: LineKind::FuncStart, len: 0 });
                } else if a.names.contains_key(&addr) {
                    lines.push(Line { addr, kind: LineKind::Label, len: 0 });
                }
                lines.push(Line { addr, kind: LineKind::Insn, len: i.len as u32 });
                addr = addr.saturating_add(i.len as u64);
                if func_end_at.contains_key(&addr) {
                    lines.push(Line { addr, kind: LineKind::FuncEnd, len: 0 });
                    lines.push(Line { addr, kind: LineKind::Blank, len: 0 });
                } else if matches!(i.flow, Flow::Ret | Flow::Jump | Flow::IndirectJump | Flow::Stop) {
                    lines.push(Line { addr, kind: LineKind::Blank, len: 0 });
                }
                continue;
            }
            if let Some(si) = a.string_at.get(&addr) {
                let l = a.strings[*si].len;
                lines.push(Line { addr, kind: LineKind::Str, len: l });
                addr = addr.saturating_add(l as u64);
                continue;
            }
            if a.import_slot.contains_key(&addr) {
                lines.push(Line { addr, kind: LineKind::Ptr, len: ptr as u32 });
                addr = addr.saturating_add(ptr);
                continue;
            }
            if let Some(sz) = a.data_size.get(&addr) {
                let n = (*sz & 0x7f).max(1) as u32;
                let kind = if sz & 0x80 != 0 { LineKind::Ptr } else { LineKind::Data };
                lines.push(Line { addr, kind, len: n });
                addr = addr.saturating_add(n as u64);
                continue;
            }
            // Unexplored bytes up to the next thing.
            let next_addr = addr.saturating_add(1);
            let next = stops.range(next_addr..).next().copied().unwrap_or(end).min(end);
            let next_insn = a.insns.range(next_addr..).next().map(|(k, _)| *k).unwrap_or(end).min(next);
            // Keep file-backed bytes separate from the virtual zero-fill tail.
            // A nonzero byte in the former must not expand the latter into
            // billions of individual listing rows.
            let backing_end = s.start.saturating_add(backing.len() as u64);
            let run_end = if addr < backing_end { next_insn.min(backing_end) } else { next_insn };
            // Inspect the entire file-backed portion in cancellable chunks.
            // The remainder of a segment is implicit zero-fill.
            let start_offset = usize::try_from(addr - s.start).unwrap_or(usize::MAX).min(backing.len());
            let end_offset = usize::try_from(run_end - s.start).unwrap_or(usize::MAX).min(backing.len());
            let mut all_zero = run_end - addr >= 64;
            if all_zero {
                for chunk in backing[start_offset..end_offset].chunks(64 * 1024) {
                    if cancelled.load(Ordering::Relaxed) { return None; }
                    if chunk.iter().any(|byte| *byte != 0) { all_zero = false; break; }
                }
            }
            if all_zero {
                while addr < run_end {
                    if cancelled.load(Ordering::Relaxed) { return None; }
                    let n = (run_end - addr).min(u32::MAX as u64);
                    lines.push(Line { addr, kind: LineKind::Zeros, len: n as u32 });
                    addr += n;
                }
                continue;
            }
            let mut p = addr;
            let chunk_limit = (u32::MAX as u64 / 32) * 32;
            while p < run_end {
                let n = (run_end - p).min(chunk_limit);
                lines.push(Line { addr: p, kind: LineKind::Bytes, len: n as u32 });
                p += n;
            }
            addr = run_end;
        }
        lines.push(Line { addr: end, kind: LineKind::Blank, len: 0 });
    }
    if cancelled.load(Ordering::Relaxed) { None } else { Some(lines) }
}

impl Analysis {
    pub fn line_count(&self) -> usize {
        self.line_prefix.last().copied().unwrap_or(0)
    }

    /// Return one display row from the compact listing records.
    pub fn line_at(&self, index: usize) -> Option<Line> {
        let record = self.line_prefix.partition_point(|prefix| *prefix <= index).checked_sub(1)?;
        let mut line = *self.lines.get(record)?;
        if line.kind == LineKind::Bytes {
            let row = index.checked_sub(*self.line_prefix.get(record)?)?;
            let first = 32 - line.addr % 32;
            let offset = if row == 0 { 0 } else {
                first.checked_add(u64::try_from(row - 1).ok()?.checked_mul(32)?)?
            };
            if offset >= line.len as u64 { return None; }
            let width = if row == 0 { first } else { 32 };
            line.addr = line.addr.checked_add(offset)?;
            line.len = (line.len as u64 - offset).min(width) as u32;
        }
        Some(line)
    }

    pub fn function_containing(&self, a: u64) -> Option<&Function> {
        if let Some(f) = self.functions.get(&a) {
            return Some(f);
        }
        self.function_ranges.owner(a).and_then(|owner| self.functions.get(&owner))
    }

    /// The listing line index best showing `addr`.
    pub fn line_of(&self, addr: u64) -> usize {
        let idx = self.lines.partition_point(|l| l.addr < addr);
        // Prefer the function header / label / item at exactly this address.
        let mut i = idx;
        while i < self.lines.len() && self.lines[i].addr == addr {
            match self.lines[i].kind {
                LineKind::FuncStart | LineKind::Label | LineKind::Insn | LineKind::Str | LineKind::Ptr | LineKind::Data
                | LineKind::Bytes | LineKind::Zeros => return self.line_prefix[i],
                _ => i += 1,
            }
        }
        if let Some(i) = idx.checked_sub(1) {
            if let Some(line) = self.lines.get(i).filter(|line| line.kind == LineKind::Bytes && addr < line.addr.saturating_add(line.len as u64)) {
                let delta = addr.saturating_sub(line.addr);
                let first = 32 - line.addr % 32;
                let row = if delta < first { 0 } else { 1 + ((delta - first) / 32) as usize };
                return self.line_prefix[i].saturating_add(row);
            }
        }
        // Inside an item: the previous content line.
        let mut j = idx.min(self.lines.len().saturating_sub(1));
        while j > 0 {
            let l = &self.lines[j];
            if l.addr <= addr && !matches!(l.kind, LineKind::Blank | LineKind::FuncEnd | LineKind::FuncSep) {
                return self.line_prefix[j];
            }
            j -= 1;
        }
        0
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn arm64_unsigned_switch_guards_have_distinct_endpoints() {
        assert_eq!(arm64_guard_max_index("b.hi", 15), Some(15));
        assert_eq!(arm64_guard_max_index("b.hs", 16), Some(15));
        assert_eq!(arm64_guard_max_index("b.cs", 16), Some(15));
        assert_eq!(arm64_guard_max_index("b.hs", 0), None);
        assert_eq!(arm64_guard_max_index("b.lo", 16), None);
    }
    #[test]
    fn debug_function_pointer_globals_use_pointer_width() {
        assert_eq!(super::pdb_scalar_data_code("int (* const)(int)", 8), Some(0x88));
        assert_eq!(super::pdb_scalar_data_code("int (*)[4]", 4), Some(0x84));
        assert_eq!(super::pdb_scalar_data_code("int[4]", 8), None);
    }

    #[test]
    fn function_range_index_handles_disjoint_and_overlapping_blocks() {
        let function = |start, ranges: &[(u64, u64)]| Function {
            start, end: ranges.iter().map(|(_, end)| *end).max().unwrap_or(start),
            blocks: ranges.iter().map(|&(start, end)| Block {
                start, end, insns: vec![], succs: vec![],
            }).collect(),
            insn_count: 0, kind: FuncKind::Normal, noreturn: false,
            calls: vec![], has_symbol: false, thunk_target: None,
        };
        let functions = BTreeMap::from([
            (0x1000, function(0x1000, &[(0x1000, 0x1010), (0x3000, 0x3010)])),
            (0x2000, function(0x2000, &[(0x2000, 0x2010), (0x3008, 0x3018)])),
            (0x4000, function(0x4000, &[(0x0800, 0x0810), (0x4000, 0x4010)])),
        ]);
        let index = FunctionRangeIndex::new(&functions);
        assert_eq!(index.owner(0x3002), Some(0x1000));
        assert_eq!(index.owner(0x3009), Some(0x2000));
        assert_eq!(index.owner(0x3015), Some(0x2000));
        assert_eq!(index.owner(0x0804), Some(0x4000));
        assert_eq!(index.owner(0x2500), None);
        assert_eq!(index.owner(0x3018), None);
    }
    use super::*;
    use crate::loader::{raw_binary, RawSpec};

    #[test]
    fn listing_preserves_large_virtual_zero_fill() {
        let mut bin = raw_binary(&RawSpec {
            path: "virtual".into(), name: "virtual".into(), arch: Arch::Other, big: false,
            segs: vec![(0x1000, vec![1; 80])], entry: None, format: "test".into(),
        });
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        bin.segments[0].size = u64::from(u32::MAX) + 200;
        let lines = build_lines(&bin, &analysis, &AtomicBool::new(false)).unwrap();
        let zeros: Vec<_> = lines.iter().filter(|line| line.kind == LineKind::Zeros).collect();
        assert_eq!(zeros.len(), 2);
        assert_eq!(zeros[0].addr, 0x1000 + 80);
        assert_eq!(zeros[1].addr, zeros[0].addr + u64::from(zeros[0].len));
        assert_eq!(zeros[1].addr + u64::from(zeros[1].len), bin.segments[0].end());
        assert!(build_lines(&bin, &analysis, &AtomicBool::new(true)).is_none());
    }

    #[test]
    fn cancelled_analysis_never_returns_partial_results() {
        let bin = raw_binary(&RawSpec {
            path: "cancel".into(), name: "cancel".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0x31, 0xC0, 0xC3])], entry: Some(0x1000), format: "test".into(),
        });
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let progress = Arc::new(AtomicU32::new(0));
        assert!(analyze_cancellable(&bin, &settings, progress.clone(), &AtomicBool::new(true)).is_none());
        assert_eq!(progress.load(Ordering::Relaxed), 0);
        assert!(analyze_cancellable(&bin, &settings, progress, &AtomicBool::new(false)).is_some());
    }

    #[test]
    fn recognises_decorated_noreturn_symbols() {
        assert!(is_noreturn_name("___stack_chk_fail@@GLIBC_2.4"));
        assert!(is_noreturn_name("std::__1::terminate()"));
        assert!(is_noreturn_name("abort.cold"));
        assert!(!is_noreturn_name("strerror"));
        assert!(is_noreturn_name("core::panicking::panic_fmt"));
        assert!(is_noreturn_name("__cxa_pure_virtual"));
        assert!(is_noreturn_name("panic"));
        assert!(is_noreturn_name("runtime.gopanic"));
        assert!(is_noreturn_name("runtime.throw"));
        assert!(is_noreturn_name("runtime.panicIndex"));
        assert!(is_noreturn_name("runtime.panicSliceAlen"));
        assert!(is_noreturn_name("runtime.goexit"));
        assert!(is_noreturn_name("core::panicking::panic_bounds_check"));
        assert!(is_noreturn_name("__builtin_unreachable"));
        assert!(is_noreturn_name("std::unreachable"));
        assert!(is_noreturn_name("panic_bounds_check.cold"));
        assert!(is_noreturn_name("core::panicking::panic_display::h0123456789abcdef"));
        assert!(is_noreturn_name("objc_exception_throw"));
        assert!(is_noreturn_name("swift_unexpectedError"));
        assert!(is_noreturn_name("runtime.panicSliceB"));
    }

    #[test]
    fn recognises_thumb_push_link_register_prologue() {
        assert!(other_prologue(Arch::Thumb, &[0x80, 0xB5, 0x00, 0xBF]));
        assert!(other_prologue(Arch::Thumb, &[0xF0, 0xB5, 0x00, 0xBF]));
        assert!(!other_prologue(Arch::Thumb, &[0x00, 0xBF, 0x00, 0xBF]));
    }

    #[test]
    fn infers_noreturn_from_a_stop_terminator() {
        let spec = RawSpec {
            path: "trap".into(), name: "trap".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0x0F, 0x0B])], entry: Some(0x1000), format: "test".into(),
        };
        let an = analyze(&raw_binary(&spec), &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        assert!(an.functions[&0x1000].noreturn);
    }

    #[test]
    fn does_not_guess_functions_inside_marked_executable_data() {
        let spec = RawSpec {
            path: "marked-data".into(), name: "marked-data".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0xC3, 0xF3, 0x0F, 0x1E, 0xFA, 0xC3])], entry: Some(0x1000), format: "test".into(),
        };
        let mut bin = raw_binary(&spec);
        bin.data_ranges.push((0x1001, 0x1006));
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        assert!(an.functions.contains_key(&0x1000));
        assert!(!an.functions.contains_key(&0x1001));
    }

    #[test]
    fn propagates_noreturn_through_wrapper_calls() {
        let mut functions = BTreeMap::from([
            (0x1000, Function { start: 0x1000, end: 0x1001, blocks: vec![], insn_count: 1, kind: FuncKind::Normal, noreturn: true, calls: vec![], has_symbol: true, thunk_target: None }),
            (0x2000, Function { start: 0x2000, end: 0x2001, blocks: vec![Block { start: 0x2000, end: 0x2001, insns: vec![0x2000], succs: vec![] }], insn_count: 1, kind: FuncKind::Normal, noreturn: false, calls: vec![0x1000], has_symbol: true, thunk_target: None }),
            (0x3000, Function { start: 0x3000, end: 0x3001, blocks: vec![Block { start: 0x3000, end: 0x3001, insns: vec![0x3000], succs: vec![] }], insn_count: 1, kind: FuncKind::Normal, noreturn: false, calls: vec![0x2000], has_symbol: true, thunk_target: None }),
        ]);
        let insns = BTreeMap::from([
            (0x2000, Insn { len: 1, flow: Flow::Call, target: 0x1000, mem: 0, mem_size: 0, imm: 0, is_lea: false, is_write: false }),
            (0x3000, Insn { len: 1, flow: Flow::Call, target: 0x2000, mem: 0, mem_size: 0, imm: 0, is_lea: false, is_write: false }),
        ]);
        propagate_noreturn(&mut functions, &insns, &HashSet::new());
        assert!(functions[&0x2000].noreturn);
        assert!(functions[&0x3000].noreturn);
    }

    #[test]
    fn decodes_simple_itanium_typeinfo_names() {
        assert_eq!(itanium_type_name("_ZTI3Foo").as_deref(), Some("Foo"));
        assert_eq!(itanium_type_name("_ZTIN3Foo3BarE").as_deref(), Some("Foo::Bar"));
        assert!(itanium_type_name("not_rtti").is_none());
    }

    #[test]
    fn decodes_swift_component_names() {
        assert_eq!(demangle("$s4Test5helloSiyF").as_deref(), Some("Test.hello"));
    }

    #[test]
    fn recovers_a_position_independent_switch() {
        let mut code: Vec<u8> = vec![
            0x83, 0xFF, 0x02, // cmp edi, 2
            0x77, 0x24, // ja default
            0x48, 0x8D, 0x15, 0x20, 0x00, 0x00, 0x00, // lea rdx, [rip+table]
            0x89, 0xF8, // mov eax, edi
            0x48, 0x63, 0x04, 0x82, // movsxd rax, [rdx+rax*4]
            0x48, 0x01, 0xD0, // add rax, rdx
            0xFF, 0xE0, // jmp rax
            0xB8, 1, 0, 0, 0, 0xC3, // case 0
            0xB8, 2, 0, 0, 0, 0xC3, // case 1
            0xB8, 3, 0, 0, 0, 0xC3, // case 2
            0x31, 0xC0, 0xC3, // default
        ];
        assert_eq!(code.len(), 0x2C);
        for off in [-21i32, -15, -9] {
            code.extend_from_slice(&off.to_le_bytes());
        }
        let spec = RawSpec { path: "t".into(), name: "t".into(), arch: Arch::X64, big: false, segs: vec![(0x1000, code)], entry: Some(0x1000), format: "test".into() };
        let bin = raw_binary(&spec);
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        let t = an.switches.get(&0x1015).expect("switch found");
        assert_eq!(t, &vec![0x1017, 0x101D, 0x1023]);
        assert!(an.xrefs_to.get(&0x1017).unwrap().iter().any(|x| x.from == 0x1015 && x.kind == XrefKind::Switch));
        let f = &an.functions[&0x1000];
        assert!(f.blocks.iter().any(|b| b.succs.len() == 3), "switch block has three successors");
    }

    #[test]
    fn arm64_switch_base_requires_the_guarded_index() {
        let bytes = vec![
            0x08, 0x50, 0x00, 0x51, // sub w8, w0, #20
            0x1f, 0x3d, 0x00, 0x71, // cmp w8, #15
            0xe8, 0x04, 0x00, 0x54, // b.hi default
            0x09, 0x00, 0x00, 0x90, 0x29, 0x71, 0x14, 0x91,
            0x8a, 0x00, 0x00, 0x10,
            0x2b, 0x69, 0x68, 0x38, // ldrb w11, [x9, x8]
            0x4a, 0x09, 0x0b, 0x8b, 0x40, 0x01, 0x1f, 0xd6,
        ];
        let check = |bytes: Vec<u8>| {
            let bin = raw_binary(&RawSpec {
                path: "arm-switch".into(), name: "arm-switch".into(), arch: Arch::Arm64, big: false,
                segs: vec![(0x1000, bytes)], entry: Some(0x1000), format: "test".into(),
            });
            let insns = (0x1000..0x1024).step_by(4).filter_map(|addr|
                decode_info(&bin, addr).map(|insn| (addr, insn))).collect();
            arm64_switch_case_base(&bin, &insns, 0x1020)
        };
        assert_eq!(check(bytes.clone()), Some(20));
        let mut added = bytes.clone();
        added[3] = 0x11; // add w8, w0, #20
        assert_eq!(check(added), Some(-20));
        let mut unrelated_guard = bytes;
        unrelated_guard[4] = 0x1f;
        unrelated_guard[5] = 0x3c; // cmp w0, #15
        assert_eq!(check(unrelated_guard), None);
    }

    #[test]
    fn preserves_x86_subtracted_switch_case_base() {
        let bin = raw_binary(&RawSpec {
            path: "switch-base".into(), name: "switch-base".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0x83, 0xEF, 0x03, 0x83, 0xFF, 0x02, 0x77, 0x7F,
                0x83, 0xC0, 0x01, 0xFF, 0x24, 0xF8])], entry: Some(0x1000), format: "test".into(),
        });
        let mut insns = BTreeMap::new();
        for addr in [0x1000, 0x1003, 0x1006, 0x1008, 0x100B] {
            insns.insert(addr, decode_info(&bin, addr).unwrap());
        }
        assert_eq!(recovered_case_indices(&bin, &insns, 0x100B, 3), vec![3, 4, 5]);
    }

    #[test]
    fn preserves_x86_added_switch_case_base() {
        let bin = raw_binary(&RawSpec {
            path: "switch-add-base".into(), name: "switch-add-base".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0x83, 0xC7, 0x03, 0x83, 0xFF, 0x02, 0x77, 0x7F,
                0xFF, 0x24, 0xF8])], entry: Some(0x1000), format: "test".into(),
        });
        let mut insns = BTreeMap::new();
        for addr in [0x1000, 0x1003, 0x1006, 0x1008] {
            insns.insert(addr, decode_info(&bin, addr).unwrap());
        }
        assert_eq!(recovered_case_indices(&bin, &insns, 0x1008, 3), vec![-3, -2, -1]);
    }

    #[test]
    fn x86_switch_base_sign_extends_full_immediates() {
        let bin = raw_binary(&RawSpec {
            path: "switch-immediate".into(), name: "switch-immediate".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0x81, 0xC7, 0xEC, 0xFF, 0xFF, 0xFF,
                0x83, 0xFF, 0x0F, 0x77, 0x7F, 0xFF, 0x24, 0xF8])],
            entry: Some(0x1000), format: "test".into(),
        });
        let insns = [0x1000, 0x1006, 0x1009, 0x100B].into_iter()
            .map(|addr| (addr, decode_info(&bin, addr).unwrap())).collect();
        assert_eq!(x86_switch_case_base(&bin, &insns, 0x100B), Some(20));
    }

    #[test]
    fn x86_switch_base_accepts_lea_into_another_register() {
        let bin = raw_binary(&RawSpec {
            path: "switch-lea".into(), name: "switch-lea".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0x8D, 0x47, 0xEC, 0x83, 0xF8, 0x0F,
                0x77, 0x7F, 0xFF, 0x24, 0xC0])],
            entry: Some(0x1000), format: "test".into(),
        });
        let insns = [0x1000, 0x1003, 0x1006, 0x1008].into_iter()
            .map(|addr| (addr, decode_info(&bin, addr).unwrap())).collect();
        assert_eq!(x86_switch_case_base(&bin, &insns, 0x1008), Some(20));
    }

    #[test]
    fn parses_signed_riscv_switch_adjustments() {
        assert_eq!(parse_riscv_signed("-0x20"), Some(-0x20));
        assert_eq!(parse_riscv_signed("12"), Some(12));
        assert_eq!(100_u64.wrapping_add_signed(parse_riscv_signed("-0x20").unwrap()), 68);
    }

    #[test]
    fn recovers_arm32_absolute_switch_table() {
        // cmp r0, #2; ldr pc, [pc, r0, lsl #2]; table at PC+8.
        let mut code = vec![0x02, 0x00, 0x50, 0xE3, 0x00, 0xF1, 0x9F, 0xE7];
        code.extend_from_slice(&[0; 4]);
        for target in [0x101C_u32, 0x1020, 0x1024] { code.extend_from_slice(&target.to_le_bytes()); }
        code.extend_from_slice(&[0; 0x101C - 0x1000 - 20]);
        code.extend_from_slice(&[0x1E, 0xFF, 0x2F, 0xE1, 0x1E, 0xFF, 0x2F, 0xE1, 0x1E, 0xFF, 0x2F, 0xE1]);
        let spec = RawSpec { path: "arm".into(), name: "arm".into(), arch: Arch::Arm32, big: false, segs: vec![(0x1000, code)], entry: Some(0x1000), format: "test".into() };
        let an = analyze(&raw_binary(&spec), &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        assert_eq!(an.switches.get(&0x1004), Some(&vec![0x101C, 0x1020, 0x1024]));
    }

    #[test]
    fn recovers_arm32_register_relative_switch_table() {
        // add r3, pc, #8; cmp r0, #2; ldr pc, [r3, r0, lsl #2].
        let mut code = vec![
            0x08, 0x30, 0x8F, 0xE2, // add r3, pc, #8 -> table at 0x1010
            0x02, 0x00, 0x50, 0xE3, // cmp r0, #2
            0x00, 0xF1, 0x93, 0xE7, // ldr pc, [r3, r0, lsl #2]
            0, 0, 0, 0, // alignment padding
        ];
        for target in [0x1020_u32, 0x1024, 0x1028] { code.extend_from_slice(&target.to_le_bytes()); }
        code.extend_from_slice(&[0; 4]);
        code.extend_from_slice(&[0x1E, 0xFF, 0x2F, 0xE1, 0x1E, 0xFF, 0x2F, 0xE1, 0x1E, 0xFF, 0x2F, 0xE1]);
        let spec = RawSpec { path: "arm-base".into(), name: "arm-base".into(), arch: Arch::Arm32, big: false, segs: vec![(0x1000, code)], entry: Some(0x1000), format: "test".into() };
        let an = analyze(&raw_binary(&spec), &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        assert_eq!(an.switches.get(&0x1008), Some(&vec![0x1020, 0x1024, 0x1028]));
    }

    #[test]
    fn recovers_arm32_relative_offset_switch_table() {
        // The same indexed ARM32 load as above, with signed offsets from the table.
        let mut code = vec![
            0x02, 0x00, 0x50, 0xE3, // cmp r0, #2
            0x00, 0xF1, 0x9F, 0xE7, // ldr pc, [pc, r0, lsl #2]
        ];
        code.extend_from_slice(&[0; 4]); // ARM PC table base at 0x1010
        for offset in [0x10_u32, 0x14, 0x18] { code.extend_from_slice(&offset.to_le_bytes()); }
        code.extend_from_slice(&[0; 4]);
        code.extend_from_slice(&[0x1E, 0xFF, 0x2F, 0xE1, 0x1E, 0xFF, 0x2F, 0xE1, 0x1E, 0xFF, 0x2F, 0xE1]);
        let spec = RawSpec { path: "arm-relative".into(), name: "arm-relative".into(), arch: Arch::Arm32, big: false, segs: vec![(0x1000, code)], entry: Some(0x1000), format: "test".into() };
        let an = analyze(&raw_binary(&spec), &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        assert_eq!(an.switches.get(&0x1004), Some(&vec![0x101C, 0x1020, 0x1024]));
    }

    #[test]
    fn classifies_direct_forwarding_thunks() {
        let spec = RawSpec {
            path: "t".into(), name: "t".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0xE9, 0x01, 0x00, 0x00, 0x00, 0xC3, 0xC3])],
            entry: Some(0x1000), format: "test".into(),
        };
        let mut bin = raw_binary(&spec);
        bin.symbols.push((0x1006, "target".into()));
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        assert_eq!(an.functions[&0x1000].thunk_target, Some(0x1006));
        assert!(an.functions[&0x1000].calls.contains(&0x1006));
    }

    #[test]
    fn records_multi_instruction_tail_calls() {
        let spec = RawSpec {
            path: "tail".into(), name: "tail".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0x55, 0x48, 0x89, 0xE5, 0xE9, 0x03, 0x00, 0x00, 0x00, 0xC3, 0xC3, 0xC3, 0xC3])],
            entry: Some(0x1000), format: "test".into(),
        };
        let mut bin = raw_binary(&spec);
        bin.symbols.push((0x100C, "tail_target".into()));
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        assert!(an.functions[&0x1000].calls.contains(&0x100C));
        assert!(an.xrefs_to[&0x100C].iter().any(|xref| xref.kind == XrefKind::Call));
    }

    #[test]
    fn propagates_noreturn_through_tail_calls() {
        let spec = RawSpec {
            path: "tail-noreturn".into(), name: "tail-noreturn".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0x55, 0x48, 0x89, 0xE5, 0xE9, 0x03, 0x00, 0x00, 0x00, 0xC3, 0xC3, 0xC3, 0xC3])],
            entry: Some(0x1000), format: "test".into(),
        };
        let mut bin = raw_binary(&spec);
        bin.symbols.push((0x100C, "abort".into()));
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        assert!(an.functions[&0x1000].noreturn);
    }

    #[test]
    fn classifies_import_slot_forwarding_thunks() {
        // jmp qword ptr [rip+0] with the import slot immediately after it.
        let spec = RawSpec {
            path: "t".into(), name: "t".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, vec![0xFF, 0x25, 0, 0, 0, 0, 0, 0, 0, 0])],
            entry: Some(0x1000), format: "test".into(),
        };
        let mut bin = raw_binary(&spec);
        bin.imports.push(crate::loader::Import { slot: 0x1006, name: "puts".into(), library: "libc".into(), version: None });
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        assert_eq!(an.functions[&0x1000].thunk_target, Some(0x1006));
        assert!(an.functions[&0x1000].calls.contains(&0x1006));
    }

    #[test]
    fn records_import_slot_indirect_calls() {
        // call qword ptr [rip+0xa]; ret; import slot at 0x1010.
        let mut code = vec![0xFF, 0x15, 0x0A, 0x00, 0x00, 0x00, 0xC3];
        code.resize(0x20, 0);
        let spec = RawSpec {
            path: "t".into(), name: "t".into(), arch: Arch::X64, big: false,
            segs: vec![(0x1000, code)], entry: Some(0x1000), format: "test".into(),
        };
        let mut bin = raw_binary(&spec);
        bin.imports.push(crate::loader::Import { slot: 0x1010, name: "puts".into(), library: "libc".into(), version: None });
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        assert!(an.functions[&0x1000].calls.contains(&0x1010));
    }

    #[test]
    fn marks_import_slot_noreturn_calls() {
        let mut code = vec![0xFF, 0x15, 0x0A, 0x00, 0x00, 0x00, 0xC3];
        code.resize(0x20, 0);
        let spec = RawSpec { path: "noret-import".into(), name: "noret-import".into(), arch: Arch::X64, big: false, segs: vec![(0x1000, code)], entry: Some(0x1000), format: "test".into() };
        let mut bin = raw_binary(&spec);
        bin.imports.push(crate::loader::Import { slot: 0x1010, name: "exit".into(), library: "libc".into(), version: None });
        let an = analyze(&bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        assert!(an.functions[&0x1000].noreturn);
    }
}

#[cfg(test)]
mod idea_tests {
    use super::*;
    use crate::loader::{raw_binary, RawSpec};

    fn bin_of(code: Vec<u8>, data: Vec<u8>) -> Binary {
        let spec = RawSpec { path: "t".into(), name: "t".into(), arch: Arch::X64, big: false, segs: vec![(0x1000, code), (0x2000, data)], entry: Some(0x1000), format: "test".into() };
        raw_binary(&spec)
    }
    fn run(bin: &Binary, defs: HashMap<u64, u8>) -> Analysis {
        analyze(bin, &Settings { min_string_len: 5, extra_functions: vec![], data_defs: defs }, Arc::new(AtomicU32::new(0)))
    }

    #[test]
    fn stack_slots_get_ida_names() {
        // push rbp; mov rbp,rsp; mov dword [rbp-8],1; mov eax,[rbp+10h]; pop rbp; ret
        let code = vec![0x55, 0x48, 0x89, 0xE5, 0xC7, 0x45, 0xF8, 1, 0, 0, 0, 0x8B, 0x45, 0x10, 0x5D, 0xC3];
        let bin = bin_of(code, vec![0; 16]);
        let an = run(&bin, Default::default());
        let mut f = crate::code::CodeFormatter::new(Arc::new(HashMap::new()));
        let frames: Vec<(u64, u64)> = an.functions.values().filter(|f| crate::code::has_frame_pointer(&bin, f.start)).map(|f| (f.start, f.end)).collect();
        assert_eq!(frames.len(), 1);
        f.set_frames(frames, HashMap::from([("1000:var_8".to_string(), "counter".to_string())]));
        assert!(f.clone_names_text(&bin, 0x1004).contains("[rbp+counter]"), "{}", f.clone_names_text(&bin, 0x1004));
        let mut g = crate::code::CodeFormatter::new(Arc::new(HashMap::new()));
        g.set_frames(an.functions.values().map(|f| (f.start, f.end)).collect(), HashMap::new());
        let t = g.format(&bin, 0x1004).unwrap().1.iter().map(|x| x.text.clone()).collect::<String>();
        assert!(t.contains("[rbp+var_8]"), "{t}");
        let t = g.format(&bin, 0x100B).unwrap().1.iter().map(|x| x.text.clone()).collect::<String>();
        assert!(t.contains("[rbp+arg_0]"), "{t}");
    }

    #[test]
    fn data_definitions_change_the_listing() {
        let code = vec![0xC3];
        let mut data = b"hello world\0".to_vec();
        data.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let mut bin = bin_of(code, data);
        bin.segments[1].exec = false;
        let an = run(&bin, HashMap::from([(0x200C, 4u8)]));
        assert!(an.lines.iter().any(|l| l.addr == 0x200C && l.kind == LineKind::Data && l.len == 4));
        let an = run(&bin, HashMap::from([(0x200C, 0x88u8)]));
        assert_eq!(an.data_size.get(&0x200C), Some(&0x88));
        // making a string out of non-string-looking bytes, and undefining the auto string
        let an = run(&bin, HashMap::from([(0x2000, DEF_UNDEFINE), (0x200C, DEF_STRING)]));
        assert!(!an.string_at.contains_key(&0x2000));
        let an = run(&bin, HashMap::from([(0x2002, DEF_STRING)]));
        assert!(an.string_at.contains_key(&0x2002));
    }

    #[test]
    fn discovers_consecutive_code_pointer_tables() {
        let code = vec![0xC3, 0xC3, 0xC3];
        let mut data = Vec::new();
        for target in [0x1000u64, 0x1001, 0x1002] {
            data.extend_from_slice(&target.to_le_bytes());
        }
        data.extend_from_slice(&0u64.to_le_bytes());
        let mut bin = bin_of(code, data);
        bin.segments[1].exec = false;
        let an = run(&bin, Default::default());
        assert_eq!(an.vtables.get(&0x2000), Some(&vec![0x1000, 0x1001, 0x1002]));
        assert_eq!(an.pointer_tables.get(&0x2000), Some(&vec![0x1000, 0x1001, 0x1002]));
    }

    #[test]
    fn discovers_unaligned_data_pointer_xref() {
        let code = vec![0xC3];
        let mut data = vec![0x7F];
        data.extend_from_slice(&0x1000u64.to_le_bytes());
        let mut bin = bin_of(code, data);
        bin.segments[1].exec = false;
        let an = run(&bin, Default::default());
        assert!(an.xrefs_to.get(&0x1000).unwrap_or(&vec![]).iter().any(|x| x.from == 0x2001 && x.kind == XrefKind::Data));
    }

    #[test]
    fn discovers_unaligned_pointer_table() {
        let code = vec![0xC3, 0xC3];
        let mut data = vec![0x7F];
        for target in [0x1000u64, 0x1001] { data.extend_from_slice(&target.to_le_bytes()); }
        let mut bin = bin_of(code, data);
        bin.segments[1].exec = false;
        let an = run(&bin, Default::default());
        assert_eq!(an.pointer_tables.get(&0x2001), Some(&vec![0x1000, 0x1001]));
    }

    #[test]
    fn discovers_itanium_vtable_with_metadata_header() {
        let code = vec![0xC3, 0xC3, 0xC3];
        let mut data = vec![0u8; 0x30];
        data[8..16].copy_from_slice(&0x2010u64.to_le_bytes()); // typeinfo pointer
        for (i, target) in [0x1000u64, 0x1001, 0x1002].into_iter().enumerate() {
            let off = 16 + i * 8;
            data[off..off + 8].copy_from_slice(&target.to_le_bytes());
        }
        let mut bin = bin_of(code, data);
        bin.segments[1].exec = false;
        bin.data_symbols.push((0x2010, "_ZTI3Foo".into()));
        let an = run(&bin, Default::default());
        assert_eq!(an.vtables.get(&0x2000), Some(&vec![0x1000, 0x1001, 0x1002]));
        assert_eq!(an.vtable_names.get(&0x2000).map(String::as_str), Some("vtable for Foo"));
    }

    #[test]
    fn discovers_stripped_itanium_vtable_name_from_typeinfo_object() {
        let code = vec![0xC3, 0xC3, 0xC3];
        let mut data = vec![0u8; 0x50];
        data[8..16].copy_from_slice(&0x2030u64.to_le_bytes()); // typeinfo pointer
        for (i, target) in [0x1000u64, 0x1001, 0x1002].into_iter().enumerate() {
            let off = 16 + i * 8;
            data[off..off + 8].copy_from_slice(&target.to_le_bytes());
        }
        data[0x38..0x40].copy_from_slice(&0x2040u64.to_le_bytes()); // type name pointer
        data[0x40..0x48].copy_from_slice(b"_ZTI3Foo");
        let mut bin = bin_of(code, data);
        bin.segments[1].exec = false;
        let an = run(&bin, Default::default());
        assert_eq!(an.vtable_names.get(&0x2000).map(String::as_str), Some("vtable for Foo"));
    }
}
