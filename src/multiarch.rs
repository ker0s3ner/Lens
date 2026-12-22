//! Non-x86 instruction decoding (ARM64, ARM, Thumb, RISC-V, MIPS, PowerPC, M6809, SPARC, SystemZ, eBPF) through Capstone.
//! Gives the analysis the same arch-neutral `Insn` summary the x86 path produces, and turns the
//! text into coloured tokens for the listing.

use crate::analysis::{Flow, Insn};
use crate::code::{Tok, Token};
use crate::loader::{Arch, Binary};
use capstone::prelude::*;
use std::cell::RefCell;
use std::collections::HashMap;

pub struct Raw {
    pub addr: u64,
    pub len: usize,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub ops: String,
}

fn build(arch: Arch, big: bool) -> Option<Capstone> {
    use capstone::arch::*;
    let endian = if big { capstone::Endian::Big } else { capstone::Endian::Little };
    let r = match arch {
        Arch::X16 => Capstone::new().x86().mode(x86::ArchMode::Mode16).syntax(x86::ArchSyntax::Intel).build(),
        Arch::X86 => Capstone::new().x86().mode(x86::ArchMode::Mode32).syntax(x86::ArchSyntax::Intel).build(),
        Arch::X64 => Capstone::new().x86().mode(x86::ArchMode::Mode64).syntax(x86::ArchSyntax::Intel).build(),
        Arch::Arm64 => Capstone::new().arm64().mode(arm64::ArchMode::Arm).build(),
        Arch::Arm32 => Capstone::new().arm().mode(arm::ArchMode::Arm).endian(endian).build(),
        Arch::Thumb => Capstone::new().arm().mode(arm::ArchMode::Thumb).endian(endian).build(),
        Arch::RiscV32 => Capstone::new().riscv().mode(riscv::ArchMode::RiscV32).extra_mode([riscv::ArchExtraMode::RiscVC].iter().copied()).build(),
        Arch::RiscV64 => Capstone::new().riscv().mode(riscv::ArchMode::RiscV64).extra_mode([riscv::ArchExtraMode::RiscVC].iter().copied()).build(),
        Arch::Mips32 => Capstone::new().mips().mode(mips::ArchMode::Mips32).endian(endian).build(),
        Arch::Mips64 => Capstone::new().mips().mode(mips::ArchMode::Mips64).endian(endian).build(),
        Arch::Ppc32 => Capstone::new().ppc().mode(ppc::ArchMode::Mode32).endian(endian).build(),
        Arch::Ppc64 => Capstone::new().ppc().mode(ppc::ArchMode::Mode64).endian(endian).build(),
        Arch::M68k => Capstone::new().m68k().mode(m68k::ArchMode::M68k000).build(),
        Arch::M680x => Capstone::new().m680x().mode(m680x::ArchMode::M680x6809).build(),
        Arch::Sparc32 => Capstone::new().sparc().mode(sparc::ArchMode::Default).build(),
        Arch::Sparc64 => Capstone::new().sparc().mode(sparc::ArchMode::V9).build(),
        Arch::SysZ64 => Capstone::new().sysz().mode(sysz::ArchMode::Default).build(),
        Arch::Bpf => Capstone::new().bpf().mode(bpf::ArchMode::Ebpf).endian(endian).build(),
        Arch::Other => return None,
    };
    r.ok()
}

thread_local! {
    static CS: RefCell<HashMap<(Arch, bool), Option<Capstone>>> = RefCell::new(HashMap::new());
}

/// Decode a small set of Zbb extensions absent from the bundled Capstone.
fn riscv_zbb(arch: Arch, bytes: &[u8], addr: u64) -> Option<Raw> {
    let word = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
    let rd = (word >> 7) & 31;
    let rs = (word >> 15) & 31;
    let mnemonic = if word & 0x707f == 0x1013 {
        match word >> 20 {
            0x600 => "clz", 0x601 => "ctz", 0x602 => "cpop",
            0x604 => "sext.b", 0x605 => "sext.h", _ => return riscv_bits(arch, bytes, addr, word)
        }
    } else if arch == Arch::RiscV64 && word & 0x707f == 0x101b {
        match word >> 20 { 0x600 => "clzw", 0x601 => "ctzw", 0x602 => "cpopw", _ => return riscv_bits(arch, bytes, addr, word) }
    } else if word & 0xfff0_707f == if arch == Arch::RiscV64 { 0x0800_403b } else { 0x0800_4033 } {
        "zext.h"
    } else {
        return riscv_bits(arch, bytes, addr, word);
    };
    Some(Raw { addr, len: 4, bytes: bytes[..4].to_vec(), mnemonic: mnemonic.into(),
        ops: format!("x{rd}, x{rs}") })
}

fn riscv_bits(arch: Arch, bytes: &[u8], addr: u64, word: u32) -> Option<Raw> {
    let opcode = word & 0x7f;
    let funct3 = (word >> 12) & 7;
    let funct7 = word >> 25;
    if arch == Arch::RiscV64 && opcode == 0x1b && funct3 == 1 && word >> 26 == 2 {
        let rd = (word >> 7) & 31;
        let rs = (word >> 15) & 31;
        let shift = (word >> 20) & 63;
        return Some(Raw { addr, len: 4, bytes: bytes[..4].to_vec(), mnemonic: "slli.uw".into(),
            ops: format!("x{rd}, x{rs}, {shift}") });
    }
    let mnemonic = match (opcode, funct7, funct3) {
        (0x33, 0x10, 2) => "sh1add",
        (0x33, 0x10, 4) => "sh2add",
        (0x33, 0x10, 6) => "sh3add",
        (0x3b, 0x10, 2) if arch == Arch::RiscV64 => "sh1add.uw",
        (0x3b, 0x10, 4) if arch == Arch::RiscV64 => "sh2add.uw",
        (0x3b, 0x10, 6) if arch == Arch::RiscV64 => "sh3add.uw",
        (0x3b, 0x04, 0) if arch == Arch::RiscV64 => "add.uw",
        _ => return riscv_zbs(arch, bytes, addr, word),
    };
    let rd = (word >> 7) & 31;
    let rs1 = (word >> 15) & 31;
    let rs2 = (word >> 20) & 31;
    Some(Raw { addr, len: 4, bytes: bytes[..4].to_vec(), mnemonic: mnemonic.into(),
        ops: format!("x{rd}, x{rs1}, x{rs2}") })
}

fn riscv_zbs(arch: Arch, bytes: &[u8], addr: u64, word: u32) -> Option<Raw> {
    let opcode = word & 0x7f;
    let funct3 = (word >> 12) & 7;
    let funct6 = word >> 26;
    let immediate = opcode == 0x13;
    if !immediate && opcode != 0x33 { return None; }
    if (arch == Arch::RiscV32 || !immediate) && word & (1 << 25) != 0 { return None; }
    let mnemonic = match (funct6, funct3, immediate) {
        (0x0a, 1, false) => "bset", (0x0a, 1, true) => "bseti",
        (0x12, 1, false) => "bclr", (0x12, 1, true) => "bclri",
        (0x1a, 1, false) => "binv", (0x1a, 1, true) => "binvi",
        (0x12, 5, false) => "bext", (0x12, 5, true) => "bexti",
        _ => return None,
    };
    let rd = (word >> 7) & 31;
    let rs = (word >> 15) & 31;
    let index = (word >> 20) & 63;
    let third = if immediate { index.to_string() } else { format!("x{}", index & 31) };
    Some(Raw { addr, len: 4, bytes: bytes[..4].to_vec(), mnemonic: mnemonic.into(),
        ops: format!("x{rd}, x{rs}, {third}") })
}

/// Disassemble up to `max` instructions from `bytes` (which sits at `addr`).
pub fn disasm(arch: Arch, big: bool, bytes: &[u8], addr: u64, max: usize) -> Vec<Raw> {
    if !matches!(arch, Arch::RiscV32 | Arch::RiscV64) || big {
        return disasm_capstone(arch, big, bytes, addr, max);
    }
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() && (max == 0 || out.len() < max) {
        let remaining = if max == 0 { 0 } else { max - out.len() };
        let decoded = disasm_capstone(arch, big, &bytes[offset..], addr + offset as u64, remaining);
        for instruction in decoded {
            offset += instruction.len;
            out.push(instruction);
        }
        if offset >= bytes.len() || (max != 0 && out.len() >= max) { break; }
        let Some(instruction) = riscv_zbb(arch, &bytes[offset..], addr + offset as u64) else { break };
        offset += instruction.len;
        out.push(instruction);
    }
    out
}

fn disasm_capstone(arch: Arch, big: bool, bytes: &[u8], addr: u64, max: usize) -> Vec<Raw> {
    CS.with(|m| {
        let mut m = m.borrow_mut();
        let cs = m.entry((arch, big)).or_insert_with(|| build(arch, big));
        let Some(cs) = cs else { return vec![] };
        let Ok(list) = (if max == 0 { cs.disasm_all(bytes, addr) } else { cs.disasm_count(bytes, addr, max) }) else { return vec![] };
        list.iter()
            .map(|i| {
                let mut mnemonic = i.mnemonic().unwrap_or("").to_string();
                let mut ops = i.op_str().unwrap_or("").to_string();
                // Capstone's eBPF decoder drops MOVSX's source width, which
                // is stored in the otherwise-unused offset field.
                if arch == Arch::Bpf && matches!(mnemonic.as_str(), "mov" | "mov64") && i.bytes().len() >= 4 {
                    let opcode = i.bytes()[0];
                    let source_x = opcode & 0x08 != 0;
                    let offset_bytes = &i.bytes()[2..4];
                    let offset = if big {
                        i16::from_be_bytes([offset_bytes[0], offset_bytes[1]])
                    } else {
                        i16::from_le_bytes([offset_bytes[0], offset_bytes[1]])
                    };
                    if source_x && matches!(offset, 8 | 16 | 32) {
                        let class_width = if opcode & 0x07 == 0x04 { 32 } else { 64 };
                        mnemonic = format!("movsx{offset}_{class_width}");
                    }
                }
                // Capstone 5 renders every eBPF ATOMIC-mode store as legacy
                // XADD and omits the immediate operation field. Recover the
                // actual atomic operation from the raw instruction encoding.
                if arch == Arch::Bpf && matches!(mnemonic.as_str(), "xaddw" | "xadddw") && i.bytes().len() >= 8 {
                    let imm_bytes: [u8; 4] = i.bytes()[4..8].try_into().unwrap_or([0; 4]);
                    let atomic = if big { u32::from_be_bytes(imm_bytes) } else { u32::from_le_bytes(imm_bytes) };
                    let width = if mnemonic == "xaddw" { 32 } else { 64 };
                    if matches!(atomic, 0x100 | 0x110) {
                        // eBPF stores dst/src in low/high nibbles on little
                        // endian, and high/low nibbles on big endian.
                        let (dst, src) = if big {
                            (i.bytes()[1] >> 4, i.bytes()[1] & 0x0f)
                        } else {
                            (i.bytes()[1] & 0x0f, i.bytes()[1] >> 4)
                        };
                        let offset_bytes: [u8; 2] = i.bytes()[2..4].try_into().unwrap_or([0; 2]);
                        let offset = if big { i16::from_be_bytes(offset_bytes) } else { i16::from_le_bytes(offset_bytes) };
                        let offset_text = if offset < 0 { format!("-0x{:X}", offset.unsigned_abs()) } else { format!("+0x{:X}", offset) };
                        mnemonic = if atomic == 0x100 {
                            ops = format!("r{dst}, [r{src}{offset_text}]");
                            format!("atomic_load_acq{width}")
                        } else {
                            ops = format!("[r{dst}{offset_text}], r{src}");
                            format!("atomic_store_rel{width}")
                        };
                    }
                    let operation = match atomic {
                        0x01 => Some(("add", true)),
                        0x40 => Some(("or", false)),
                        0x41 => Some(("or", true)),
                        0x50 => Some(("and", false)),
                        0x51 => Some(("and", true)),
                        0xa0 => Some(("xor", false)),
                        0xa1 => Some(("xor", true)),
                        0xe1 => Some(("xchg", true)),
                        0xf1 => Some(("cmpxchg", true)),
                        _ => None,
                    };
                    if !matches!(atomic, 0x100 | 0x110) {
                    if let Some((operation, fetch)) = operation {
                        mnemonic = format!("atomic_{operation}{width}{}", if fetch { "_fetch" } else { "" });
                    }
                    }
                }
                Raw {
                addr: i.address(),
                len: i.len(),
                bytes: i.bytes().to_vec(),
                mnemonic,
                ops,
            }})
            .collect()
    })
}

/// Decode VFP immediate moves, which some Capstone builds omit.
fn arm_vfp_immediate(arch: Arch, big: bool, bytes: &[u8], addr: u64) -> Option<Raw> {
    if !matches!(arch, Arch::Arm32 | Arch::Thumb) { return None; }
    let bytes: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    let word = if arch == Arch::Thumb {
        let half = |b: [u8; 2]| if big { u16::from_be_bytes(b) } else { u16::from_le_bytes(b) };
        (u32::from(half([bytes[0], bytes[1]])) << 16) | u32::from(half([bytes[2], bytes[3]]))
    } else if big { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) };
    if word & 0x0fb0_0ef0 != 0x0eb0_0a00 || (arch == Arch::Arm32 && word >> 28 != 14) { return None; }
    let imm = ((word >> 12) & 0xf0) | (word & 15);
    let d = (word >> 22) & 1;
    let vd = (word >> 12) & 15;
    let double = word & 0x100 != 0;
    let bit = (imm >> 6) & 1;
    let (register, value) = if double {
        let exponent = ((bit ^ 1) << 10) | (if bit != 0 { 0x3fc } else { 0 }) | ((imm >> 4) & 3);
        let bits = (u64::from(imm >> 7) << 63) | (u64::from(exponent) << 52) | (u64::from(imm & 15) << 48);
        (format!("d{}", (d << 4) | vd), format!("{:?}", f64::from_bits(bits)))
    } else {
        let exponent = ((bit ^ 1) << 7) | (if bit != 0 { 0x7c } else { 0 }) | ((imm >> 4) & 3);
        let bits = ((imm >> 7) << 31) | (exponent << 23) | ((imm & 15) << 19);
        (format!("s{}", (vd << 1) | d), format!("{:?}", f32::from_bits(bits)))
    };
    Some(Raw { addr, len: 4, bytes: bytes.to_vec(), mnemonic: format!("vmov.f{}", if double { 64 } else { 32 }),
        ops: format!("{register}, #{value}") })
}

pub fn one(bin: &Binary, addr: u64) -> Option<Raw> {
    if !bin.is_mapped(addr) || bin.is_marked_data(addr) {
        return None;
    }
    let bytes = bin.read(addr, 16);
    if let Some(instruction) = arm_vfp_immediate(bin.arch_at(addr), bin.big_endian, bytes, addr) {
        return Some(instruction);
    }
    let mode_end = bin.arm_modes.partition_point(|(start, _, _)| *start <= addr);
    let mode_limit = mode_end.checked_sub(1).and_then(|i| bin.arm_modes.get(i))
        .filter(|(_, end, _)| addr < *end).map(|(_, end, _)| *end);
    let data_start = bin.data_ranges.partition_point(|(start, _)| *start <= addr);
    let data_limit = bin.data_ranges.get(data_start).map(|(start, _)| *start);
    let limit = mode_limit.into_iter().chain(data_limit).min()
        .map(|end| usize::try_from(end.saturating_sub(addr)).unwrap_or(usize::MAX))
        .unwrap_or(bytes.len());
    let bytes = &bytes[..bytes.len().min(limit)];
    disasm(bin.arch_at(addr), bin.big_endian, bytes, addr, 1).into_iter().next()
}

/// Recover the IT condition at an instruction from a bounded preceding
/// instruction sequence. Thumb IT covers at most four instructions.
pub fn thumb_it_state_at(bin: &Binary, addr: u64) -> Option<u8> {
    if bin.arch_at(addr) != Arch::Thumb { return None; }
    for distance in (2..=14u64).step_by(2) {
        let Some(start) = addr.checked_sub(distance) else { break };
        if bin.arch_at(start) != Arch::Thumb { continue; }
        let bytes: [u8; 2] = match bin.read(start, 2).try_into() { Ok(b) => b, Err(_) => continue };
        let word = if bin.big_endian { u16::from_be_bytes(bytes) } else { u16::from_le_bytes(bytes) };
        let mut state = word as u8;
        if word & 0xff00 != 0xbf00 || state & 15 == 0 || state >> 4 >= 14 { continue; }
        let mut cursor = start + 2;
        while state != 0 && cursor < addr {
            let Some(ins) = one(bin, cursor) else { break };
            if cursor.saturating_add(ins.len as u64) > addr { break; }
            if classify(Arch::Thumb, bin.big_endian, &ins.mnemonic, &ins.ops, cursor, &ins.bytes).0 != Flow::Normal {
                break;
            }
            cursor += ins.len as u64;
            state = if state & 7 == 0 { 0 } else { (state & 0xe0) | ((state << 1) & 0x1f) };
        }
        if cursor == addr && state != 0 { return Some(state); }
    }
    None
}

/// Disassemble a mapped range while respecting ARM ELF instruction-state markers.
pub fn disasm_mapped(bin: &Binary, addr: u64, max: usize) -> Vec<Raw> {
    let mut rows = Vec::new();
    let mut current = addr;
    for _ in 0..max {
        let Some(row) = one(bin, current) else { break };
        let Some(next) = current.checked_add(row.len as u64).filter(|next| *next > current) else { break };
        rows.push(row);
        current = next;
    }
    rows
}

fn parse_num(t: &str) -> Option<u64> {
    let t = t.trim().trim_start_matches('#');
    let (neg, t) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t),
    };
    let v = if let Some(h) = t.strip_prefix("0x") {
        u64::from_str_radix(h, 16).ok()?
    } else if let Some(h) = t.strip_prefix('$') {
        u64::from_str_radix(h, 16).ok()?
    } else {
        t.parse::<u64>().ok()?
    };
    Some(if neg { v.wrapping_neg() } else { v })
}

fn is_sysz_compare_branch(mnemonic: &str) -> bool {
    ["clgrj", "cgrj", "clrj", "crj", "clgij", "cgij", "clij", "cij"].iter().any(|base| {
        mnemonic.strip_prefix(base).is_some_and(|suffix| matches!(suffix, "" | "e" | "h" | "l" | "lh" | "ne" | "he" | "nl" | "le" | "nh"))
    })
}

/// The last operand that is a plain number, e.g. the target of `b.eq 0x1000` or `tbz w0, #3, 0x1000`.
fn last_target(ops: &str) -> Option<u64> {
    let t = ops.rsplit(',').next()?.trim();
    if t.contains('[') {
        return None;
    }
    parse_num(t.split_whitespace().last()?)
}

fn first_reg(ops: &str) -> &str {
    ops.split(',').next().unwrap_or("").trim()
}

const ARM_CC: [&str; 15] = ["eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt"];

/// Capstone renders RISC-V branch operands as PC-relative offsets. Decode
/// their immediate bits so analysis receives an absolute target.
fn riscv_relative_target(arch: Arch, address: u64, bytes: &[u8]) -> Option<u64> {
    let half = u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?) as u32;
    let (immediate, bits) = if half & 3 != 3 {
        match half >> 13 {
            1 | 5 => (((half >> 12 & 1) << 11) | ((half >> 11 & 1) << 4)
                | ((half >> 9 & 3) << 8) | ((half >> 8 & 1) << 10)
                | ((half >> 7 & 1) << 6) | ((half >> 6 & 1) << 7)
                | ((half >> 3 & 7) << 1) | ((half >> 2 & 1) << 5), 12),
            6 | 7 => (((half >> 12 & 1) << 8) | ((half >> 10 & 3) << 3)
                | ((half >> 5 & 3) << 6) | ((half >> 3 & 3) << 1) | ((half >> 2 & 1) << 5), 9),
            _ => return None,
        }
    } else {
        let word = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
        match word & 0x7f {
            0x63 => (((word >> 31 & 1) << 12) | ((word >> 25 & 0x3f) << 5)
                | ((word >> 8 & 15) << 1) | ((word >> 7 & 1) << 11), 13),
            0x6f => (((word >> 31 & 1) << 20) | ((word >> 21 & 0x3ff) << 1)
                | ((word >> 20 & 1) << 11) | (word & 0xff000), 21),
            _ => return None,
        }
    };
    let delta = ((immediate << (32 - bits)) as i32 >> (32 - bits)) as i64;
    if arch == Arch::RiscV32 { Some((address as u32).wrapping_add(delta as u32) as u64) }
    else { address.checked_add_signed(delta) }
}

fn classify(arch: Arch, big: bool, mn: &str, ops: &str, addr: u64, bytes: &[u8]) -> (Flow, u64) {
    let parsed_target = last_target(ops);
    let tgt = parsed_target.unwrap_or(0);
    let direct = parsed_target.is_some();
    let pick = |direct_flow: Flow, indirect_flow: Flow| if direct { (direct_flow, tgt) } else { (indirect_flow, 0) };
    match arch {
        Arch::Arm64 => match mn {
            "ret" | "retaa" | "retab" | "eret" | "eretaa" | "eretab" => (Flow::Ret, 0),
            "bl" => pick(Flow::Call, Flow::IndirectCall),
            "blr" | "blraa" | "blraaz" | "blrab" | "blrabz" => (Flow::IndirectCall, 0),
            "b" => pick(Flow::Jump, Flow::IndirectJump),
            "br" | "braa" | "braaz" | "brab" | "brabz" => {
                if matches!(first_reg(ops), "x30" | "lr") { (Flow::Ret, 0) } else { (Flow::IndirectJump, 0) }
            }
            "cbz" | "cbnz" | "tbz" | "tbnz" => pick(Flow::CondJump, Flow::Normal),
            "brk" | "udf" | "hlt" => (Flow::Stop, 0),
            _ if mn.starts_with("b.") => pick(Flow::CondJump, Flow::Normal),
            _ => (Flow::Normal, 0),
        },
        Arch::Arm32 | Arch::Thumb => {
            if mn == "tbb" || mn == "tbh" { return (Flow::IndirectJump, 0); }
            if matches!(mn, "bx" | "bxj") && matches!(ops.trim(), "lr" | "r14") {
                return (Flow::Ret, 0);
            }
            if (mn.starts_with("pop") || mn.starts_with("ldm")) && ops.split(|c: char| !c.is_alphanumeric()).any(|t| t == "pc") {
                return (Flow::Ret, 0);
            }
            if mn.starts_with("mov") && ops.trim_start().starts_with("pc,") && ops.contains("lr") {
                return (Flow::Ret, 0);
            }
            if mn.starts_with("mov") && first_reg(ops) == "pc" {
                return (Flow::IndirectJump, 0);
            }
            if mn.starts_with("ldr") && first_reg(ops) == "pc" {
                return (Flow::IndirectJump, 0);
            }
            let base = mn.trim_end_matches(".w").trim_end_matches(".n");
            match base {
                "bl" | "blx" => pick(Flow::Call, Flow::IndirectCall),
                "b" => pick(Flow::Jump, Flow::IndirectJump),
                "bx" | "bxj" => (Flow::IndirectJump, 0),
                "cbz" | "cbnz" => pick(Flow::CondJump, Flow::Normal),
                "udf" | "bkpt" => (Flow::Stop, 0),
                _ => {
                    if let Some(cc) = base.strip_prefix('b') {
                        let cc2 = cc.strip_prefix('l').unwrap_or(cc);
                        if ARM_CC.contains(&cc) { return pick(Flow::CondJump, Flow::Normal); }
                        if ARM_CC.contains(&cc2) && direct && cc.starts_with('l') && !ARM_CC.contains(&cc) { return (Flow::Call, tgt); }
                    }
                    (Flow::Normal, 0)
                }
            }
        }
        Arch::RiscV32 | Arch::RiscV64 => {
            let relative = |flow| riscv_relative_target(arch, addr, bytes).map_or((Flow::Normal, 0), |target| (flow, target));
            match mn {
            "ret" | "mret" | "sret" | "uret" | "c.ret" => (Flow::Ret, 0),
            "j" | "c.j" | "jal" if mn != "jal" || !(ops.contains("ra") || ops.split(',').count() == 1) => relative(Flow::Jump),
            "jal" | "c.jal" => relative(Flow::Call),
            "jr" | "c.jr" => if matches!(ops.trim(), "ra" | "x1") { (Flow::Ret, 0) } else { (Flow::IndirectJump, 0) },
            "jalr" => {
                let operands: Vec<&str> = ops.split(',').map(str::trim).collect();
                let destination = operands.first().copied().unwrap_or("");
                if matches!(destination, "zero" | "x0") {
                    let (base, offset) = match operands.as_slice() {
                        [_, base, offset] => (*base, parse_num(offset).unwrap_or(u64::MAX)),
                        [_, address] => address.split_once('(')
                            .and_then(|(offset, base)| base.strip_suffix(')').map(|base| (base, parse_num(offset).unwrap_or(u64::MAX))))
                            .unwrap_or((*address, 0)),
                        _ => ("", u64::MAX),
                    };
                    if matches!(base, "ra" | "x1") && offset == 0 { (Flow::Ret, 0) } else { (Flow::IndirectJump, 0) }
                } else {
                    (Flow::IndirectCall, 0)
                }
            }
            "c.jalr" => (Flow::IndirectCall, 0),
            "ebreak" | "c.ebreak" | "unimp" | "c.unimp" => (Flow::Stop, 0),
            _ if matches!(mn.trim_start_matches("c."), "beq" | "bne" | "blt" | "bge" | "bltu" | "bgeu" | "beqz" | "bnez" | "blez" | "bgez" | "bltz" | "bgtz" | "bgt" | "ble" | "bgtu" | "bleu") => relative(Flow::CondJump),
            _ => (Flow::Normal, 0),
            }
        },
        Arch::Mips32 | Arch::Mips64 => match mn {
            "jal" | "bal" => pick(Flow::Call, Flow::IndirectCall),
            "jalr" | "jalr.hb" => {
                let operands: Vec<&str> = ops.split(',').map(str::trim).collect();
                if matches!(operands.first().copied(), Some("$zero" | "$0")) {
                    if matches!(operands.get(1).copied(), Some("$ra" | "$31")) {
                        (Flow::Ret, 0)
                    } else {
                        (Flow::IndirectJump, 0)
                    }
                } else {
                    (Flow::IndirectCall, 0)
                }
            }
            "j" | "b" => pick(Flow::Jump, Flow::IndirectJump),
            "jr" | "jr.hb" => {
                let register = ops.split(',').next().unwrap_or("").trim();
                if matches!(register, "$ra" | "$31" | "ra" | "31") { (Flow::Ret, 0) } else { (Flow::IndirectJump, 0) }
            }
            "eret" | "deret" => (Flow::Ret, 0),
            "break" | "teq" | "tne" => (Flow::Stop, 0),
            _ if matches!(mn, "beq" | "bne" | "beqz" | "bnez" | "bgez" | "bgtz" | "blez" | "bltz" | "bgezal" | "bltzal" | "beql" | "bnel" | "bc1t" | "bc1f") => pick(Flow::CondJump, Flow::Normal),
            _ => (Flow::Normal, 0),
        },
        Arch::Ppc32 | Arch::Ppc64 => match mn {
            "blr" => (Flow::Ret, 0),
            "bctr" => (Flow::IndirectJump, 0),
            "bctrl" | "blrl" => (Flow::IndirectCall, 0),
            "bl" | "bla" => pick(Flow::Call, Flow::IndirectCall),
            "b" | "ba" => pick(Flow::Jump, Flow::IndirectJump),
            "trap" | "tw" | "td" => (Flow::Stop, 0),
            _ if mn.starts_with('b') && !mn.ends_with("ctr") && direct && matches!(mn.trim_end_matches(['+', '-']), "beq" | "bne" | "blt" | "bgt" | "ble" | "bge" | "bdnz" | "bdz" | "bso" | "bns" | "bc" | "bdnzt" | "bdnzf" | "bdzt" | "bdzf" | "bnl" | "bng" | "bun" | "bnu") => (Flow::CondJump, tgt),
            _ => (Flow::Normal, 0),
        },
        Arch::M68k => match mn.split('.').next().unwrap_or(mn) {
            "rts" | "rte" | "rtr" => (Flow::Ret, 0),
            "jsr" | "bsr" => pick(Flow::Call, Flow::IndirectCall),
            "jmp" => pick(Flow::Jump, Flow::IndirectJump),
            "bra" => pick(Flow::Jump, Flow::IndirectJump),
            "bcc" | "bcs" | "beq" | "bge" | "bgt" | "bhi" | "bhs" | "blo" | "ble" | "bls" | "blt" | "bmi" | "bne" | "bpl" | "bvc" | "bvs" | "bt" | "bf" => pick(Flow::CondJump, Flow::Normal),
            _ => (Flow::Normal, 0),
        },
        Arch::M680x => match mn {
            "rts" | "rti" => (Flow::Ret, 0),
            "puls" if ops.split(',').any(|register| register.trim() == "pc") => (Flow::Ret, 0),
            "pulu" if ops.split(',').any(|register| register.trim() == "pc") => (Flow::IndirectJump, 0),
            "tfr" if ops.split(',').nth(1).is_some_and(|register| register.trim() == "pc") => (Flow::IndirectJump, 0),
            "exg" if ops.split(',').any(|register| register.trim() == "pc") => (Flow::IndirectJump, 0),
            "jsr" | "bsr" | "lbsr" => pick(Flow::Call, Flow::IndirectCall),
            "jmp" | "bra" | "lbra" => pick(Flow::Jump, Flow::IndirectJump),
            "brn" => (Flow::Normal, 0),
            "swi" | "swi2" | "swi3" => (Flow::Stop, 0),
            "beq" | "bne" | "bhi" | "bls" | "bcc" | "bhs" | "bcs" | "blo"
            | "bvc" | "bvs" | "bpl" | "bmi" | "bge" | "blt" | "bgt" | "ble"
            | "lbeq" | "lbne" | "lbhi" | "lbls" | "lbcc" | "lbhs" | "lbcs" | "lblo"
            | "lbvc" | "lbvs" | "lbpl" | "lbmi" | "lbge" | "lblt" | "lbgt" | "lble"
            | "brset" | "brclr" => pick(Flow::CondJump, Flow::Normal),
            _ => (Flow::Normal, 0),
        },
        Arch::Bpf => {
            if mn == "exit" { return (Flow::Ret, 0); }
            // A source-register nibble of 1 marks a relative pseudo-call to
            // another BPF function; ordinary helper IDs are not addresses.
            if mn == "call" {
                let source_reg = if big { bytes.get(1).map(|b| *b & 0x0f) } else { bytes.get(1).map(|b| *b >> 4) };
                if bytes.len() >= 8 && source_reg == Some(1) {
                    if let Ok(immediate) = <[u8; 4]>::try_from(&bytes[4..8]) {
                        let raw = if big { i32::from_be_bytes(immediate) as i64 } else { i32::from_le_bytes(immediate) as i64 };
                        let target = (addr as i64).saturating_add(8).saturating_add(raw.saturating_mul(8));
                        if target >= 0 { return (Flow::Call, target as u64); }
                    }
                }
                return (Flow::IndirectCall, 0);
            }
            let is_branch = matches!(mn, "ja" | "ja32" | "jeq" | "jne" | "jneq" | "jgt" | "jge" | "jlt" | "jle" | "jset" | "jsge" | "jsgt" | "jsle" | "jslt" | "jlt32" | "jle32" | "jgt32" | "jge32" | "jeq32" | "jne32" | "jneq32" | "jset32" | "jslt32" | "jsle32" | "jsgt32" | "jsge32");
            if is_branch && bytes.len() >= 4 {
                let raw = if bytes.len() >= 4 {
                    if big { i16::from_be_bytes([bytes[2], bytes[3]]) as i64 } else { i16::from_le_bytes([bytes[2], bytes[3]]) as i64 }
                } else { 0 };
                let target = (addr as i64).saturating_add(8).saturating_add(raw.saturating_mul(8));
                if target >= 0 {
                    return (if matches!(mn, "ja" | "ja32") { Flow::Jump } else { Flow::CondJump }, target as u64);
                }
            }
            (Flow::Normal, 0)
        }
        Arch::Sparc32 | Arch::Sparc64 => match mn {
            "ret" | "retl" => (Flow::Ret, 0),
            "call" => pick(Flow::Call, Flow::IndirectCall),
            "jmpl" => {
                let ops = ops.replace(' ', "");
                if ops.ends_with(",%g0") && (ops.starts_with("%i7+") || ops.starts_with("%o7+")) {
                    (Flow::Ret, 0)
                } else if ops.ends_with(",%g0") {
                    (Flow::IndirectJump, 0)
                } else {
                    (Flow::IndirectCall, 0)
                }
            }
            _ if mn == "ba" || mn.starts_with("ba,") => pick(Flow::Jump, Flow::IndirectJump),
            _ if mn == "bn" || mn.starts_with("bn,") => (Flow::Normal, 0),
            "unimp" | "ta" => (Flow::Stop, 0),
            _ if mn.starts_with('b') || mn.starts_with("fb") || mn.starts_with("cb") => pick(Flow::CondJump, Flow::Normal),
            _ => (Flow::Normal, 0),
        },
        Arch::SysZ64 => match mn {
            "br" if matches!(ops.trim(), "%r14" | "r14") => (Flow::Ret, 0),
            "br" | "bcr" => (Flow::IndirectJump, 0),
            "brasl" | "bras" => pick(Flow::Call, Flow::IndirectCall),
            "basr" => (Flow::IndirectCall, 0),
            "j" | "jg" | "b" => pick(Flow::Jump, Flow::IndirectJump),
            "brc" | "brcl" if ops.trim_start().starts_with("15,") => pick(Flow::Jump, Flow::IndirectJump),
            "je" | "jne" | "jz" | "jnz" | "jh" | "jhe" | "jl" | "jle" | "jo" | "jno" | "jm" | "jnm" | "jp" | "jnp" | "jge" | "jgt" | "jlt" | "jnhe" | "jnh" | "jnl" | "jnle" | "brc" | "brcl" | "brct" | "brctg" => pick(Flow::CondJump, Flow::Normal),
            m if is_sysz_compare_branch(m) => pick(Flow::CondJump, Flow::Normal),
            "svc" | "trap" | "sigp" => (Flow::Stop, 0),
            _ => (Flow::Normal, 0),
        },
        _ => (Flow::Normal, 0),
    }
}

fn reg_width(r: &str) -> u8 {
    if r.starts_with('w') { 4 } else { 8 }
}

/// `adrp xN, 0xPAGE` followed by add/ldr/str using xN (and the `adrp; ldr; br` import stubs).
fn arm64_adrp(bin: &Binary, a: &Raw) -> Option<(Insn, usize)> {
    let page = last_target(&a.ops)?;
    let reg = first_reg(&a.ops).to_string();
    let rest = disasm(Arch::Arm64, false, bin.read(a.addr + 4, 12), a.addr + 4, 3);
    let n1 = rest.first()?;
    let base = |ops: &str| -> Option<(String, u64)> {
        // "[x16, #0x18]" or "[x16]"
        let i = ops.find('[')?;
        let inner = ops[i + 1..].split(']').next()?;
        let mut it = inner.split(',');
        let b = it.next()?.trim().to_string();
        let off = it.next().and_then(parse_num).unwrap_or(0);
        Some((b, off))
    };
    let mut insn = Insn { len: 4, flow: Flow::Normal, target: 0, mem: 0, mem_size: 0, imm: 0, is_lea: false, is_write: false };
    if n1.mnemonic == "add" {
        let parts: Vec<&str> = n1.ops.split(',').map(|s| s.trim()).collect();
        if parts.len() >= 3 && parts[1] == reg && !parts[2].starts_with('x') && !parts[2].starts_with('w') {
            if let Some(off) = parse_num(parts[2]) {
                let t = page.wrapping_add(off);
                if bin.is_mapped(t) { insn.imm = t; insn.is_lea = true; }
            }
        }
    } else if n1.mnemonic.starts_with("ldr") || n1.mnemonic.starts_with("str") {
        if let Some((b, off)) = base(&n1.ops) {
            if b == reg {
                let t = page.wrapping_add(off);
                if bin.is_mapped(t) {
                    insn.mem = t;
                    insn.mem_size = reg_width(first_reg(&n1.ops));
                    insn.is_write = n1.mnemonic.starts_with("str");
                }
                // import stub: adrp; ldr xM,[xN,#off]; (add xN,xN,#off;) br xM
                if n1.mnemonic == "ldr" && !insn.is_write && insn.mem != 0 {
                    let dest = first_reg(&n1.ops).to_string();
                    let mut k = 1;
                    if rest.get(k).map(|r| r.mnemonic == "add").unwrap_or(false) { k += 1; }
                    if let Some(br) = rest.get(k) {
                        if br.mnemonic == "br" && br.ops.trim() == dest {
                            insn.flow = Flow::IndirectJump;
                            insn.len = (4 * (k + 2)) as u8;
                        }
                    }
                }
            }
        }
    }
    Some((insn, insn.len as usize))
}

/// Arch-neutral summary of the instruction at `addr`.
pub fn decode_info(bin: &Binary, addr: u64) -> Option<Insn> {
    let a = one(bin, addr)?;
    if a.len == 0 {
        return None;
    }
    if bin.arch == Arch::Arm64 && a.mnemonic == "adrp" {
        if let Some((i, _)) = arm64_adrp(bin, &a) {
            return Some(i);
        }
    }
    let (mut flow, target) = classify(bin.arch_at(addr), bin.big_endian, &a.mnemonic, &a.ops, a.addr, &a.bytes);
    // A direct B in the final IT slot is conditional even when decoding it
    // independently yields an unconditional mnemonic.
    if flow == Flow::Jump && thumb_it_state_at(bin, addr).is_some() {
        flow = Flow::CondJump;
    }
    if flow == Flow::Ret && thumb_it_state_at(bin, addr).is_some() {
        flow = Flow::CondRet;
    }
    if matches!(flow, Flow::Call | Flow::IndirectCall) && thumb_it_state_at(bin, addr).is_some() {
        flow = Flow::CondCall;
    }
    let mut mem = 0;
    let mut mem_size = 0;
    let mut imm = 0;
    let mut is_lea = false;
    let m = a.mnemonic.as_str();
    // PC-relative literal loads and address formation
    if matches!(bin.arch, Arch::Arm64 | Arch::Arm32 | Arch::Thumb) && (m.starts_with("ldr")) && !a.ops.contains('[') {
        if let Some(t) = last_target(&a.ops) {
            if bin.is_mapped(t) {
                mem = t;
                let base = m.split('.').next().unwrap_or(m);
                mem_size = if base.starts_with("ldrsb") || base.starts_with("ldrb") { 1 }
                    else if base.starts_with("ldrsh") || base.starts_with("ldrh") { 2 }
                    else if matches!(bin.arch_at(addr), Arch::Arm32 | Arch::Thumb) { 4 }
                    else { reg_width(first_reg(&a.ops)) };
            }
        }
    }
    if bin.arch == Arch::Arm64 && m == "adr" {
        if let Some(t) = last_target(&a.ops) {
            if bin.is_mapped(t) { imm = t; is_lea = true; }
        }
    }
    if matches!(bin.arch, Arch::Arm32 | Arch::Thumb) && matches!(m, "adr" | "adr.w") {
        if let Some(t) = last_target(&a.ops) {
            if bin.is_mapped(t) { imm = t; is_lea = true; }
        }
    }
    Some(Insn { len: a.len as u8, flow, target, mem, mem_size, imm, is_lea, is_write: false })
}

// ------------------------------------------------------------------ tokens

fn is_reg(arch: Arch, t: &str) -> bool {
    let t = t.trim_start_matches('{').trim_end_matches('}');
    let b = t.as_bytes();
    if b.is_empty() { return false; }
    match arch {
        Arch::Arm64 => {
            matches!(t, "sp" | "wsp" | "xzr" | "wzr" | "lr" | "fp" | "pc") || (b.len() >= 2 && matches!(b[0], b'x' | b'w' | b'v' | b'q' | b'd' | b's' | b'h' | b'b') && t[1..].chars().all(|c| c.is_ascii_digit()))
        }
        Arch::Arm32 | Arch::Thumb => matches!(t, "sp" | "lr" | "pc" | "fp" | "ip" | "sb" | "sl" | "cpsr" | "spsr") || (b.len() >= 2 && matches!(b[0], b'r' | b'd' | b'q' | b's') && t[1..].chars().all(|c| c.is_ascii_digit())),
        Arch::RiscV32 | Arch::RiscV64 => matches!(t, "zero" | "ra" | "sp" | "gp" | "tp") || (b.len() >= 2 && matches!(b[0], b'a' | b't' | b's' | b'x' | b'f') && t[1..].chars().all(|c| c.is_ascii_digit())) || (t.len() == 3 && t.starts_with("fa") || t.starts_with("ft") || t.starts_with("fs")),
        Arch::Mips32 | Arch::Mips64 => b[0] == b'$',
        Arch::Ppc32 | Arch::Ppc64 => (b.len() >= 2 && matches!(b[0], b'r' | b'f' | b'v' | b'c') && t[1..].chars().all(|c| c.is_ascii_digit())) || t.starts_with("cr"),
        Arch::M68k => matches!(t, "sp" | "pc" | "sr" | "ccr") || (b.len() == 2 && matches!(b[0], b'd' | b'a') && b[1].is_ascii_digit()),
        Arch::M680x => matches!(t, "a" | "b" | "d" | "cc" | "dp" | "x" | "y" | "u" | "s" | "pc"),
        Arch::Sparc32 | Arch::Sparc64 => matches!(t, "sp" | "fp" | "pc" | "%g0" | "%sp" | "%fp") || t.starts_with('%'),
        Arch::SysZ64 => b.len() >= 2 && matches!(b[0], b'r' | b'f' | b'a') && t[1..].chars().all(|c| c.is_ascii_digit()),
        Arch::Bpf => b.len() >= 2 && b[0] == b'r' && t[1..].chars().all(|c| c.is_ascii_digit()) && t[1..].parse::<u8>().is_ok_and(|n| n <= 10),
        _ => false,
    }
}

/// Coloured tokens for one instruction. Branch targets and addresses that have names are replaced by the name.
pub fn tokens(bin: &Binary, a: &Raw, names: &crate::code::NameTable, fused: Option<u64>) -> Vec<Token> {
    let mut out = vec![];
    if let Some(slot) = fused {
        out.push(Token { text: format!("{:<7}", "br"), kind: Tok::Mnemonic, target: None });
        out.push(Token { text: "[".into(), kind: Tok::Punct, target: None });
        match names.get(&slot) {
            Some((n, k)) => out.push(Token { text: n.clone(), kind: Tok::Name(*k), target: Some(slot) }),
            None => out.push(Token { text: format!("{slot:X}h"), kind: Tok::Number, target: Some(slot) }),
        }
        out.push(Token { text: "]".into(), kind: Tok::Punct, target: None });
        return out;
    }
    out.push(Token { text: format!("{:<7}", a.mnemonic), kind: Tok::Mnemonic, target: None });
    let _ = bin;
    let s = a.ops.as_str();
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut Vec<Token>| {
        if cur.is_empty() { return; }
        let t = std::mem::take(cur);
        let bare = t.trim_start_matches('#');
        if t.contains('-') {
            out.push(Token { text: t, kind: Tok::Number, target: None });
        } else if let Some(v) = parse_num(&t) {
            if let Some((n, k)) = names.get(&v) {
                out.push(Token { text: n.clone(), kind: Tok::Name(*k), target: Some(v) });
            } else if t.contains("0x") && v > 0x1000 {
                out.push(Token { text: format!("{}{:X}h", if t.starts_with('#') { "#" } else { "" }, v), kind: Tok::Number, target: Some(v) });
            } else {
                out.push(Token { text: t, kind: Tok::Number, target: None });
            }
        } else if is_reg(bin.arch, bare) {
            out.push(Token { text: t, kind: Tok::Register, target: None });
        } else if matches!(t.as_str(), "lsl" | "lsr" | "asr" | "ror" | "sxtw" | "uxtw" | "sxtb" | "uxtb" | "sxth" | "uxth" | "msl" | "rrx" | "ptr") {
            out.push(Token { text: t, kind: Tok::Keyword, target: None });
        } else {
            out.push(Token { text: t, kind: Tok::Plain, target: None });
        }
    };
    for ch in s.chars() {
        if matches!(ch, ',' | '[' | ']' | '{' | '}' | '(' | ')' | '!' | ' ') {
            flush(&mut cur, &mut out);
            out.push(Token { text: ch.to_string(), kind: Tok::Punct, target: None });
        } else {
            cur.push(ch);
        }
    }
    flush(&mut cur, &mut out);
    out
}

/// Text of an instruction for search and export.
pub fn text(a: &Raw) -> String {
    if a.ops.is_empty() { a.mnemonic.clone() } else { format!("{} {}", a.mnemonic, a.ops) }
}

#[cfg(test)]
mod arm_vfp_immediate_tests {
    use super::{arm_vfp_immediate, Arch};

    #[test]
    fn vfp_immediate_decodes_arm_thumb_and_byte_order() {
        let single = 0xeeb7_0a00u32; // vmov.f32 s0, #1.0
        let double = 0xeeb8_0b04u32; // vmov.f64 d0, #-2.5
        let a = arm_vfp_immediate(Arch::Arm32, false, &single.to_le_bytes(), 0x1000).unwrap();
        assert_eq!(a.mnemonic, "vmov.f32");
        assert_eq!(a.ops, "s0, #1.0");
        let b = arm_vfp_immediate(Arch::Arm32, true, &double.to_be_bytes(), 0x1000).unwrap();
        assert_eq!(b.ops, "d0, #-2.5");
        let bytes = [(double >> 16) as u16, double as u16].map(u16::to_le_bytes).concat();
        let c = arm_vfp_immediate(Arch::Thumb, false, &bytes, 0x1000).unwrap();
        assert_eq!(c.ops, b.ops);
        assert!(arm_vfp_immediate(Arch::Arm32, false, &0x0eb8_0b04u32.to_le_bytes(), 0x1000).is_none());
    }
}
