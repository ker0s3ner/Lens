//! Front-end for the decompiler on non-x86 CPUs (ARM64, ARM, RISC-V, MIPS, PowerPC).
//!
//! It reads the Capstone text of each instruction, runs it symbolically exactly like the x86 path does
//! (registers become expressions, stack slots become locals) and hands the same `BlockOut`s to the shared
//! liveness / structuring / printing stages. It covers the integer core of each instruction set; anything
//! else becomes a visible `__mnemonic(...)` intrinsic so nothing is dropped silently.

use super::*;
use crate::analysis::decode_info;
use crate::loader::Arch;
use crate::multiarch;
use iced_x86::ConditionCode as CC;

const ZERO: u8 = 254;
// Synthetic front-end registers for MIPS' implicit HI/LO multiply-divide pair.
const MIPS_HI: u8 = 252;
const MIPS_LO: u8 = 253;

pub(super) fn rv_float_register_index(name: &str) -> Option<u8> {
    if let Some(index) = name.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 32) {
        return Some(index);
    }
    let (prefix, suffix) = if let Some(n) = name.strip_prefix("ft") { ("ft", n) }
        else if let Some(n) = name.strip_prefix("fs") { ("fs", n) }
        else if let Some(n) = name.strip_prefix("fa") { ("fa", n) }
        else { return None; };
    let index = suffix.parse::<u8>().ok()?;
    match prefix {
        "ft" if index < 8 => Some(index),
        "ft" if (8..=11).contains(&index) => Some(index + 20),
        "fs" if index < 2 => Some(index + 8),
        "fs" if (2..=11).contains(&index) => Some(index + 16),
        "fa" if index < 8 => Some(index + 10),
        _ => None,
    }
}

fn float_abi_type_width(ty: &str) -> Option<u16> {
    let ty = ty.split_whitespace().filter(|part| !matches!(*part, "const" | "volatile" | "restrict")).collect::<Vec<_>>().join(" ");
    if ty.contains('*') { return None; }
    match ty.as_str() {
        "_Float16" | "__fp16" => Some(16),
        "float" | "_Float32" => Some(32),
        "double" | "_Float64" => Some(64),
        "long double" | "_Float128" => Some(128),
        _ => None,
    }
}

fn integer_abi_type_width(ty: &str, word_bytes: u8) -> Option<u16> {
    let ty = ty.split_whitespace()
        .filter(|part| !matches!(*part, "const" | "volatile" | "restrict"))
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    if ty.contains('*') { return Some(u16::from(word_bytes) * 8); }
    match ty.as_str() {
        "bool" | "_bool" | "char" | "signed char" | "unsigned char" | "int8_t" | "uint8_t" | "byte" => Some(8),
        "short" | "short int" | "signed short" | "signed short int" | "unsigned short" | "unsigned short int" | "int16_t" | "uint16_t" | "wchar_t" | "char16_t" => Some(16),
        "int" | "signed" | "signed int" | "unsigned" | "unsigned int" | "int32_t" | "uint32_t" | "float" => Some(32),
        "long" | "long int" | "signed long" | "signed long int" | "unsigned long" | "unsigned long int" | "size_t" | "ssize_t" | "uintptr_t" | "intptr_t" => Some(u16::from(word_bytes) * 8),
        "long long" | "long long int" | "signed long long" | "signed long long int" | "unsigned long long" | "unsigned long long int" | "int64_t" | "uint64_t" | "double" => Some(64),
        "long double" | "__int128" | "unsigned __int128" | "int128_t" | "uint128_t" => Some(128),
        _ => None,
    }
}

pub(super) fn float_abi_supports_type(float_abi: u8, ty: &str) -> bool {
    let Some(width) = float_abi_type_width(ty) else { return false; };
    width <= match float_abi & 0x6 { 0x2 => 32, 0x4 => 64, 0x6 => 128, _ => 0 }
}

pub(super) enum TypedArgLocation {
    Register(u8),
    Stack(i64),
}

pub(super) fn typed_argument_locations(abi: &Abi, params: &[(String, String)]) -> Vec<Option<TypedArgLocation>> {
    let (mut integer, mut float) = (0usize, 0usize);
    let mut stack_offset = 0usize;
    let word = usize::from(abi.word_bytes.max(1));
    let aarch64 = abi.names.get(32).is_some_and(|name| name == "v0");
    let aarch32 = abi.names.get(16).is_some_and(|name| name == "s0");
    params.iter().map(|(ty, _)| {
        let base_ty = ty.trim_start_matches("const ").trim_start_matches("volatile ").trim();
        if base_ty.starts_with("struct ") || base_ty.starts_with("union ") {
            return None; // aggregate flattening requires the imported field layout
        }
        let float_width = float_abi_type_width(ty);
        if abi.hard_float && matches!(float_width, Some(16 | 32 | 64 | 128)) && float_abi_supports_type(abi.float_abi, ty) {
            if aarch32 && matches!(float_width, Some(16 | 32 | 64)) {
                let slots = if float_width == Some(64) { 2 } else { 1 };
                if slots == 2 { float = (float + 1) & !1; }
                if float.saturating_add(slots) <= abi.float_args.len() {
                    let reg = abi.float_args[float];
                    float += slots;
                    return Some(TypedArgLocation::Register(reg));
                }
                // AAPCS32 VFP allocation closes once a candidate cannot be
                // placed; later scalar FP arguments use the shared stack area.
                float = abi.float_args.len();
                let width = usize::from(float_width.unwrap_or(32) / 8).max(4);
                let align = if width >= 8 { 8 } else { 4 };
                stack_offset = stack_offset.saturating_add(align - 1) & !(align - 1);
                let offset = stack_offset;
                stack_offset = stack_offset.saturating_add(width);
                return Some(TypedArgLocation::Stack(offset as i64));
            }
            if float < abi.float_args.len() {
                let reg = abi.float_args[float];
                float += 1;
                return Some(TypedArgLocation::Register(reg));
            }
            if aarch64 {
                let width = usize::from(float_width.unwrap_or(64) / 8);
                let size = width.max(8);
                let align = if width >= 16 { 16 } else { 8 };
                stack_offset = stack_offset.saturating_add(align - 1) & !(align - 1);
                let offset = stack_offset;
                stack_offset = stack_offset.saturating_add(size);
                return Some(TypedArgLocation::Stack(offset as i64));
            }
        }
        // A value wider than XLEN can consume multiple integer registers on
        // RV32 (or a register pair on RV64 for quad). This mapper deliberately
        // declines it rather than assigning the whole value to one register.
        if float_width.is_some_and(|width| width > u16::from(abi.word_bytes) * 8) {
            return None;
        }
        if integer_abi_type_width(ty, abi.word_bytes)
            .is_some_and(|width| width > u16::from(abi.word_bytes) * 8)
        {
            return None;
        }
        if integer < abi.args.len() {
            let reg = abi.args[integer];
            integer += 1;
            return Some(TypedArgLocation::Register(reg));
        }
        let offset = stack_offset;
        stack_offset = stack_offset.saturating_add(word);
        Some(TypedArgLocation::Stack(offset as i64))
    }).collect()
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct R {
    i: u8,
    w: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ppc_masks_follow_most_significant_bit_numbering() {
        assert_eq!(ppc_mask(0, 3), Some(0xF000_0000u64 as i64));
        assert_eq!(ppc_mask(28, 3), Some(0xF000_000Fu64 as i64));
        assert_eq!(ppc_mask(32, 0), None);
    }

    #[test]
    fn parses_a64_vector_registers_and_names_them() {
        let r = parse_reg(Fam::A64, "v7.4s").expect("vector register");
        assert_eq!(r.i, 39);
        assert_eq!(r.w, 16);
        assert_eq!(abi_for(Arch::Arm64).names[r.i as usize], "v7");
    }

    #[test]
    fn m68k_uses_data_and_address_registers_with_stack_arguments() {
        assert_eq!(parse_reg(Fam::M68k, "d0"), Some(R { i: 0, w: 4 }));
        assert_eq!(parse_reg(Fam::M68k, "a6"), Some(R { i: 14, w: 4 }));
        assert_eq!(parse_reg(Fam::M68k, "sp"), Some(R { i: 15, w: 4 }));
        let abi = abi_for(Arch::M68k);
        assert_eq!(abi.ret, 0);
        assert_eq!(abi.sp, 15);
        assert!(abi.args.is_empty());
    }

    #[test]
    fn m68k_link_accounts_for_saved_frame_pointer_in_stack_pass() {
        assert_eq!(
            sp_delta(Fam::M68k, "link.w", &["a6".into(), "-4".into()]),
            -8
        );
    }

    #[test]
    fn m68k_parses_percent_prefixed_parenthesized_addressing() {
        let ops = vec!["(%a0)".to_string()];
        let (mem, used) = parse_mem(Fam::M68k, &ops, 0).expect("m68k indirect address");
        assert_eq!(used, 1);
        assert_eq!(mem.base, R { i: 8, w: 4 });
        assert_eq!(mem.disp, 0);
    }

    #[test]
    fn m68k_size_suffixes_normalize_before_dispatch() {
        assert_eq!(base_mnemonic("add.l"), "add");
        assert_eq!(base_mnemonic("cmpi.w"), "cmpi");
        assert_eq!(base_mnemonic("ext.b"), "ext");
        assert_eq!(base_mnemonic("moveq"), "moveq");
        assert_eq!(base_mnemonic("vadd.f32"), "vadd");
        assert_eq!(base_mnemonic("fsub.f64"), "fsub");
    }

    #[test]
    fn m68k_ext_promotes_signed_values_before_addition() {
        use crate::analysis::{analyze, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        for (extend_to_long, expected) in [(false, "return 0x12350002;"), (true, "return 2;")] {
            // move.l #$123400fe,d0; ext.w d0 (low word becomes $fffe)
            let mut code = vec![0x20, 0x3c, 0x12, 0x34, 0x00, 0xfe, 0x48, 0x80];
            if extend_to_long {
                code.extend_from_slice(&[0x48, 0xc0]); // ext.l d0
            }
            code.extend_from_slice(&[0x58, 0x80, 0x4e, 0x75]); // addq.l #4,d0; rts
            let bin = raw_binary(&RawSpec {
                path: "m68k-ext".into(), name: "m68k-ext".into(), arch: Arch::M68k,
                big: true, segs: vec![(0x1000, code)], entry: Some(0x1000), format: "test".into(),
            });
            let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
            let an = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
            let f = &an.functions[&0x1000];
            let text = render_text(&decompile(&bin, &an, &an.names, f, crate::detect::CallConv::SysV64, ""));
            assert!(text.contains(expected), "expected {expected} in:\n{text}");
        }
    }

    #[test]
    fn native_register_width_matches_each_risc_architecture_mode() {
        let cases = [
            (Arch::RiscV32, Fam::Rv, "a0", 4),
            (Arch::RiscV64, Fam::Rv, "a0", 8),
            (Arch::Mips32, Fam::Mips, "$a0", 4),
            (Arch::Mips64, Fam::Mips, "$a0", 8),
            (Arch::Ppc32, Fam::Ppc, "r3", 4),
            (Arch::Ppc64, Fam::Ppc, "r3", 8),
        ];

        for (arch, family, name, width) in cases {
            ABI.with(|abi| *abi.borrow_mut() = Some(abi_for(arch)));
            assert_eq!(parse_reg(family, name).map(|reg| reg.w), Some(width), "{arch:?} {name}");
        }
        ABI.with(|abi| *abi.borrow_mut() = None);
    }

    #[test]
    fn a64_float_minmax_dispatches_to_named_helpers() {
        assert_eq!(a64_float_minmax_helper("fmin"), Some("fmin"));
        assert_eq!(a64_float_minmax_helper("fmax"), Some("fmax"));
        assert_eq!(a64_float_minmax_helper("fadd"), None);
    }

    #[test]
    fn a64_neon_bsl_fixture_decodes_as_expected() {
        let decoded = multiarch::disasm(Arch::Arm64, false, &[0x20, 0x1C, 0x62, 0x6E], 0x1000, 1);
        assert_eq!(decoded.first().map(|x| (x.mnemonic.as_str(), x.ops.as_str())), Some(("bsl", "v0.16b, v1.16b, v2.16b")));
    }

    #[test]
    fn unsigned_compare_families_keep_unsigned_operator() {
        assert_eq!(compare_operator("slt"), "<");
        assert_eq!(compare_operator("slti"), "<");
        assert_eq!(compare_operator("sltu"), "<u");
        assert_eq!(compare_operator("sltiu"), "<u");
    }
}

fn base_mnemonic(mn: &str) -> &str {
    mn.trim_end_matches(".aqrl")
        .trim_end_matches(".aq")
        .trim_end_matches(".rl")
        .trim_end_matches(".s")
        .trim_end_matches(".d")
        .trim_end_matches(".f32")
        .trim_end_matches(".f64")
        .trim_end_matches(".s32")
        .trim_end_matches(".u32")
        .trim_end_matches(".i32")
        .trim_end_matches(".b")
        .trim_end_matches(".w")
        .trim_end_matches(".l")
        .trim_end_matches(".q")
        .trim_end_matches(".n")
}

fn a64_float_minmax_helper(mn: &str) -> Option<&'static str> {
    match mn {
        "fmin" => Some("fmin"),
        "fmax" => Some("fmax"),
        _ => None,
    }
}

fn compare_operator(mn: &str) -> &'static str {
    if matches!(mn, "sltu" | "sltiu") { "<u" } else { "<" }
}

fn unsigned_operands(width: u8, left: Ex, right: Ex) -> (Ex, Ex) {
    let ty = match width { 0 | 1 => "uint8_t", 2 => "uint16_t", 3 | 4 => "uint32_t", _ => "uint64_t" };
    (Ex::Cast(ty, Box::new(left)), Ex::Cast(ty, Box::new(right)))
}

fn rv_word_arithmetic(operator: &'static str, left: Ex, right: Ex) -> Ex {
    let (left, right) = unsigned_operands(4, left, right);
    Ex::Cast("int32_t", Box::new(bin(operator, left, right)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fam {
    A64,
    A32,
    Rv,
    Mips,
    Ppc,
    M68k,
}

fn fam(a: Arch) -> Fam {
    match a {
        Arch::Arm64 => Fam::A64,
        Arch::Arm32 | Arch::Thumb => Fam::A32,
        Arch::RiscV32 | Arch::RiscV64 => Fam::Rv,
        Arch::Mips32 | Arch::Mips64 => Fam::Mips,
        Arch::M68k => Fam::M68k,
        _ => Fam::Ppc,
    }
}

const RV: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6",
];
const MIPS: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra",
];

pub fn abi_for(arch: Arch) -> Abi {
    if arch == Arch::Bpf {
        return Abi {
            names: (0..=10).map(|i| format!("r{i}")).collect(),
            word_bytes: 8,
            ret: 0,
            integer_ret: 0,
            sp: 10,
            args: (1..=5).collect(),
            float_args: vec![],
            hard_float: false,
            float_abi: 0,
            caller_saved: (0..=5).collect(),
            callee_saved: (6..=9).collect(),
            x86: false,
        };
    }
    let (names, ret, sp, args, caller, callee): (Vec<String>, u8, u8, Vec<u8>, Vec<u8>, Vec<u8>) = match fam(arch) {
        Fam::A64 => {
            let mut n: Vec<String> = (0..29).map(|i| format!("x{i}")).collect();
            n.extend(["fp".into(), "lr".into(), "sp".into()]);
            n.extend((0..32).map(|i| format!("v{i}")));
            // Vector lanes are invalidated conservatively: Lens tracks whole
            // registers, while AAPCS64 preserves only the low 64 bits of v8–v15.
            (n, 0, 31, (0..8).collect(), (0..=17).chain(32..64).collect(), (19..=30).collect())
        }
        Fam::A32 => {
            let mut n: Vec<String> = (0..11).map(|i| format!("r{i}")).collect();
            n.extend(["fp", "ip", "sp", "lr", "pc"].map(String::from));
            n.extend((0..32).map(|i| format!("s{i}")));
            n.extend((16..32).map(|i| format!("d{i}")));
            (n, 0, 13, (0..4).collect(), (vec![0, 1, 2, 3, 12]).into_iter().chain(16..32).chain(48..64).collect(), (4..=11).chain([14]).chain(32..48).collect())
        }
        Fam::Rv => {
            let mut names = RV.map(String::from).to_vec();
            names.extend((0..32).map(|i| format!("f{i}")));
            (names, 10, 2, (10..18).collect(), [1, 5, 6, 7, 28, 29, 30, 31].into_iter().chain(10..18).chain(64..96).collect(), [8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27].to_vec())
        }
        Fam::Mips => {
            let mut n = MIPS.map(String::from).to_vec();
            let args = if arch == Arch::Mips64 {
                n[8..12].clone_from_slice(&["a4".into(), "a5".into(), "a6".into(), "a7".into()]);
                n[12..16].clone_from_slice(&["t0".into(), "t1".into(), "t2".into(), "t3".into()]);
                (4..12).collect()
            } else {
                (4..8).collect()
            };
            (n, 2, 29, args, (1..=15).chain([24, 25, 31]).collect(), (16..=23).chain([30]).collect())
        }
        Fam::Ppc => {
            let mut n: Vec<String> = (0..32).map(|i| format!("r{i}")).collect();
            n[1] = "sp".into();
            (n, 3, 1, (3..11).collect(), (3..=12).collect(), (14..=31).collect())
        }
        Fam::M68k => {
            let mut n: Vec<String> = (0..8).map(|i| format!("d{i}")).collect();
            n.extend((0..8).map(|i| if i == 7 { "sp".into() } else { format!("a{i}") }));
            (n, 0, 15, vec![], vec![0, 1, 8, 9], (2..=7).chain(10..15).collect())
        }
    };
    let aarch64 = arch == Arch::Arm64;
    let aarch32 = matches!(arch, Arch::Arm32 | Arch::Thumb);
    let float_args = if aarch64 { (32..40).collect() } else if aarch32 { (16..32).collect() } else { vec![] };
    Abi {
        names,
        word_bytes: (arch.bits() / 8) as u8,
        ret,
        integer_ret: ret,
        sp,
        args,
        float_args,
        hard_float: aarch64,
        float_abi: if aarch64 { 0x6 } else { 0 },
        caller_saved: caller,
        callee_saved: callee,
        x86: false,
    }
}

fn parse_imm(s: &str) -> Option<i64> {
    let t = s.trim().trim_start_matches('#');
    let (neg, t) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t),
    };
    let v = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("$")) { i64::from_str_radix(h, 16).ok().or_else(|| u64::from_str_radix(h, 16).ok().map(|x| x as i64))? } else { t.parse::<i64>().ok()? };
    Some(if neg { v.wrapping_neg() } else { v })
}

fn ppc_mask(mb: u32, me: u32) -> Option<i64> {
    if mb >= 32 || me >= 32 { return None; }
    Some(if mb <= me {
        (((1u64 << (me - mb + 1)) - 1) << (31 - me)) as i64
    } else {
        (((1u64 << (32 - mb)) - 1) | (((1u64 << (me + 1)) - 1) << (31 - me))) as i64
    })
}

fn parse_reg(f: Fam, tok: &str) -> Option<R> {
    let native_width = ABI.with(|abi| abi.borrow().as_ref().map(|a| a.word_bytes).unwrap_or(4));
    let t = tok.trim().trim_start_matches('%').trim_end_matches('!').split('.').next().unwrap_or(tok.trim());
    let num = |p: &str, max: u8| t.strip_prefix(p).and_then(|d| if d.is_empty() || !d.chars().all(|c| c.is_ascii_digit()) { None } else { d.parse::<u8>().ok() }).filter(|n| *n <= max);
    match f {
        Fam::A64 => match t {
            "sp" | "wsp" => Some(R { i: 31, w: if t == "wsp" { 4 } else { 8 } }),
            "xzr" => Some(R { i: ZERO, w: 8 }),
            "wzr" => Some(R { i: ZERO, w: 4 }),
            "fp" => Some(R { i: 29, w: 8 }),
            "lr" => Some(R { i: 30, w: 8 }),
            _ => num("x", 30).map(|i| R { i, w: 8 })
                .or_else(|| num("w", 30).map(|i| R { i, w: 4 }))
                .or_else(|| num("v", 31).map(|i| R { i: 32 + i, w: 16 })),
        },
        Fam::A32 => match t {
            "sp" => Some(R { i: 13, w: 4 }),
            "lr" => Some(R { i: 14, w: 4 }),
            "pc" => Some(R { i: 15, w: 4 }),
            "fp" => Some(R { i: 11, w: 4 }),
            "ip" => Some(R { i: 12, w: 4 }),
            "sl" => Some(R { i: 10, w: 4 }),
            "sb" => Some(R { i: 9, w: 4 }),
            _ => num("r", 15).map(|i| R { i, w: 4 })
                .or_else(|| num("s", 31).map(|i| R { i: 16 + i, w: 4 }))
                .or_else(|| num("d", 31).map(|i| if i < 16 { R { i: 16 + i * 2, w: 8 } } else { R { i: 48 + i - 16, w: 8 } })),
        },
        Fam::Rv => RV.iter().position(|n| *n == t).map(|i| R { i: if i == 0 { ZERO } else { i as u8 }, w: native_width })
            .or_else(|| rv_float_register_index(t).map(|i| R { i: 64 + i, w: 8 }))
            .or_else(|| if t == "fp" { Some(R { i: 8, w: native_width }) } else { num("x", 31).map(|i| R { i: if i == 0 { ZERO } else { i }, w: native_width }) }),
        Fam::Mips => {
            if !t.starts_with('$') {
                return None;
            }
            let t = t.trim_start_matches('$');
            if let Some(i) = t.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 32) {
                return Some(R { i: 64 + i, w: 8 });
            }
            ABI.with(|abi| {
                abi.borrow().as_ref().and_then(|a| a.names.iter().position(|n| n == t))
                    .or_else(|| MIPS.iter().position(|n| *n == t))
                    .or_else(|| (t == "s8").then_some(30))
            }).map(|i| R { i: if i == 0 { ZERO } else { i as u8 }, w: native_width })
        }
        Fam::Ppc => num("r", 31).map(|i| R { i, w: native_width }),
        Fam::M68k => {
            let t = t.to_ascii_lowercase();
            t.strip_prefix('d').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 8).map(|i| R { i, w: 4 })
                .or_else(|| t.strip_prefix('a').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 8).map(|i| R { i: 8 + i, w: 4 }))
                .or_else(|| (t == "sp").then_some(R { i: 15, w: 4 }))
        }
    }
}

/// Split operands at top-level commas.
fn split_ops(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut depth = 0;
    for c in s.chars() {
        match c {
            '[' | '{' | '(' => { depth += 1; cur.push(c) }
            ']' | '}' | ')' => { depth -= 1; cur.push(c) }
            ',' if depth == 0 => { out.push(cur.trim().to_string()); cur.clear() }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn mips_fcc_index(ops: &[String]) -> u8 {
    ops.iter().find_map(|op| {
        let token = op.trim().trim_start_matches('$');
        token.strip_prefix("fcc")?.parse::<u8>().ok().filter(|n| *n < 8)
    }).unwrap_or(0)
}

/// Stable Linux eBPF helper IDs from `linux/bpf.h`. Unknown IDs are left as
/// raw calls because helper numbering is kernel ABI, not an ELF property.
fn bpf_helper_name(id: i64) -> Option<&'static str> {
    Some(match id {
        1 => "bpf_map_lookup_elem",
        2 => "bpf_map_update_elem",
        3 => "bpf_map_delete_elem",
        4 => "bpf_probe_read",
        5 => "bpf_ktime_get_ns",
        6 => "bpf_trace_printk",
        7 => "bpf_get_prandom_u32",
        8 => "bpf_get_smp_processor_id",
        12 => "bpf_tail_call",
        14 => "bpf_get_current_pid_tgid",
        15 => "bpf_get_current_uid_gid",
        16 => "bpf_get_current_comm",
        25 => "bpf_perf_event_output",
        35 => "bpf_probe_read_str",
        45 => "bpf_skb_load_bytes",
        113 => "bpf_ringbuf_output",
        130 => "bpf_ringbuf_reserve",
        131 => "bpf_ringbuf_submit",
        132 => "bpf_ringbuf_discard",
        133 => "bpf_ringbuf_query",
        _ => return None,
    })
}

#[derive(Clone, Debug)]
struct M {
    base: R,
    disp: i64,
    idx: Option<(R, u32)>,
    pre: bool,
    post: Option<i64>,
}

fn parse_mem(f: Fam, ops: &[String], k: usize) -> Option<(M, usize)> {
    let t = ops.get(k)?;
    if let Some(open) = t.find('(') {
        // imm(reg) — MIPS, RISC-V, PowerPC
        let disp = if open == 0 { 0 } else { parse_imm(&t[..open])? };
        let base = parse_reg(f, t[open + 1..].trim_end_matches(')'))?;
        return Some((M { base, disp, idx: None, pre: false, post: None }, 1));
    }
    let inner = t.strip_prefix('[')?;
    let (body, tail) = inner.split_once(']')?;
    // Capstone prints eBPF memory operands as `[r10 - 0xc]` rather than the
    // comma-separated base/index form used by ARM and other bracketed ISAs.
    if f == Fam::Ppc && body.starts_with('r') && body.contains(' ') {
        let mut parts = body.split_whitespace();
        let base = parse_reg(f, parts.next()?)?;
        let sign = parts.next().unwrap_or("");
        let value = parts.next().and_then(parse_imm).unwrap_or(0);
        let disp = match sign { "-" => value.saturating_neg(), "+" => value, _ => 0 };
        if parts.next().is_none() {
            return Some((M { base, disp, idx: None, pre: tail.contains('!'), post: None }, 1));
        }
    }
    let parts: Vec<&str> = body.split(',').map(|s| s.trim()).collect();
    let base = parse_reg(f, parts[0])?;
    let mut disp = 0;
    let mut idx = None;
    if let Some(p) = parts.get(1) {
        if let Some(r) = parse_reg(f, p.trim_start_matches('-')) {
            let sh = parts.get(2).and_then(|s| s.split_whitespace().last()).and_then(|x| parse_imm(x)).unwrap_or(0) as u32;
            idx = Some((r, sh));
        } else {
            disp = parse_imm(p)?;
        }
    }
    let pre = tail.contains('!');
    let mut used = 1;
    let mut post = None;
    if !pre {
        if let Some(n) = ops.get(k + 1) {
            if let Some(v) = parse_imm(n) {
                post = Some(v);
                used = 2;
            }
        }
    }
    Some((M { base, disp, idx, pre, post }, used))
}

fn cc_of(n: &str) -> Option<CC> {
    Some(match n {
        "eq" => CC::e,
        "ne" => CC::ne,
        "cs" | "hs" => CC::ae,
        "cc" | "lo" => CC::b,
        "mi" => CC::s,
        "pl" => CC::ns,
        "vs" => CC::o,
        "vc" => CC::no,
        "hi" => CC::a,
        "ls" => CC::be,
        "ge" => CC::ge,
        "lt" => CC::l,
        "gt" => CC::g,
        "le" => CC::le,
        _ => return None,
    })
}

/// Change of the stack pointer caused by an instruction (negative = frame grows).
fn sp_delta(f: Fam, mn: &str, ops: &[String]) -> i64 {
    let base = base_mnemonic(mn);
    let spn = |s: &str| parse_reg(f, s).map(|r| r.i == abi_sp()).unwrap_or(false);
    match f {
        Fam::A64 => {
            if matches!(mn, "sub" | "add") && ops.len() >= 3 && spn(&ops[0]) && spn(&ops[1]) {
                let v = parse_imm(&ops[2]).unwrap_or(0);
                return if mn == "sub" { -v } else { v };
            }
            if matches!(mn, "stp" | "ldp" | "str" | "ldr" | "strb" | "strh") {
                if let Some(k) = ops.iter().position(|o| o.starts_with('[')) {
                    if let Some((m, _)) = parse_mem(f, ops, k) {
                        if spn(&ops[k][1..].split([',', ']']).next().unwrap_or("")) {
                            if m.pre { return m.disp; }
                            if let Some(p) = m.post { return p; }
                        }
                    }
                }
            }
            0
        }
        Fam::M68k => match base {
            // LINK pushes the previous frame pointer before establishing A6.
            "link" if ops.len() >= 2 && parse_reg(f, &ops[0]).map(|r| r.i == 14).unwrap_or(false) => {
                parse_imm(&ops[1]).unwrap_or(0) - 4
            }
            "unlk" => 0,
            _ => 0,
        }
        Fam::A32 => {
            let regs = |o: &String| o.trim_matches(|c| c == '{' || c == '}').split(',').filter(|x| !x.trim().is_empty()).count() as i64;
            match mn {
                "push" | "push.w" => ops.first().map(|o| -4 * regs(o)).unwrap_or(0),
                "pop" | "pop.w" => ops.first().map(|o| 4 * regs(o)).unwrap_or(0),
                "sub" | "add" | "sub.w" | "add.w" | "subw" | "addw" if ops.len() >= 2 && spn(&ops[0]) && ops.last().map(|o| parse_imm(o).is_some()).unwrap_or(false) && (ops.len() == 2 || spn(&ops[1])) => {
                    let v = parse_imm(ops.last().unwrap()).unwrap_or(0);
                    if mn.starts_with("sub") { -v } else { v }
                }
                _ => 0,
            }
        }
        Fam::Rv => {
            if matches!(mn, "addi" | "addiw" | "c.addi") && ops.len() == 3 && spn(&ops[0]) && spn(&ops[1]) {
                return parse_imm(&ops[2]).unwrap_or(0);
            }
            if mn == "c.addi16sp" {
                return ops.last().and_then(|o| parse_imm(o)).unwrap_or(0);
            }
            0
        }
        Fam::Mips => {
            if matches!(mn, "addiu" | "addi" | "daddiu") && ops.len() == 3 && spn(&ops[0]) && spn(&ops[1]) {
                return parse_imm(&ops[2]).unwrap_or(0);
            }
            0
        }
        Fam::Ppc => {
            if matches!(mn, "stwu" | "stdu") {
                if let Some((m, _)) = parse_mem(f, ops, 1) {
                    if m.base.i == abi_sp() { return m.disp; }
                }
            }
            if mn == "addi" && ops.len() == 3 && spn(&ops[0]) && spn(&ops[1]) {
                return parse_imm(&ops[2]).unwrap_or(0);
            }
            0
        }
    }
}

/// `fp = sp + N` (frame pointer set-up) — returns N.
fn fp_set(f: Fam, mn: &str, ops: &[String]) -> Option<i64> {
    let base = base_mnemonic(mn);
    let is_fp = |s: &str| matches!(parse_reg(f, s), Some(r) if match f { Fam::A64 => r.i == 29, Fam::A32 => r.i == 11, Fam::Rv => r.i == 8, Fam::Mips => r.i == 30, Fam::Ppc => r.i == 31, Fam::M68k => r.i == 14 });
    let is_sp = |s: &str| parse_reg(f, s).map(|r| r.i == abi_sp()).unwrap_or(false);
    if ops.is_empty() || !is_fp(&ops[0]) {
        return None;
    }
    match base {
        // A6 points four bytes below the function-entry SP after LINK stores
        // the previous frame pointer. Keep that bias in the symbolic frame.
        "link" if f == Fam::M68k => Some(-4),
        "mov" | "move" | "mr" | "or" | "c.mv" | "mv" if ops.len() >= 2 && is_sp(&ops[1]) => Some(0),
        "add" | "addi" | "addiu" | "add.w" | "addw" if ops.len() == 3 && is_sp(&ops[1]) => parse_imm(&ops[2]),
        _ => None,
    }
}

/// Stack pointer (and frame pointer) at the start of each block.
pub(super) fn sp_pass(dc: &Dc, f: &Function, idx: &HashMap<u64, usize>) -> Vec<Option<(i64, Option<i64>)>> {
    let n = f.blocks.len();
    let fm = fam(dc.bin.arch);
    let mut sp_in: Vec<Option<(i64, Option<i64>)>> = vec![None; n];
    if n == 0 {
        return sp_in;
    }
    sp_in[0] = Some((0, None));
    let mut work = vec![0usize];
    while let Some(b) = work.pop() {
        let (mut sp, mut bp) = sp_in[b].unwrap();
        for a in &f.blocks[b].insns {
            let Some(r) = multiarch::one(dc.bin, *a) else { continue };
            let ops = split_ops(&r.ops);
            if fm == Fam::M68k && base_mnemonic(&r.mnemonic) == "unlk" {
                if let Some(frame) = bp {
                    sp = frame + 4; // restore SP, then pop the saved A6.
                }
                bp = None;
                continue;
            }
            if let Some(n) = fp_set(fm, &r.mnemonic, &ops) {
                bp = Some(sp + n);
            }
            sp += sp_delta(fm, &r.mnemonic, &ops);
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
    sp_in
}

fn frame_off(e: &Ex) -> Option<i64> {
    match e {
        Ex::Raw(r) if r == "frame" => Some(0),
        Ex::Bin("+", a, b) => match (&**a, &**b) {
            (_, Ex::Num(k)) => frame_off(a)?.checked_add(*k),
            (Ex::Num(k), _) => frame_off(b)?.checked_add(*k),
            _ => None,
        },
        Ex::Bin("-", a, b) => match &**b {
            Ex::Num(k) => frame_off(a)?.checked_sub(*k),
            _ => None,
        },
        _ => None,
    }
}

fn is_named_addr(dc: &Dc, a: u64) -> bool {
    a > 0xFFF && (dc.names.contains_key(&a) || dc.an.string_at.contains_key(&a))
}

impl<'a> Dc<'a> {
    fn g_rd_raw(&mut self, st: &mut St, r: R) -> Ex {
        if r.i == ZERO && !matches!(fam(self.bin.arch), Fam::M68k) {
            return Ex::Num(0);
        }
        if r.i == abi_sp() {
            return bin("+", Ex::Raw("frame".into()), Ex::Num(st.sp));
        }
        if r.i == self.g_fp_idx() && !st.env.contains_key(&r.i) {
            if let Some(b) = st.bp {
                return bin("+", Ex::Raw("frame".into()), Ex::Num(b));
            }
        }
        match st.env.get(&r.i) {
            Some(e) => e.clone(),
            None => {
                st.uses.insert(r.i);
                Ex::Var(reg_name(r.i))
            }
        }
    }

    fn g_fp_idx(&self) -> u8 {
        match fam(self.bin.arch) { Fam::A64 => 29, Fam::A32 => 11, Fam::Rv => 8, Fam::Mips => 30, Fam::Ppc => 31, Fam::M68k => 14 }
    }

    fn g_rd(&mut self, st: &mut St, r: R) -> Ex {
        match self.g_rd_raw(st, r) {
            Ex::Num(n) if n > 0xFFF && is_named_addr(self, n as u64) => self.global_addr(n as u64),
            e => e,
        }
    }

    /// Frame-relative addresses that survive to the output become `&local`.
    fn g_fix(&mut self, e: &Ex) -> Ex {
        if let Some(k) = frame_off(e) {
            let slot = self.g_slot(k, 1);
            return Ex::Un("&", Box::new(slot));
        }
        match e {
            Ex::Bin(op, a, b) => Ex::Bin(op, Box::new(self.g_fix(a)), Box::new(self.g_fix(b))),
            Ex::Un(op, a) => Ex::Un(op, Box::new(self.g_fix(a))),
            Ex::Deref(a, n) => Ex::Deref(Box::new(self.g_fix(a)), *n),
            Ex::Cast(t, a) => Ex::Cast(t, Box::new(self.g_fix(a))),
            Ex::Call(f, args) => Ex::Call(Box::new(self.g_fix(f)), args.iter().map(|x| self.g_fix(x)).collect()),
            Ex::Tern(a, b, c) => Ex::Tern(Box::new(self.g_fix(a)), Box::new(self.g_fix(b)), Box::new(self.g_fix(c))),
            other => other.clone(),
        }
    }

    fn g_wr(&mut self, st: &mut St, r: R, v: Ex, addr: u64) {
        if (r.i == ZERO && !matches!(fam(self.bin.arch), Fam::M68k)) || r.i == abi_sp() {
            return;
        }
        let v = if ex_size(&v) > 16 {
            self.tmp += 1;
            let t = format!("t{}", self.tmp);
            st.stmts.push((addr, Stmt::Assign(var(&t), v)));
            var(&t)
        } else {
            v
        };
        st.env.insert(r.i, v);
        st.modified.insert(r.i);
        st.dirty.insert(r.i);
    }

    fn g_slot(&mut self, off: i64, size: u8) -> Ex {
        if off >= 0 {
            let k = self.bin.arch.bits() as usize / 8;
            let nregs = ABI.with(|a| a.borrow().as_ref().map(|x| x.args.len()).unwrap_or(0));
            let k = if fam(self.bin.arch) == Fam::M68k {
                // At entry, (sp) is the return address; the first argument is
                // therefore 4 bytes above entry SP, or 8(A6) after LINK.
                ((off.saturating_sub(4) as usize) / k.max(1)) + 1
            } else if matches!(fam(self.bin.arch), Fam::Mips | Fam::Ppc) {
                // These ABIs reserve stack home/linkage slots for register
                // arguments. `off` already includes that area, so adding the
                // register count again skips the first overflow argument.
                (off as usize / k.max(1)) + 1
            } else {
                nregs + (off as usize / k.max(1)) + 1
            };
            self.stack_args.insert(k);
            if fam(self.bin.arch) == Fam::Rv && ABI.with(|a| a.borrow().as_ref().is_some_and(|abi| abi.hard_float)) {
                return Ex::Var(format!("stack_arg_{:X}", off));
            }
            return Ex::Var(format!("a{k}"));
        }
        let name = format!("var_{:X}", -off);
        let e = self.locals.entry(name.clone()).or_insert(size.max(1));
        if size > *e {
            *e = size;
        }
        Ex::Var(name)
    }

    /// Effective address of a memory operand.
    fn g_addr(&mut self, st: &mut St, m: &M) -> Ex {
        let mut addr = self.g_rd_raw(st, m.base);
        if let Some((ir, sh)) = m.idx {
            let ix = self.g_rd(st, ir);
            addr = bin("+", addr, if sh == 0 { ix } else { bin("<<", ix, Ex::Num(sh as i64)) });
        }
        bin("+", addr, Ex::Num(m.disp))
    }

    /// The lvalue a memory operand names, and its frame offset when it is a stack slot.
    fn g_mem(&mut self, st: &mut St, m: &M, size: u8) -> (Ex, Option<i64>) {
        let addr = self.g_addr(st, m);
        if let Some(off) = frame_off(&addr) {
            return (self.g_slot(off, size), Some(off));
        }
        if let Ex::Num(a) = addr {
            if self.names.contains_key(&(a as u64)) {
                return (self.global(a as u64), None);
            }
        }
        (Ex::Deref(Box::new(addr), size), None)
    }

    fn g_writeback(&mut self, st: &mut St, m: &M, addr: u64) {
        let delta = if m.pre { Some(m.disp) } else { m.post };
        let Some(d) = delta else { return };
        if m.base.i == abi_sp() {
            return; // tracked through sp_delta
        }
        let b = self.g_rd_raw(st, m.base);
        self.g_wr(st, m.base, bin("+", b, Ex::Num(d)), addr);
    }

    fn g_is_spill_reg(&self, r: R) -> bool {
        ABI.with(|a| a.borrow().as_ref().map(|x| x.callee_saved.contains(&r.i)).unwrap_or(false))
    }

    fn g_load(&mut self, st: &mut St, rd: Option<R>, m: &M, size: u8, signed: bool, addr: u64) {
        let pre = self.g_addr(st, m);
        if let (Some(off), Some(r)) = (frame_off(&pre), rd) {
            if self.spills.contains(&off) && self.g_is_spill_reg(r) {
                self.g_writeback(st, m, addr);
                return;
            }
        }
        let (lv, _slot) = self.g_mem(st, m, size);
        let lv = if signed && size < 8 { Ex::Cast(match size { 1 => "int8_t", 2 => "int16_t", _ => "int32_t" }, Box::new(lv)) } else { lv };
        if let Some(r) = rd {
            self.g_wr(st, r, lv, addr);
        }
        self.g_writeback(st, m, addr);
    }

    fn g_store(&mut self, st: &mut St, val: Ex, src: Option<R>, m: &M, size: u8, addr: u64) {
        let pre = self.g_addr(st, m);
        let outgoing_stack_offset = if m.base.i == abi_sp() {
            frame_off(&pre).map(|off| off.saturating_sub(st.sp)).filter(|off| *off >= 0)
        } else { None };
        if let (Some(off), Some(r)) = (frame_off(&pre), src) {
            let unmodified = matches!(&val, Ex::Var(v) if *v == reg_name(r.i)) && !st.env.contains_key(&r.i);
            if off < 0 && unmodified && self.g_is_spill_reg(r) {
                self.spills.insert(off);
                self.g_writeback(st, m, addr);
                return;
            }
        }
        let (lv, _slot) = self.g_mem(st, m, size);
        self.store(st, addr, lv, val.clone());
        if let Some(offset) = outgoing_stack_offset {
            st.stack_writes.insert(offset, val);
        }
        self.g_writeback(st, m, addr);
    }

    fn g_val(&mut self, st: &mut St, op: &str, shift: Option<&str>) -> Ex {
        let v = if let Some(r) = parse_reg(fam(self.bin.arch), op) {
            self.g_rd(st, r)
        } else if let Some(n) = parse_imm(op) {
            let u = n as u64;
            if n > 0xFFF && is_named_addr(self, u) { self.global_addr(u) } else { Ex::Num(n) }
        } else {
            Ex::Raw(op.to_string())
        };
        match shift {
            Some(s) => {
                let mut it = s.split_whitespace();
                let kind = it.next().unwrap_or("");
                let amt = it.next().and_then(parse_imm).unwrap_or(0);
                match kind {
                    "lsl" => bin("<<", v, Ex::Num(amt)),
                    "lsr" => bin(">>", v, Ex::Num(amt)),
                    "asr" => bin(">>", Ex::Cast("int64_t", Box::new(v)), Ex::Num(amt)),
                    "sxtw" => Ex::Cast("int32_t", Box::new(v)),
                    "uxtw" => Ex::Cast("uint32_t", Box::new(v)),
                    _ => v,
                }
            }
            None => v,
        }
    }

    fn g_call(&mut self, st: &mut St, addr: u64, callee: Ex, noret: bool) {
        let abi = ABI.with(|a| a.borrow().as_ref().cloned());
        let (arg_regs, caller, hard_float): (Vec<u8>, Vec<u8>, bool) = abi.as_ref().map(|x| (x.args.clone(), x.caller_saved.clone(), x.hard_float)).unwrap_or_default();
        let proto = if hard_float || self.bin.arch == Arch::Bpf {
            match &callee { Ex::Var(name) => crate::protos::find(name), _ => None }
        } else { None };
        let mut call_args_incomplete = false;
        let ret = match (&abi, &proto) {
            (Some(abi), Some(proto)) if float_abi_supports_type(abi.float_abi, &proto.ret) => abi.float_args.first().copied().unwrap_or(abi.integer_ret),
            (Some(abi), _) => abi.integer_ret,
            _ => abi_ret(),
        };
        let mut args = vec![];
        if let Some(proto) = proto {
            if let Some(abi) = abi {
                let mut call_abi = abi.clone();
                if proto.variadic && matches!(self.bin.arch, Arch::Arm32 | Arch::Thumb) {
                    // AAPCS32 variadic procedures use the base standard for
                    // every argument; VFP candidate registers are not used.
                    call_abi.hard_float = false;
                }
                let locations = typed_argument_locations(&call_abi, &proto.params);
                if locations.iter().all(Option::is_some) {
                    let integer_params = locations.iter().flatten().filter(|location| matches!(location, TypedArgLocation::Register(r) if abi.args.contains(r))).count();
                    for location in locations.into_iter().flatten() {
                        args.push(match location {
                            TypedArgLocation::Register(reg) => match st.env.get(&reg) {
                                Some(e) => e.clone(),
                                None => { st.uses.insert(reg); Ex::Var(reg_name(reg)) }
                            },
                            TypedArgLocation::Stack(offset) => st.stack_writes.get(&offset).cloned()
                                .unwrap_or_else(|| Ex::Var(format!("stack_arg_{offset:X}"))),
                        });
                    }
                    if proto.variadic {
                        let mut n_regs = integer_params;
                        for (index, reg) in abi.args.iter().enumerate().skip(integer_params) {
                            if st.dirty.contains(reg) { n_regs = index + 1; }
                        }
                        for reg in abi.args.iter().skip(integer_params).take(n_regs.saturating_sub(integer_params)) {
                            args.push(match st.env.get(reg) {
                                Some(e) => e.clone(),
                                None => { st.uses.insert(*reg); Ex::Var(reg_name(*reg)) }
                            });
                        }
                    }
                } else {
                    call_args_incomplete = true;
                }
            }
        } else {
            let mut n_regs = 0;
            for (k, r) in arg_regs.iter().enumerate() {
                if st.dirty.contains(r) { n_regs = k + 1; }
            }
            for r in arg_regs.iter().take(n_regs) {
                args.push(match st.env.get(r) {
                    Some(e) => e.clone(),
                    None => { st.uses.insert(*r); Ex::Var(reg_name(*r)) }
                });
            }
        }
        st.stack_writes.clear();
        for d in &caller {
            st.env.remove(d);
        }
        self.freeze(st, addr, true, None);
        if call_args_incomplete {
            st.stmts.push((addr, Stmt::Comment("RISC-V call argument layout exceeds the modeled scalar ABI; arguments omitted".into())));
        }
        let call = Ex::Call(Box::new(callee), args);
        if noret {
            st.stmts.push((addr, Stmt::Expr(call)));
            st.stmts.push((addr, Stmt::Comment("does not return".into())));
            st.flags = Flags::None;
            st.out_args_used = true;
            return;
        }
        self.tmp += 1;
        let t = format!("v{}", self.tmp);
        st.stmts.push((addr, Stmt::Assign(var(&t), call)));
        st.env.insert(ret, var(&t));
        st.modified.insert(ret);
        st.modified.extend(caller.iter().copied());
        st.dirty.clear();
        st.dirty.insert(ret);
        st.flags = Flags::None;
    }

    fn g_target_call(&mut self, info: &crate::analysis::Insn) -> (Ex, bool, bool) {
        let n = self.callee_name(info.target);
        let nr = self.an.functions.get(&info.target).map(|f| f.noreturn).unwrap_or(false) || is_noreturn_name(&n);
        let skip = matches!(n.as_str(), "chkstk" | "alloca_probe" | "security_check_cookie" | "__chkstk");
        (Ex::Var(n), nr, skip)
    }
}

fn mem_size_of(fm: Fam, mn: &str, reg: Option<R>) -> (u8, bool) {
    let signed = mn.contains("ls") && fm == Fam::Rv || mn.starts_with("ldrs") || mn.starts_with("ldursw") || matches!(mn, "lb" | "lh" | "lw" | "lha" | "lwa" | "ldrsb" | "ldrsh" | "ldrsw" | "lb.w") && fm != Fam::Ppc && !matches!(mn, "lw" if fm == Fam::Rv);
    let by_name = if mn.ends_with('b') || mn.contains("lb") || mn.contains("sb") || mn.starts_with("lbz") || mn.starts_with("stb") { Some(1) } else if mn.ends_with('h') || mn.contains("lh") || mn.contains("sh") && fm != Fam::A64 || mn.starts_with("lhz") || mn.starts_with("lha") || mn.starts_with("sth") { Some(2) } else if mn.ends_with('w') || mn.contains("lw") || mn.starts_with("sw") || mn.starts_with("lwz") || mn.starts_with("stw") || mn == "ldrsw" || mn.starts_with("ldursw") { Some(4) } else if mn.ends_with('d') || mn.starts_with("ld") && fm == Fam::Rv || mn.starts_with("sd") || mn == "std" || mn.starts_with("ldu") && fm == Fam::Ppc { Some(8) } else { None };
    let size = match (fm, mn) {
        (Fam::A64, m) if m.ends_with('b') || m.starts_with("ldrsb") || m.starts_with("ldurb") || m.starts_with("sturb") => 1,
        (Fam::A64, m) if m.ends_with('h') || m.starts_with("ldrsh") => 2,
        (Fam::A64, m) if m.starts_with("ldrsw") || m.starts_with("ldursw") => 4,
        (Fam::A64, _) => reg.map(|r| r.w).unwrap_or(8),
        (Fam::A32, m) if m.contains('b') => 1,
        (Fam::A32, m) if m.contains('h') => 2,
        (Fam::A32, _) => 4,
        _ => by_name.unwrap_or(reg.map(|r| r.w).unwrap_or(4)),
    };
    (size, signed)
}

pub(super) fn exec(dc: &mut Dc, f: &Function, bi: usize, sp_in: i64, bp_in: Option<i64>) -> BlockOut {
    let blk = &f.blocks[bi];
    let fm = fam(dc.bin.arch);
    let ret_idx = abi_ret();
    let mut st = St {
        env: HashMap::new(),
        flags: Flags::None,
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
    let mut term = Term::Fall(blk.end);
    let mut term_addr = blk.end;
    let fp_idx: u8 = match fm { Fam::A64 => 29, Fam::A32 => 11, Fam::Rv => 8, Fam::Mips => 30, Fam::Ppc => 31, Fam::M68k => 14 };
    'insns: for a in &blk.insns {
        let addr = *a;
        let Some(raw) = multiarch::one(dc.bin, addr) else { continue };
        let Some(info) = decode_info(dc.bin, addr) else { continue };
        let mn = raw.mnemonic.as_str();
        let ops = split_ops(&raw.ops);
        let o = |k: usize| ops.get(k).map(|s| s.as_str()).unwrap_or("");
        let reg = |k: usize| parse_reg(fm, o(k));
        // ---- stack frame housekeeping: skipped, only tracked
        if fm == Fam::M68k && base_mnemonic(mn) == "link" {
            st.sp -= 4; // LINK saves the old frame pointer before setting A6.
            st.bp = Some(st.sp);
            st.sp += parse_imm(ops.get(1).map(String::as_str).unwrap_or("0")).unwrap_or(0);
            continue;
        }
        if let Some(n) = fp_set(fm, mn, &ops) {
            st.bp = Some(st.sp + n);
            continue;
        }
        if fm == Fam::M68k && base_mnemonic(mn) == "unlk" {
            if let Some(bp) = st.bp {
                st.sp = bp + 4; // restore SP, then pop the saved A6.
            }
            st.bp = None;
            continue;
        }
        let spd = sp_delta(fm, mn, &ops);
        let adjusts = spd != 0 && matches!(mn, "sub" | "add" | "addi" | "addiu" | "addiw" | "addw" | "sub.w" | "add.w" | "subw" | "c.addi" | "c.addi16sp" | "push" | "pop" | "push.w" | "pop.w");
        if adjusts {
            st.sp += spd;
            if !(matches!(mn, "pop" | "pop.w") && ops.first().map(|x| x.contains("pc")).unwrap_or(false)) {
                continue;
            }
        }
        let spd = if adjusts { 0 } else { spd };
        if reg(0).map(|r| r.i == abi_sp()).unwrap_or(false) && matches!(mn, "mov" | "move" | "mr" | "or" | "c.mv" | "mv" | "add" | "addi") && !matches!(mn, "push") {
            continue; // sp = fp (frame teardown)
        }
        let is_fn_flow = info.flow != Flow::Normal;
        match info.flow {
            Flow::Ret => {
                let set_here = st.modified.contains(&ret_idx) || st.env.contains_key(&ret_idx);
                let v = if set_here { Some(dc.g_rd(&mut st, R { i: ret_idx, w: 8 })) } else { None };
                term = Term::Ret(v);
                term_addr = addr;
                break 'insns;
            }
            Flow::Call | Flow::IndirectCall => {
                let (callee, nr, skip) = if info.flow == Flow::Call && info.target != 0 {
                    dc.g_target_call(&info)
                } else if dc.bin.arch == Arch::Bpf && mn == "call" {
                    ops.first().and_then(|operand| parse_imm(operand)).and_then(bpf_helper_name)
                        .map(|name| (Ex::Var(name.into()), false, false))
                        .unwrap_or_else(|| (Ex::Raw(raw.ops.clone()), false, false))
                } else if info.mem != 0 && (dc.names.contains_key(&info.mem) || dc.an.import_slot.contains_key(&info.mem)) {
                    let n = dc.callee_name(info.mem);
                    let nr = is_noreturn_name(&n);
                    (Ex::Var(n), nr, false)
                } else if let Some(r) = reg(0) {
                    (dc.g_rd(&mut st, r), false, false)
                } else {
                    (Ex::Raw(raw.ops.clone()), false, false)
                };
                if !skip {
                    dc.g_call(&mut st, addr, callee, nr);
                    if fm == Fam::Mips {
                        // MIPS ABIs treat HI/LO as caller-clobbered state. Do
                        // not let a pre-call accumulator leak into an MADD,
                        // MFHI, or MFLO after the call returns.
                        st.env.remove(&MIPS_HI);
                        st.env.remove(&MIPS_LO);
                    }
                }
                if st.out_args_used {
                    term = Term::Stop;
                    term_addr = addr;
                    break 'insns;
                }
                // a link-register write by the call itself isn't interesting
                continue;
            }
            Flow::CondJump => {
                let cond = g_condition(dc, &mut st, fm, mn, &ops);
                term = Term::Cond { cond, taken: info.target, fall: addr + info.len as u64 };
                term_addr = addr;
                break 'insns;
            }
            Flow::Jump => {
                term = Term::Jmp(info.target);
                term_addr = addr;
                break 'insns;
            }
            Flow::IndirectJump => {
                let v = match reg(0) {
                    Some(r) => dc.g_rd(&mut st, r),
                    None => Ex::Raw(raw.ops.clone()),
                };
                term = Term::Indirect(v);
                term_addr = addr;
                break 'insns;
            }
            Flow::Stop => {
                st.stmts.push((addr, Stmt::Comment(mn.to_string())));
                term = Term::Stop;
                term_addr = addr;
                break 'insns;
            }
            Flow::Normal => {}
        }
        let _ = is_fn_flow;
        g_data(dc, &mut st, fm, addr, mn, &ops, fp_idx);
        st.sp += spd; // pre/post-indexed stores and loads move sp after the access
    }
    // tail call: a jump to another function is `return f(args)`
    if let Term::Jmp(t) = &term {
        if !f.blocks.iter().any(|b| b.start == *t) && dc.an.functions.contains_key(t) {
            let callee = Ex::Var(dc.callee_name(*t));
            let arg_regs: Vec<u8> = ABI.with(|a| a.borrow().as_ref().map(|x| x.args.clone()).unwrap_or_default());
            let mut args = vec![];
            for r in &arg_regs {
                if st.dirty.contains(r) {
                    args.push(st.env.get(r).cloned().unwrap_or_else(|| var(&reg_name(*r))));
                }
            }
            term = Term::Ret(Some(Ex::Call(Box::new(callee), args)));
        }
    }
    if let Term::Fall(_) = term {
        term = match blk.succs.first().map(|s| s.0) {
            Some(n) => Term::Fall(n),
            None => Term::Stop,
        };
    }
    let defs: BTreeMap<u8, Ex> = st.modified.iter().filter_map(|r| st.env.get(r).map(|e| (*r, e.clone()))).filter(|(r, e)| *e != Ex::Var(reg_name(*r))).collect();
    let stmts: Vec<(u64, Stmt)> = st
        .stmts
        .into_iter()
        .map(|(a, s)| {
            let s = match s {
                Stmt::Assign(l, r) => Stmt::Assign(dc.g_fix(&l), dc.g_fix(&r)),
                Stmt::Expr(e) => Stmt::Expr(dc.g_fix(&e)),
                c => c,
            };
            (a, s)
        })
        .collect();
    let defs: BTreeMap<u8, Ex> = defs.into_iter().map(|(r, e)| (r, dc.g_fix(&e))).collect();
    let term = match term {
        Term::Ret(Some(e)) => Term::Ret(Some(dc.g_fix(&e))),
        Term::Indirect(e) => Term::Indirect(dc.g_fix(&e)),
        Term::Cond { cond, taken, fall } => Term::Cond { cond: dc.g_fix(&cond), taken, fall },
        t => t,
    };
    BlockOut { stmts, defs, uses: st.uses, term, term_addr }
}

/// Condition expression for a conditional branch.
fn g_condition(dc: &mut Dc, st: &mut St, fm: Fam, mn: &str, ops: &[String]) -> Ex {
    let reg = |k: usize| ops.get(k).and_then(|s| parse_reg(fm, s));
    let cmp = |op: &'static str, a: Ex, b: Ex| Ex::Bin(op, Box::new(a), Box::new(b));
    if dc.bin.arch == Arch::Bpf {
        let a = reg(0).map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Raw("?".into()));
        let b = ops.get(1).and_then(|s| parse_reg(fm, s)).map(|r| dc.g_rd(st, r))
            .or_else(|| ops.get(1).and_then(|s| parse_imm(s)).map(Ex::Num)).unwrap_or(Ex::Num(0));
        let signed = mn.starts_with("js");
        let width = if mn.ends_with("32") { 4 } else { 8 };
        let (a, b) = if signed {
            (Ex::Cast(if width == 4 { "int32_t" } else { "int64_t" }, Box::new(a)), Ex::Cast(if width == 4 { "int32_t" } else { "int64_t" }, Box::new(b)))
        } else { unsigned_operands(width, a, b) };
        return match mn.trim_end_matches("32") {
            "jeq" => cmp("==", a, b), "jne" | "jneq" => cmp("!=", a, b),
            "jgt" | "jsgt" => cmp(">", a, b), "jge" | "jsge" => cmp(">=", a, b),
            "jlt" | "jslt" => cmp("<", a, b), "jle" | "jsle" => cmp("<=", a, b),
            "jset" => cmp("!=", bin("&", a, b), Ex::Num(0)),
            _ => Ex::Raw(format!("/* {mn} */ cond")),
        };
    }
    match fm {
        Fam::A64 | Fam::A32 | Fam::Ppc | Fam::M68k => {
            if matches!(mn, "cbz" | "cbnz") {
                let v = reg(0).map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Raw("?".into()));
                return cmp(if mn == "cbz" { "==" } else { "!=" }, v, Ex::Num(0));
            }
            if matches!(mn, "tbz" | "tbnz") {
                let v = reg(0).map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Raw("?".into()));
                let n = ops.get(1).and_then(|s| parse_imm(s)).unwrap_or(0);
                return cmp(if mn == "tbz" { "==" } else { "!=" }, bin("&", bin(">>", v, Ex::Num(n)), Ex::Num(1)), Ex::Num(0));
            }
            let c = mn.strip_prefix("b.").or_else(|| mn.strip_prefix('b')).unwrap_or(mn).trim_end_matches(['+', '-']);
            let c = match c { "z" => "eq", "nz" => "ne", "lo" | "cc" => "lo", "nl" => "ge", "ng" => "le", other => other };
            let cc = cc_of(c).or(match c { "nl" => Some(CC::ge), _ => None });
            match cc {
                Some(cc) => cc_expr(cc, &st.flags),
                None => Ex::Raw(format!("/* {mn} */ cond")),
            }
        }
        Fam::Rv | Fam::Mips => {
            if fm == Fam::Mips && matches!(mn, "bc1t" | "bc1f") {
                let cc = mips_fcc_index(ops);
                let condition = Ex::Var(format!("mips_fcc{cc}"));
                return if mn == "bc1t" { condition } else { Ex::Un("!", Box::new(condition)) };
            }
            // branches compare registers directly
            let a = reg(0).map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Raw("?".into()));
            let b = ops.get(1).and_then(|s| parse_reg(fm, s)).map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
            let unsigned = matches!(mn, "bltu" | "bgeu" | "bgtu" | "bleu");
            let width = reg(0).map(|r| r.w).unwrap_or(8);
            let (a, b) = if unsigned { unsigned_operands(width, a, b) } else { (a, b) };
            match mn.trim_start_matches("c.") {
                "beq" => cmp("==", a, b),
                "bne" => cmp("!=", a, b),
                "blt" | "bltu" => cmp("<", a, b),
                "bge" | "bgeu" => cmp(">=", a, b),
                "bgt" | "bgtu" => cmp(">", a, b),
                "ble" | "bleu" => cmp("<=", a, b),
                "beqz" => cmp("==", a, Ex::Num(0)),
                "bnez" => cmp("!=", a, Ex::Num(0)),
                "bltz" => cmp("<", a, Ex::Num(0)),
                "bgez" => cmp(">=", a, Ex::Num(0)),
                "blez" => cmp("<=", a, Ex::Num(0)),
                "bgtz" => cmp(">", a, Ex::Num(0)),
                _ => Ex::Raw(format!("/* {mn} */ cond")),
            }
        }
    }
}

fn g_data(dc: &mut Dc, st: &mut St, fm: Fam, addr: u64, mn: &str, ops: &[String], _fp_idx: u8) {
    let o = |k: usize| ops.get(k).map(|s| s.as_str()).unwrap_or("");
    let reg = |k: usize| parse_reg(fm, o(k));
    let base_mn = if dc.bin.arch == Arch::Bpf {
        mn.strip_suffix("64").or_else(|| mn.strip_suffix("32")).unwrap_or(mn)
    } else { base_mnemonic(mn) };
    // shifted last operand: ["x1", "lsl #3"]
    let shifted = |dc: &mut Dc, st: &mut St, k: usize| -> Ex {
        match ops.get(k + 1) {
            Some(s) if s.starts_with("lsl") || s.starts_with("lsr") || s.starts_with("asr") || s.starts_with("sxt") || s.starts_with("uxt") => dc.g_val(st, o(k), Some(s)),
            _ => dc.g_val(st, o(k), None),
        }
    };
    let set = |dc: &mut Dc, st: &mut St, k: usize, v: Ex| {
        if let Some(r) = parse_reg(fm, ops.get(k).map(|s| s.as_str()).unwrap_or("")) {
            dc.g_wr(st, r, v, addr);
        }
    };
    let m68k_size = || if mn.ends_with(".b") { 1 } else if mn.ends_with(".w") { 2 } else { 4 };
    let m68k_value = |dc: &mut Dc, st: &mut St, k: usize| {
        if let Some((mem, _)) = parse_mem(fm, ops, k) {
            dc.g_mem(st, &mem, m68k_size()).0
        } else {
            dc.g_val(st, o(k), None)
        }
    };
    if dc.bin.arch == Arch::Bpf {
        if mn == "lddw" {
            let value = dc.g_val(st, o(1), None);
            set(dc, st, 0, value);
            return;
        }
        if matches!(mn, "be16" | "be32" | "be64" | "le16" | "le32" | "le64") {
            let bits = mn[2..].parse::<u8>().unwrap_or(64);
            let swap = mn.starts_with("be") != dc.bin.big_endian;
            let source = dc.g_val(st, o(0), None);
            let ty = match bits { 16 => "uint16_t", 32 => "uint32_t", _ => "uint64_t" };
            let value = if swap {
                Ex::Call(Box::new(var(match bits { 16 => "__builtin_bswap16", 32 => "__builtin_bswap32", _ => "__builtin_bswap64" })), vec![source])
            } else if bits < 64 {
                Ex::Cast(ty, Box::new(source))
            } else {
                source
            };
            set(dc, st, 0, value);
            return;
        }
        let size = if mn.ends_with('b') { 1 } else if mn.ends_with('h') { 2 } else if mn.ends_with("dw") { 8 } else if mn.ends_with('w') { 4 } else { 8 };
        if mn.starts_with("ldx") {
            if let Some((memory, _)) = parse_mem(fm, ops, 1) {
                dc.g_load(st, reg(0), &memory, size, false, addr);
            }
            return;
        }
        if mn.starts_with("stx") {
            if let Some((memory, _)) = parse_mem(fm, ops, 0) {
                let source = reg(1);
                let value = source.map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Raw("?".into()));
                dc.g_store(st, value, source, &memory, size, addr);
            }
            return;
        }
        if mn.starts_with("st") {
            if let Some((memory, _)) = parse_mem(fm, ops, 0) {
                let value = dc.g_val(st, o(1), None);
                dc.g_store(st, value, None, &memory, size, addr);
            }
            return;
        }
        if matches!(base_mn, "mov" | "add" | "sub" | "mul" | "div" | "sdiv" | "mod" | "smod" | "or" | "and" | "xor" | "lsh" | "rsh" | "arsh" | "neg" | "min" | "max" | "smin" | "smax") {
            let value = if base_mn == "mov" {
                dc.g_val(st, o(1), None)
            } else {
                let width = if mn.ends_with("32") { 4 } else { 8 };
                let signed = matches!(base_mn, "sdiv" | "smod" | "arsh" | "smin" | "smax");
                let cast = if signed {
                    if width == 4 { "int32_t" } else { "int64_t" }
                } else if width == 4 { "uint32_t" } else { "uint64_t" };
                let left = dc.g_val(st, o(0), None);
                let right = dc.g_val(st, o(1), None);
                let left = Ex::Cast(cast, Box::new(left));
                let right = Ex::Cast(cast, Box::new(right));
                match base_mn {
                "mov" => right,
                "add" => bin("+", left, right), "sub" => bin("-", left, right),
                "mul" => bin("*", left, right), "div" | "sdiv" => bin("/", left, right),
                "mod" | "smod" => bin("%", left, right), "or" => bin("|", left, right),
                "and" => bin("&", left, right), "xor" => bin("^", left, right),
                "lsh" => bin("<<", left, right), "rsh" => bin(">>", Ex::Cast("uint64_t", Box::new(left)), right),
                "arsh" => bin(">>", Ex::Cast("int64_t", Box::new(left)), right),
                "min" | "smin" => Ex::Tern(Box::new(bin("<", left.clone(), right.clone())), Box::new(left), Box::new(right)),
                "max" | "smax" => Ex::Tern(Box::new(bin(">", left.clone(), right.clone())), Box::new(left), Box::new(right)),
                "neg" => Ex::Un("-", Box::new(left)),
                _ => unreachable!(),
                }
            };
            let value = if mn.ends_with("32") { Ex::Cast("uint32_t", Box::new(value)) } else { value };
            set(dc, st, 0, value);
            return;
        }
    }
    // ARM condition suffix on data ops (movne, addeq …): only `mov` family is lifted conditionally
    if fm == Fam::A32 {
        for cc in ["eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le"] {
            if let Some(b) = base_mn.strip_suffix(cc) {
                if matches!(b, "mov" | "mvn" | "add" | "sub" | "and" | "orr" | "eor" | "ldr" | "str") && !(b == "mov" && cc == "ne" && false) {
                    let cond = cc_expr(cc_of(cc).unwrap(), &st.flags);
                    let old = reg(0).map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Raw("?".into()));
                    let newv = match b {
                        "mov" => dc.g_val(st, o(1), None),
                        "mvn" => Ex::Un("~", Box::new(dc.g_val(st, o(1), None))),
                        "add" => bin("+", dc.g_val(st, o(1), None), dc.g_val(st, o(2), None)),
                        "sub" => bin("-", dc.g_val(st, o(1), None), dc.g_val(st, o(2), None)),
                        "and" => bin("&", dc.g_val(st, o(1), None), dc.g_val(st, o(2), None)),
                        "orr" => bin("|", dc.g_val(st, o(1), None), dc.g_val(st, o(2), None)),
                        "eor" => bin("^", dc.g_val(st, o(1), None), dc.g_val(st, o(2), None)),
                        _ => {
                            st.stmts.push((addr, Stmt::Comment(format!("{mn} {}", ops.join(", ")))));
                            return;
                        }
                    };
                    set(dc, st, 0, Ex::Tern(Box::new(cond), Box::new(newv), Box::new(old)));
                    return;
                }
            }
        }
    }
    // Most three-operand ISAs spell arithmetic as dest, a, b. Motorola 68000
    // spells its two-operand operations as source, dest.
    let arith = |dc: &mut Dc, st: &mut St, op: &'static str, flags_set: bool| {
        let (a, b, dst) = if fm == Fam::M68k && ops.len() >= 2 {
            (m68k_value(dc, st, 1), m68k_value(dc, st, 0), 1)
        } else if ops.len() >= 3 {
            (dc.g_val(st, o(1), None), shifted(dc, st, 2), 0)
        } else {
            (dc.g_val(st, o(0), None), shifted(dc, st, 1), 0)
        };
        let v = bin(op, a.clone(), b.clone());
        if flags_set {
            st.flags = if op == "-" { Flags::Cmp(a, b) } else { Flags::Op(v.clone()) };
        }
        if fm == Fam::M68k {
            if let Some((mem, _)) = parse_mem(fm, ops, dst) {
                let size = m68k_size();
                dc.g_store(st, v, None, &mem, size, addr);
            } else {
                set(dc, st, dst, v);
            }
        } else {
            set(dc, st, dst, v);
        }
    };
    match (fm, base_mn) {
        // ---------------------------------------------------------- moves
        (_, "nop" | "pacibsp" | "paciasp" | "autiasp" | "autibsp" | "bti" | "hint" | "c.nop" | "dmb" | "dsb" | "isb" | "fence" | "sync" | "isync") => {}
        (Fam::M68k, m) if m.starts_with("move") && ops.len() >= 2 => {
            let size = if mn.ends_with(".b") { 1 } else if mn.ends_with(".w") { 2 } else if mn.ends_with(".q") { 8 } else { 4 };
            if let Some((mm, _)) = parse_mem(fm, ops, 1) {
                let value = dc.g_val(st, o(0), None);
                dc.g_store(st, value, reg(0), &mm, size, addr);
            } else if let Some((mm, _)) = parse_mem(fm, ops, 0) {
                dc.g_load(st, reg(1), &mm, size, false, addr);
            } else if let Some(r) = reg(1) {
                let value = dc.g_val(st, o(0), None);
                dc.g_wr(st, r, value, addr);
            }
        }
        (Fam::M68k, "lea") if ops.len() >= 2 => {
            if let (Some((mm, _)), Some(rd)) = (parse_mem(fm, ops, 0), reg(1)) {
                let value = dc.g_addr(st, &mm);
                dc.g_wr(st, rd, value, addr);
                dc.g_writeback(st, &mm, addr);
            }
        }
        (Fam::M68k, "exg") if ops.len() >= 2 => {
            if let (Some(a), Some(b)) = (reg(0), reg(1)) {
                let av = dc.g_rd(st, a);
                let bv = dc.g_rd(st, b);
                dc.g_wr(st, a, bv, addr);
                dc.g_wr(st, b, av, addr);
            }
        }
        (Fam::M68k, "swap") if ops.len() >= 1 => {
            if let Some(r) = reg(0) {
                let v = dc.g_rd(st, r);
                let lo = bin("&", v.clone(), Ex::Num(0xffff));
                let hi = bin("&", bin(">>", v, Ex::Num(16)), Ex::Num(0xffff));
                dc.g_wr(st, r, bin("|", bin("<<", lo, Ex::Num(16)), hi), addr);
            }
        }
        (Fam::M68k, "ext") if matches!(mn, "ext.w" | "ext.l") => {
            if let Some(r) = reg(0) {
                let value = dc.g_rd_raw(st, r);
                let word_result = mn == "ext.w";
                let signed = match (&value, word_result) {
                    (Ex::Num(n), true) => Ex::Num(*n as i8 as i64),
                    (Ex::Num(n), false) => Ex::Num(*n as i16 as i64),
                    _ => Ex::Cast(if word_result { "int8_t" } else { "int16_t" }, Box::new(value.clone())),
                };
                st.flags = Flags::Op(signed.clone());
                let result = if word_result {
                    bin("|", bin("&", value, Ex::Num(0xffff_0000)), bin("&", signed, Ex::Num(0xffff)))
                } else {
                    signed
                };
                dc.g_wr(st, r, result, addr);
            }
        }
        (Fam::A64, "mov" | "movz" | "fmov") | (Fam::A32, "mov" | "movw") | (Fam::Rv, "mv" | "c.mv" | "li" | "c.li") | (Fam::Mips, "move" | "li") | (Fam::Ppc, "mr" | "li" | "lis") | (Fam::M68k, "move" | "moveq") => {
            let mut v = dc.g_val(st, o(1), None);
            if base_mn == "lis" {
                v = bin("<<", v, Ex::Num(16));
            }
            if base_mn == "movz" {
                if let Some(sh) = ops.get(2).and_then(|s| s.split_whitespace().last()).and_then(parse_imm) {
                    v = bin("<<", v, Ex::Num(sh));
                }
            }
            set(dc, st, 0, v);
        }
        // Common scalar and NEON floating-point arithmetic.  Vector registers
        // are represented as 128-bit values, so preserving the operation as a
        // binary expression is more useful than hiding it behind a comment.
        (Fam::A64, "fadd" | "fsub" | "fmul" | "fdiv") => {
            let op = match base_mn { "fadd" => "+", "fsub" => "-", "fmul" => "*", _ => "/" };
            arith(dc, st, op, false);
        }
        (Fam::A32 | Fam::Ppc, "vadd" | "vsub" | "vmul" | "vdiv" | "fadd" | "fsub" | "fmul" | "fdiv") => {
            let op = match base_mn { "vadd" | "fadd" => "+", "vsub" | "fsub" => "-", "vmul" | "fmul" => "*", _ => "/" };
            arith(dc, st, op, false);
        }
        (Fam::Rv, "fadd" | "fsub" | "fmul" | "fdiv") if ops.len() >= 3 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            let format = if mn.ends_with(".s") { "s" } else { "d" };
            let mut args = vec![left, right];
            if let Some(rounding) = ops.get(3) { args.push(Ex::Raw(rounding.clone())); }
            set(dc, st, 0, Ex::Call(Box::new(var(&format!("riscv_{base_mn}_{format}"))), args));
        }
        (Fam::Mips, "fadd" | "fsub" | "fmul" | "fdiv") => {
            let op = match base_mn { "fadd" => "+", "fsub" => "-", "fmul" => "*", _ => "/" };
            arith(dc, st, op, false);
        }
        (Fam::Rv | Fam::Mips, "fneg" | "fabs" | "fmv") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            let value = match base_mn { "fneg" => bin("-", Ex::Num(0), value), "fabs" => Ex::Call(Box::new(var("fabs")), vec![value]), _ => value };
            set(dc, st, 0, value);
        }
        (Fam::Rv, "feq" | "flt" | "fle" | "fltq" | "fleq") if ops.len() >= 3 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            let operator = match base_mn { "feq" => "==", "flt" | "fltq" => "<", _ => "<=" };
            set(dc, st, 0, Ex::Bin(operator, Box::new(left), Box::new(right)));
        }
        (Fam::Rv, "fmin" | "fmax") if ops.len() >= 3 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            // Keep the IEEE minimumNumber/maximumNumber operation explicit:
            // a comparison ternary mishandles NaNs and signed zeroes.
            let format = if mn.ends_with(".s") { "s" } else { "d" };
            set(dc, st, 0, Ex::Call(Box::new(var(&format!("riscv_{base_mn}_{format}"))), vec![left, right]));
        }
        (Fam::Rv, "fminm" | "fmaxm") if ops.len() >= 3 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            // Zfa minimum/maximum propagate NaN if either input is NaN, unlike
            // the base minimumNumber/maximumNumber instructions above.
            let format = if mn.ends_with(".s") { "s" } else { "d" };
            set(dc, st, 0, Ex::Call(Box::new(var(&format!("riscv_{base_mn}_{format}"))), vec![left, right]));
        }
        (Fam::Rv, "fsgnj" | "fsgnjn" | "fsgnjx") if ops.len() >= 3 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            let format = if mn.ends_with(".s") { "s" } else { "d" };
            set(dc, st, 0, Ex::Call(Box::new(var(&format!("riscv_{base_mn}_{format}"))), vec![left, right]));
        }
        (Fam::Rv, m) if m.starts_with("fcvt") && ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            let mut args = vec![value];
            if let Some(rounding) = ops.get(2) { args.push(Ex::Raw(rounding.clone())); }
            set(dc, st, 0, Ex::Call(Box::new(var(&format!("riscv_{}", mn.replace('.', "_")))), args));
        }
        (Fam::Rv, _) if matches!(mn, "fsqrt.s" | "fsqrt.d") && ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            let mut args = vec![value];
            if let Some(rounding) = ops.get(2) { args.push(Ex::Raw(rounding.clone())); }
            set(dc, st, 0, Ex::Call(Box::new(var(&format!("riscv_{}", mn.replace('.', "_")))), args));
        }
        (Fam::Rv, _) if matches!(mn, "fclass.s" | "fclass.d") && ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            let format = if mn.ends_with(".s") { "s" } else { "d" };
            let class = Ex::Call(Box::new(var(&format!("riscv_fclass_{format}"))), vec![value]);
            set(dc, st, 0, Ex::Cast("uint32_t", Box::new(class)));
        }
        (Fam::Rv, _) if matches!(mn, "fli.s" | "fli.d") && ops.len() >= 2 => {
            // Keep the assembler's exact named or decimal constant. Zfa's
            // immediate is a fixed table index, not an integer conversion.
            set(dc, st, 0, Ex::Call(Box::new(var(&format!("riscv_{}", mn.replace('.', "_")))), vec![Ex::Raw(o(1).to_string())]));
        }
        (Fam::Rv, _) if matches!(mn, "fround.s" | "fround.d" | "froundnx.s" | "froundnx.d") && ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            let mut args = vec![value];
            if let Some(rounding) = ops.get(2) { args.push(Ex::Raw(rounding.clone())); }
            set(dc, st, 0, Ex::Call(Box::new(var(&format!("riscv_{}", mn.replace('.', "_")))), args));
        }
        (Fam::Rv, _) if matches!(mn, "fmv.x.w" | "fmv.x.d" | "fmv.w.x" | "fmv.d.x" | "fmvh.x.d") && ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            let helper = format!("riscv_{}", mn.replace('.', "_"));
            set(dc, st, 0, Ex::Call(Box::new(var(&helper)), vec![value]));
        }
        (Fam::Rv, _) if mn == "fmvp.d.x" && ops.len() >= 3 => {
            let low = dc.g_val(st, o(1), None);
            let high = dc.g_val(st, o(2), None);
            set(dc, st, 0, Ex::Call(Box::new(var("riscv_fmvp_d_x")), vec![low, high]));
        }
        (Fam::Mips, m) if m.starts_with("cvt") && ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            set(dc, st, 0, Ex::Call(Box::new(var(m)), vec![value]));
        }
        (Fam::Mips, "min" | "max") if ops.len() >= 3 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            // MIPS Release 6 MIN/MAX implement IEEE minNum/maxNum. A
            // comparison ternary would mishandle NaNs and signed zeroes.
            let helper = if base_mn == "min" { "fmin" } else { "fmax" };
            set(dc, st, 0, Ex::Call(Box::new(var(helper)), vec![left, right]));
        }
        (Fam::Mips, "mfc1" | "dmfc1" | "mfhc1") if ops.len() >= 2 => {
            let source = dc.g_val(st, o(1), None);
            let word_move = matches!(base_mn, "mfc1" | "mfhc1");
            let helper = match base_mn {
                "mfc1" => "mips_fpr_word_bits",
                "mfhc1" => "mips_fpr_high_word_bits",
                _ => "mips_fpr_doubleword_bits",
            };
            let value = Ex::Call(Box::new(var(helper)), vec![source]);
            let value = if word_move && dc.bin.arch == Arch::Mips64 {
                Ex::Cast("int32_t", Box::new(value))
            } else { value };
            set(dc, st, 0, value);
        }
        (Fam::Mips, "mtc1" | "dmtc1" | "mthc1") if ops.len() >= 2 => {
            let source = dc.g_val(st, o(0), None);
            let word_move = base_mn == "mtc1";
            if let Some(destination) = reg(1) {
                let value = if base_mn == "mthc1" {
                    let previous = dc.g_rd(st, destination);
                    Ex::Call(Box::new(var("mips_fpr_with_high_word")), vec![previous, source])
                } else {
                    let helper = if word_move { "mips_fpr_from_word_bits" } else { "mips_fpr_from_doubleword_bits" };
                    Ex::Call(Box::new(var(helper)), vec![source])
                };
                dc.g_wr(st, destination, value, addr);
            }
        }
        (Fam::Mips, m) if matches!(m,
            "c.f" | "c.un" | "c.eq" | "c.ueq" | "c.olt" | "c.ult" | "c.ole" | "c.ule"
                | "c.sf" | "c.ngle" | "c.seq" | "c.ngl" | "c.lt" | "c.nge" | "c.le" | "c.ngt"
        ) && ops.len() >= 2 => {
            let cc_index = ops.iter().position(|op| {
                let token = op.trim().trim_start_matches('$');
                token.strip_prefix("fcc").and_then(|n| n.parse::<u8>().ok()).is_some_and(|n| n < 8)
            });
            let cc = cc_index.and_then(|i| {
                ops[i].trim().trim_start_matches('$').strip_prefix("fcc")?.parse::<u8>().ok()
            }).unwrap_or(0);
            let first_value = usize::from(cc_index == Some(0));
            let left = dc.g_val(st, o(first_value), None);
            let right = dc.g_val(st, o(first_value + 1), None);
            // Keep the ISA predicate explicit: the unordered forms differ
            // from ordinary C comparisons when either input is NaN.
            let helper = format!("mips_{}", base_mn.replace('.', "_"));
            let predicate = Ex::Call(Box::new(var(&helper)), vec![left, right]);
            st.stmts.push((addr, Stmt::Assign(var(&format!("mips_fcc{cc}")), predicate)));
        }
        (Fam::A32, "vmla" | "vmls" | "vnmla" | "vnmls") if ops.len() >= 3 => {
            let accumulator = dc.g_val(st, o(0), None);
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            let product = bin("*", left, right);
            let value = if matches!(base_mn, "vmls" | "vnmls") { bin("-", accumulator, product) } else { bin("+", accumulator, product) };
            set(dc, st, 0, if matches!(base_mn, "vnmla" | "vnmls") { bin("-", Ex::Num(0), value) } else { value });
        }
        (Fam::Rv, "fmadd" | "fmsub" | "fnmadd" | "fnmsub") if ops.len() >= 4 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            let addend = dc.g_val(st, o(3), None);
            let mut args = vec![left, right, addend];
            if let Some(rounding) = ops.get(4) { args.push(Ex::Raw(rounding.clone())); }
            set(dc, st, 0, Ex::Call(Box::new(var(&format!("riscv_{}", mn.replace('.', "_")))), args));
        }
        (Fam::Ppc, "fmadd" | "fmsub" | "fnmadd" | "fnmsub" | "fmadds" | "fmsubs" | "fnmadds" | "fnmsubs") if ops.len() >= 4 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            let addend = dc.g_val(st, o(3), None);
            // These instructions perform one fused operation. Keep it explicit
            // so pseudocode does not imply an intermediate multiply rounding.
            let stem = base_mn.strip_suffix('s').unwrap_or(base_mn);
            let subtract_addend = matches!(stem, "fmsub" | "fnmsub");
            let negate_result = matches!(stem, "fnmadd" | "fnmsub");
            let addend = if subtract_addend {
                Ex::Un("-", Box::new(addend))
            } else {
                addend
            };
            let single_precision = base_mn.ends_with('s') || mn.ends_with(".s");
            let helper = if single_precision { "fmaf" } else { "fma" };
            let fused = Ex::Call(Box::new(var(helper)), vec![left, right, addend]);
            set(dc, st, 0, if negate_result {
                Ex::Un("-", Box::new(fused))
            } else {
                fused
            });
        }
        (Fam::A32 | Fam::Ppc, "vneg" | "fneg") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            set(dc, st, 0, bin("-", Ex::Num(0), value));
        }
        (Fam::A32, "vabs" | "vsqrt") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            let helper = if base_mn == "vabs" { "fabs" } else { "sqrt" };
            set(dc, st, 0, Ex::Call(Box::new(var(helper)), vec![value]));
        }
        (Fam::A32, "vcmp" | "vcmpe") if ops.len() >= 2 => {
            let left = dc.g_val(st, o(0), None);
            let right = dc.g_val(st, o(1), None);
            st.flags = Flags::Cmp(left, right);
        }
        (Fam::Ppc, "fcmpu" | "fcmpo") if ops.len() >= 3 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            st.flags = Flags::Cmp(left, right);
        }
        (Fam::Ppc, "frsp" | "fctiwz" | "fctiwuz" | "fcfid" | "fctidz" | "fctiduz") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), vec![value]));
        }
        (Fam::Ppc, "fmr" | "fabs" | "fnabs") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            let value = match base_mn { "fabs" => Ex::Call(Box::new(var("fabs")), vec![value]), "fnabs" => bin("-", Ex::Num(0), Ex::Call(Box::new(var("fabs")), vec![value])), _ => value };
            set(dc, st, 0, value);
        }
        (Fam::A64, "fmin" | "fmax") => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let helper = a64_float_minmax_helper(base_mn).unwrap_or("fmin");
            set(dc, st, 0, Ex::Call(Box::new(var(helper)), vec![a, b]));
        }
        (Fam::A64, "fneg" | "fabs" | "fsqrt") => {
            let a = dc.g_val(st, o(1), None);
            let v = match base_mn {
                "fneg" => Ex::Un("-", Box::new(a)),
                "fabs" => Ex::Call(Box::new(var("fabs")), vec![a]),
                _ => Ex::Call(Box::new(var("sqrt")), vec![a]),
            };
            set(dc, st, 0, v);
        }
        (Fam::A64, "scvtf" | "ucvtf" | "fcvtzs" | "fcvtzu" | "fcvt") => {
            let a = dc.g_val(st, o(1), None);
            let ty = if base_mn == "scvtf" { "double" } else if base_mn == "ucvtf" { "double" } else { "int64_t" };
            set(dc, st, 0, Ex::Cast(ty, Box::new(a)));
        }
        (Fam::A64, "fcmp" | "fcmpe") if ops.len() >= 2 => {
            let a = dc.g_val(st, o(0), None);
            let b = dc.g_val(st, o(1), None);
            st.flags = Flags::Cmp(a, b);
        }
        (Fam::A64, "fcsel") if ops.len() >= 4 => {
            let c = ops.last().and_then(|s| cc_of(s)).unwrap_or(CC::e);
            let cond = cc_expr(c, &st.flags);
            let yes = dc.g_val(st, o(1), None);
            let no = dc.g_val(st, o(2), None);
            set(dc, st, 0, Ex::Tern(Box::new(cond), Box::new(yes), Box::new(no)));
        }
        (Fam::A64, "csel" | "csinc" | "csinv" | "csneg") if ops.len() >= 4 => {
            let c = ops.last().and_then(|s| cc_of(s)).unwrap_or(CC::e);
            let cond = cc_expr(c, &st.flags);
            let yes = dc.g_val(st, o(1), None);
            let no0 = dc.g_val(st, o(2), None);
            let no = match base_mn {
                "csinc" => bin("+", no0, Ex::Num(1)),
                "csinv" => Ex::Un("~", Box::new(no0)),
                "csneg" => Ex::Un("-", Box::new(no0)),
                _ => no0,
            };
            set(dc, st, 0, Ex::Tern(Box::new(cond), Box::new(yes), Box::new(no)));
        }
        (Fam::Mips, "movz" | "movn") if ops.len() >= 3 => {
            let value = dc.g_val(st, o(1), None);
            let old = dc.g_val(st, o(0), None);
            let test = dc.g_val(st, o(2), None);
            let cond = if base_mn == "movz" { bin("==", test, Ex::Num(0)) } else { bin("!=", test, Ex::Num(0)) };
            set(dc, st, 0, Ex::Tern(Box::new(cond), Box::new(value), Box::new(old)));
        }
        (Fam::Rv, "czero.eqz" | "czero.nez") if ops.len() >= 3 => {
            let value = dc.g_val(st, o(1), None);
            let test = dc.g_val(st, o(2), None);
            let zero = Ex::Num(0);
            let cond = if base_mn == "czero.eqz" { bin("==", test, zero.clone()) } else { bin("!=", test, Ex::Num(0)) };
            set(dc, st, 0, Ex::Tern(Box::new(cond), Box::new(zero), Box::new(value)));
        }
        (Fam::Rv, "cmix" | "cmov" | "fsl" | "fsr" | "bcompress" | "bdecompress") if ops.len() >= 3 => {
            let args = ops.iter().skip(1).map(|s| dc.g_val(st, s, None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::Mips, "movt" | "movf") if ops.len() >= 3 => {
            let value = dc.g_val(st, o(1), None);
            let old = dc.g_val(st, o(0), None);
            let condition = Ex::Var(format!("mips_fcc{}", mips_fcc_index(ops)));
            let cond = if base_mn == "movt" { condition } else { Ex::Un("!", Box::new(condition)) };
            set(dc, st, 0, Ex::Tern(Box::new(cond), Box::new(value), Box::new(old)));
        }
        (Fam::A64, "cset" | "csetm") if ops.len() >= 2 => {
            let c = ops.last().and_then(|s| cc_of(s)).unwrap_or(CC::e);
            let cond = cc_expr(c, &st.flags);
            let no = if base_mn == "csetm" { -1 } else { 0 };
            set(dc, st, 0, Ex::Tern(Box::new(cond), Box::new(Ex::Num(1)), Box::new(Ex::Num(no))));
        }
        // NEON bit-select family. The destination is also the selector for
        // BSL; BIT/BIF use the second source as the selector.
        (Fam::A64, "bsl" | "bit" | "bif") if ops.len() >= 3 => {
            let dst = dc.g_val(st, o(0), None);
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let (mask, yes, no) = match base_mn {
                "bsl" => (dst.clone(), a, b),
                "bit" => (a.clone(), dst, b),
                _ => (a.clone(), b, dst),
            };
            let selected = bin("|", bin("&", mask.clone(), yes), bin("&", Ex::Un("~", Box::new(mask)), no));
            set(dc, st, 0, selected);
        }
        // AArch64 bitfield aliases are common in compiler-generated masking,
        // packed-struct access, and sign-extension sequences.  Render the
        // ordinary non-wrapping forms as C-like shifts and masks instead of
        // hiding them behind an intrinsic call.
        (Fam::A64, "ubfx" | "sbfx" | "ubfm" | "sbfm") if ops.len() >= 4 => {
            let src = dc.g_val(st, o(1), None);
            let lsb = parse_imm(o(2)).unwrap_or(0).clamp(0, 63) as u32;
            let end = parse_imm(o(3)).unwrap_or(63).clamp(0, 63) as u32;
            let width = if matches!(base_mn, "ubfx" | "sbfx") { end.min(64) } else if end >= lsb { end - lsb + 1 } else { 0 };
            if width > 0 && lsb + width <= 64 {
                let mask = if width == 64 { u64::MAX } else { (1u64 << width) - 1 };
                let mut v = bin("&", bin(">>", src, Ex::Num(lsb as i64)), Ex::Num(mask as i64));
                if matches!(base_mn, "sbfx" | "sbfm") && width < 64 {
                    let shift = 64 - width;
                    v = bin(">>", bin("<<", v, Ex::Num(shift as i64)), Ex::Num(shift as i64));
                }
                set(dc, st, 0, v);
            } else {
                st.stmts.push((addr, Stmt::Comment(format!("{mn} {}", ops.join(", ")))));
            }
        }
        (Fam::A64, "bfi" | "bfxil" | "bfm") if ops.len() >= 4 => {
            let dst = dc.g_val(st, o(0), None);
            let src = dc.g_val(st, o(1), None);
            let lsb = parse_imm(o(2)).unwrap_or(0).clamp(0, 63) as u32;
            let width = parse_imm(o(3)).unwrap_or(0).clamp(0, 64) as u32;
            if width > 0 && lsb + width <= 64 {
                let mask = if width == 64 { u64::MAX } else { ((1u64 << width) - 1) << lsb };
                let low_mask = if width == 64 { u64::MAX } else { (1u64 << width) - 1 };
                let inserted = bin("<<", bin("&", src, Ex::Num(low_mask as i64)), Ex::Num(lsb as i64));
                set(dc, st, 0, bin("|", bin("&", dst, Ex::Num(!(mask) as i64)), bin("&", inserted, Ex::Num(mask as i64))));
            } else {
                st.stmts.push((addr, Stmt::Comment(format!("{mn} {}", ops.join(", ")))));
            }
        }
        (Fam::A64, "extr") if ops.len() >= 4 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            let shift = parse_imm(o(3)).unwrap_or(0).clamp(0, 63) as u32;
            let width = reg(0).map(|r| if r.w <= 4 { 32 } else { 64 }).unwrap_or(64);
            if shift == 0 {
                set(dc, st, 0, right);
            } else if shift < width {
                set(dc, st, 0, bin("|", bin("<<", left, Ex::Num((width - shift) as i64)), bin(">>", right, Ex::Num(shift as i64))));
            } else {
                st.stmts.push((addr, Stmt::Comment(format!("{mn} {}", ops.join(", ")))));
            }
        }
        (Fam::A64, "ror") if ops.len() >= 3 => {
            let value = dc.g_val(st, o(1), None);
            let shift = parse_imm(o(2)).unwrap_or(0).clamp(0, 63) as u32;
            let width = reg(0).map(|r| if r.w <= 4 { 32 } else { 64 }).unwrap_or(64);
            if shift == 0 || shift >= width {
                set(dc, st, 0, value);
            } else {
                set(dc, st, 0, bin("|", bin(">>", value.clone(), Ex::Num(shift as i64)), bin("<<", value, Ex::Num((width - shift) as i64))));
            }
        }
        (Fam::A64, "fmla" | "fmls") if ops.len() >= 3 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let c = dc.g_val(st, o(0), None);
            let product = bin("*", b, c);
            set(dc, st, 0, if base_mn == "fmla" { bin("+", a, product) } else { bin("-", a, product) });
        }
        (Fam::A64, "movk") => {
            let old = reg(0).map(|r| dc.g_rd_raw(st, r)).unwrap_or(Ex::Num(0));
            let imm = o(1).trim_start_matches('#');
            let sh = ops.get(2).and_then(|s| s.split_whitespace().last()).and_then(parse_imm).unwrap_or(0);
            let v = parse_imm(imm).unwrap_or(0);
            let r = bin("|", bin("&", old, Ex::Num(!(0xFFFFi64 << sh))), Ex::Num(v << sh));
            set(dc, st, 0, r);
        }
        (Fam::A64, "movn") => {
            let v = parse_imm(o(1)).unwrap_or(0);
            let sh = ops.get(2).and_then(|s| s.split_whitespace().last()).and_then(parse_imm).unwrap_or(0);
            set(dc, st, 0, Ex::Num(!(v << sh)));
        }
        (Fam::M68k, "not" | "clr") if !ops.is_empty() => {
            let size = if mn.ends_with(".b") { 1 } else if mn.ends_with(".w") { 2 } else { 4 };
            let mem = parse_mem(fm, ops, 0).map(|(mem, _)| mem);
            let value = if let Some(mem) = &mem { dc.g_mem(st, mem, size).0 } else { dc.g_val(st, o(0), None) };
            let result = if base_mn == "clr" { Ex::Num(0) } else { Ex::Un("~", Box::new(value)) };
            st.flags = Flags::Op(result.clone());
            if let Some(mem) = &mem {
                dc.g_store(st, result, None, mem, size, addr);
            } else {
                set(dc, st, 0, result);
            }
        }
        (Fam::A64 | Fam::A32, "mvn" | "mvns") | (Fam::Rv | Fam::Mips, "not") => {
            let v = dc.g_val(st, o(1), None);
            set(dc, st, 0, Ex::Un("~", Box::new(v)));
        }
        (Fam::Rv, "c.not" | "c.neg") if !ops.is_empty() => {
            let value = dc.g_val(st, o(0), None);
            let result = if base_mn == "c.not" { Ex::Un("~", Box::new(value)) } else { bin("-", Ex::Num(0), value) };
            set(dc, st, 0, result);
        }
        (Fam::Rv, "c.zext.b" | "c.zext.h" | "c.zext.w" | "c.sext.b" | "c.sext.h" | "c.sext.w") if !ops.is_empty() => {
            let value = dc.g_val(st, o(0), None);
            let result = match base_mn {
                "c.zext.b" => bin("&", value, Ex::Num(0xff)),
                "c.zext.h" => bin("&", value, Ex::Num(0xffff)),
                "c.zext.w" => bin("&", value, Ex::Num(0xffff_ffff)),
                "c.sext.b" => Ex::Cast("int8_t", Box::new(value)),
                "c.sext.h" => Ex::Cast("int16_t", Box::new(value)),
                "c.sext.w" => Ex::Cast("int32_t", Box::new(value)),
                _ => unreachable!("compressed extension mnemonics were matched above"),
            };
            set(dc, st, 0, result);
        }
        (Fam::A32, "rbit") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            set(dc, st, 0, Ex::Call(Box::new(var("bit_reverse")), vec![value]));
        }
        (Fam::A64, "adrp" | "adr") | (Fam::A32, "adr") => {
            if let Some(n) = parse_imm(o(1)) {
                set(dc, st, 0, Ex::Num(n));
            }
        }
        (Fam::Rv, "auipc") => {
            if let Some(n) = parse_imm(o(1)) {
                set(dc, st, 0, Ex::Num(((n << 12) as i64).wrapping_add(addr as i64)));
            }
        }
        (Fam::Rv, "rdcycle" | "rdtime" | "rdinstret" | "rdcycleh" | "rdtimeh" | "rdinstreth") if !ops.is_empty() => {
            let counter = base_mn.strip_prefix("rd").unwrap_or(base_mn);
            set(dc, st, 0, Ex::Call(Box::new(var("__riscv_read_counter")), vec![var(counter)]));
        }
        (Fam::Rv, "csrrw" | "csrrs" | "csrrc" | "csrrwi" | "csrrsi" | "csrrci" | "csrr" | "csrw" | "csrs" | "csrc" | "csrwi" | "csrsi" | "csrci") if ops.len() >= 2 => {
            let has_destination = matches!(base_mn, "csrrw" | "csrrs" | "csrrc" | "csrrwi" | "csrrsi" | "csrrci" | "csrr");
            let csr_index = if has_destination { 1 } else { 0 };
            let csr = Ex::Raw(o(csr_index).to_string());
            let source_index = csr_index + 1;
            let operation = match base_mn {
                "csrrw" | "csrw" => "__riscv_csr_write",
                "csrrs" | "csrs" => "__riscv_csr_set_bits",
                "csrrc" | "csrc" => "__riscv_csr_clear_bits",
                "csrrwi" | "csrwi" => "__riscv_csr_write_imm",
                "csrrsi" | "csrsi" => "__riscv_csr_set_bits_imm",
                "csrrci" | "csrci" => "__riscv_csr_clear_bits_imm",
                "csrr" => "__riscv_csr_read",
                _ => unreachable!("CSR operations were matched above"),
            };
            let immediate = matches!(base_mn, "csrrwi" | "csrrsi" | "csrrci" | "csrwi" | "csrsi" | "csrci");
            let mut args = vec![csr];
            if base_mn != "csrr" {
                let source = if immediate {
                    parse_imm(o(source_index)).map(Ex::Num).unwrap_or_else(|| Ex::Raw(o(source_index).to_string()))
                } else {
                    dc.g_val(st, o(source_index), None)
                };
                args.push(source);
            }
            let call = Ex::Call(Box::new(var(operation)), args);
            if has_destination && reg(0).is_some_and(|destination| destination.i != ZERO) {
                set(dc, st, 0, call);
            } else {
                st.stmts.push((addr, Stmt::Expr(call)));
            }
        }
        (Fam::Rv | Fam::Mips, "lui") | (Fam::Rv, "c.lui") => {
            if let Some(n) = parse_imm(o(1)) {
                set(dc, st, 0, Ex::Num(if fm == Fam::Rv { n << 12 } else { n << 16 }));
            }
        }
        // ---------------------------------------------------------- arithmetic
        (Fam::Rv, "addw" | "addiw" | "c.addw" | "c.addiw") if ops.len() >= 2 => {
            let (left, right) = if ops.len() >= 3 {
                (dc.g_val(st, o(1), None), dc.g_val(st, o(2), None))
            } else {
                // Some disassemblers print the compressed two-operand alias;
                // its destination is also the first source.
                (dc.g_val(st, o(0), None), dc.g_val(st, o(1), None))
            };
            let result = rv_word_arithmetic("+", left, right);
            set(dc, st, 0, result);
        }
        (Fam::Rv, "c.addi4spn") if ops.len() >= 2 => {
            let stack = if ops.len() >= 3 {
                dc.g_val(st, o(1), None)
            } else {
                dc.g_rd(st, R { i: abi_sp(), w: reg(0).map(|r| r.w).unwrap_or(8) })
            };
            let amount = dc.g_val(st, o(ops.len() - 1), None);
            set(dc, st, 0, bin("+", stack, amount));
        }
        (Fam::Rv, "subw" | "c.subw") if ops.len() >= 2 => {
            let (left, right) = if ops.len() >= 3 {
                (dc.g_val(st, o(1), None), dc.g_val(st, o(2), None))
            } else {
                (dc.g_val(st, o(0), None), dc.g_val(st, o(1), None))
            };
            let result = rv_word_arithmetic("-", left, right);
            set(dc, st, 0, result);
        }
        (Fam::A64 | Fam::A32, "add") | (Fam::Rv, "add" | "addi" | "c.add" | "c.addi") | (Fam::Mips, "add" | "addu" | "addi" | "addiu" | "daddu" | "daddiu") | (Fam::Ppc, "add" | "addi" | "addis" | "addic" | "addic.") | (Fam::M68k, "add" | "adda" | "addq") => {
            if fm == Fam::Ppc && base_mn == "addis" {
                let a = dc.g_val(st, o(1), None);
                let b = dc.g_val(st, o(2), None);
                let v = bin("+", a, match b { Ex::Num(n) => Ex::Num(n << 16), x => bin("<<", x, Ex::Num(16)) });
                set(dc, st, 0, v);
            } else {
                arith(dc, st, "+", fm == Fam::M68k && base_mn != "adda" || fm == Fam::Ppc && base_mn == "addic.")
            }
        }
        (Fam::Ppc, "add.") => arith(dc, st, "+", true),
        (Fam::Rv, "sh1add" | "sh2add" | "sh3add" | "sh1add.uw" | "sh2add.uw" | "sh3add.uw") if ops.len() >= 3 => {
            let base = dc.g_val(st, o(1), None);
            let index = dc.g_val(st, o(2), None);
            let shift = if base_mn.starts_with("sh1") { 1 } else if base_mn.starts_with("sh2") { 2 } else { 3 };
            let base = if base_mn.ends_with(".uw") { bin("&", base, Ex::Num(0xffff_ffff)) } else { base };
            set(dc, st, 0, bin("+", base, bin("<<", index, Ex::Num(shift))));
        }
        (Fam::Rv, "slli.uw") if ops.len() >= 3 => {
            let value = dc.g_val(st, o(1), None);
            let amount = dc.g_val(st, o(2), None);
            set(dc, st, 0, bin("<<", bin("&", value, Ex::Num(0xffff_ffff)), amount));
        }
        (Fam::Rv, "add.uw" | "sub.uw") if ops.len() >= 3 => {
            let left = bin("&", dc.g_val(st, o(1), None), Ex::Num(0xffff_ffff));
            let right = dc.g_val(st, o(2), None);
            let op = if base_mn == "add.uw" { "+" } else { "-" };
            set(dc, st, 0, bin(op, left, right));
        }
        (Fam::A64 | Fam::A32, "adds") => arith(dc, st, "+", true),
        (Fam::A64 | Fam::A32, "sub") | (Fam::Rv, "sub" | "c.sub") | (Fam::Mips, "sub" | "subu" | "dsubu") | (Fam::M68k, "sub" | "suba" | "subq") => arith(dc, st, "-", fm == Fam::M68k && base_mn != "suba"),
        (Fam::A64 | Fam::A32, "subs") => arith(dc, st, "-", true),
        (Fam::Ppc, "subf" | "subf.") => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            if base_mn == "subf." { st.flags = Flags::Cmp(b.clone(), a.clone()); }
            set(dc, st, 0, bin("-", b, a));
        }
        (Fam::Ppc, "subfic") if ops.len() >= 3 => {
            let imm = dc.g_val(st, o(2), None);
            let value = dc.g_val(st, o(1), None);
            set(dc, st, 0, bin("-", imm, value));
        }
        (Fam::Ppc, "sub") => arith(dc, st, "-", false),
        (Fam::A32, "rsb") => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            set(dc, st, 0, bin("-", b, a));
        }
        (Fam::M68k, "neg") if !ops.is_empty() => {
            let size = if mn.ends_with(".b") { 1 } else if mn.ends_with(".w") { 2 } else { 4 };
            let value = if let Some((mem, _)) = parse_mem(fm, ops, 0) {
                dc.g_mem(st, &mem, size).0
            } else {
                dc.g_val(st, o(0), None)
            };
            let result = bin("-", Ex::Num(0), value);
            st.flags = Flags::Op(result.clone());
            if let Some((mem, _)) = parse_mem(fm, ops, 0) {
                dc.g_store(st, result, None, &mem, size, addr);
            } else {
                set(dc, st, 0, result);
            }
        }
        (Fam::A64, "neg") | (Fam::Rv, "neg") | (Fam::Mips, "negu") | (Fam::Ppc, "neg") => {
            let v = dc.g_val(st, o(1), None);
            set(dc, st, 0, bin("-", Ex::Num(0), v));
        }
        (Fam::Rv, "mulw") if ops.len() >= 3 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            let result = rv_word_arithmetic("*", left, right);
            set(dc, st, 0, result);
        }
        (Fam::Rv, "c.mul") if ops.len() >= 2 => {
            let (left, right) = if ops.len() >= 3 {
                (dc.g_val(st, o(1), None), dc.g_val(st, o(2), None))
            } else {
                (dc.g_val(st, o(0), None), dc.g_val(st, o(1), None))
            };
            set(dc, st, 0, bin("*", left, right));
        }
        (Fam::A64 | Fam::A32 | Fam::Mips | Fam::Rv, "mul" | "dmul") | (Fam::Ppc, "mullw" | "mulld" | "mulli") | (Fam::M68k, "mulu" | "muls") => arith(dc, st, "*", fm == Fam::M68k),
        (Fam::Rv, "mulh" | "mulhu" | "mulhsu") if ops.len() >= 3 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let helper = match base_mn {
                "mulhu" => "__riscv_mulhu",
                "mulhsu" => "__riscv_mulhsu",
                _ => "__riscv_mulh",
            };
            set(dc, st, 0, Ex::Call(Box::new(var(helper)), vec![a, b]));
        }
        (Fam::Ppc, "mulhw" | "mulhwu" | "mulhd" | "mulhdu") if ops.len() >= 3 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let helper = if base_mn.ends_with('u') { "__ppc_mulhiu" } else { "__ppc_mulhi" };
            set(dc, st, 0, Ex::Call(Box::new(var(helper)), vec![a, b]));
        }
        (Fam::Ppc, "isel") if ops.len() >= 4 => {
            let yes = dc.g_val(st, o(1), None);
            let no = dc.g_val(st, o(2), None);
            let cond = Ex::Raw(ops[3].clone());
            set(dc, st, 0, Ex::Call(Box::new(var("__ppc_isel")), vec![yes, no, cond]));
        }
        (Fam::Ppc, "cntlzw" | "cntlzd") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            set(dc, st, 0, Ex::Call(Box::new(var("clz")), vec![value]));
        }
        (Fam::Mips, "clz" | "clo") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            let helper = if base_mn == "clo" { "clo" } else { "clz" };
            set(dc, st, 0, Ex::Call(Box::new(var(helper)), vec![value]));
        }
        (Fam::Mips, "seb" | "seh") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            let ty = if base_mn == "seb" { "int8_t" } else { "int16_t" };
            set(dc, st, 0, Ex::Cast(ty, Box::new(value)));
        }
        (Fam::Ppc, "popcntw" | "popcntd") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            set(dc, st, 0, Ex::Call(Box::new(var("popcount")), vec![value]));
        }
        (Fam::Ppc, "cnttzw" | "cnttzd") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            set(dc, st, 0, Ex::Call(Box::new(var("ctz")), vec![value]));
        }
        (Fam::Ppc, "bpermd") if ops.len() >= 3 => {
            let mask = dc.g_val(st, o(1), None);
            let value = dc.g_val(st, o(2), None);
            set(dc, st, 0, Ex::Call(Box::new(var("bit_permute")), vec![mask, value]));
        }
        (Fam::Ppc, "extlwi" | "extrwi" | "inslwi" | "insrwi") if ops.len() >= 4 => {
            let args = ops.iter().skip(1).map(|s| dc.g_val(st, s, None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::Ppc, "rlwinm" | "rlwimi" | "rlwnm" | "rldicl" | "rldicr" | "rldimi") if ops.len() >= 3 => {
            let args = ops.iter().skip(1).map(|s| dc.g_val(st, s, None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::Mips, "wsbh") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            set(dc, st, 0, Ex::Call(Box::new(var("byteswap16")), vec![value]));
        }
        (Fam::M68k, "swap" | "ext" | "extb") if ops.len() >= 1 => {
            let value = dc.g_val(st, o(0), None);
            set(dc, st, 1, Ex::Call(Box::new(var(base_mn)), vec![value]));
        }
        (Fam::M68k, "tas") if ops.len() >= 1 => {
            let value = dc.g_val(st, o(0), None);
            st.flags = Flags::Op(Ex::Cast("int8_t", Box::new(value.clone())));
            set(dc, st, 1, bin("|", value, Ex::Num(0x80)));
        }
        (Fam::Mips, "ext") if ops.len() >= 4 => {
            let value = dc.g_val(st, o(1), None);
            let pos = dc.g_val(st, o(2), None);
            let width = dc.g_val(st, o(3), None);
            set(dc, st, 0, Ex::Call(Box::new(var("bit_extract")), vec![value, pos, width]));
        }
        (Fam::Mips, "dext" | "dextm" | "dextu" | "drotr" | "drotr32") if ops.len() >= 3 => {
            let args = ops.iter().skip(1).map(|s| dc.g_val(st, s, None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::Mips, "ins" | "dins" | "dinsu" | "dinsm") if ops.len() >= 4 => {
            let dst = dc.g_val(st, o(0), None);
            let src = dc.g_val(st, o(1), None);
            let pos = dc.g_val(st, o(2), None);
            let width = dc.g_val(st, o(3), None);
            set(dc, st, 0, Ex::Call(Box::new(var("bit_insert")), vec![dst, src, pos, width]));
        }
        (Fam::Mips, "rotr" | "rotrv") if ops.len() >= 3 => {
            let value = dc.g_val(st, o(1), None);
            let amount = dc.g_val(st, o(2), None);
            set(dc, st, 0, Ex::Call(Box::new(var("ror")), vec![value, amount]));
        }
        (Fam::Mips, "ins") if ops.len() >= 4 => {
            let dst = dc.g_val(st, o(0), None);
            let value = dc.g_val(st, o(1), None);
            let pos = dc.g_val(st, o(2), None);
            let width = dc.g_val(st, o(3), None);
            set(dc, st, 0, Ex::Call(Box::new(var("bit_insert")), vec![dst, value, pos, width]));
        }
        (Fam::A32, "umull" | "smull" | "umlal" | "smlal") if ops.len() >= 4 => {
            let a = dc.g_val(st, o(2), None);
            let b = dc.g_val(st, o(3), None);
            let wide = Ex::Call(Box::new(var(if base_mn.starts_with('s') { "__smull" } else { "__umull" })), vec![a, b]);
            let low = Ex::Call(Box::new(var("__wide_low")), vec![wide.clone()]);
            let high = Ex::Call(Box::new(var("__wide_high")), vec![wide]);
            if matches!(base_mn, "umlal" | "smlal") {
                let old_low = dc.g_val(st, o(0), None);
                let old_high = dc.g_val(st, o(1), None);
                set(dc, st, 0, bin("+", old_low, low));
                set(dc, st, 1, bin("+", old_high, high));
            } else {
                set(dc, st, 0, low);
                set(dc, st, 1, high);
            }
        }
        (Fam::A64, "madd") => {
            let (a, b, c) = (dc.g_val(st, o(1), None), dc.g_val(st, o(2), None), dc.g_val(st, o(3), None));
            set(dc, st, 0, bin("+", bin("*", a, b), c));
        }
        (Fam::A64, "mneg") if ops.len() >= 3 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            set(dc, st, 0, bin("-", Ex::Num(0), bin("*", a, b)));
        }
        (Fam::A64, "smaddl" | "umaddl" | "smsubl" | "umsubl") if ops.len() >= 4 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let c = dc.g_val(st, o(3), None);
            let product = bin("*", a, b);
            let value = if base_mn.ends_with("subl") { bin("-", c, product) } else { bin("+", product, c) };
            set(dc, st, 0, value);
        }
        (Fam::A32, "mla") if ops.len() >= 4 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let c = dc.g_val(st, o(3), None);
            set(dc, st, 0, bin("+", bin("*", a, b), c));
        }
        (Fam::A32, "mls") if ops.len() >= 4 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let c = dc.g_val(st, o(3), None);
            set(dc, st, 0, bin("-", c, bin("*", a, b)));
        }
        (Fam::A64, "msub") => {
            let (a, b, c) = (dc.g_val(st, o(1), None), dc.g_val(st, o(2), None), dc.g_val(st, o(3), None));
            set(dc, st, 0, bin("-", c, bin("*", a, b)));
        }
        (Fam::A64, "smull" | "umull") => arith(dc, st, "*", false),
        (Fam::Mips, "mult" | "multu" | "dmult" | "dmultu") if ops.len() >= 2 => {
            let a = dc.g_val(st, o(0), None);
            let b = dc.g_val(st, o(1), None);
            let wide = Ex::Call(Box::new(var(if base_mn.ends_with('u') { "__mips_multu" } else { "__mips_mult" })), vec![a, b]);
            st.env.insert(MIPS_LO, Ex::Call(Box::new(var("__wide_low")), vec![wide.clone()]));
            st.env.insert(MIPS_HI, Ex::Call(Box::new(var("__wide_high")), vec![wide]));
        }
        (Fam::Mips, "madd" | "maddu" | "msub" | "msubu") if ops.len() >= 2 => {
            let a = dc.g_val(st, o(0), None);
            let b = dc.g_val(st, o(1), None);
            let old_lo = st.env.get(&MIPS_LO).cloned().unwrap_or_else(|| Ex::Call(Box::new(var("__mips_lo")), vec![]));
            let old_hi = st.env.get(&MIPS_HI).cloned().unwrap_or_else(|| Ex::Call(Box::new(var("__mips_hi")), vec![]));
            let helper = match base_mn {
                "madd" => "__mips_madd",
                "maddu" => "__mips_maddu",
                "msub" => "__mips_msub",
                _ => "__mips_msubu",
            };
            let wide = Ex::Call(Box::new(var(helper)), vec![a, b, old_lo, old_hi]);
            st.env.insert(MIPS_LO, Ex::Call(Box::new(var("__wide_low")), vec![wide.clone()]));
            st.env.insert(MIPS_HI, Ex::Call(Box::new(var("__wide_high")), vec![wide]));
        }
        (Fam::Mips, "div" | "divu" | "ddiv" | "ddivu") if ops.len() >= 2 => {
            let a = dc.g_val(st, o(0), None);
            let b = dc.g_val(st, o(1), None);
            let signed = !base_mn.ends_with('u');
            let q = Ex::Call(Box::new(var(if signed { "__mips_div" } else { "__mips_divu" })), vec![a.clone(), b.clone()]);
            let r = Ex::Call(Box::new(var(if signed { "__mips_rem" } else { "__mips_remu" })), vec![a, b]);
            st.env.insert(MIPS_LO, q);
            st.env.insert(MIPS_HI, r);
        }
        (Fam::Mips, "mflo" | "mfhi") if !ops.is_empty() => {
            let v = st.env.get(if base_mn == "mflo" { &MIPS_LO } else { &MIPS_HI }).cloned()
                .unwrap_or_else(|| Ex::Call(Box::new(var(if base_mn == "mflo" { "__mips_lo" } else { "__mips_hi" })), vec![]));
            set(dc, st, 0, v);
        }
        (Fam::Mips, "mtlo" | "mthi") if !ops.is_empty() => {
            // These instructions explicitly seed the implicit HI/LO pair.
            // Preserve that value so a following MADD/MSUB uses the actual
            // accumulator instead of an unknown architectural-state helper.
            let value = dc.g_val(st, o(0), None);
            st.env.insert(if base_mn == "mtlo" { MIPS_LO } else { MIPS_HI }, value);
        }
        (Fam::A32, "ubfx" | "sbfx") if ops.len() >= 4 => {
            let src = dc.g_val(st, o(1), None);
            let lsb = parse_imm(&ops[2]).unwrap_or(0).clamp(0, 31) as u32;
            let width = parse_imm(&ops[3]).unwrap_or(32).clamp(1, i64::from(32 - lsb)) as u32;
            let mask = if width == 32 { u64::from(u32::MAX) } else { (1u64 << width) - 1 };
            let extracted = bin("&", bin(">>", src, Ex::Num(lsb as i64)), Ex::Num(mask as i64));
            let value = if base_mn == "sbfx" { Ex::Cast("int32_t", Box::new(extracted)) } else { extracted };
            set(dc, st, 0, value);
        }
        (Fam::A32, "bfi") if ops.len() >= 4 => {
            let dst = dc.g_val(st, o(0), None);
            let lsb = parse_imm(&ops[2]).unwrap_or(0).clamp(0, 31) as u32;
            let width = parse_imm(&ops[3]).unwrap_or(32).clamp(1, i64::from(32 - lsb)) as u32;
            let field = if width == 32 { u64::from(u32::MAX) } else { ((1u64 << width) - 1) << lsb };
            let cleared = bin("&", dst, Ex::Num((!(field as u32)) as i64));
            let src = dc.g_val(st, o(1), None);
            let inserted = bin("<<", bin("&", src, Ex::Num(((1u64 << width) - 1) as i64)), Ex::Num(lsb as i64));
            set(dc, st, 0, bin("|", cleared, bin("&", inserted, Ex::Num(field as i64))));
        }
        (Fam::A32, "uxtab" | "uxtah" | "sxtab" | "sxtah") if ops.len() >= 3 => {
            let base = dc.g_val(st, o(1), None);
            let value = dc.g_val(st, o(2), None);
            let byte = base_mn.ends_with('b');
            let mask = if byte { 0xff } else { 0xffff };
            let extracted = bin("&", value, Ex::Num(mask));
            let extended = if base_mn.starts_with('s') {
                Ex::Cast(if byte { "int8_t" } else { "int16_t" }, Box::new(extracted))
            } else { extracted };
            set(dc, st, 0, bin("+", base, extended));
        }
        (Fam::A32, "bfc") if ops.len() >= 3 => {
            let dst = dc.g_val(st, o(0), None);
            let lsb = parse_imm(&ops[1]).unwrap_or(0).clamp(0, 31) as u32;
            let width = parse_imm(&ops[2]).unwrap_or(32).clamp(1, i64::from(32 - lsb)) as u32;
            let field = if width == 32 { u64::from(u32::MAX) } else { ((1u64 << width) - 1) << lsb };
            set(dc, st, 0, bin("&", dst, Ex::Num((!(field as u32)) as i64)));
        }
        // RISC-V defines integer division results for zero divisors and
        // signed overflow. C '/' and '%' leave those cases undefined, so keep
        // the architectural operation explicit in pseudocode.
        (Fam::Rv, "div" | "divu" | "divw" | "divuw" | "rem" | "remu" | "remw" | "remuw") if ops.len() >= 3 => {
            let word = matches!(base_mn, "divw" | "divuw" | "remw" | "remuw");
            let unsigned = matches!(base_mn, "divu" | "divuw" | "remu" | "remuw");
            let remainder = matches!(base_mn, "rem" | "remu" | "remw" | "remuw");
            let input_type = if unsigned { "uint32_t" } else { "int32_t" };
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            let args = if word {
                (Ex::Cast(input_type, Box::new(left)), Ex::Cast(input_type, Box::new(right)))
            } else {
                (left, right)
            };
            let helper = match (word, unsigned, remainder) {
                (true, false, false) => "__riscv_divw",
                (true, true, false) => "__riscv_divuw",
                (true, false, true) => "__riscv_remw",
                (true, true, true) => "__riscv_remuw",
                (false, false, false) => "__riscv_div",
                (false, true, false) => "__riscv_divu",
                (false, false, true) => "__riscv_rem",
                (false, true, true) => "__riscv_remu",
            };
            let result = Ex::Call(Box::new(var(helper)), vec![args.0, args.1]);
            let result = if word { Ex::Cast("int32_t", Box::new(result)) } else { result };
            set(dc, st, 0, result);
        }
        (Fam::A64 | Fam::A32, "udiv")
        | (Fam::Ppc, "divwu" | "divdu" | "moduw" | "modud") if ops.len() >= 3 => {
            let width = if matches!(base_mn, "divuw" | "remuw" | "divwu" | "moduw") {
                4
            } else {
                reg(0).map(|register| register.w).unwrap_or((dc.bin.arch.bits() / 8) as u8)
            };
            let (a, b) = unsigned_operands(width, dc.g_val(st, o(1), None), dc.g_val(st, o(2), None));
            let operator = if matches!(base_mn, "remu" | "remuw" | "moduw" | "modud") { "%" } else { "/" };
            let value = Ex::Bin(operator, Box::new(a), Box::new(b));
            let value = if width == 4 && dc.bin.bitness() == 64 && matches!(fm, Fam::Rv | Fam::Ppc) {
                Ex::Cast("int32_t", Box::new(value))
            } else { value };
            set(dc, st, 0, value);
        }
        (Fam::A64 | Fam::A32, "sdiv")
        | (Fam::Ppc, "divw" | "divd" | "modsw" | "modsd") => {
            let operator = if matches!(base_mn, "rem" | "remw" | "modsw" | "modsd") { "%" } else { "/" };
            arith(dc, st, operator, false)
        }
        (Fam::M68k, "divu" | "divs") => arith(dc, st, "/", true),
        (Fam::A64 | Fam::A32, "and") | (Fam::Rv | Fam::Mips, "and" | "andi") | (Fam::Rv, "c.and" | "c.andi") | (Fam::Ppc, "and" | "and." | "andi." | "andis.") | (Fam::M68k, "and") => arith(dc, st, "&", fm == Fam::M68k || fm == Fam::Ppc && matches!(base_mn, "and." | "andi." | "andis.")),
        (Fam::A64 | Fam::A32, "bic" | "bics" | "orn" | "orns" | "eon" | "eons") if ops.len() >= 3 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let base = base_mn.trim_end_matches('s');
            let op = if base == "bic" { "&" } else if base == "orn" { "|" } else { "^" };
            set(dc, st, 0, bin(op, a, Ex::Un("~", Box::new(b))));
        }
        (Fam::Mips, "nor") | (Fam::Ppc, "nor" | "nor." | "nand" | "eqv" | "andc" | "orc") if ops.len() >= 3 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let inner = match base_mn {
                "nor" | "nor." => bin("|", a, b),
                "nand" => bin("&", a, b),
                "eqv" => bin("^", a, b),
                "andc" => return set(dc, st, 0, bin("&", a, Ex::Un("~", Box::new(b)))),
                _ => return set(dc, st, 0, bin("|", a, Ex::Un("~", Box::new(b)))),
            };
            let value = Ex::Un("~", Box::new(inner));
            if base_mn == "nor." { st.flags = Flags::Op(value.clone()); }
            set(dc, st, 0, value);
        }
        (Fam::A64 | Fam::A32, "ands") => arith(dc, st, "&", true),
        (Fam::A64 | Fam::A32, "orr") | (Fam::Rv | Fam::Mips, "or" | "ori") | (Fam::Rv, "c.or") | (Fam::Ppc, "or" | "or." | "ori" | "oris") | (Fam::M68k, "or") => {
            if fm == Fam::Ppc && base_mn == "oris" {
                let a = dc.g_val(st, o(1), None);
                let b = dc.g_val(st, o(2), None);
                set(dc, st, 0, bin("|", a, match b { Ex::Num(n) => Ex::Num(n << 16), x => x }));
            } else {
                arith(dc, st, "|", fm == Fam::M68k || fm == Fam::Ppc && base_mn == "or.")
            }
        }
        (Fam::A64 | Fam::A32, "eor") | (Fam::Rv | Fam::Mips, "xor" | "xori") | (Fam::Rv, "c.xor") | (Fam::Ppc, "xor" | "xor." | "xori") | (Fam::M68k, "eor") => arith(dc, st, "^", fm == Fam::M68k || fm == Fam::Ppc && base_mn == "xor."),
        (Fam::A64 | Fam::A32, "bic") => {
            let a = dc.g_val(st, o(1), None);
            let b = shifted(dc, st, 2);
            set(dc, st, 0, bin("&", a, Ex::Un("~", Box::new(b))));
        }
        (Fam::A32, "clz") if ops.len() >= 2 => {
            let v = dc.g_val(st, o(1), None);
            set(dc, st, 0, Ex::Call(Box::new(var("clz")), vec![v]));
        }
        (Fam::A32, "usat" | "ssat") if ops.len() >= 3 => {
            let limit = dc.g_val(st, o(1), None);
            let value = dc.g_val(st, o(2), None);
            let helper = if base_mn == "usat" { "usat" } else { "ssat" };
            set(dc, st, 0, Ex::Call(Box::new(var(helper)), vec![value, limit]));
        }
        (Fam::A32, "rev" | "rev16" | "revsh") if ops.len() >= 2 => {
            let v = dc.g_val(st, o(1), None);
            let name = match base_mn { "rev16" => "byteswap16", "revsh" => "byteswap16_sign_extend", _ => "byteswap32" };
            set(dc, st, 0, Ex::Call(Box::new(var(name)), vec![v]));
        }
        (Fam::A64, "clz" | "cls" | "rbit" | "rev" | "rev16" | "rev32" | "rev64") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            let helper = match base_mn {
                "cls" => "cls",
                "rbit" => "bit_reverse",
                "rev16" => "byteswap16",
                "rev32" => "byteswap32",
                "rev64" => "byteswap64",
                "rev" => "byteswap",
                _ => "clz",
            };
            set(dc, st, 0, Ex::Call(Box::new(var(helper)), vec![value]));
        }
        (Fam::A64, "crc32b" | "crc32h" | "crc32w" | "crc32x" | "crc32cb" | "crc32ch" | "crc32cw" | "crc32cx") if ops.len() >= 3 => {
            let crc = dc.g_val(st, o(1), None);
            let value = dc.g_val(st, o(2), None);
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), vec![crc, value]));
        }
        (Fam::A64, "smin" | "smax" | "umin" | "umax") if ops.len() >= 3 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            // These are lane-wise AArch64 operations. Keep them explicit
            // instead of printing scalar ternaries or internal unsigned-op tokens.
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), vec![a, b]));
        }
        (Fam::A64, "sabd" | "uabd") if ops.len() >= 3 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let helper = if base_mn == "uabd" { "uabs_diff" } else { "abs_diff" };
            set(dc, st, 0, Ex::Call(Box::new(var(helper)), vec![a, b]));
        }
        (Fam::A64, "abs") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            set(dc, st, 0, Ex::Call(Box::new(var("abs")), vec![value]));
        }
        (Fam::A64, "aese" | "aesd" | "aesmc" | "aesimc" | "pmull" | "pmull2") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            let key = ops.get(2).map(|_| dc.g_val(st, o(2), None));
            let mut args = vec![value];
            if let Some(k) = key { args.push(k); }
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "sha1c" | "sha1p" | "sha1m" | "sha1h" | "sha1su0" | "sha1su1" | "sha256h" | "sha256h2" | "sha256su0" | "sha256su1" | "sha512h" | "sha512h2" | "sha512su0" | "sha512su1") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "eor3" | "bcax" | "rax1" | "xar") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "sm4e" | "sm4ekey") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "tbl" | "tbx" | "zip1" | "zip2" | "uzp1" | "uzp2" | "trn1" | "trn2") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "addp" | "addv" | "faddp" | "fmaxp" | "fminp" | "smaxp" | "sminp" | "umaxp" | "uminp" | "sqadd" | "uqadd" | "sqsub" | "uqsub" | "shadd" | "uhadd" | "shsub" | "uhsub") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "cmeq" | "cmge" | "cmgt" | "cmhi" | "cmhs" | "cmtst" | "fcmeq" | "fcmge" | "fcmgt" | "fcmlt" | "fcmle") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "xtn" | "xtn2" | "sqxtn" | "sqxtun" | "uqxtn" | "shll" | "shll2" | "saddl" | "saddl2" | "uaddl" | "uaddl2" | "ssubl" | "ssubl2" | "usubl" | "usubl2" | "addhn" | "addhn2" | "subhn" | "subhn2" | "raddhn" | "raddhn2" | "rsubhn" | "rsubhn2") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "ushl" | "sshl" | "ushr" | "sshr" | "urshl" | "srshl" | "sqrshl" | "uqrshl" | "sqrshrn" | "sqrshrun" | "uqrshrn" | "rshrn" | "rshrn2" | "shrn" | "shrn2") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "fcvtl" | "fcvtl2" | "fcvtn" | "fcvtn2" | "frintn" | "frintm" | "frintp" | "frintz" | "frinta" | "frintx") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "frecpe" | "frsqrte" | "frecps" | "frsqrts" | "frecpx") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "fcadd" | "fcmla") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "bsl" | "bit" | "bif") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "sdot" | "udot" | "usdot" | "bfdot" | "bfmlal" | "bfmlalb" | "bfmlalt" | "fmlal" | "fmlal2") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "sqdmulh" | "sqrdmulh" | "sqdmlal" | "sqdmlal2" | "sqdmlsl" | "sqdmlsl2" | "sqdmull" | "sqdmull2") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "sqrdmlah" | "sqrdmlsh" | "sqdmlah" | "sqdmlsh") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "fmaxnm" | "fminnm" | "fmaxv" | "fminv" | "smaxv" | "sminv" | "umaxv" | "uminv") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::A64, "saddlp" | "uaddlp" | "sadalp" | "uadalp" | "saddlv" | "uaddlv") if ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), args));
        }
        (Fam::M68k, "btst" | "bset" | "bclr" | "bchg") if ops.len() >= 2 => {
            let bit = dc.g_val(st, o(0), None);
            let mask = bin("<<", Ex::Num(1), bit);
            let size = if mn.ends_with(".b") { 1 } else { 4 };
            let (value, mem) = if let Some((m, _)) = parse_mem(fm, ops, 1) {
                (dc.g_mem(st, &m, size).0, Some(m))
            } else { (dc.g_val(st, o(1), None), None) };
            st.flags = Flags::Cmp(bin("&", value.clone(), mask.clone()), Ex::Num(0));
            if base_mn != "btst" {
                let result = match base_mn {
                    "bset" => bin("|", value, mask),
                    "bclr" => bin("&", value, Ex::Un("~", Box::new(mask))),
                    _ => bin("^", value, mask),
                };
                if let Some(m) = mem { dc.g_store(st, result, None, &m, size, addr); } else { set(dc, st, 1, result); }
            }
        }
        (Fam::M68k, "rol" | "ror" | "roxl" | "roxr") if ops.len() >= 2 => {
            let amount = dc.g_val(st, o(0), None);
            let value = dc.g_val(st, o(1), None);
            let helper = match base_mn { "ror" => "ror", "roxl" => "rol_with_extend", "roxr" => "ror_with_extend", _ => "rol" };
            set(dc, st, 1, Ex::Call(Box::new(var(helper)), vec![value, amount]));
        }
        (Fam::Rv, "sll" | "slli" | "sllw" | "slliw" | "c.slli") if ops.len() >= 2 => {
            let word_result = matches!(base_mn, "sllw" | "slliw");
            let width = if word_result { 4 } else { reg(0).map(|register| register.w).unwrap_or(8) };
            let (value_index, amount_index) = if ops.len() >= 3 { (1, 2) } else { (0, 1) };
            let (value, amount) = unsigned_operands(width, dc.g_val(st, o(value_index), None), dc.g_val(st, o(amount_index), None));
            let amount = bin("&", amount, Ex::Num(i64::from(width * 8 - 1)));
            let result = bin("<<", value, amount);
            let result = if word_result && dc.bin.bitness() == 64 { Ex::Cast("int32_t", Box::new(result)) } else { result };
            set(dc, st, 0, result);
        }
        (Fam::A64, "lsl" | "lslv") | (Fam::A32, "lsl") | (Fam::Mips, "sll" | "sllv" | "dsll") | (Fam::Ppc, "slw" | "slwi" | "sld") | (Fam::M68k, "lsl" | "asl") => arith(dc, st, "<<", fm == Fam::M68k),
        (Fam::A64, "lsr" | "lsrv") | (Fam::A32, "lsr") | (Fam::Rv, "srl" | "srli" | "srlw" | "srliw" | "c.srli") | (Fam::Mips, "srl" | "srlv" | "dsrl") | (Fam::Ppc, "srw" | "srwi" | "srd") | (Fam::M68k, "lsr") => {
            let word_result = fm == Fam::Rv && matches!(base_mn, "srlw" | "srliw");
            let (value, amount, dst) = if fm == Fam::M68k && ops.len() >= 2 {
                (m68k_value(dc, st, 1), m68k_value(dc, st, 0), 1)
            } else if ops.len() >= 3 {
                (dc.g_val(st, o(1), None), shifted(dc, st, 2), 0)
            } else {
                (dc.g_val(st, o(0), None), shifted(dc, st, 1), 0)
            };
            let width = if fm == Fam::M68k { m68k_size() } else if word_result { 4 } else { reg(0).map(|register| register.w).unwrap_or(8) };
            let (value, amount) = unsigned_operands(width, value, amount);
            let amount = if fm == Fam::Rv { bin("&", amount, Ex::Num(i64::from(width * 8 - 1))) } else { amount };
            let result = bin(">>", value, amount);
            let result = if word_result && dc.bin.bitness() == 64 { Ex::Cast("int32_t", Box::new(result)) } else { result };
            if fm == Fam::M68k {
                st.flags = Flags::Op(result.clone());
                if let Some((memory, _)) = parse_mem(fm, ops, dst) {
                    dc.g_store(st, result, None, &memory, width, addr);
                } else { set(dc, st, dst, result); }
            } else { set(dc, st, dst, result); }
        }
        (Fam::Rv, "sraw" | "sraiw") if ops.len() >= 3 => {
            let value = Ex::Cast("int32_t", Box::new(dc.g_val(st, o(1), None)));
            let amount = dc.g_val(st, o(2), None);
            let (_, amount) = unsigned_operands(4, Ex::Num(0), amount);
            let amount = bin("&", amount, Ex::Num(31));
            let result = Ex::Cast("int32_t", Box::new(bin(">>", value, amount)));
            set(dc, st, 0, result);
        }
        (Fam::Rv, "sra" | "srai" | "c.srai") if ops.len() >= 2 => {
            let width = reg(0).map(|register| register.w).unwrap_or(8);
            let signed_type = if width == 4 { "int32_t" } else { "int64_t" };
            let (value_index, amount_index) = if ops.len() >= 3 { (1, 2) } else { (0, 1) };
            let value = Ex::Cast(signed_type, Box::new(dc.g_val(st, o(value_index), None)));
            let amount = dc.g_val(st, o(amount_index), None);
            let amount = bin("&", amount, Ex::Num(i64::from(width * 8 - 1)));
            set(dc, st, 0, bin(">>", value, amount));
        }
        (Fam::A64, "asr" | "asrv") | (Fam::A32, "asr") | (Fam::Mips, "sra" | "srav") | (Fam::Ppc, "sraw" | "srawi" | "srad") | (Fam::M68k, "asr") => {
            let (a, b, dst) = if fm == Fam::M68k && ops.len() >= 2 {
                (dc.g_val(st, o(1), None), dc.g_val(st, o(0), None), 1)
            } else if ops.len() >= 3 {
                (dc.g_val(st, o(1), None), dc.g_val(st, o(2), None), 0)
            } else {
                (dc.g_val(st, o(0), None), dc.g_val(st, o(1), None), 0)
            };
            let result = bin(">>", Ex::Cast("int64_t", Box::new(a)), b);
            if fm == Fam::M68k { st.flags = Flags::Op(result.clone()); }
            set(dc, st, dst, result);
        }
        (Fam::A64, "sxtw" | "sxth" | "sxtb") | (Fam::A32, "sxtb" | "sxth") | (Fam::Rv, "sext.w" | "sext.b" | "sext.h") | (Fam::Ppc, "extsw" | "extsh" | "extsb") => {
            let v = dc.g_val(st, o(1), None);
            let t = if base_mn.ends_with('b') { "int8_t" } else if base_mn.ends_with('h') { "int16_t" } else { "int32_t" };
            set(dc, st, 0, Ex::Cast(t, Box::new(v)));
        }
        (Fam::A64, "uxtw" | "uxth" | "uxtb") | (Fam::A32, "uxtb" | "uxth") | (Fam::Rv, "zext.b" | "zext.h" | "zext.w") => {
            let v = dc.g_val(st, o(1), None);
            let t = if base_mn.ends_with('b') { "uint8_t" } else if base_mn.ends_with('h') { "uint16_t" } else { "uint32_t" };
            set(dc, st, 0, Ex::Cast(t, Box::new(v)));
        }
        (Fam::Rv | Fam::Mips, "slt" | "slti" | "sltu" | "sltiu") => {
            let (a, b) = (dc.g_val(st, o(1), None), dc.g_val(st, o(2), None));
            let operator = compare_operator(base_mn);
            let (a, b) = if operator == "<u" {
                let width = reg(0).map(|register| register.w).unwrap_or(8);
                unsigned_operands(width, a, b)
            } else { (a, b) };
            set(dc, st, 0, Ex::Bin("<", Box::new(a), Box::new(b)));
        }
        (Fam::Rv, "seqz") => {
            let a = dc.g_val(st, o(1), None);
            set(dc, st, 0, Ex::Bin("==", Box::new(a), Box::new(Ex::Num(0))));
        }
        (Fam::Rv, "snez") => {
            let a = dc.g_val(st, o(1), None);
            set(dc, st, 0, Ex::Bin("!=", Box::new(a), Box::new(Ex::Num(0))));
        }
        (Fam::Rv, "clz" | "clzw" | "ctz" | "ctzw" | "cpop" | "cpopw") if ops.len() >= 2 => {
            let word_result = matches!(base_mn, "clzw" | "ctzw" | "cpopw");
            let width = if word_result { 4 } else { reg(0).map(|register| register.w).unwrap_or(8) };
            let mut a = dc.g_val(st, o(1), None);
            if word_result { a = Ex::Cast("uint32_t", Box::new(a)); }
            let helper = match base_mn {
                "ctz" | "ctzw" => "ctz",
                "cpop" | "cpopw" => "popcount",
                _ => "clz",
            };
            let result = Ex::Call(Box::new(var(helper)), vec![a]);
            let result = if word_result && dc.bin.bitness() == 64 { Ex::Cast("int32_t", Box::new(result)) } else if width == 4 { Ex::Cast("uint32_t", Box::new(result)) } else { result };
            set(dc, st, 0, result);
        }
        (Fam::Rv, "andn" | "orn" | "xnor") if ops.len() >= 3 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let v = match base_mn {
                "andn" => bin("&", a, Ex::Un("~", Box::new(b))),
                "orn" => bin("|", a, Ex::Un("~", Box::new(b))),
                _ => Ex::Un("~", Box::new(bin("^", a, b))),
            };
            set(dc, st, 0, v);
        }
        // RISC-V Zbs single-bit operations are common in packed flags and
        // bitmap code. Keep their mask/value flow explicit in pseudocode.
        (Fam::Rv, "bset" | "bclr" | "binv" | "bext") if ops.len() >= 3 => {
            let value = dc.g_val(st, o(1), None);
            let bit = dc.g_val(st, o(2), None);
            let mask = bin("<<", Ex::Num(1), bit);
            let result = match base_mn {
                "bset" => bin("|", value, mask),
                "bclr" => bin("&", value, Ex::Un("~", Box::new(mask))),
                "binv" => bin("^", value, mask),
                _ => bin("!=", bin("&", value, mask), Ex::Num(0)),
            };
            set(dc, st, 0, result);
        }
        (Fam::Rv, "sh1add" | "sh2add" | "sh3add") if ops.len() >= 3 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            let shift = match base_mn { "sh1add" => 1, "sh2add" => 2, _ => 3 };
            set(dc, st, 0, bin("+", bin("<<", left, Ex::Num(shift)), right));
        }
        (Fam::Rv, "adduw") if ops.len() >= 3 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            set(dc, st, 0, bin("+", Ex::Cast("uint32_t", Box::new(left)), right));
        }
        (Fam::Rv, "rol" | "rolw" | "ror" | "rorw" | "rori" | "roriw") if ops.len() >= 3 => {
            let word_result = matches!(base_mn, "rolw" | "rorw" | "roriw");
            let width = if word_result { 4 } else { reg(0).map(|register| register.w).unwrap_or(8) };
            let value = dc.g_val(st, o(1), None);
            let amount = dc.g_val(st, o(2), None);
            let (value, amount) = unsigned_operands(width, value, amount);
            let amount = bin("&", amount, Ex::Num(i64::from(width * 8 - 1)));
            let helper = if base_mn.starts_with("rol") { "rol" } else { "ror" };
            let result = Ex::Call(Box::new(var(helper)), vec![value, amount]);
            let result = if word_result && dc.bin.bitness() == 64 { Ex::Cast("int32_t", Box::new(result)) } else { result };
            set(dc, st, 0, result);
        }
        (Fam::Ppc, "rotlw" | "rotld" | "rotlwi" | "rotldi") if ops.len() >= 3 => {
            let value = dc.g_val(st, o(1), None);
            let amount = dc.g_val(st, o(2), None);
            set(dc, st, 0, Ex::Call(Box::new(var("rol")), vec![value, amount]));
        }
        (Fam::Ppc, "rotrw" | "rotrd" | "rotrwi" | "rotrdi") if ops.len() >= 3 => {
            let value = dc.g_val(st, o(1), None);
            let amount = dc.g_val(st, o(2), None);
            set(dc, st, 0, Ex::Call(Box::new(var("ror")), vec![value, amount]));
        }
        // Rotate-left-word-immediate-and-mask is a common PowerPC field
        // extraction/address-generation idiom. PowerPC numbers mask bits from
        // the most-significant side, so convert MB/ME to the ordinary integer
        // mask used by the shared expression printer.
        (Fam::Ppc, "rlwinm") if ops.len() >= 5 => {
            let value = dc.g_val(st, o(1), None);
            let amount = dc.g_val(st, o(2), None);
            let Some(mb) = parse_imm(&ops[3]).and_then(|v| u32::try_from(v).ok()) else { return };
            let Some(me) = parse_imm(&ops[4]).and_then(|v| u32::try_from(v).ok()) else { return };
            let Some(mask) = ppc_mask(mb, me) else { return };
            set(dc, st, 0, bin("&", Ex::Call(Box::new(var("rol")), vec![value, amount]), Ex::Num(mask)));
        }
        (Fam::Ppc, "rlwnm") if ops.len() >= 5 => {
            let value = dc.g_val(st, o(1), None);
            let amount = dc.g_val(st, o(2), None);
            let Some(mb) = parse_imm(&ops[3]).and_then(|v| u32::try_from(v).ok()) else { return };
            let Some(me) = parse_imm(&ops[4]).and_then(|v| u32::try_from(v).ok()) else { return };
            let Some(mask) = ppc_mask(mb, me) else { return };
            set(dc, st, 0, bin("&", Ex::Call(Box::new(var("rol")), vec![value, amount]), Ex::Num(mask)));
        }
        (Fam::Ppc, "rlwimi") if ops.len() >= 5 => {
            let dst = dc.g_val(st, o(0), None);
            let value = dc.g_val(st, o(1), None);
            let amount = dc.g_val(st, o(2), None);
            let Some(mb) = parse_imm(&ops[3]).and_then(|v| u32::try_from(v).ok()) else { return };
            let Some(me) = parse_imm(&ops[4]).and_then(|v| u32::try_from(v).ok()) else { return };
            let Some(mask) = ppc_mask(mb, me) else { return };
            let masked = bin("&", Ex::Call(Box::new(var("rol")), vec![value, amount]), Ex::Num(mask));
            set(dc, st, 0, bin("|", bin("&", dst, Ex::Num(!mask)), masked));
        }
        (Fam::Rv, "bext" | "bexti") if ops.len() >= 3 => {
            let value = dc.g_val(st, o(1), None);
            let bit = dc.g_val(st, o(2), None);
            set(dc, st, 0, bin("&", bin(">>", value, bit), Ex::Num(1)));
        }
        (Fam::Rv, "bdep" | "bcompress" | "bdecompress") if ops.len() >= 3 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), vec![a, b]));
        }
        (Fam::Rv, "bset" | "bclr" | "binv" | "bseti" | "bclri" | "binvi") if ops.len() >= 3 => {
            let value = dc.g_val(st, o(1), None);
            let bit = dc.g_val(st, o(2), None);
            let mask = bin("<<", Ex::Num(1), bit);
            let result = match base_mn {
                "bset" | "bseti" => bin("|", value, mask),
                "bclr" | "bclri" => bin("&", value, Ex::Un("~", Box::new(mask))),
                _ => bin("^", value, mask),
            };
            set(dc, st, 0, result);
        }
        (Fam::Rv, "clmul" | "clmulh" | "clmulr") if ops.len() >= 3 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            set(dc, st, 0, Ex::Call(Box::new(var(base_mn)), vec![a, b]));
        }
        (Fam::Rv, "orc.b" | "rev8") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            let helper = if base_mn == "orc.b" { "orc_b" } else { "byteswap" };
            set(dc, st, 0, Ex::Call(Box::new(var(helper)), vec![value]));
        }
        (Fam::Rv, "min" | "max" | "minu" | "maxu") if ops.len() >= 3 => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let unsigned = base_mn.ends_with('u');
            let width = reg(0).map(|register| register.w).unwrap_or(8);
            let (a, b) = if unsigned { unsigned_operands(width, a, b) } else { (a, b) };
            let choose_a = if matches!(base_mn, "min" | "minu") { "<" } else { ">" };
            set(dc, st, 0, Ex::Tern(Box::new(bin(choose_a, a.clone(), b.clone())), Box::new(a), Box::new(b)));
        }
        // ---------------------------------------------------------- flags
        (Fam::M68k, m) if m == "st" || m == "sf" || (m.starts_with('s') && m.len() == 3 && cc_of(&m[1..]).is_some()) => {
            let cond = if m == "st" { Ex::Num(1) } else if m == "sf" { Ex::Num(0) } else { g_condition(dc, st, fm, &m[1..], ops) };
            let value = if m == "st" { Ex::Num(1) } else if m == "sf" { Ex::Num(0) } else { Ex::Tern(Box::new(cond), Box::new(Ex::Num(1)), Box::new(Ex::Num(0))) };
            set(dc, st, 0, value);
        }
        (Fam::M68k, "cmp" | "cmpi") if ops.len() >= 2 => {
            let source = m68k_value(dc, st, 0);
            let destination = m68k_value(dc, st, 1);
            st.flags = Flags::Cmp(destination, source);
        }
        (Fam::A64 | Fam::A32, "cmp") => {
            let (a, b) = (dc.g_val(st, o(0), None), shifted(dc, st, 1));
            st.flags = Flags::Cmp(a, b);
        }
        (Fam::M68k, "tst") => {
            let a = dc.g_val(st, o(0), None);
            st.flags = Flags::Cmp(a, Ex::Num(0));
        }
        (Fam::A64 | Fam::A32, "cmn") => {
            let (a, b) = (dc.g_val(st, o(0), None), dc.g_val(st, o(1), None));
            st.flags = Flags::Op(bin("+", a, b));
        }
        (Fam::A64 | Fam::A32, "tst") => {
            let (a, b) = (dc.g_val(st, o(0), None), dc.g_val(st, o(1), None));
            st.flags = Flags::Op(if a == b { a } else { bin("&", a, b) });
        }
        (Fam::Ppc, "cmpwi" | "cmpw" | "cmplwi" | "cmplw" | "cmpdi" | "cmpd" | "cmpldi" | "cmpld") => {
            let n = ops.len();
            if n >= 2 {
                let (a, b) = (dc.g_val(st, &ops[n - 2], None), dc.g_val(st, &ops[n - 1], None));
                st.flags = Flags::Cmp(a, b);
            }
        }
        (Fam::A64, "csel" | "csinc" | "csinv" | "csneg" | "cinc" | "cset" | "csetm" | "cneg") => {
            let c = ops.last().and_then(|s| cc_of(s)).unwrap_or(CC::e);
            let cond = cc_expr(c, &st.flags);
            let v = match base_mn {
                "cset" => cond,
                "csetm" => Ex::Tern(Box::new(cond), Box::new(Ex::Num(-1)), Box::new(Ex::Num(0))),
                "csel" => Ex::Tern(Box::new(cond), Box::new(dc.g_val(st, o(1), None)), Box::new(dc.g_val(st, o(2), None))),
                "csinc" => Ex::Tern(Box::new(cond), Box::new(dc.g_val(st, o(1), None)), Box::new(bin("+", dc.g_val(st, o(2), None), Ex::Num(1)))),
                "cinc" => {
                    let a = dc.g_val(st, o(1), None);
                    Ex::Tern(Box::new(cond), Box::new(bin("+", a.clone(), Ex::Num(1))), Box::new(a))
                }
                "cneg" => {
                    let a = dc.g_val(st, o(1), None);
                    Ex::Tern(Box::new(cond), Box::new(bin("-", Ex::Num(0), a.clone())), Box::new(a))
                }
                "csinv" => Ex::Tern(Box::new(cond), Box::new(dc.g_val(st, o(1), None)), Box::new(Ex::Un("~", Box::new(dc.g_val(st, o(2), None))))),
                _ => Ex::Tern(Box::new(cond), Box::new(dc.g_val(st, o(1), None)), Box::new(Ex::Un("-", Box::new(dc.g_val(st, o(2), None))))),
            };
            set(dc, st, 0, v);
        }
        // ---------------------------------------------------------- memory
        (Fam::A64, "ldp" | "stp") | (Fam::A32, "ldrd" | "strd") => {
            let is_load = base_mn.starts_with("ld");
            let (r1, r2) = (reg(0), reg(1));
            if let Some((m, _)) = parse_mem(fm, ops, 2) {
                let size = r1.map(|r| r.w).unwrap_or(8);
                let m2 = M { disp: m.disp + size as i64, pre: false, post: None, ..m.clone() };
                if is_load {
                    let m1 = M { pre: false, post: None, ..m.clone() };
                    dc.g_load(st, r1, &m1, size, false, addr);
                    dc.g_load(st, r2, &m2, size, false, addr);
                    dc.g_writeback(st, &m, addr);
                } else {
                    let v1 = r1.map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                    let v2 = r2.map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                    let m1 = M { pre: false, post: None, ..m.clone() };
                    dc.g_store(st, v1, r1, &m1, size, addr);
                    dc.g_store(st, v2, r2, &m2, size, addr);
                    dc.g_writeback(st, &m, addr);
                }
            }
        }
        (Fam::A64, m) if m.starts_with("ldr") || m.starts_with("ldur") => {
            let rd = reg(0);
            if let Some((mm, _)) = parse_mem(fm, ops, 1) {
                let (size, signed) = mem_size_of(fm, m, rd);
                dc.g_load(st, rd, &mm, size, signed, addr);
            } else if let Some(n) = parse_imm(o(1)) {
                // literal load
                let v = Ex::Deref(Box::new(Ex::Num(n)), rd.map(|r| r.w).unwrap_or(8));
                if let Some(r) = rd { dc.g_wr(st, r, v, addr); }
            }
        }
        (Fam::A64, m) if m.starts_with("str") || m.starts_with("stur") => {
            let rs = reg(0);
            if let Some((mm, _)) = parse_mem(fm, ops, 1) {
                let (size, _) = mem_size_of(fm, m, rs);
                let v = rs.map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                dc.g_store(st, v, rs, &mm, size, addr);
            }
        }
        (Fam::A64, m) if matches!(m, "ldxr" | "ldaxr" | "ldxrb" | "ldaxrb" | "ldxrh" | "ldaxrh") => {
            let width = if m.ends_with('b') { 1 } else if m.ends_with('h') { 2 } else if reg(0).map(|r| r.w).unwrap_or(8) <= 4 { 4 } else { 8 };
            if let Some((mm, _)) = parse_mem(fm, ops, 1) { dc.g_load(st, reg(0), &mm, width, false, addr); }
        }
        (Fam::A64, m) if matches!(m, "stxr" | "stlxr" | "stxrb" | "stlxrb" | "stxrh" | "stlxrh") => {
            let width = if m.ends_with('b') { 1 } else if m.ends_with('h') { 2 } else if reg(1).map(|r| r.w).unwrap_or(8) <= 4 { 4 } else { 8 };
            if let Some((mm, _)) = parse_mem(fm, ops, 2) {
                let value = reg(1).map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                dc.g_store(st, value, reg(1), &mm, width, addr);
                if let Some(status) = reg(0) { dc.g_wr(st, status, Ex::Num(0), addr); }
            }
        }
        (Fam::A64, m) if m.starts_with("cas") && ops.len() >= 3 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(m)), args));
        }
        (Fam::A64, m) if matches!(m, "swp" | "swpa" | "swpl" | "swpal" | "swpb" | "swph" | "swpab" | "swpah" | "swplb" | "swplh" | "swpalb" | "swpalh") && ops.len() >= 3 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(m)), args));
        }
        (Fam::A64, m) if matches!(m, "ldadd" | "ldadda" | "ldaddl" | "ldaddal" | "ldset" | "ldseta" | "ldsetl" | "ldsetal" | "ldclr" | "ldclra" | "ldclrl" | "ldclral" | "ldeor" | "ldeora" | "ldeorl" | "ldeoral") && ops.len() >= 3 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var(m)), args));
        }
        (Fam::A32, m) if matches!(m, "ldrex" | "ldrexb" | "ldrexh" | "ldrexd" | "strex" | "strexb" | "strexh" | "strexd") => {
            let load = m.starts_with("ld");
            let width = if m.ends_with('b') { 1 } else if m.ends_with('h') { 2 } else if m.ends_with('d') { 8 } else { 4 };
            let mem_index = if load { 1 } else { 2 };
            if let Some((mm, _)) = parse_mem(fm, ops, mem_index) {
                if load {
                    dc.g_load(st, reg(0), &mm, width, false, addr);
                } else {
                    let value = reg(1).map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                    dc.g_store(st, value, reg(1), &mm, width, addr);
                    if let Some(status) = reg(0) { dc.g_wr(st, status, Ex::Num(0), addr); }
                }
            }
        }
        (Fam::A32, m) if m == "vldr" || m == "vstr" => {
            let register = reg(0);
            let width = register.map(|r| r.w).unwrap_or(if m == "vldr" { 8 } else { 4 });
            if let Some((mm, _)) = parse_mem(fm, ops, 1) {
                if m == "vldr" { dc.g_load(st, register, &mm, width, false, addr); }
                else {
                    let value = register.map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                    dc.g_store(st, value, register, &mm, width, addr);
                }
            }
        }
        (Fam::A32, m) if m.starts_with("vcvt") && ops.len() >= 2 => {
            let args = ops.iter().skip(1).enumerate().map(|(i, _)| dc.g_val(st, o(i + 1), None)).collect();
            set(dc, st, 0, Ex::Call(Box::new(var("vcvt")), args));
        }
        (Fam::A32, m) if m.starts_with("ldr") || m.starts_with("str") => {
            let r0 = reg(0);
            if let Some((mm, _)) = parse_mem(fm, ops, 1) {
                let (size, signed) = (if m.contains('b') { 1 } else if m.contains('h') { 2 } else { 4 }, m.contains("sb") || m.contains("sh"));
                if m.starts_with("ldr") {
                    dc.g_load(st, r0, &mm, size, signed, addr);
                } else {
                    let v = r0.map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                    dc.g_store(st, v, r0, &mm, size, addr);
                }
            } else if let Some(n) = parse_imm(o(1)) {
                if let Some(r) = r0 { dc.g_wr(st, r, Ex::Deref(Box::new(Ex::Num(n)), 4), addr); }
            }
        }
        (Fam::Rv, m) if matches!(m, "lr.w" | "lr.d") => {
            let width = if m.ends_with(".d") { 8 } else { 4 };
            if let Some((mm, _)) = parse_mem(fm, ops, 1) { dc.g_load(st, reg(0), &mm, width, false, addr); }
        }
        (Fam::Rv, m) if matches!(m, "sc.w" | "sc.d") => {
            let width = if m.ends_with(".d") { 8 } else { 4 };
            if let Some((mm, _)) = parse_mem(fm, ops, 2) {
                let value = reg(1).map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                dc.g_store(st, value, reg(1), &mm, width, addr);
                if let Some(status) = reg(0) { dc.g_wr(st, status, Ex::Num(0), addr); }
            }
        }
        (Fam::Rv, m) if m.starts_with("amo") && ops.len() >= 3 => {
            let width = if mn.contains(".d") { 8 } else { 4 };
            if let Some((memory, _)) = parse_mem(fm, ops, 2) {
                let (location, _) = dc.g_mem(st, &memory, width);
                dc.tmp += 1;
                let old_value_name = format!("t{}", dc.tmp);
                st.stmts.push((addr, Stmt::Assign(var(&old_value_name), location.clone())));
                let old_value = var(&old_value_name);
                let previous = if width == 4 && dc.bin.bitness() == 64 {
                    Ex::Cast("int32_t", Box::new(old_value.clone()))
                } else {
                    old_value.clone()
                };
                let operand = dc.g_val(st, o(1), None);
                let operation = base_mn.strip_prefix("amo").unwrap_or(base_mn);
                let old_for_operation = if width == 4 {
                    Ex::Cast("uint32_t", Box::new(old_value.clone()))
                } else {
                    old_value.clone()
                };
                let operand_for_operation = if width == 4 {
                    Ex::Cast("uint32_t", Box::new(operand.clone()))
                } else {
                    operand.clone()
                };
                let replacement = match operation {
                    "swap" => operand,
                    "add" => bin("+", old_for_operation.clone(), operand_for_operation.clone()),
                    "xor" => bin("^", old_for_operation.clone(), operand_for_operation.clone()),
                    "and" => bin("&", old_for_operation.clone(), operand_for_operation.clone()),
                    "or" => bin("|", old_for_operation.clone(), operand_for_operation.clone()),
                    "min" | "max" | "minu" | "maxu" => {
                        let minimum = operation.starts_with("min");
                        let unsigned = operation.ends_with('u');
                        let helper = match (minimum, unsigned) {
                            (true, true) => "__riscv_amo_min_unsigned",
                            (false, true) => "__riscv_amo_max_unsigned",
                            (true, false) => "__riscv_amo_min_signed",
                            (false, false) => "__riscv_amo_max_signed",
                        };
                        let (old, value) = if unsigned {
                            (old_for_operation, operand_for_operation)
                        } else if width == 4 {
                            (
                                Ex::Cast("int32_t", Box::new(old_value.clone())),
                                Ex::Cast("int32_t", Box::new(operand)),
                            )
                        } else {
                            (old_value.clone(), operand)
                        };
                        Ex::Call(Box::new(var(helper)), vec![old, value])
                    }
                    _ => Ex::Call(Box::new(var(m)), vec![old_value.clone(), operand]),
                };
                dc.store(st, addr, location.clone(), replacement);
                set(dc, st, 0, previous);
                dc.g_writeback(st, &memory, addr);
            }
        }
        (Fam::Mips, "sc") if ops.len() >= 2 => {
            if let Some((mm, _)) = parse_mem(fm, ops, 1) {
                let value = reg(0).map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                dc.g_store(st, value, reg(0), &mm, 4, addr);
                if let Some(status) = reg(0) { dc.g_wr(st, status, Ex::Num(0), addr); }
            }
        }
        (Fam::Ppc, "lwarx" | "ldarx") => {
            let width = if base_mn == "ldarx" { 8 } else { 4 };
            if let Some((mm, _)) = parse_mem(fm, ops, 1) { dc.g_load(st, reg(0), &mm, width, false, addr); }
        }
        (Fam::Ppc, "stwcx." | "stdcx.") => {
            let width = if base_mn == "stdcx." { 8 } else { 4 };
            if let Some((mm, _)) = parse_mem(fm, ops, 1) {
                let value = reg(0).map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                dc.g_store(st, value, reg(0), &mm, width, addr);
                st.flags = Flags::Op(Ex::Num(0));
            }
        }
        (Fam::Rv, "flw" | "fld") => {
            if let Some((memory, _)) = parse_mem(fm, ops, 1) {
                dc.g_load(st, reg(0), &memory, if base_mn == "flw" { 4 } else { 8 }, false, addr);
            }
        }
        (Fam::Rv, "fsw" | "fsd") => {
            if let Some((memory, _)) = parse_mem(fm, ops, 1) {
                let source = reg(0);
                let value = source.map(|register| dc.g_rd(st, register)).unwrap_or(Ex::Num(0));
                dc.g_store(st, value, source, &memory, if base_mn == "fsw" { 4 } else { 8 }, addr);
            }
        }
        (Fam::Rv | Fam::Mips | Fam::Ppc, m) if matches!(m.trim_start_matches("c."), "lw" | "ld" | "lb" | "lbu" | "lh" | "lhu" | "lwu" | "lwz" | "lbz" | "lhz" | "lha" | "lwa" | "lwzu" | "lbzu" | "ldu" | "lwsp" | "ldsp" | "ll" | "lwl" | "lwr") => {
            let rd = reg(0);
            if let Some((mm, _)) = parse_mem(fm, ops, 1) {
                let key = m.trim_start_matches("c.");
                let (size, signed) = mem_size_of(fm, key, rd);
                let signed = signed || matches!(key, "lb" | "lh" | "lw" | "lha" | "lwa") && fm != Fam::Ppc || key == "lha";
                dc.g_load(st, rd, &mm, size, signed && !key.ends_with('u'), addr);
            }
        }
        (Fam::Rv | Fam::Mips | Fam::Ppc, m) if matches!(m.trim_start_matches("c."), "sw" | "sd" | "sb" | "sh" | "stw" | "stb" | "sth" | "std" | "stwu" | "stdu" | "stbu" | "swsp" | "sdsp" | "sc") => {
            let rs = reg(0);
            if let Some((mm, _)) = parse_mem(fm, ops, 1) {
                let (size, _) = mem_size_of(fm, m.trim_start_matches("c."), rs);
                let v = rs.map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                dc.g_store(st, v, rs, &mm, size, addr);
            }
        }
        (Fam::A32, "push" | "pop" | "push.w" | "pop.w") => {
            // callee-saved register save / restore: tracked through sp_delta
        }
        // ---------------------------------------------------------- everything else stays visible
        _ => {
            let name = format!("__{}", mn.replace('.', "_"));
            let writes = reg(0).is_some() && !mn.starts_with("st") && !mn.starts_with('b') && !matches!(mn, "cmp" | "tst" | "cmn");
            if writes {
                let args: Vec<Ex> = (1..ops.len()).map(|k| dc.g_val(st, o(k), None)).collect();
                let call = Ex::Call(Box::new(var(&name)), args);
                set(dc, st, 0, call);
            } else {
                st.stmts.push((addr, Stmt::Comment(format!("{mn} {}", ops.join(", ")).trim().to_string())));
            }
        }
    }
}
