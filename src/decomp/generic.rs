//! Front-end for the decompiler on non-x86 CPUs (ARM64, ARM, RISC-V, MIPS, PowerPC, SPARC, SystemZ).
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

fn a64_float_type(width: u8) -> &'static str {
    match width {
        2 => "__fp16",
        4 => "float",
        _ => "double",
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

pub(super) fn sparc_float_return_register(arch: Arch, ty: &str) -> Option<u8> {
    if !matches!(arch, Arch::Sparc32 | Arch::Sparc64) || !float_abi_supports_type(0x4, ty) {
        return None;
    }
    Some(if arch == Arch::Sparc64 && float_abi_type_width(ty) == Some(64) {
        // Capstone names the V9 %d0 alias as %f32 (the double-width half
        // of the architectural floating-point register file).
        96
    } else {
        64
    })
}

pub(super) fn sparc_float_conversion_types(mnemonic: &str) -> Option<(&'static str, &'static str)> {
    Some(match mnemonic {
        "fitos" => ("int32_t", "float"),
        "fitod" => ("int32_t", "double"),
        "fstoi" => ("float", "int32_t"),
        "fdtoi" => ("double", "int32_t"),
        "fstod" => ("float", "double"),
        "fdtos" => ("double", "float"),
        "fxtos" => ("int64_t", "float"),
        "fxtod" => ("int64_t", "double"),
        "fstox" => ("float", "int64_t"),
        "fdtox" => ("double", "int64_t"),
        _ => return None,
    })
}

fn sparc_stack_bias(arch: Arch, base: R) -> i64 {
    if arch == Arch::Sparc64 && matches!(base.i, 14 | 30) { 2047 } else { 0 }
}

pub(super) enum TypedArgLocation {
    Register(u8),
    Stack(i64),
}

fn sysz_condition_code(condition: &str, unsigned_compare: bool) -> Option<CC> {
    Some(match condition {
        "z" | "e" => CC::e,
        "nz" | "ne" => CC::ne,
        "h" | "nle" => if unsigned_compare { CC::a } else { CC::g },
        "he" | "nl" => if unsigned_compare { CC::ae } else { CC::ge },
        "l" | "nhe" => if unsigned_compare { CC::b } else { CC::l },
        "le" | "nh" => if unsigned_compare { CC::be } else { CC::le },
        "m" => CC::s, "nm" => CC::ns,
        "o" => CC::o, "no" => CC::no,
        "p" => CC::ns, "np" => CC::s,
        _ => return cc_of(condition),
    })
}

fn sysz_condition_mask(mask: u8, unsigned_compare: bool, flags: &Flags) -> Option<Ex> {
    let condition = |name| sysz_condition_code(name, unsigned_compare).map(|cc| cc_expr(cc, flags));
    let either = |left: Ex, right: Ex| Ex::Bin("||", Box::new(left), Box::new(right));
    Some(match mask & 0xF {
        0 => Ex::Num(0),
        1 => condition("o")?,
        2 => condition("h")?,
        3 => either(condition("h")?, condition("o")?),
        4 => condition("l")?,
        5 => either(condition("l")?, condition("o")?),
        6 => either(condition("h")?, condition("l")?),
        7 => condition("ne")?,
        8 => condition("e")?,
        9 => either(condition("e")?, condition("o")?),
        10 => condition("he")?,
        11 => Ex::Un("!", Box::new(condition("l")?)),
        12 => condition("le")?,
        13 => Ex::Un("!", Box::new(condition("h")?)),
        14 => condition("no")?,
        15 => Ex::Num(1),
        _ => return None,
    })
}

fn sysz_compare_branch(mnemonic: &str) -> Option<(&'static str, Option<u8>)> {
    const BASES: [&str; 8] = ["clgrj", "cgrj", "clrj", "crj", "clgij", "cgij", "clij", "cij"];
    for base in BASES {
        if let Some(suffix) = mnemonic.strip_prefix(base) {
            let mask = match suffix {
                "" => None,
                "e" => Some(8),
                "h" => Some(2),
                "l" => Some(4),
                "lh" | "ne" => Some(6),
                "he" | "nl" => Some(10),
                "le" | "nh" => Some(12),
                _ => continue,
            };
            return Some((base, mask));
        }
    }
    None
}

fn sysz_load_shape(mnemonic: &str) -> Option<(u8, bool, bool)> {
    match mnemonic {
        "lb" => Some((1, true, true)),
        "llc" => Some((1, false, true)),
        "llgc" => Some((1, false, false)),
        "lh" | "lhy" => Some((2, true, true)),
        "llh" => Some((2, false, true)),
        "llgh" => Some((2, false, false)),
        "lgb" => Some((1, true, false)),
        "lgh" => Some((2, true, false)),
        "lgf" => Some((4, true, false)),
        "l" | "ly" => Some((4, false, true)),
        "llgf" => Some((4, false, false)),
        "lg" => Some((8, false, false)),
        _ => None,
    }
}

fn sysz_register_load_shape(mnemonic: &str) -> Option<(u8, bool, bool)> {
    match mnemonic {
        "lr" | "llcr" | "llhr" => Some((if mnemonic == "llcr" { 1 } else if mnemonic == "llhr" { 2 } else { 4 }, false, true)),
        "lbr" => Some((1, true, true)),
        "lhr" => Some((2, true, true)),
        "lgbr" => Some((1, true, false)),
        "lghr" => Some((2, true, false)),
        "lgfr" => Some((4, true, false)),
        "llgcr" => Some((1, false, false)),
        "llghr" => Some((2, false, false)),
        "llgfr" => Some((4, false, false)),
        "lrvr" => Some((4, false, true)),
        "lrvgr" => Some((8, false, false)),
        _ => None,
    }
}

fn sysz_reverse_bytes(value: Ex, width: u8) -> Ex {
    let bits = u32::from(width) * 8;
    let value = Ex::Cast("uint64_t", Box::new(value));
    let mut reversed = Ex::Num(0);
    for byte in 0..width {
        let shift = u32::from(byte) * 8;
        let part = bin("&", bin(">>", value.clone(), Ex::Num(i64::from(shift))), Ex::Num(0xff));
        let destination_shift = bits - shift - 8;
        let part = if destination_shift == 0 { part } else { bin("<<", part, Ex::Num(i64::from(destination_shift))) };
        reversed = bin("|", reversed, part);
    }
    reversed
}

fn sysz_insert_immediate(old: Ex, immediate: Ex, shift: u32, width: u32) -> Ex {
    let field_mask = (1_u64 << width) - 1;
    let shifted_mask = field_mask << shift;
    let inserted = bin(
        "<<",
        bin("&", Ex::Cast("uint64_t", Box::new(immediate)), Ex::Num(field_mask as i64)),
        Ex::Num(i64::from(shift)),
    );
    bin("|", bin("&", old, Ex::Num(!(shifted_mask as i64))), inserted)
}

fn sysz_reverse_load_width(mnemonic: &str) -> Option<u8> {
    match mnemonic { "lrvh" => Some(2), "lrv" => Some(4), "lrvg" => Some(8), _ => None }
}

fn sysz_ss_length(operand: &str) -> Option<u16> {
    let open = operand.find('(')?;
    let length = operand[open + 1..].split([',', ')']).next()?.trim();
    let length = u16::try_from(parse_imm(length)?).ok()?;
    (1..=256).contains(&length).then_some(length)
}

fn sysz_load_test_shape(mnemonic: &str) -> Option<(u8, bool, bool)> {
    match mnemonic {
        "ltg" => Some((8, false, false)),
        "ltgf" => Some((4, true, false)),
        "lt" => Some((4, true, true)),
        _ => None,
    }
}

fn sysz_register_range(start: u8, end: u8) -> Vec<u8> {
    let mut registers = Vec::new();
    let mut register = start;
    loop {
        registers.push(register);
        if register == end { break; }
        register = (register + 1) & 0xF;
    }
    registers
}

fn sysz_bfp_snapshot(st: &mut St, addr: u64, intrinsic: &str, args: Vec<Ex>) {
    let code = var(&format!("sysz_cc_{addr:x}"));
    st.stmts.push((addr, Stmt::Assign(code.clone(), Ex::Call(Box::new(var(intrinsic)), args))));
    st.flags = Flags::SysZFloatingCondition { code };
}

fn sysz_bit_range_mask(start: u8, end: u8) -> u64 {
    let mut mask = 0u64;
    let mut bit = start & 63;
    loop {
        // SystemZ numbers bits from the most-significant end of a word.
        mask |= 1u64 << (63 - bit);
        if bit == (end & 63) { break; }
        bit = (bit + 1) & 63;
    }
    mask
}

pub(super) fn typed_argument_locations(abi: &Abi, params: &[(String, String)]) -> Vec<Option<TypedArgLocation>> {
    let (mut integer, mut float) = (0usize, 0usize);
    let word = usize::from(abi.word_bytes.max(1));
    let sparc_v8 = abi.names.first().is_some_and(|name| name == "g0") && word == 4;
    let sparc_v9 = abi.names.first().is_some_and(|name| name == "g0") && word == 8;
    // V9's parameter array starts at %fp+BIAS+128. Six register arguments
    // occupy its first six slots, so the first stack argument is at +176
    // relative to the unbiased frame pointer.
    let mut stack_offset: usize = if sparc_v8 { 92 } else if sparc_v9 { 176 } else { 0 };
    if sparc_v9 {
        return params.iter().enumerate().map(|(slot, (ty, _))| {
            let base_ty = ty.trim_start_matches("const ").trim_start_matches("volatile ").trim();
            if base_ty.starts_with("struct ") || base_ty.starts_with("union ") {
                return None; // Struct member promotions need the imported field layout.
            }
            if let Some(width) = float_abi_type_width(ty) {
                let register = match width {
                    // V9 floating registers shadow the first 16 parameter-array
                    // slots. A single occupies the right half of its 8-byte slot;
                    // a double uses the matching even-numbered double register.
                    32 if slot < 16 => 64 + (slot * 2 + 1) as u8,
                    // Capstone exposes V9 double-register aliases as f32, f34,
                    // ... (d0, d2, ...), distinct from the single f0-f31 IDs.
                    64 if slot < 16 => 96 + (slot * 2) as u8,
                    32 | 64 => return Some(TypedArgLocation::Stack((128 + slot * 8) as i64)),
                    _ => return None,
                };
                return Some(TypedArgLocation::Register(register));
            }
            if integer_abi_type_width(ty, abi.word_bytes)
                .is_some_and(|width| width > u16::from(abi.word_bytes) * 8)
            {
                return None;
            }
            if slot < abi.args.len() {
                Some(TypedArgLocation::Register(abi.args[slot]))
            } else {
                Some(TypedArgLocation::Stack((128 + slot * 8) as i64))
            }
        }).collect();
    }
    let aarch64 = abi.names.get(32).is_some_and(|name| name == "v0");
    let aarch32 = abi.names.get(16).is_some_and(|name| name == "s0");
    let systemz = abi.names.first().is_some_and(|name| name == "r0");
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
            if systemz {
                let width = usize::from(float_width.unwrap_or(64) / 8).max(4);
                stack_offset = stack_offset.saturating_add(7) & !7;
                let offset = stack_offset;
                stack_offset = stack_offset.saturating_add(width.max(8));
                return Some(TypedArgLocation::Stack((160 + offset) as i64));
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
        if systemz {
            stack_offset = stack_offset.saturating_add(7) & !7;
        }
        let offset = stack_offset;
        stack_offset = stack_offset.saturating_add(word);
        Some(TypedArgLocation::Stack(((if systemz { 160 } else { 0 }) + offset) as i64))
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
            (Arch::Sparc32, Fam::Sparc, "%i0", 4),
            (Arch::Sparc64, Fam::Sparc, "%o0", 8),
            (Arch::SysZ64, Fam::SysZ, "%r2", 8),
        ];

        for (arch, family, name, width) in cases {
            ABI.with(|abi| *abi.borrow_mut() = Some(abi_for(arch)));
            assert_eq!(parse_reg(family, name).map(|reg| reg.w), Some(width), "{arch:?} {name}");
        }
        ABI.with(|abi| *abi.borrow_mut() = None);
    }

    #[test]
    fn sparc_register_windows_and_instruction_modes_are_recognized() {
        assert_eq!(parse_reg(Fam::Sparc, "%g0").map(|r| r.i), Some(ZERO));
        assert_eq!(parse_reg(Fam::Sparc, "%sp").map(|r| r.i), Some(14));
        assert_eq!(parse_reg(Fam::Sparc, "%fp").map(|r| r.i), Some(30));
        let abi = abi_for(Arch::Sparc64);
        assert_eq!(abi.ret, 24); // incoming i0 after a SAVE window rotation
        assert_eq!(abi.integer_ret, 8); // outgoing o0 at call boundaries
        assert_eq!(abi.args, (24..30).collect::<Vec<_>>());

        for (arch, bytes) in [
            (Arch::Sparc32, [0x80, 0xa0, 0x40, 0x02]),
            (Arch::Sparc64, [0x80, 0xa0, 0x40, 0x02]),
        ] {
            let decoded = multiarch::disasm(arch, false, &bytes, 0x1000, 1);
            assert_eq!(decoded.len(), 1, "{arch:?}");
            assert_eq!(decoded[0].mnemonic, "cmp");
            assert_eq!(decoded[0].ops, "%g1, %g2");
        }
        let branch = crate::loader::raw_binary(&crate::loader::RawSpec {
            path: "sparc-branch".into(), name: "sparc-branch".into(), arch: Arch::Sparc32,
            big: true, segs: vec![(0x1000, vec![0x12, 0x80, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00])],
            entry: Some(0x1000), format: "test".into(),
        });
        let decoded_branch = crate::analysis::decode_info(&branch, 0x1000).expect("SPARC branch");
        assert_eq!(decoded_branch.flow, Flow::CondJump);
        assert_eq!(decoded_branch.target, 0x1008);
    }

    #[test]
    fn sparc_save_tracks_frame_pointer_for_stack_locals() {
        use crate::analysis::{analyze, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        // save %sp, -96, %sp; ld [%fp-4], %l0; ret; restore %g0, %l0, %o0
        let bin = raw_binary(&RawSpec {
            path: "sparc-frame-local".into(), name: "sparc-frame-local".into(), arch: Arch::Sparc32,
            big: true, segs: vec![(0x1000, vec![
                0x9d, 0xe3, 0xbf, 0xa0, 0xe0, 0x07, 0xbf, 0xfc,
                0x81, 0xc7, 0xe0, 0x08, 0x91, 0xe8, 0x00, 0x10,
            ])], entry: Some(0x1000), format: "test".into(),
        });
        let decoded = multiarch::disasm(Arch::Sparc32, true, &bin.read(0x1000, 16), 0x1000, 4);
        assert_eq!(decoded.len(), 4, "unexpected SPARC frame fixture decode: {:?}", decoded.iter().map(|insn| (&insn.mnemonic, &insn.ops)).collect::<Vec<_>>());
        assert_eq!(decoded[3].mnemonic, "restore");
        assert_eq!(split_ops(&decoded[3].ops), ["%g0", "%l0", "%o0"]);
        assert_eq!(decode_info(&bin, 0x1008).map(|insn| insn.flow), Some(Flow::Ret));
        assert_eq!(decode_info(&bin, 0x100c).map(|insn| insn.flow), Some(Flow::Normal));
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        let function = &analysis.functions[&0x1000];
        assert!(function.blocks.iter().any(|block| block.insns.contains(&0x100c)), "return delay slot missing from CFG: {:?}", function.blocks.iter().map(|block| &block.insns).collect::<Vec<_>>());
        let text = render_text(&decompile(&bin, &analysis, &analysis.names, function, crate::detect::CallConv::Native("SPARC"), ""));
        assert!(text.contains("var_4"), "SPARC frame slot should become a local:\n{text}");
        assert!(text.contains("return var_4;"), "SPARC frame local should flow to the return:\n{text}");
    }

    #[test]
    fn sparc_integer_return_lifts_through_a_delay_slot() {
        use crate::analysis::{analyze, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        // add %g1, %g2, %o0; retl; nop
        let bin = raw_binary(&RawSpec {
            path: "sparc-return".into(), name: "sparc-return".into(), arch: Arch::Sparc32,
            big: true, segs: vec![(0x1000, vec![0x90, 0x00, 0x40, 0x02, 0x81, 0xc3, 0xe0, 0x08, 0x01, 0x00, 0x00, 0x00])],
            entry: Some(0x1000), format: "test".into(),
        });
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        let function = &analysis.functions[&0x1000];
        let text = render_text(&decompile(&bin, &analysis, &analysis.names, function, crate::detect::CallConv::Native("SPARC"), ""));
        assert!(text.contains("return g1 + g2;"), "unexpected SPARC pseudocode:\n{text}");
    }

    #[test]
    fn sparc_call_delay_slot_sets_arguments_before_the_call() {
        use crate::analysis::{analyze, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        // call 0x1010; mov 42, %o0 (delay slot); retl; nop; callee: retl; nop
        let bin = raw_binary(&RawSpec {
            path: "sparc-call-delay".into(), name: "sparc-call-delay".into(), arch: Arch::Sparc32,
            big: true, segs: vec![(0x1000, vec![
                0x40, 0x00, 0x00, 0x04, 0x90, 0x10, 0x20, 0x2a,
                0x81, 0xc3, 0xe0, 0x08, 0x01, 0x00, 0x00, 0x00,
                0x81, 0xc3, 0xe0, 0x08, 0x01, 0x00, 0x00, 0x00,
            ])], entry: Some(0x1000), format: "test".into(),
        });
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        let function = &analysis.functions[&0x1000];
        let text = render_text(&decompile(&bin, &analysis, &analysis.names, function, crate::detect::CallConv::Native("SPARC"), ""));
        assert!(text.contains("sub_1010(0x2A)"), "unexpected SPARC pseudocode:\n{text}");
    }

    #[test]
    fn sparc_call_link_value_is_visible_in_the_delay_slot() {
        use crate::analysis::{analyze, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        // call 0x1010; mov %o7, %o0 (delay slot); retl; nop; callee: retl; nop
        let bin = raw_binary(&RawSpec {
            path: "sparc-call-link".into(), name: "sparc-call-link".into(), arch: Arch::Sparc32,
            big: true, segs: vec![(0x1000, vec![
                0x40, 0x00, 0x00, 0x04, 0x90, 0x13, 0xc0, 0x00,
                0x81, 0xc3, 0xe0, 0x08, 0x01, 0x00, 0x00, 0x00,
                0x81, 0xc3, 0xe0, 0x08, 0x01, 0x00, 0x00, 0x00,
            ])], entry: Some(0x1000), format: "test".into(),
        });
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        let function = &analysis.functions[&0x1000];
        let text = render_text(&decompile(&bin, &analysis, &analysis.names, function, crate::detect::CallConv::Native("SPARC"), ""));
        assert!(text.contains("sub_1010(start)"), "unexpected SPARC pseudocode:\n{text}");
    }

    #[test]
    fn sparc_indirect_call_target_is_captured_before_its_delay_slot() {
        use crate::analysis::{analyze, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        // Set %o0 to the callee, jmpl %o0, %o7, then clear %o0 in the delay slot.
        let bin = raw_binary(&RawSpec {
            path: "sparc-indirect-call-delay".into(), name: "sparc-indirect-call-delay".into(), arch: Arch::Sparc32,
            big: true, segs: vec![(0x100, vec![
                0x90, 0x10, 0x21, 0x18, 0x9f, 0xc2, 0x00, 0x00,
                0x90, 0x10, 0x20, 0x00, 0x81, 0xc3, 0xe0, 0x08,
                0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x81, 0xc3, 0xe0, 0x08, 0x01, 0x00, 0x00, 0x00,
            ])], entry: Some(0x100), format: "test".into(),
        });
        let settings = Settings { min_string_len: 5, extra_functions: vec![0x118], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        let function = &analysis.functions[&0x100];
        let text = render_text(&decompile(&bin, &analysis, &analysis.names, function, crate::detect::CallConv::Native("SPARC"), ""));
        assert!(text.contains("(*0x118)(0)"), "unexpected SPARC pseudocode:\n{text}");
    }

    #[test]
    fn sparc_annulled_conditional_register_delay_slot_is_guarded() {
        use crate::analysis::{analyze, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        // cmp; bne,a target; add %g3, 1, %g4 (taken path only); return %g4 on both paths
        let bin = raw_binary(&RawSpec {
            path: "sparc-annulled-register-slot".into(), name: "sparc-annulled-register-slot".into(), arch: Arch::Sparc32,
            big: true, segs: vec![(0x1000, vec![
                0x80, 0xa0, 0x40, 0x02, 0x32, 0x80, 0x00, 0x05,
                0x88, 0x00, 0xe0, 0x01, 0x90, 0x11, 0x00, 0x00,
                0x81, 0xc3, 0xe0, 0x08, 0x01, 0x00, 0x00, 0x00,
                0x90, 0x11, 0x00, 0x00, 0x81, 0xc3, 0xe0, 0x08,
                0x01, 0x00, 0x00, 0x00,
            ])], entry: Some(0x1000), format: "test".into(),
        });
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        let function = &analysis.functions[&0x1000];
        let text = render_text(&decompile(&bin, &analysis, &analysis.names, function, crate::detect::CallConv::Native("SPARC"), ""));
        assert!(!text.contains("annulled delay slot not lifted"), "register delay slot should be modeled:\n{text}");
        assert!(text.contains("g4 = g1 != g2 ? g3 + 1 : g4;"), "delay instruction should update g4 only when the branch is taken:\n{text}");
        assert!(text.contains("return g4;"), "fallthrough path should skip the annulled delay instruction:\n{text}");
    }

    #[test]
    fn sparc_single_precision_add_lifts_to_float_register_expressions() {
        use crate::analysis::{analyze, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        // fadds %f1, %f2, %f3; st %f3, [%sp-4]; retl; nop
        let bin = raw_binary(&RawSpec {
            path: "sparc-fadds".into(), name: "sparc-fadds".into(), arch: Arch::Sparc32,
            big: true, segs: vec![(0x1000, vec![
                0x87, 0xa0, 0x48, 0x22, 0xc7, 0x23, 0xbf, 0xfc,
                0x81, 0xc3, 0xe0, 0x08, 0x01, 0x00, 0x00, 0x00,
            ])], entry: Some(0x1000), format: "test".into(),
        });
        let decoded = multiarch::disasm(Arch::Sparc32, true, &bin.read(0x1000, 16), 0x1000, 4);
        assert_eq!(decoded[0].mnemonic, "fadds");
        assert_eq!(parse_reg(Fam::Sparc, "%f3").map(|r| r.i), Some(67));
        assert_eq!(parse_reg(Fam::Sparc, "%f34").map(|r| r.i), Some(98));
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        let function = &analysis.functions[&0x1000];
        let text = render_text(&decompile(&bin, &analysis, &analysis.names, function, crate::detect::CallConv::Native("SPARC"), ""));
        assert!(text.contains("f1 + f2"), "unexpected SPARC floating-point pseudocode:\n{text}");
        assert!(text.contains("float f1;") && text.contains("float f2;") && text.contains("float var_4;"), "SPARC single-precision values should be typed:\n{text}");
        let double = multiarch::disasm(Arch::Sparc64, true, &[0x87, 0xa0, 0x48, 0x42], 0x1000, 1);
        assert_eq!(double.first().map(|insn| (insn.mnemonic.as_str(), insn.ops.as_str())), Some(("faddd", "%f32, %f2, %f34")));
    }

    #[test]
    fn sparc_v8_prototype_float_returns_use_f0() {
        assert_eq!(sparc_float_return_register(Arch::Sparc32, "float"), Some(64));
        assert_eq!(sparc_float_return_register(Arch::Sparc32, "double"), Some(64));
        assert_eq!(sparc_float_return_register(Arch::Sparc32, "int"), None);
        assert_eq!(sparc_float_return_register(Arch::Sparc64, "double"), Some(96));
    }

    #[test]
    fn sparc_v8_incoming_stack_argument_uses_the_seventh_parameter_slot() {
        use crate::analysis::{analyze, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        // ld [%sp+92], %o0; retl; nop
        let bin = raw_binary(&RawSpec {
            path: "sparc-stack-argument".into(), name: "sparc-stack-argument".into(), arch: Arch::Sparc32,
            big: true, segs: vec![(0x1000, vec![
                0xd0, 0x03, 0xa0, 0x5c,
                0x81, 0xc3, 0xe0, 0x08,
                0x01, 0x00, 0x00, 0x00,
            ])], entry: Some(0x1000), format: "test".into(),
        });
        let decoded = multiarch::disasm(Arch::Sparc32, true, &bin.read(0x1000, 12), 0x1000, 3);
        assert_eq!(decoded.first().map(|insn| (insn.mnemonic.as_str(), insn.ops.as_str())), Some(("ld", "[%sp+0x5c], %o0")));
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        let function = &analysis.functions[&0x1000];
        let text = render_text(&decompile(&bin, &analysis, &analysis.names, function, crate::detect::CallConv::Native("SPARC"), ""));
        assert!(text.contains("return a7;"), "SP+92 must map to the seventh argument:\n{text}");
    }

    #[test]
    fn sparc_v8_call_reads_the_seventh_argument_from_the_stack_slot() {
        use crate::analysis::{analyze, NameKind, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        // st %g1, [%sp+92]; call callee; nop; retl; nop; callee: retl; nop
        let bin = raw_binary(&RawSpec {
            path: "sparc-call-stack-argument".into(), name: "sparc-call-stack-argument".into(), arch: Arch::Sparc32,
            big: true, segs: vec![(0x1000, vec![
                0xc2, 0x23, 0xa0, 0x5c,
                0x40, 0x00, 0x00, 0x04,
                0x01, 0x00, 0x00, 0x00,
                0x81, 0xc3, 0xe0, 0x08,
                0x01, 0x00, 0x00, 0x00,
                0x81, 0xc3, 0xe0, 0x08,
                0x01, 0x00, 0x00, 0x00,
            ])], entry: Some(0x1000), format: "test".into(),
        });
        let decoded = multiarch::disasm(Arch::Sparc32, true, &bin.read(0x1000, 28), 0x1000, 3);
        assert_eq!(decoded.iter().map(|insn| insn.mnemonic.as_str()).collect::<Vec<_>>(), ["st", "call", "nop"]);
        crate::protos::set_user("int callee(int p1, int p2, int p3, int p4, int p5, int p6, int p7);");
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        let function = &analysis.functions[&0x1000];
        let mut names = analysis.names.clone();
        names.insert(0x1014, ("callee".into(), NameKind::Function));
        let text = render_text(&decompile(&bin, &analysis, &names, function, crate::detect::CallConv::Native("SPARC"), ""));
        crate::protos::set_user("");
        assert!(text.contains("callee("), "call target prototype should be used:\n{text}");
        assert!(text.contains("g1)"), "SP+92 value should be the seventh call argument:\n{text}");
    }

    #[test]
    fn systemz_decoder_and_linux_abi_are_wired() {
        assert_eq!(parse_reg(Fam::SysZ, "%r15").map(|r| r.i), Some(15));
        assert_eq!(parse_reg(Fam::SysZ, "%f6").map(|r| r.i), Some(22));
        assert_eq!(abi_for(Arch::SysZ64).args, (2..7).collect::<Vec<_>>());
        assert_eq!(abi_for(Arch::SysZ64).ret, 2);

        let decoded = multiarch::disasm(Arch::SysZ64, true, &[0x07, 0xf7], 0x1000, 1);
        assert_eq!(decoded.first().map(|insn| (insn.mnemonic.as_str(), insn.ops.as_str())), Some(("br", "%r7")));
        let binary = crate::loader::raw_binary(&crate::loader::RawSpec {
            path: "systemz-return".into(), name: "systemz-return".into(), arch: Arch::SysZ64,
            big: true, segs: vec![(0x1000, vec![0x07, 0xfe])], entry: Some(0x1000), format: "test".into(),
        });
        assert_eq!(crate::analysis::decode_info(&binary, 0x1000).expect("return branch").flow, Flow::Ret);
    }

    #[test]
    fn systemz_overflow_arguments_use_the_parameter_area_after_registers() {
        let abi = abi_for(Arch::SysZ64);
        let ints = (0..6).map(|_| ("long".to_string(), String::new())).collect::<Vec<_>>();
        let int_locations = typed_argument_locations(&abi, &ints);
        assert!(matches!(int_locations[4], Some(TypedArgLocation::Register(6))));
        assert!(matches!(int_locations[5], Some(TypedArgLocation::Stack(160))));

        let floats = (0..5).map(|_| ("double".to_string(), String::new())).collect::<Vec<_>>();
        let float_locations = typed_argument_locations(&abi, &floats);
        assert!(matches!(float_locations[3], Some(TypedArgLocation::Register(22))));
        assert!(matches!(float_locations[4], Some(TypedArgLocation::Stack(160))));
    }

    #[test]
    fn sparc_v8_overflow_arguments_use_the_abi_parameter_area() {
        let abi = abi_for(Arch::Sparc32);
        let params = (0..8).map(|_| ("int".to_string(), String::new())).collect::<Vec<_>>();
        let locations = typed_argument_locations(&abi, &params);
        assert!(matches!(locations[0], Some(TypedArgLocation::Register(24))));
        assert!(matches!(locations[5], Some(TypedArgLocation::Register(29))));
        assert!(matches!(locations[6], Some(TypedArgLocation::Stack(92))));
        assert!(matches!(locations[7], Some(TypedArgLocation::Stack(96))));
        assert_eq!(sparc_v8_stack_arg_index(92, 4), Some(7));
        assert_eq!(sparc_v8_stack_arg_index(96, 4), Some(8));
        assert_eq!(sparc_v8_stack_arg_index(88, 4), None);
    }

    #[test]
    fn unsigned_compare_flags_use_unsigned_pseudocode() {
        let flags = Flags::UCmp(Ex::Var("left".into()), Ex::Var("right".into()));
        assert_eq!(super::super::cc_expr(CC::a, &flags), Ex::Bin(">", Box::new(Ex::Cast("uint64_t", Box::new(Ex::Var("left".into())))), Box::new(Ex::Cast("uint64_t", Box::new(Ex::Var("right".into()))))));
    }

    #[test]
    fn systemz_branch_aliases_follow_compare_signedness() {
        assert_eq!(sysz_condition_code("h", false), Some(CC::g));
        assert_eq!(sysz_condition_code("h", true), Some(CC::a));
        assert_eq!(sysz_condition_code("nl", false), Some(CC::ge));
        assert_eq!(sysz_condition_code("nl", true), Some(CC::ae));
        assert_eq!(sysz_condition_code("nhe", false), Some(CC::l));
        assert_eq!(sysz_condition_code("nhe", true), Some(CC::b));
        assert_eq!(sysz_condition_code("nh", false), Some(CC::le));
        assert_eq!(sysz_condition_code("nh", true), Some(CC::be));
    }

    #[test]
    fn systemz_load_aliases_preserve_sign_extension() {
        assert_eq!(sysz_load_shape("lb"), Some((1, true, true)));
        assert_eq!(sysz_load_shape("llgc"), Some((1, false, false)));
        assert_eq!(sysz_load_shape("lh"), Some((2, true, true)));
        assert_eq!(sysz_load_shape("llgh"), Some((2, false, false)));
        assert_eq!(sysz_load_shape("lgf"), Some((4, true, false)));
        assert_eq!(sysz_load_shape("llgf"), Some((4, false, false)));
        assert_eq!(sysz_load_shape("lg"), Some((8, false, false)));
        assert_eq!(sysz_load_shape("unknown"), None);
        assert_eq!(sysz_load_test_shape("ltg"), Some((8, false, false)));
        assert_eq!(sysz_load_test_shape("ltgf"), Some((4, true, false)));
        assert_eq!(sysz_load_test_shape("lt"), Some((4, true, true)));
        assert_eq!(sysz_register_range(14, 2), [14, 15, 0, 1, 2]);
        assert_eq!(sysz_register_range(4, 4), [4]);
    }

    #[test]
    fn systemz_branch_masks_decode_common_condition_codes() {
        let signed = Flags::Cmp(Ex::Var("left".into()), Ex::Var("right".into()));
        let unsigned = Flags::UCmp(Ex::Var("left".into()), Ex::Var("right".into()));
        assert_eq!(sysz_condition_mask(0, false, &signed), Some(Ex::Num(0)));
        assert_eq!(sysz_condition_mask(8, false, &signed), Some(Ex::Bin("==", Box::new(Ex::Var("left".into())), Box::new(Ex::Var("right".into())))));
        assert_eq!(sysz_condition_mask(2, false, &signed), Some(Ex::Bin(">", Box::new(Ex::Var("left".into())), Box::new(Ex::Var("right".into())))));
        assert_eq!(sysz_condition_mask(2, true, &unsigned), Some(Ex::Bin(">", Box::new(Ex::Cast("uint64_t", Box::new(Ex::Var("left".into())))), Box::new(Ex::Cast("uint64_t", Box::new(Ex::Var("right".into())))))));
        assert_eq!(sysz_condition_mask(15, false, &signed), Some(Ex::Num(1)));
    }

    #[test]
    fn systemz_integer_return_uses_the_callee_saved_value_flow() {
        use crate::analysis::{analyze, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        // lgr %r2, %r3; br %r14
        let bin = raw_binary(&RawSpec {
            path: "systemz-return-value".into(), name: "systemz-return-value".into(), arch: Arch::SysZ64,
            big: true, segs: vec![(0x1000, vec![0xb9, 0x04, 0x00, 0x23, 0x07, 0xfe])],
            entry: Some(0x1000), format: "test".into(),
        });
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        let function = &analysis.functions[&0x1000];
        let text = render_text(&decompile(&bin, &analysis, &analysis.names, function, crate::detect::CallConv::Native("s390x"), ""));
        assert!(text.contains("return a2;"), "unexpected SystemZ pseudocode:\n{text}");
    }

    #[test]
    fn systemz_load_and_test_sets_signed_zero_condition() {
        use crate::analysis::{analyze, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        // ltgr %r2, %r3; jl +8; br %r14; br %r14
        let bin = raw_binary(&RawSpec {
            path: "systemz-ltgr".into(), name: "systemz-ltgr".into(), arch: Arch::SysZ64,
            big: true, segs: vec![(0x1000, vec![
                0xb9, 0x02, 0x00, 0x23,
                0xa7, 0x44, 0x00, 0x04,
                0x07, 0xfe,
                0x07, 0xfe,
            ])], entry: Some(0x1000), format: "test".into(),
        });
        let decoded = multiarch::disasm(Arch::SysZ64, true, &bin.read(0x1000, 8), 0x1000, 2);
        assert_eq!(decoded.iter().map(|insn| insn.mnemonic.as_str()).collect::<Vec<_>>(), ["ltgr", "jl"]);
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        let function = &analysis.functions[&0x1000];
        let text = render_text(&decompile(&bin, &analysis, &analysis.names, function, crate::detect::CallConv::Native("s390x"), ""));
        assert!(text.contains("a2 < 0"), "LTGR should feed its signed negative comparison to JL:\n{text}");
    }

    #[test]
    fn systemz_load_and_test_memory_form_sets_zero_condition() {
        use crate::analysis::{analyze, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        // ltg %r2, 0(%r1); je +8; br %r14; br %r14
        let bin = raw_binary(&RawSpec {
            path: "systemz-ltg".into(), name: "systemz-ltg".into(), arch: Arch::SysZ64,
            big: true, segs: vec![(0x1000, vec![
                0xe3, 0x20, 0x10, 0x00, 0x00, 0x02,
                0xa7, 0x84, 0x00, 0x04,
                0x07, 0xfe,
                0x07, 0xfe,
            ])], entry: Some(0x1000), format: "test".into(),
        });
        let decoded = multiarch::disasm(Arch::SysZ64, true, &bin.read(0x1000, 10), 0x1000, 2);
        assert_eq!(decoded.iter().map(|insn| insn.mnemonic.as_str()).collect::<Vec<_>>(), ["ltg", "je"]);
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        let function = &analysis.functions[&0x1000];
        let text = render_text(&decompile(&bin, &analysis, &analysis.names, function, crate::detect::CallConv::Native("s390x"), ""));
        assert!(text.contains("== 0"), "LTG should feed its signed zero comparison to JE:\n{text}");
    }

    #[test]
    fn systemz_larl_returns_the_pc_relative_target() {
        use crate::analysis::{analyze, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        // larl %r2, 0x1008; br %r14
        let bin = raw_binary(&RawSpec {
            path: "systemz-larl".into(), name: "systemz-larl".into(), arch: Arch::SysZ64,
            big: true, segs: vec![(0x1000, vec![0xc0, 0x20, 0x00, 0x00, 0x00, 0x04, 0x07, 0xfe])],
            entry: Some(0x1000), format: "test".into(),
        });
        let decoded = multiarch::disasm(Arch::SysZ64, true, &bin.read(0x1000, 6), 0x1000, 1);
        assert_eq!(decoded.first().map(|insn| (insn.mnemonic.as_str(), insn.ops.as_str())), Some(("larl", "%r2, 0x1008")));
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        let function = &analysis.functions[&0x1000];
        let text = render_text(&decompile(&bin, &analysis, &analysis.names, function, crate::detect::CallConv::Native("s390x"), ""));
        assert!(text.contains("return 0x1008;"), "unexpected SystemZ larl pseudocode:\n{text}");
    }

    #[test]
    fn systemz_multiple_register_prologue_and_epilogue_are_lifted_as_spills() {
        use crate::analysis::{analyze, Settings};
        use crate::loader::{raw_binary, RawSpec};
        use std::sync::{atomic::AtomicU32, Arc};

        // aghi %r15, -160; stmg %r14, %r15, 0(%r15);
        // lmg %r14, %r15, 0(%r15); br %r14
        let bin = raw_binary(&RawSpec {
            path: "systemz-multiple-registers".into(), name: "systemz-multiple-registers".into(), arch: Arch::SysZ64,
            big: true, segs: vec![(0x1000, vec![
                0xa7, 0xfb, 0xff, 0x60,
                0xeb, 0xef, 0xf0, 0x00, 0x00, 0x24,
                0xeb, 0xef, 0xf0, 0x00, 0x00, 0x04,
                0x07, 0xfe,
            ])], entry: Some(0x1000), format: "test".into(),
        });
        let decoded = multiarch::disasm(Arch::SysZ64, true, &bin.read(0x1000, 18), 0x1000, 4);
        assert_eq!(decoded.iter().map(|insn| insn.mnemonic.as_str()).collect::<Vec<_>>(), ["aghi", "stmg", "lmg", "br"]);
        let settings = Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() };
        let analysis = analyze(&bin, &settings, Arc::new(AtomicU32::new(0)));
        let function = &analysis.functions[&0x1000];
        let text = render_text(&decompile(&bin, &analysis, &analysis.names, function, crate::detect::CallConv::Native("s390x"), ""));
        assert!(text.contains("return;"), "unexpected SystemZ prologue pseudocode:\n{text}");
        assert!(!text.contains("__stmg") && !text.contains("__lmg"), "register saves should be modeled as spills:\n{text}");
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

fn sparc_movcc_condition(mn: &str) -> Option<&str> {
    let condition = mn.strip_prefix("mov")?;
    matches!(condition, "a" | "n" | "ne" | "e" | "g" | "le" | "ge" | "l" | "gu" | "leu" | "cc" | "cs" | "pos" | "neg" | "vc" | "vs")
        .then_some(condition)
}

fn sparc_movr_condition(mn: &str) -> Option<&str> {
    let condition = mn.strip_prefix("movr")?;
    matches!(condition, "e" | "lez" | "lz" | "nz" | "gz" | "gez").then_some(condition)
}

fn sparc_fmovcc_condition(mn: &str) -> Option<(u8, &str)> {
    let rest = mn.strip_prefix("fmov")?;
    let (precision, condition) = rest.split_at_checked(1)?;
    let width = match precision { "s" => 4, "d" => 8, _ => return None };
    matches!(condition, "a" | "n" | "ne" | "e" | "g" | "le" | "ge" | "l" | "gu" | "leu" | "cc" | "cs" | "pos" | "neg" | "vc" | "vs" | "u" | "ug" | "ul" | "lg" | "ue" | "uge" | "ule" | "o")
        .then_some((width, condition))
}

fn sparc_fmovr_condition(mn: &str) -> Option<(u8, &str)> {
    let rest = mn.strip_prefix("fmovr")?;
    let (precision, condition) = rest.split_at_checked(1)?;
    let width = match precision { "s" => 4, "d" => 8, _ => return None };
    matches!(condition, "e" | "lez" | "lz" | "nz" | "gz" | "gez").then_some((width, condition))
}

fn a64_vector_arrangement(ops: &[String]) -> Option<&str> {
    ops.iter().find_map(|operand| {
        let (_, arrangement) = operand.trim().split_once('.')?;
        if arrangement.contains('[') {
            return None;
        }
        let (lanes, element) = arrangement.split_at(arrangement.len().checked_sub(1)?);
        lanes.parse::<u8>().ok()?;
        matches!(element, "b" | "h" | "s" | "d").then_some(arrangement)
    })
}

fn a64_lane_selector(operand: &str) -> Option<(&str, &str, u8)> {
    let (register, selector) = operand.trim().rsplit_once('.')?;
    let (element, lane) = selector.split_once('[')?;
    let lane = lane.strip_suffix(']')?.parse::<u8>().ok()?;
    matches!(element, "b" | "h" | "s" | "d").then_some((register, element, lane))
}

fn a64_float_minmax_helper(mn: &str) -> Option<&'static str> {
    match mn {
        "fmin" => Some("fmin"),
        "fmax" => Some("fmax"),
        "fminnm" => Some("fminnm"),
        "fmaxnm" => Some("fmaxnm"),
        _ => None,
    }
}

fn a64_fp_compare_flags(a: Ex, b: Ex) -> Flags {
    let less = Ex::Bin("<", Box::new(a.clone()), Box::new(b.clone()));
    let equal = Ex::Bin("==", Box::new(a.clone()), Box::new(b.clone()));
    let unordered = Ex::Bin("||", Box::new(Ex::Bin("!=", Box::new(a.clone()), Box::new(a))), Box::new(Ex::Bin("!=", Box::new(b.clone()), Box::new(b))));
    Flags::A64Nzcv {
        n: less.clone(),
        z: equal,
        c: Ex::Un("!", Box::new(less)),
        v: unordered,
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
    M680x,
    Sparc,
    SysZ,
}

fn fam(a: Arch) -> Fam {
    match a {
        Arch::Arm64 => Fam::A64,
        Arch::Arm32 | Arch::Thumb => Fam::A32,
        Arch::RiscV32 | Arch::RiscV64 => Fam::Rv,
        Arch::Mips32 | Arch::Mips64 => Fam::Mips,
        Arch::M68k => Fam::M68k,
        Arch::M680x => Fam::M680x,
        Arch::Sparc32 | Arch::Sparc64 => Fam::Sparc,
        Arch::SysZ64 => Fam::SysZ,
        Arch::Ppc32 | Arch::Ppc64 => Fam::Ppc,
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
        // GNU m6809 convention: D carries scalar returns and the first
        // argument; subsequent arguments are stack-passed. Treat all
        // non-stack registers as caller-clobbered because compiler variants
        // and hand-written assembly do not share one preservation contract.
        Fam::M680x => (
            ["a", "b", "d", "x", "y", "u", "s", "cc", "dp", "pc"].map(String::from).to_vec(),
            2, 6, vec![2], vec![0, 1, 2, 3, 4, 5, 7, 8, 9], vec![],
        ),
        Fam::Sparc => {
            let mut n = Vec::with_capacity(32);
            for prefix in ["g", "o", "l", "i"] {
                n.extend((0..8).map(|i| format!("{prefix}{i}")));
            }
            n[14] = "sp".into();
            n[30] = "fp".into();
            n.push("y".into());
            // A function reads incoming arguments through i0-i5 after the
            // usual SAVE window rotation. Calls write outgoing o0-o5.
            let mut caller: Vec<u8> = (1..16).collect();
            caller.extend(64..128);
            (n, 24, 14, (24..30).collect(), caller, (16..32).collect())
        }
        Fam::SysZ => {
            let mut n: Vec<String> = (0..16).map(|i| format!("r{i}")).collect();
            n.extend((0..16).map(|i| format!("f{i}")));
            (n, 2, 15, (2..7).collect(), (0..6).chain([14]).chain(16..24).collect(), (6..14).chain([15]).chain(24..32).collect())
        }
    };
    let aarch64 = arch == Arch::Arm64;
    let aarch32 = matches!(arch, Arch::Arm32 | Arch::Thumb);
    let sysz = arch == Arch::SysZ64;
    let float_args = if aarch64 { (32..40).collect() } else if aarch32 { (16..32).collect() } else if sysz { vec![16, 18, 20, 22] } else { vec![] };
    Abi {
        names,
        word_bytes: (arch.bits() / 8) as u8,
        ret,
        integer_ret: if fam(arch) == Fam::Sparc { 8 } else { ret },
        sp,
        args,
        float_args,
        hard_float: aarch64 || sysz,
        float_abi: if aarch64 { 0x6 } else if sysz { 0x4 } else { 0 },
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
                .or_else(|| num("b", 31).map(|i| R { i: 32 + i, w: 1 }))
                .or_else(|| num("h", 31).map(|i| R { i: 32 + i, w: 2 }))
                .or_else(|| num("s", 31).map(|i| R { i: 32 + i, w: 4 }))
                .or_else(|| num("d", 31).map(|i| R { i: 32 + i, w: 8 }))
                .or_else(|| num("q", 31).map(|i| R { i: 32 + i, w: 16 }))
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
        Fam::M680x => match t {
            "a" => Some(R { i: 0, w: 1 }),
            "b" => Some(R { i: 1, w: 1 }),
            "d" => Some(R { i: 2, w: 2 }),
            "x" => Some(R { i: 3, w: 2 }),
            "y" => Some(R { i: 4, w: 2 }),
            "u" => Some(R { i: 5, w: 2 }),
            "s" => Some(R { i: 6, w: 2 }),
            "cc" => Some(R { i: 7, w: 1 }),
            "dp" => Some(R { i: 8, w: 1 }),
            "pc" => Some(R { i: 9, w: 2 }),
            _ => None,
        },
        Fam::Sparc => match t {
            "sp" => Some(R { i: 14, w: native_width }),
            "fp" => Some(R { i: 30, w: native_width }),
            "y" => Some(R { i: 32, w: 4 }),
            _ => num("f", 63).map(|i| R { i: 64 + i, w: 4 })
                .or_else(|| ["g", "o", "l", "i"].iter().enumerate().find_map(|(bank, prefix)| {
                num(prefix, 7).map(|index| R { i: if bank == 0 && index == 0 { ZERO } else { bank as u8 * 8 + index }, w: native_width })
            })),
        },
        Fam::SysZ => t.strip_prefix('r').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 16)
            .map(|i| R { i, w: native_width })
            .or_else(|| t.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 16).map(|i| R { i: 16 + i, w: 8 }))
            .or_else(|| t.strip_prefix('a').and_then(|n| n.parse::<u8>().ok()).filter(|n| *n < 16).map(|i| R { i: 40 + i, w: 4 })),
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

fn sparc_fcc_index(ops: &[String]) -> u8 {
    ops.iter().find_map(|op| {
        let token = op.trim().trim_start_matches('%');
        token.strip_prefix("fcc")?.parse::<u8>().ok().filter(|n| *n < 4)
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
    indirect: bool,
}

fn m680x_index_operand(text: &str) -> Option<(R, i64, bool, Option<i64>)> {
    let text = text.trim();
    let prefix = text.chars().take_while(|ch| *ch == '-').count();
    let suffix = text.chars().rev().take_while(|ch| *ch == '+').count();
    let register_text = text.trim_start_matches('-').trim_end_matches('+');
    let base = parse_reg(Fam::M680x, register_text)?;
    let pre = (prefix > 0).then_some(-(prefix.min(2) as i64)).unwrap_or(0);
    let post = (suffix > 0).then_some(suffix.min(2) as i64);
    Some((base, pre, prefix > 0, post))
}

fn parse_mem(f: Fam, ops: &[String], k: usize) -> Option<(M, usize)> {
    let t = ops.get(k)?;
    if f == Fam::M680x && !t.starts_with('#') {
        // Capstone prints 6809 indexed operands as either `5, x` in one
        // string or as adjacent offset/register operands. Absolute operands
        // are represented by a zero base plus their address displacement.
        if let Some(body) = t.strip_prefix('[').and_then(|value| value.strip_suffix(']')) {
            if let Some((offset, index)) = body.split_once(',') {
                let (base, pre_disp, pre, post) = m680x_index_operand(index)?;
                let (disp, idx) = if let Some(index) = parse_reg(f, offset.trim()) {
                    (0, Some((index, 0)))
                } else {
                    (if offset.trim().is_empty() { 0 } else { parse_imm(offset.trim())? }, None)
                };
                return Some((M { base, disp: disp + pre_disp, idx, pre, post, indirect: true }, 1));
            }
            let disp = parse_imm(body)?;
            return Some((M { base: R { i: ZERO, w: 2 }, disp, idx: None, pre: false, post: None, indirect: true }, 1));
        }
        if let Some((offset, index)) = t.split_once(',') {
            let (base, pre_disp, pre, post) = m680x_index_operand(index)?;
            let disp = if offset.trim().is_empty() { 0 } else { parse_imm(offset.trim())? };
            return Some((M { base, disp: disp + pre_disp, idx: None, pre, post, indirect: false }, 1));
        }
        if let Some((reg, pre_disp, pre, post)) = ops.get(k + 1).and_then(|next| m680x_index_operand(next)) {
            if let Some(disp) = parse_imm(t) {
                return Some((M { base: reg, disp: disp + pre_disp, idx: None, pre, post, indirect: false }, 2));
            }
            if let Some(index) = parse_reg(f, t) {
                return Some((M { base: reg, disp: pre_disp, idx: Some((index, 0)), pre, post, indirect: false }, 2));
            }
        }
        if let Some((base, disp, pre, post)) = m680x_index_operand(t) {
            return Some((M { base, disp, idx: None, pre, post, indirect: false }, 1));
        }
        if let Some(disp) = parse_imm(t) {
            return Some((M { base: R { i: ZERO, w: 2 }, disp, idx: None, pre: false, post: None, indirect: false}, 1));
        }
    }
    if f == Fam::SysZ && !t.contains('(') {
        return Some((M { base: R { i: ZERO, w: 8 }, disp: parse_imm(t)?, idx: None, pre: false, post: None, indirect: false}, 1));
    }
    if let Some(open) = t.find('(') {
        // imm(reg) — MIPS, RISC-V, PowerPC
        let disp = if open == 0 { 0 } else { parse_imm(&t[..open])? };
        if f == Fam::SysZ {
            let inner = t[open + 1..].trim_end_matches(')');
            let regs: Vec<&str> = inner.split(',').map(str::trim).collect();
            let address_reg = |name: &str| parse_reg(f, name).filter(|register| register.i != 0);
            let (index, base) = if regs.len() >= 2 {
                (address_reg(regs[0]), address_reg(regs[1]))
            } else {
                (None, address_reg(regs.first().copied()?))
            };
            let base = base.unwrap_or(R { i: ZERO, w: 8 });
            let idx = index.map(|reg| (reg, 0));
            return Some((M { base, disp, idx, pre: false, post: None, indirect: false}, 1));
        }
        let base = parse_reg(f, t[open + 1..].trim_end_matches(')'))?;
        return Some((M { base, disp, idx: None, pre: false, post: None, indirect: false}, 1));
    }
    let inner = t.strip_prefix('[')?;
    let (body, tail) = inner.split_once(']')?;
    if f == Fam::Sparc {
        let body = body.replace(' ', "");
        for separator in ['+', '-'] {
            if let Some((base_text, offset_text)) = body.split_once(separator) {
                let base = parse_reg(f, base_text)?;
                let sign = if separator == '-' { -1 } else { 1 };
                if let Some(index) = parse_reg(f, offset_text) {
                    return Some((M { base, disp: 0, idx: Some((index, 0)), pre: tail.contains('!'), post: None, indirect: false}, 1));
                }
                let disp = parse_imm(offset_text)?.saturating_mul(sign);
                return Some((M { base, disp, idx: None, pre: tail.contains('!'), post: None, indirect: false}, 1));
            }
        }
        return Some((M { base: parse_reg(f, &body)?, disp: 0, idx: None, pre: tail.contains('!'), post: None, indirect: false}, 1));
    }
    // Capstone prints eBPF memory operands as `[r10 - 0xc]` rather than the
    // comma-separated base/index form used by ARM and other bracketed ISAs.
    if f == Fam::Ppc && body.starts_with('r') {
        let compact = body.replace(' ', "");
        let offset = compact.char_indices().skip(1).find(|(_, ch)| matches!(ch, '+' | '-'));
        let parsed = if let Some((index, sign)) = offset {
            let base = parse_reg(f, &compact[..index]);
            let value = parse_imm(&compact[index + 1..]);
            base.zip(value).map(|(base, value)| {
                let disp = if sign == '-' { value.saturating_neg() } else { value };
                M { base, disp, idx: None, pre: tail.contains('!'), post: None, indirect: false}
            })
        } else {
            parse_reg(f, &compact).map(|base| M { base, disp: 0, idx: None, pre: tail.contains('!'), post: None, indirect: false})
        };
        if let Some(memory) = parsed {
            return Some((memory, 1));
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
    Some((M { base, disp, idx, pre, post, indirect: false}, used))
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
        "g" => CC::g,
        "lt" => CC::l,
        "l" => CC::l,
        "gt" => CC::g,
        "le" => CC::le,
        "gu" => CC::a,
        "geu" => CC::ae,
        "lu" => CC::b,
        "leu" => CC::be,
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
        Fam::M680x => {
            if matches!(mn, "leas") && ops.len() >= 2 && spn(&ops[1]) {
                return parse_imm(&ops[0]).unwrap_or(0);
            }
            if mn == "pshs" {
                return -m680x_stack_registers(mn, ops).iter().map(|register| m680x_stack_register_width(register)).sum::<i64>();
            }
            if mn == "puls" {
                return m680x_stack_registers(mn, ops).iter().map(|register| m680x_stack_register_width(register)).sum();
            }
            0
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
        Fam::Sparc => {
            if mn == "save" {
                return sparc_save_sp_delta(ops).unwrap_or(0);
            }
            if mn == "add" && ops.len() == 3 && spn(&ops[0]) && spn(&ops[2]) {
                let immediate = parse_imm(&ops[1]).unwrap_or(0);
                return immediate;
            }
            if mn == "restore" && ops.len() == 3 && spn(&ops[2]) { return 0; }
            0
        }
        Fam::SysZ => {
            if matches!(mn, "aghi" | "ahi") && ops.len() == 2 && spn(&ops[0]) { return parse_imm(&ops[1]).unwrap_or(0); }
            if mn == "lay" && ops.len() == 2 && spn(&ops[0]) { return parse_mem(f, ops, 1).map(|(memory, _)| memory.disp).unwrap_or(0); }
            0
        }
    }
}

fn m680x_stack_register_width(register: &str) -> i64 {
    if matches!(register, "d" | "x" | "y" | "u" | "s" | "pc") { 2 } else { 1 }
}

/// Return the architectural order of the selected 6809 stack registers.
/// The assembler's operand order is arbitrary; the mask fixes stack order.
fn m680x_stack_registers(mn: &str, ops: &[String]) -> Vec<&'static str> {
    let has = |name: &str| ops.iter().flat_map(|operand| operand.split(','))
        .any(|register| register.trim().eq_ignore_ascii_case(name));
    let other_stack = if mn.ends_with('s') { "u" } else { "s" };
    let push_order = ["pc", other_stack, "y", "x", "dp", "b", "a", "cc"];
    let pull_order = ["cc", "a", "b", "dp", "x", "y", other_stack, "pc"];
    let order = if mn.starts_with("psh") { &push_order } else { &pull_order };
    order.iter().copied().filter(|register| match *register {
        "a" | "b" => has(register) || has("d"),
        _ => has(register),
    }).collect()
}

fn m680x_push_registers(dc: &mut Dc, st: &mut St, mn: &str, ops: &[String], addr: u64, insn_len: u8) {
    let regs = m680x_stack_registers(mn, ops);
    let total: i64 = regs.iter().map(|register| m680x_stack_register_width(register)).sum();
    let stack = if mn == "pshs" { R { i: 6, w: 2 } } else { R { i: 5, w: 2 } };
    let system_stack = mn == "pshs";
    if system_stack { st.sp = st.sp.saturating_sub(total); }
    let mut offset = 0i64;
    for register in regs.iter().rev() {
        let size = m680x_stack_register_width(register) as u8;
        let value = if *register == "pc" {
            Ex::Num(addr.saturating_add(u64::from(insn_len)) as i64)
        } else if let Some(source) = parse_reg(Fam::M680x, register) {
            dc.g_rd(st, source)
        } else { continue };
        let memory = M {
            base: stack,
            disp: if system_stack { offset } else { -total + offset },
            idx: None,
            pre: false,
            post: None,
            indirect: false,
        };
        let address = dc.g_addr(st, &memory);
        let (lvalue, _) = dc.g_mem_at(address, size);
        dc.store(st, addr, lvalue, value);
        offset += i64::from(size);
    }
    if !system_stack {
        let base = dc.g_rd_raw(st, stack);
        dc.g_wr(st, stack, bin("-", base, Ex::Num(total)), addr);
    }
}

/// Restore the selected registers and return the pulled PC, if present.
/// `PULS` advances S in the caller's stack tracking; `PULU` updates U here.
fn m680x_pull_registers(dc: &mut Dc, st: &mut St, mn: &str, ops: &[String], addr: u64) -> (Option<Ex>, bool) {
    let regs = m680x_stack_registers(mn, ops);
    let total: i64 = regs.iter().map(|register| m680x_stack_register_width(register)).sum();
    let stack = if mn == "puls" { R { i: 6, w: 2 } } else { R { i: 5, w: 2 } };
    let base = dc.g_rd_raw(st, stack);
    let mut offset = 0i64;
    let mut pc = None;
    let mut unknown_system_stack = false;
    for register in regs {
        let size = m680x_stack_register_width(register) as u8;
        let address = bin("+", base.clone(), Ex::Num(offset));
        let (value, _) = dc.g_mem_at(address, size);
        if register == "pc" {
            pc = Some(value);
        } else if let Some(destination) = parse_reg(Fam::M680x, register) {
            if register == "s" && mn == "pulu" {
                if let Some(sp) = frame_off(&value) {
                    st.sp = sp;
                } else {
                    st.stmts.push((addr, Stmt::Expr(Ex::Call(Box::new(var("__m6809_restore_s")), vec![value]))));
                    unknown_system_stack = true;
                }
            } else {
                dc.g_wr(st, destination, value, addr);
                if register == "cc" { st.flags = Flags::None; }
            }
        }
        offset += i64::from(size);
    }
    if mn == "pulu" {
        dc.g_wr(st, stack, bin("+", base, Ex::Num(total)), addr);
    }
    (pc, unknown_system_stack)
}

fn sparc_save_sp_delta(ops: &[String]) -> Option<i64> {
    if ops.len() != 3
        || parse_reg(Fam::Sparc, &ops[0]).is_none_or(|reg| reg.i != abi_sp())
        || parse_reg(Fam::Sparc, &ops[2]).is_none_or(|reg| reg.i != abi_sp())
    {
        return None;
    }
    parse_imm(&ops[1])
}

/// `fp = sp + N` (frame pointer set-up) — returns N.
fn fp_set(f: Fam, mn: &str, ops: &[String]) -> Option<i64> {
    let base = base_mnemonic(mn);
    let is_fp = |s: &str| matches!(parse_reg(f, s), Some(r) if match f { Fam::A64 => r.i == 29, Fam::A32 => r.i == 11, Fam::Rv => r.i == 8, Fam::Mips => r.i == 30, Fam::Ppc => r.i == 31, Fam::M68k => r.i == 14, Fam::M680x => r.i == 4, Fam::Sparc => r.i == 30, Fam::SysZ => r.i == 11 });
    let is_sp = |s: &str| parse_reg(f, s).map(|r| r.i == abi_sp()).unwrap_or(false);
    if f == Fam::M680x && mn == "tfr" && ops.len() >= 2 && is_sp(&ops[0]) && is_fp(&ops[1]) {
        return Some(0);
    }
    if f == Fam::M680x && mn == "leay" && ops.len() >= 2 && is_sp(&ops[1]) {
        return parse_imm(&ops[0]);
    }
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
            if fm == Fam::M680x && r.mnemonic == "leas" && parse_mem(fm, &ops, 0).is_some_and(|(memory, _)| memory.base.i == 4) {
                if let Some(frame) = bp { sp = frame; }
                bp = None;
                continue;
            }
            if fm == Fam::Sparc && r.mnemonic == "save" && sparc_save_sp_delta(&ops).is_some() {
                bp = Some(sp);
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

fn sparc_v8_stack_arg_index(offset: i64, word_bytes: usize) -> Option<usize> {
    (word_bytes == 4 && offset >= 92)
        .then(|| ((offset - 92) as usize / word_bytes) + 7)
}

fn sparc_v9_stack_arg_index(offset: i64, word_bytes: usize) -> Option<usize> {
    (word_bytes == 8 && offset >= 176)
        .then(|| ((offset - 176) as usize / word_bytes) + 7)
}

fn is_named_addr(dc: &Dc, a: u64) -> bool {
    a > 0xFFF && (dc.names.contains_key(&a) || dc.an.string_at.contains_key(&a))
}

impl<'a> Dc<'a> {
    fn g_rd_raw(&mut self, st: &mut St, r: R) -> Ex {
        if r.i == ZERO && !matches!(fam(self.bin.arch), Fam::M68k) {
            return Ex::Num(0);
        }
        if fam(self.bin.arch) == Fam::M680x && r.i == 2 {
            if !st.env.contains_key(&0) && !st.env.contains_key(&1) {
                st.uses.insert(2);
                return Ex::Var(reg_name(2));
            }
            let high = self.g_rd_raw(st, R { i: 0, w: 1 });
            let low = self.g_rd_raw(st, R { i: 1, w: 1 });
            return bin("|", bin("<<", Ex::Cast("uint16_t", Box::new(high)), Ex::Num(8)), Ex::Cast("uint8_t", Box::new(low)));
        }
        if fam(self.bin.arch) == Fam::M680x && matches!(r.i, 0 | 1) && !st.env.contains_key(&r.i) {
            st.uses.insert(2);
            let d = Ex::Var(reg_name(2));
            return if r.i == 0 {
                Ex::Cast("uint8_t", Box::new(bin(">>", d, Ex::Num(8))))
            } else {
                Ex::Cast("uint8_t", Box::new(d))
            };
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
        match fam(self.bin.arch) { Fam::A64 => 29, Fam::A32 => 11, Fam::Rv => 8, Fam::Mips => 30, Fam::Ppc => 31, Fam::M68k => 14, Fam::M680x => 4, Fam::Sparc => 30, Fam::SysZ => 11 }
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
        if fam(self.bin.arch) == Fam::M680x && r.i == 2 {
            let high = Ex::Cast("uint8_t", Box::new(bin(">>", v.clone(), Ex::Num(8))));
            let low = Ex::Cast("uint8_t", Box::new(v));
            st.env.insert(0, high);
            st.env.insert(1, low);
            st.modified.extend([0, 1, 2]);
            st.dirty.extend([0, 1, 2]);
            return;
        }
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
        if fam(self.bin.arch) == Fam::M680x && matches!(r.i, 0 | 1) && !st.env.contains_key(&(1 - r.i)) {
            st.uses.insert(2);
            let d = Ex::Var(reg_name(2));
            let preserved = if r.i == 0 {
                Ex::Cast("uint8_t", Box::new(d))
            } else {
                Ex::Cast("uint8_t", Box::new(bin(">>", d, Ex::Num(8))))
            };
            st.env.insert(1 - r.i, preserved);
        }
        let v = if fam(self.bin.arch) == Fam::M680x && matches!(r.i, 0 | 1 | 7 | 8) { Ex::Cast("uint8_t", Box::new(v)) } else { v };
        st.env.insert(r.i, v);
        st.modified.insert(r.i);
        st.dirty.insert(r.i);
        if fam(self.bin.arch) == Fam::M680x && matches!(r.i, 0 | 1) {
            st.modified.insert(2);
            st.dirty.insert(2);
        }
    }

    fn g_slot(&mut self, off: i64, size: u8) -> Ex {
        if off >= 0 {
            let k = self.bin.arch.bits() as usize / 8;
            let nregs = ABI.with(|a| a.borrow().as_ref().map(|x| x.args.len()).unwrap_or(0));
            let k = if fam(self.bin.arch) == Fam::M68k {
                // At entry, (sp) is the return address; the first argument is
                // therefore 4 bytes above entry SP, or 8(A6) after LINK.
                ((off.saturating_sub(4) as usize) / k.max(1)) + 1
            } else if self.bin.arch == Arch::Sparc32 && sparc_v8_stack_arg_index(off, k).is_some() {
                // The V8 register save area and six outgoing register words
                // precede the first stack-passed argument at SP+92.
                sparc_v8_stack_arg_index(off, k).unwrap_or(0)
            } else if self.bin.arch == Arch::Sparc64 && sparc_v9_stack_arg_index(off, k).is_some() {
                // V9's biased parameter array reserves six register slots
                // before the first overflow argument at unbiased FP+176.
                sparc_v9_stack_arg_index(off, k).unwrap_or(0)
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
            let mut ix = self.g_rd(st, ir);
            if fam(self.bin.arch) == Fam::M680x && matches!(ir.i, 0 | 1 | 2) {
                ix = Ex::Cast(if ir.w == 1 { "int8_t" } else { "int16_t" }, Box::new(ix));
            }
            addr = bin("+", addr, if sh == 0 { ix } else { bin("<<", ix, Ex::Num(sh as i64)) });
        }
        let disp = m.disp - sparc_stack_bias(self.bin.arch, m.base);
        let addr = bin("+", addr, Ex::Num(disp));
        if m.indirect && fam(self.bin.arch) == Fam::M680x {
            Ex::Deref(Box::new(addr), 2)
        } else {
            addr
        }
    }

    /// The lvalue a memory operand names, and its frame offset when it is a stack slot.
    fn g_mem(&mut self, st: &mut St, m: &M, size: u8) -> (Ex, Option<i64>) {
        let addr = self.g_addr(st, m);
        self.g_mem_at(addr, size)
    }

    fn g_mem_at(&mut self, addr: Ex, size: u8) -> (Ex, Option<i64>) {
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
        (fam(self.bin.arch) == Fam::SysZ && r.i == abi_sp())
            || ABI.with(|a| a.borrow().as_ref().map(|x| x.callee_saved.contains(&r.i)).unwrap_or(false))
    }

    fn g_load(&mut self, st: &mut St, rd: Option<R>, m: &M, size: u8, signed: bool, addr: u64) {
        let pre = self.g_addr(st, m);
        self.g_load_at(st, rd, pre, size, signed, addr);
        self.g_writeback(st, m, addr);
    }

    fn g_load_at(&mut self, st: &mut St, rd: Option<R>, pre: Ex, size: u8, signed: bool, addr: u64) {
        if let (Some(off), Some(r)) = (frame_off(&pre), rd) {
            if self.spills.contains(&off) && self.g_is_spill_reg(r) { return; }
        }
        let (lv, _slot) = self.g_mem_at(pre, size);
        let lv = if signed && size < 8 { Ex::Cast(match size { 1 => "int8_t", 2 => "int16_t", _ => "int32_t" }, Box::new(lv)) } else { lv };
        if let Some(r) = rd {
            self.g_wr(st, r, lv, addr);
        }
    }

    fn g_store(&mut self, st: &mut St, val: Ex, src: Option<R>, m: &M, size: u8, addr: u64) {
        let pre = self.g_addr(st, m);
        let outgoing_stack_offset = if m.base.i == abi_sp() {
            frame_off(&pre).map(|off| off.saturating_sub(st.sp)).filter(|off| *off >= 0)
        } else { None };
        if let (Some(off), Some(r)) = (frame_off(&pre), src) {
            let unmodified = !st.env.contains_key(&r.i) && (
                matches!(&val, Ex::Var(v) if *v == reg_name(r.i))
                    || (fam(self.bin.arch) == Fam::SysZ && r.i == abi_sp() && val == bin("+", Ex::Raw("frame".into()), Ex::Num(st.sp)))
            );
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
        let (mut arg_regs, caller, hard_float): (Vec<u8>, Vec<u8>, bool) = abi.as_ref().map(|x| (x.args.clone(), x.caller_saved.clone(), x.hard_float)).unwrap_or_default();
        if fam(self.bin.arch) == Fam::Sparc { arg_regs = (8..14).collect(); }
        let proto = if hard_float || self.bin.arch == Arch::Bpf || matches!(self.bin.arch, Arch::Sparc32 | Arch::Sparc64) {
            match &callee { Ex::Var(name) => crate::protos::find(name), _ => None }
        } else { None };
        let mut call_args_incomplete = false;
        let ret = proto.as_ref().and_then(|proto| sparc_float_return_register(self.bin.arch, &proto.ret))
            .unwrap_or_else(|| match (&abi, &proto) {
            (Some(abi), Some(proto)) if float_abi_supports_type(abi.float_abi, &proto.ret) => abi.float_args.first().copied().unwrap_or(abi.integer_ret),
            (Some(abi), _) => abi.integer_ret,
            _ => abi_ret(),
        });
        let mut args = vec![];
        if let Some(proto) = proto {
            if let Some(abi) = abi {
                let mut call_abi = abi.clone();
                if fam(self.bin.arch) == Fam::Sparc { call_abi.args = (8..14).collect(); }
                if proto.variadic && matches!(self.bin.arch, Arch::Arm32 | Arch::Thumb) {
                    // AAPCS32 variadic procedures use the base standard for
                    // every argument; VFP candidate registers are not used.
                    call_abi.hard_float = false;
                }
                let locations = typed_argument_locations(&call_abi, &proto.params);
                if locations.iter().all(Option::is_some) {
                    let integer_params = locations.iter().flatten().filter(|location| matches!(location, TypedArgLocation::Register(r) if call_abi.args.contains(r))).count();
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
                        for (index, reg) in call_abi.args.iter().enumerate().skip(integer_params) {
                            if st.dirty.contains(reg) { n_regs = index + 1; }
                        }
                        for reg in call_abi.args.iter().skip(integer_params).take(n_regs.saturating_sub(integer_params)) {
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
                let argument = st.env.get(r).cloned().unwrap_or_else(|| {
                    st.uses.insert(*r);
                    if fam(self.bin.arch) == Fam::M680x && *r == 2 {
                        self.g_rd_raw(st, R { i: 2, w: 2 })
                    } else { Ex::Var(reg_name(*r)) }
                });
                args.push(argument);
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
        if fam(self.bin.arch) == Fam::M680x && ret == 2 {
            self.g_wr(st, R { i: 2, w: 2 }, var(&t), addr);
        } else {
            st.env.insert(ret, var(&t));
            st.modified.insert(ret);
        }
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
    let mut term = Term::Fall(blk.end);
    let mut term_addr = blk.end;
    let mut skipped_delay_slot = None;
    let fp_idx: u8 = match fm { Fam::A64 => 29, Fam::A32 => 11, Fam::Rv => 8, Fam::Mips => 30, Fam::Ppc => 31, Fam::M68k => 14, Fam::M680x => 4, Fam::Sparc => 30, Fam::SysZ => 11 };
    'insns: for a in &blk.insns {
        let addr = *a;
        if skipped_delay_slot == Some(addr) {
            skipped_delay_slot = None;
            continue;
        }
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
        if fm == Fam::M680x && matches!(mn, "pshs" | "pshu") {
            m680x_push_registers(dc, &mut st, mn, &ops, addr, info.len);
            continue;
        }
        let mut m6809_pul_pc = None;
        if fm == Fam::M680x && matches!(mn, "puls" | "pulu") {
            let (pc, unknown_system_stack) = m680x_pull_registers(dc, &mut st, mn, &ops, addr);
            if mn == "puls" { st.sp = st.sp.saturating_add(sp_delta(fm, mn, &ops)); }
            if unknown_system_stack && pc.is_none() {
                term = Term::Stop;
                term_addr = addr;
                break 'insns;
            }
            m6809_pul_pc = pc;
            if m6809_pul_pc.is_none() { continue; }
        }
        if fm == Fam::M68k && base_mnemonic(mn) == "unlk" {
            if let Some(bp) = st.bp {
                st.sp = bp + 4; // restore SP, then pop the saved A6.
            }
            st.bp = None;
            continue;
        }
        if fm == Fam::M680x && mn == "leas" && parse_mem(fm, &ops, 0).is_some_and(|(memory, _)| memory.base.i == 4) {
            if let Some(frame) = st.bp { st.sp = frame; }
            st.bp = None;
            continue;
        }
        if fm == Fam::Sparc && mn == "save" {
            if let Some(delta) = sparc_save_sp_delta(&ops) {
                st.bp = Some(st.sp);
                st.sp += delta;
                continue;
            }
        }
        let spd = if fm == Fam::M680x && mn == "puls" { 0 } else { sp_delta(fm, mn, &ops) };
        let adjusts = spd != 0 && matches!(mn, "sub" | "add" | "addi" | "addiu" | "addiw" | "addw" | "sub.w" | "add.w" | "subw" | "c.addi" | "c.addi16sp" | "push" | "pop" | "push.w" | "pop.w" | "save" | "aghi" | "ahi" | "lay" | "leas" | "pshs" | "puls");
        if adjusts {
            st.sp += spd;
            let restores_pc = (matches!(mn, "pop" | "pop.w") && ops.first().is_some_and(|x| x.contains("pc")))
                || (mn == "puls" && ops.iter().any(|operand| operand == "pc"));
            if !restores_pc {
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
                if matches!(dc.bin.arch, Arch::Sparc32 | Arch::Sparc64) {
                    sparc_delay_slot(dc, &mut st, blk, addr, fp_idx, None);
                }
                let result_idx = if mn == "retl" && fm == Fam::Sparc && ret_idx == 24 { 8 } else { ret_idx };
                let set_here = st.modified.contains(&result_idx) || st.env.contains_key(&result_idx)
                    || (fm == Fam::M680x && st.uses.contains(&result_idx));
                let v = if set_here { Some(dc.g_rd(&mut st, R { i: result_idx, w: 8 })) } else { None };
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
                if fm == Fam::Sparc {
                    // SPARC computes the callee and writes the link before the
                    // delay instruction executes. Capture the target above,
                    // then expose the architectural link value to the slot.
                    let link = if mn == "call" {
                        Some(R { i: 15, w: info.len })
                    } else if mn == "jmpl" {
                        ops.last().and_then(|operand| parse_reg(fm, operand))
                    } else { None };
                    if let Some(link) = link { dc.g_wr(&mut st, link, Ex::Num(addr as i64), addr); }
                    let delay_len = sparc_delay_slot(dc, &mut st, blk, addr, fp_idx, None);
                    if delay_len > 0 { skipped_delay_slot = Some(addr.saturating_add(u64::from(info.len))); }
                }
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
                let cond = g_condition(dc, &mut st, fm, mn, &ops, addr);
                let delay = if fm == Fam::Sparc { sparc_delay_slot(dc, &mut st, blk, addr, fp_idx, Some(&cond)) } else { 0 };
                term = Term::Cond { cond, taken: info.target, fall: addr + info.len as u64 + delay };
                term_addr = addr;
                break 'insns;
            }
            Flow::Jump => {
                if fm == Fam::Sparc {
                    sparc_delay_slot(dc, &mut st, blk, addr, fp_idx, None);
                }
                term = Term::Jmp(info.target);
                term_addr = addr;
                break 'insns;
            }
            Flow::IndirectJump => {
                let v = if fm == Fam::M680x && mn == "pulu" {
                    m6809_pul_pc.unwrap_or_else(|| Ex::Raw(raw.ops.clone()))
                } else {
                    let transfer_register = if fm == Fam::M680x && mn == "exg" && o(0) == "pc" { reg(1) } else { reg(0) };
                    match transfer_register {
                        Some(r) => dc.g_rd(&mut st, r),
                        None => Ex::Raw(raw.ops.clone()),
                    }
                };
                if fm == Fam::Sparc {
                    sparc_delay_slot(dc, &mut st, blk, addr, fp_idx, None);
                }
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
fn sparc_delay_slot(dc: &mut Dc, st: &mut St, block: &crate::analysis::Block, addr: u64, fp_idx: u8, annul_condition: Option<&Ex>) -> u64 {
    let Some(slot_addr) = addr.checked_add(4) else { return 0; };
    let is_return = decode_info(dc.bin, addr).is_some_and(|branch| branch.flow == Flow::Ret);
    let branch_mnemonic = multiarch::one(dc.bin, addr).map(|branch| branch.mnemonic).unwrap_or_default();
    let annulled_unconditional = branch_mnemonic.contains(",a")
        && (branch_mnemonic.starts_with("ba,") || branch_mnemonic.starts_with("bn,"));
    if !block.insns.contains(&slot_addr) && !is_return {
        // The CFG omits this instruction because annulled unconditional
        // branches never execute it, but BN,a still falls through after it.
        return if annulled_unconditional {
            u64::from(dc.bin.arch.fixed_width().unwrap_or(4))
        } else { 0 };
    }
    let Some(raw) = multiarch::one(dc.bin, slot_addr) else { return 0; };
    let Some(info) = decode_info(dc.bin, slot_addr) else { return 0; };
    if is_return && raw.mnemonic == "restore" && sparc_restore_return_slot(dc, st, slot_addr, &raw) {
        return u64::from(info.len);
    }
    if info.flow != Flow::Normal { return 0; }
    if annulled_unconditional {
        // The annul bit suppresses the delay instruction for both
        // unconditional branches, whether the branch always or never takes.
        return u64::from(info.len);
    }
    let annulled_conditional = branch_mnemonic.contains(",a")
        && !branch_mnemonic.starts_with("ba,")
        && !branch_mnemonic.starts_with("bn,");
    if annulled_conditional {
        let lifted = annul_condition.is_some_and(|condition| sparc_annulled_slot(dc, st, slot_addr, &raw, fp_idx, condition));
        if !lifted {
            st.stmts.push((slot_addr, Stmt::Comment(format!("annulled delay slot not lifted: {} {}", raw.mnemonic, raw.ops))));
        }
        return u64::from(info.len);
    }
    let operands = split_ops(&raw.ops);
    g_data(dc, st, fam(dc.bin.arch), slot_addr, &raw.mnemonic, &operands, fp_idx);
    st.sp += sp_delta(fam(dc.bin.arch), &raw.mnemonic, &operands);
    u64::from(info.len)
}

fn sparc_restore_return_slot(dc: &mut Dc, st: &mut St, addr: u64, raw: &multiarch::Raw) -> bool {
    let operands = split_ops(&raw.ops);
    if operands.len() != 3 { return false; }
    let Some(destination) = parse_reg(Fam::Sparc, &operands[2]) else { return false; };
    let destination = if (8..16).contains(&destination.i) {
        R { i: destination.i + 16, w: destination.w }
    } else if destination.i < 8 {
        destination
    } else {
        return false;
    };
    let left = dc.g_val(st, &operands[0], None);
    let right = dc.g_val(st, &operands[1], None);
    dc.g_wr(st, destination, bin("+", left, right), addr);
    true
}

fn sparc_annulled_slot(dc: &mut Dc, st: &mut St, addr: u64, raw: &multiarch::Raw, fp_idx: u8, condition: &Ex) -> bool {
    let mn = raw.mnemonic.as_str();
    if mn == "cmp" || mn == "tst" || mn.ends_with("cc") || mn.starts_with("fcmp")
        || sp_delta(Fam::Sparc, mn, &split_ops(&raw.ops)) != 0
    {
        return false;
    }
    let before = st.clone();
    let spills_before = dc.spills.clone();
    let mut lifted = before.clone();
    let operands = split_ops(&raw.ops);
    g_data(dc, &mut lifted, Fam::Sparc, addr, mn, &operands, fp_idx);
    let added = lifted.stmts.len().saturating_sub(before.stmts.len());
    let is_store = mn.starts_with("st");
    if lifted.stmts.len() < before.stmts.len()
        || lifted.sp != before.sp
        || is_store && added != 1
    {
        dc.spills = spills_before;
        return false;
    }
    if is_store {
        let Some((_, statement)) = lifted.stmts.last_mut() else {
            dc.spills = spills_before;
            return false;
        };
        let target = match statement {
            Stmt::Assign(Ex::Deref(address, size), value) => {
                Some(((**address).clone(), value.clone(), *size))
            }
            // A stack-relative store to a local is lowered to a named lvalue.
            // Preserve its conditional memory effect explicitly rather than
            // assigning unconditionally or losing the store from pseudocode.
            Stmt::Assign(Ex::Var(name), value) if name.starts_with("var_") => {
                let size = dc.locals.get(name).copied().unwrap_or(1);
                Some((Ex::Un("&", Box::new(Ex::Var(name.clone()))), value.clone(), size))
            }
            _ => None,
        };
        let Some((address, value, size)) = target else {
            dc.spills = spills_before;
            return false;
        };
        let call = Ex::Call(
            Box::new(Ex::Var("__sparc_annulled_store_if".into())),
            vec![condition.clone(), address, value, Ex::Num(i64::from(size))],
        );
        *statement = Stmt::Expr(call);
        // SPARC stack-local addresses may also be tracked as outgoing stack
        // slots. Keep that call-site view conditional too, using the same
        // symbolic fallback used when no prior store was observed.
        for (offset, value) in &mut lifted.stack_writes {
            if before.stack_writes.get(offset) == Some(value) { continue; }
            let old = before.stack_writes.get(offset).cloned()
                .unwrap_or_else(|| Ex::Var(format!("stack_arg_{offset:X}")));
            *value = Ex::Tern(Box::new(condition.clone()), Box::new(value.clone()), Box::new(old));
        }
    }
    let changed = lifted.env.iter().filter_map(|(register, value)| {
        (before.env.get(register) != Some(value)).then_some((*register, value.clone()))
    }).collect::<Vec<_>>();
    for (register, value) in changed {
        let old = before.env.get(&register).cloned().unwrap_or_else(|| {
            lifted.uses.insert(register);
            Ex::Var(reg_name(register))
        });
        lifted.env.insert(register, Ex::Tern(Box::new(condition.clone()), Box::new(value), Box::new(old)));
    }
    *st = lifted;
    true
}

/// Condition expression for a conditional branch.
fn g_condition(dc: &mut Dc, st: &mut St, fm: Fam, mn: &str, ops: &[String], addr: u64) -> Ex {
    let reg = |k: usize| ops.get(k).and_then(|s| parse_reg(fm, s));
    let cmp = |op: &'static str, a: Ex, b: Ex| Ex::Bin(op, Box::new(a), Box::new(b));
    if fm == Fam::M680x && matches!(mn, "brset" | "brclr") && ops.len() >= 2 {
        let value = parse_mem(fm, ops, 0).map(|(memory, _)| dc.g_mem(st, &memory, 1).0)
            .unwrap_or_else(|| dc.g_val(st, &ops[0], None));
        let mask = dc.g_val(st, &ops[1], None);
        return cmp(if mn == "brset" { "!=" } else { "==" }, bin("&", value, mask), Ex::Num(0));
    }
    if fm == Fam::Sparc {
        match mn.split(',').next().unwrap_or(mn) {
            "ba" => return Ex::Num(1),
            "bn" => return Ex::Num(0),
            // V9 BPr instructions test the full integer register directly;
            // they do not consume ICC/XCC state from an earlier instruction.
            "brz" | "brlez" | "brlz" | "brnz" | "brgz" | "brgez" => {
                if let Some(register) = reg(0) {
                    let value = dc.g_rd(st, register);
                    let signed = Ex::Cast("int64_t", Box::new(value.clone()));
                    let zero = Ex::Num(0);
                    return match mn.split(',').next().unwrap_or(mn) {
                        "brz" => cmp("==", value, zero),
                        "brlez" => cmp("<=", signed, zero),
                        "brlz" => cmp("<", signed, zero),
                        "brnz" => cmp("!=", value, zero),
                        "brgz" => cmp(">", signed, zero),
                        "brgez" => cmp(">=", signed, zero),
                        _ => unreachable!(),
                    };
                }
            }
            _ => {}
        }
    }
    if fm == Fam::Sparc && (mn.starts_with("fb") || mn.starts_with("fbu")) {
        let condition = mn.split(',').next().unwrap_or(mn);
        let code = st.sparc_fcc[sparc_fcc_index(ops) as usize].clone().unwrap_or_else(|| Ex::Raw("__sparc_fcc_unknown()".into()));
        let is = |value| Ex::Bin("==", Box::new(code.clone()), Box::new(Ex::Num(value)));
        let cc0 = is(0);
        let cc1 = is(1);
        let cc2 = is(2);
        let cc3 = is(3);
        let or = |a, b| Ex::Bin("||", Box::new(a), Box::new(b));
        return match condition {
            "fba" => Ex::Num(1), "fbn" => Ex::Num(0),
            "fbe" | "fbz" => cc0,
            "fbne" | "fbnz" => Ex::Un("!", Box::new(cc0)),
            "fbl" => cc1, "fbg" => cc2, "fbu" => cc3,
            "fble" => or(cc0.clone(), cc1.clone()),
            "fbge" => or(cc0.clone(), cc2.clone()),
            "fbug" => or(cc2, cc3.clone()),
            "fbul" => or(cc1, cc3.clone()),
            "fblg" => or(cc1, cc2),
            "fbue" => or(cc0, cc3),
            "fbuge" => or(or(cc0.clone(), cc2.clone()), cc3),
            "fbule" => or(or(cc0, cc1), cc3),
            "fbo" => Ex::Un("!", Box::new(cc3)),
            _ => Ex::Raw(format!("/* {mn} */ cond")),
        };
    }
    if fm == Fam::SysZ {
        if let Some((base, alias_mask)) = sysz_compare_branch(mn) {
            let immediate_form = base.ends_with("ij");
            if ops.len() >= if alias_mask.is_some() { 3 } else { 4 } {
                let word = matches!(base, "crj" | "clrj" | "cij" | "clij");
                let unsigned = matches!(base, "clrj" | "clgrj" | "clij" | "clgij");
                let width_ty = match (word, unsigned) {
                    (true, true) => "uint32_t",
                    (false, true) => "uint64_t",
                    (true, false) => "int32_t",
                    (false, false) => "int64_t",
                };
                let lhs = Ex::Cast(width_ty, Box::new(dc.g_val(st, &ops[0], None)));
                let rhs_value = if immediate_form {
                    let immediate = dc.g_val(st, &ops[1], None);
                    Ex::Cast("int8_t", Box::new(immediate))
                } else {
                    dc.g_val(st, &ops[1], None)
                };
                let rhs = Ex::Cast(width_ty, Box::new(rhs_value));
                let mask = alias_mask.or_else(|| parse_imm(&ops[2]).and_then(|value| u8::try_from(value).ok())).unwrap_or(0);
                let mut condition = Ex::Num(0);
                for (bit, operator) in [(8, "=="), (4, "<"), (2, ">")] {
                    if mask & bit == 0 { continue; }
                    let test = cmp(operator, lhs.clone(), rhs.clone());
                    condition = if matches!(condition, Ex::Num(0)) {
                        test
                    } else {
                        Ex::Bin("||", Box::new(condition), Box::new(test))
                    };
                }
                return condition;
            }
        }
    }
    if fm == Fam::SysZ && matches!(mn, "brct" | "brctg") {
        if let Some(counter) = reg(0) {
            let old = dc.g_rd(st, R { i: counter.i, w: 8 });
            let decremented = if mn == "brct" {
                let low = bin("-", Ex::Cast("uint32_t", Box::new(old.clone())), Ex::Num(1));
                let high = bin("&", old, Ex::Num(-4_294_967_296));
                bin("|", high, bin("&", low, Ex::Num(0xffff_ffff)))
            } else {
                bin("-", Ex::Cast("uint64_t", Box::new(old)), Ex::Num(1))
            };
            dc.g_wr(st, counter, decremented, addr);
            let updated = dc.g_rd(st, R { i: counter.i, w: 8 });
            let tested = if mn == "brct" { Ex::Cast("uint32_t", Box::new(updated)) } else { updated };
            return cmp("!=", tested, Ex::Num(0));
        }
    }
    if fm == Fam::SysZ && matches!(mn, "brc" | "brcl") {
        if let Some(mask) = ops.first().and_then(|op| parse_imm(op)).and_then(|mask| u8::try_from(mask).ok()) {
            let unsigned_compare = matches!(st.flags, Flags::UCmp(..));
            return sysz_condition_mask(mask, unsigned_compare, &st.flags)
                .unwrap_or_else(|| Ex::Raw(format!("/* {mn} mask {} */ cond", ops.first().map(String::as_str).unwrap_or("?"))));
        }
    }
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
        Fam::A64 | Fam::A32 | Fam::Ppc | Fam::M68k | Fam::M680x | Fam::Sparc | Fam::SysZ => {
            if matches!(mn, "cbz" | "cbnz") {
                let v = reg(0).map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Raw("?".into()));
                return cmp(if mn == "cbz" { "==" } else { "!=" }, v, Ex::Num(0));
            }
            if matches!(mn, "tbz" | "tbnz") {
                let v = reg(0).map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Raw("?".into()));
                let n = ops.get(1).and_then(|s| parse_imm(s)).unwrap_or(0);
                return cmp(if mn == "tbz" { "==" } else { "!=" }, bin("&", bin(">>", v, Ex::Num(n)), Ex::Num(1)), Ex::Num(0));
            }
            let branch_mn = if fm == Fam::M680x { mn.strip_prefix('l').unwrap_or(mn) } else { mn };
            let c = if fm == Fam::SysZ { mn.strip_prefix('j').unwrap_or(mn) } else { branch_mn.strip_prefix("b.").or_else(|| branch_mn.strip_prefix('b')).unwrap_or(branch_mn) };
            let c = c.trim_end_matches(['+', '-']).split(',').next().unwrap_or(mn);
            if fm == Fam::SysZ {
                let unsigned_compare = matches!(st.flags, Flags::UCmp(..));
                return sysz_condition_code(c, unsigned_compare).map(|cc| cc_expr(cc, &st.flags))
                    .unwrap_or_else(|| Ex::Raw(format!("/* {mn} */ cond")));
            }
            let c = {
                match c {
                    "z" | "e" => "eq", "nz" => "ne", "lo" => "lo", "nl" => "ge", "ng" => "le",
                    "cc" if fm == Fam::M680x => "hs", "cs" if fm == Fam::M680x => "lo",
                    "cs" if fm == Fam::Sparc => "lo", "cc" if fm == Fam::Sparc => "hs",
                    "neg" => "mi", "pos" => "pl", other => other,
                }
            };
            let cc = cc_of(c).or(match c { "nl" => Some(CC::ge), _ => None });
            if fm == Fam::M680x && matches!(st.flags, Flags::Op(_)) && matches!(cc, Some(CC::b | CC::ae | CC::be | CC::a | CC::o | CC::no | CC::l | CC::ge | CC::le | CC::g)) {
                return Ex::Call(Box::new(var("__m6809_condition")), vec![Ex::Raw(format!("\"{c}\""))]);
            }
            match cc {
                Some(cc) if fm == Fam::Sparc => {
                    if let Flags::SparcArithmetic { lhs, rhs, result, subtract, carry_in, width } = &st.flags {
                        let xcc = ops.iter().any(|operand| operand.eq_ignore_ascii_case("%xcc"));
                        let selected_width = if xcc { 8 } else if dc.bin.arch == Arch::Sparc64 { 4 } else { *width };
                        return cc_expr(cc, &Flags::SparcArithmetic {
                            lhs: lhs.clone(), rhs: rhs.clone(), result: result.clone(), subtract: *subtract, carry_in: carry_in.clone(), width: selected_width,
                        });
                    }
                    if let Flags::SparcLogical { result, width } = &st.flags {
                        let xcc = ops.iter().any(|operand| operand.eq_ignore_ascii_case("%xcc"));
                        let selected_width = if xcc { 8 } else if dc.bin.arch == Arch::Sparc64 { 4 } else { *width };
                        return cc_expr(cc, &Flags::SparcLogical { result: result.clone(), width: selected_width });
                    }
                    cc_expr(cc, &st.flags)
                }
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
    let reordered;
    let ops = if fm == Fam::Sparc && !matches!(mn, "cmp" | "tst") && !mn.starts_with("st") && ops.len() >= 2 {
        reordered = if ops.len() == 2 {
            vec![ops[1].clone(), ops[0].clone()]
        } else {
            let mut values = vec![ops[ops.len() - 1].clone()];
            values.extend_from_slice(&ops[..ops.len() - 1]);
            values
        };
        reordered.as_slice()
    } else { ops };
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
    if fm == Fam::A64 {
        if let Some(arrangement) = a64_vector_arrangement(&ops[..ops.len().min(1)]) {
            // Keep the lane shape for every destination-vector instruction,
            // including families whose lane semantics are not lifted yet.
            // This prevents a 128-bit register from being presented as one
            // scalar integer or floating-point expression.
            let mut args = Vec::new();
            let mut helper = format!("__a64_vector_{base_mn}_{arrangement}");
            if matches!(base_mn,
                "mla" | "mls" | "fmla" | "fmls" | "smlal" | "smlal2" | "umlal" | "umlal2"
                | "smlsl" | "smlsl2" | "umlsl" | "umlsl2" | "sqdmlal" | "sqdmlal2"
                | "sqdmlsl" | "sqdmlsl2" | "sqrdmlah" | "sqrdmlsh"
            ) {
                args.push(dc.g_val(st, o(0), None));
            }
            for (index, operand) in ops.iter().skip(1).enumerate() {
                if let Some((register, element, lane)) = a64_lane_selector(operand) {
                    helper.push_str(&format!("_src{index}_{element}{lane}"));
                    args.push(dc.g_val(st, register, None));
                    args.push(Ex::Num(lane as i64));
                } else {
                    args.push(dc.g_val(st, o(index + 1), None));
                }
            }
            set(dc, st, 0, Ex::Call(Box::new(var(&helper)), args));
            return;
        }
    }
    let m68k_size = || if mn.ends_with(".b") { 1 } else if mn.ends_with(".w") { 2 } else { 4 };
    let m68k_value = |dc: &mut Dc, st: &mut St, k: usize| {
        if let Some((mem, _)) = parse_mem(fm, ops, k) {
            dc.g_mem(st, &mem, m68k_size()).0
        } else {
            dc.g_val(st, o(k), None)
        }
    };
    if dc.bin.arch == Arch::Bpf {
        if let Some((source_bits, class_width)) = mn.strip_prefix("movsx")
            .and_then(|suffix| suffix.split_once('_'))
            .and_then(|(bits, class)| Some((bits.parse::<u8>().ok()?, class.parse::<u8>().ok()?)))
            .filter(|(bits, class)| matches!(bits, 8 | 16 | 32) && matches!(class, 32 | 64))
        {
            if let Some(source) = reg(1) {
                let value = dc.g_rd(st, source);
                let signed_ty = match source_bits { 8 => "int8_t", 16 => "int16_t", _ => "int32_t" };
                let result_ty = if class_width == 32 { "uint32_t" } else { "int64_t" };
                set(dc, st, 0, Ex::Cast(result_ty, Box::new(Ex::Cast(signed_ty, Box::new(value)))));
            }
            return;
        }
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
        if let Some(bits) = mn.strip_prefix("atomic_load_acq").and_then(|bits| bits.parse::<u8>().ok()).filter(|bits| matches!(bits, 32 | 64)) {
            if let (Some(destination), Some((memory, _))) = (reg(0), parse_mem(fm, ops, 1)) {
                let address = dc.g_addr(st, &memory);
                let value_ty = if bits == 32 { "uint32_t" } else { "uint64_t" };
                let intrinsic = format!("__bpf_load_acquire{bits}");
                let value = Ex::Call(Box::new(var(&intrinsic)), vec![address]);
                let value = if bits == 32 { Ex::Cast(value_ty, Box::new(value)) } else { value };
                dc.g_wr(st, destination, value, addr);
            }
            return;
        }
        if let Some(bits) = mn.strip_prefix("atomic_store_rel").and_then(|bits| bits.parse::<u8>().ok()).filter(|bits| matches!(bits, 32 | 64)) {
            if let (Some((memory, _)), Some(source)) = (parse_mem(fm, ops, 0), reg(1)) {
                let address = dc.g_addr(st, &memory);
                let value_ty = if bits == 32 { "uint32_t" } else { "uint64_t" };
                let intrinsic = format!("__bpf_store_release{bits}");
                let value = Ex::Cast(value_ty, Box::new(dc.g_rd(st, source)));
                st.stmts.push((addr, Stmt::Expr(Ex::Call(Box::new(var(&intrinsic)), vec![address, value]))));
            }
            return;
        }
        if matches!(mn, "xaddw" | "xadddw") && ops.len() >= 2 {
            let width = if mn == "xaddw" { 4 } else { 8 };
            if let (Some((memory, _)), Some(source)) = (parse_mem(fm, ops, 0), reg(1)) {
                let address = dc.g_addr(st, &memory);
                let value_ty = if width == 4 { "uint32_t" } else { "uint64_t" };
                let value = Ex::Cast(value_ty, Box::new(dc.g_rd(st, source)));
                let intrinsic = if width == 4 { "__bpf_atomic_add32" } else { "__bpf_atomic_add64" };
                st.stmts.push((addr, Stmt::Expr(Ex::Call(Box::new(var(intrinsic)), vec![address, value]))));
            }
            return;
        }
        if mn.starts_with("atomic_") && ops.len() >= 2 {
            let parsed = mn.strip_prefix("atomic_").and_then(|name| {
                let (name, fetch) = name.strip_suffix("_fetch").map_or((name, false), |name| (name, true));
                let (operation, width) = ["cmpxchg", "xchg", "add", "and", "or", "xor"].into_iter()
                    .find_map(|operation| name.strip_prefix(operation).and_then(|width| width.parse::<u8>().ok().map(|width| (operation, width))))?;
                matches!(width, 32 | 64).then_some((operation, width, fetch))
            });
            if let Some((operation, bits, fetch)) = parsed {
                let width = usize::from(bits / 8);
                if let (Some((memory, _)), Some(source)) = (parse_mem(fm, ops, 0), reg(1)) {
                    let address = dc.g_addr(st, &memory);
                    let value_ty = if width == 4 { "uint32_t" } else { "uint64_t" };
                    let source_value = Ex::Cast(value_ty, Box::new(dc.g_rd(st, source)));
                    let (intrinsic, args, destination) = match operation {
                        "cmpxchg" => {
                            let expected = Ex::Cast(value_ty, Box::new(dc.g_rd(st, R { i: 0, w: 8 })));
                            (format!("__bpf_atomic_cmpxchg{bits}"), vec![address, expected, source_value], Some(R { i: 0, w: 8 }))
                        }
                        "xchg" => (format!("__bpf_atomic_xchg{bits}"), vec![address, source_value], Some(source)),
                        "add" | "and" | "or" | "xor" => {
                            let intrinsic = if fetch {
                                format!("__bpf_atomic_fetch_{operation}{bits}")
                            } else {
                                format!("__bpf_atomic_{operation}{bits}")
                            };
                            (intrinsic, vec![address, source_value], fetch.then_some(source))
                        }
                        _ => return,
                    };
                    let value = Ex::Call(Box::new(var(&intrinsic)), args);
                    if let Some(destination) = destination {
                        let value = if width == 4 { Ex::Cast("uint32_t", Box::new(value)) } else { value };
                        dc.g_wr(st, destination, value, addr);
                    } else {
                        st.stmts.push((addr, Stmt::Expr(value)));
                    }
                }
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
                let shift_count = bin(
                    "&",
                    Ex::Cast(if width == 4 { "uint32_t" } else { "uint64_t" }, Box::new(right.clone())),
                    Ex::Num((width * 8 - 1) as i64),
                );
                let min_value = if width == 4 { i64::from(i32::MIN) } else { i64::MIN };
                let signed_overflow = || Ex::Bin(
                    "&&",
                    Box::new(Ex::Bin("==", Box::new(left.clone()), Box::new(Ex::Num(min_value)))),
                    Box::new(Ex::Bin("==", Box::new(right.clone()), Box::new(Ex::Num(-1)))),
                );
                match base_mn {
                "mov" => right,
                "add" => bin("+", left, right), "sub" => bin("-", left, right),
                "mul" => bin("*", left, right),
                "div" | "sdiv" => {
                    let quotient = bin("/", left.clone(), right.clone());
                    let quotient = if signed {
                        Ex::Tern(Box::new(signed_overflow()), Box::new(Ex::Num(min_value)), Box::new(quotient))
                    } else { quotient };
                    Ex::Tern(
                        Box::new(Ex::Bin("==", Box::new(right), Box::new(Ex::Num(0)))),
                        Box::new(Ex::Num(0)),
                        Box::new(quotient),
                    )
                }
                "mod" | "smod" => {
                    let remainder = bin("%", left.clone(), right.clone());
                    let remainder = if signed {
                        Ex::Tern(Box::new(signed_overflow()), Box::new(Ex::Num(0)), Box::new(remainder))
                    } else { remainder };
                    Ex::Tern(
                        Box::new(Ex::Bin("==", Box::new(right.clone()), Box::new(Ex::Num(0)))),
                        Box::new(left),
                        Box::new(remainder),
                    )
                }
                "or" => bin("|", left, right),
                "and" => bin("&", left, right), "xor" => bin("^", left, right),
                "lsh" => bin("<<", left, shift_count.clone()),
                "rsh" => bin(">>", Ex::Cast("uint64_t", Box::new(left)), shift_count.clone()),
                "arsh" => bin(">>", Ex::Cast("int64_t", Box::new(left)), shift_count),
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
    let sysz_signed_arith = |dc: &mut Dc, st: &mut St, subtract: bool| {
        let word = matches!(base_mn, "ar" | "sr" | "ahi");
        let width = if word { 4 } else { 8 };
        let signed_ty = if word { "int32_t" } else { "int64_t" };
        let lhs_raw = dc.g_val(st, o(0), None);
        let rhs_raw = dc.g_val(st, o(1), None);
        let lhs = Ex::Cast(signed_ty, Box::new(lhs_raw.clone()));
        let rhs = if matches!(base_mn, "agfr" | "sgfr") {
            Ex::Cast(signed_ty, Box::new(Ex::Cast("int32_t", Box::new(rhs_raw))))
        } else if matches!(base_mn, "ahi" | "aghi") {
            Ex::Cast(signed_ty, Box::new(Ex::Cast("int16_t", Box::new(rhs_raw))))
        } else {
            Ex::Cast(signed_ty, Box::new(rhs_raw))
        };
        let low_result = bin(if subtract { "-" } else { "+" }, lhs.clone(), rhs.clone());
        let result_for_flags = if word { Ex::Cast("int32_t", Box::new(low_result.clone())) } else { low_result.clone() };
        let stored = if word {
            let high = bin("&", lhs_raw, Ex::Num(0xffff_ffff_0000_0000u64 as i64));
            bin("|", high, bin("&", low_result, Ex::Num(0xffff_ffff)))
        } else { low_result };
        set(dc, st, 0, stored);
        st.flags = Flags::SysZSignedArithmetic { lhs, rhs, result: result_for_flags, width, subtract };
    };
    let sysz_logical_regs = |dc: &mut Dc, st: &mut St, operator: &'static str| {
        let word = matches!(base_mn, "nr" | "or" | "xr");
        let ty = if word { "uint32_t" } else { "uint64_t" };
        let lhs_raw = dc.g_val(st, o(0), None);
        let rhs_raw = dc.g_val(st, o(1), None);
        let lhs = Ex::Cast(ty, Box::new(lhs_raw.clone()));
        let rhs = Ex::Cast(ty, Box::new(rhs_raw));
        let low_result = bin(operator, lhs, rhs);
        let flag_result = if word { Ex::Cast("uint32_t", Box::new(low_result.clone())) } else { low_result.clone() };
        let stored = if word {
            let high = bin("&", lhs_raw, Ex::Num(-4_294_967_296));
            bin("|", high, bin("&", low_result, Ex::Num(0xffff_ffff)))
        } else { low_result };
        set(dc, st, 0, stored);
        st.flags = Flags::SysZLogicalResult { result: flag_result };
    };
    let sysz_distinct_arithmetic = |dc: &mut Dc, st: &mut St| {
        let Some(destination) = reg(0) else { return; };
        let lhs_raw = dc.g_val(st, o(1), None);
        let rhs_raw = dc.g_val(st, o(2), None);
        let word = matches!(base_mn, "ark" | "srk" | "alrk" | "slrk" | "nrk" | "ork" | "xrk");
        let width = if word { 4 } else { 8 };
        let ty = if word { "uint32_t" } else { "uint64_t" };
        let low_mask = Ex::Num(0xffff_ffff);
        let high_mask = Ex::Num(-4_294_967_296);
        let lhs_bits = Ex::Cast(ty, Box::new(lhs_raw.clone()));
        let rhs_bits = Ex::Cast(ty, Box::new(rhs_raw.clone()));
        let old_dest = if word { Some(dc.g_rd(st, R { i: destination.i, w: 8 })) } else { None };
        let (low_result, flags) = match base_mn {
            "ark" | "agrk" | "srk" | "sgrk" => {
                let subtract = matches!(base_mn, "srk" | "sgrk");
                let result = bin(if subtract { "-" } else { "+" }, lhs_bits, rhs_bits);
                let lhs = Ex::Cast(if word { "int32_t" } else { "int64_t" }, Box::new(lhs_raw));
                let rhs = Ex::Cast(if word { "int32_t" } else { "int64_t" }, Box::new(rhs_raw));
                let flag_result = Ex::Cast(if word { "int32_t" } else { "int64_t" }, Box::new(result.clone()));
                (result.clone(), Flags::SysZSignedArithmetic { lhs, rhs, result: flag_result, width, subtract })
            }
            "alrk" | "algrk" | "slrk" | "slgrk" => {
                let subtract = matches!(base_mn, "slrk" | "slgrk");
                let result = bin(if subtract { "-" } else { "+" }, lhs_bits, rhs_bits);
                let lhs_flags = if word { Ex::Cast("uint32_t", Box::new(lhs_raw.clone())) } else { lhs_raw.clone() };
                let rhs_flags = if word { Ex::Cast("uint32_t", Box::new(rhs_raw.clone())) } else { rhs_raw.clone() };
                let flags = if subtract {
                    Flags::SysZLogicalSub { lhs: lhs_flags, rhs: rhs_flags, result: result.clone(), width }
                } else {
                    Flags::SysZLogicalAdd { lhs: lhs_flags, rhs: rhs_flags, result: result.clone(), width }
                };
                (result, flags)
            }
            _ => {
                let operator = match base_mn { "nrk" | "ngrk" => "&", "ork" | "ogrk" => "|", _ => "^" };
                let result = bin(operator, lhs_bits, rhs_bits);
                let flags = Flags::SysZLogicalResult { result: result.clone() };
                (result, flags)
            }
        };
        let stored = if word {
            bin("|", bin("&", old_dest.unwrap_or(Ex::Num(0)), high_mask), bin("&", low_result, low_mask))
        } else { low_result };
        set(dc, st, 0, stored);
        st.flags = flags;
    };
    let sysz_distinct_immediate = |dc: &mut Dc, st: &mut St| {
        let Some(destination) = reg(0) else { return; };
        let Some(immediate) = parse_imm(o(2)) else { return; };
        let source = dc.g_val(st, o(1), None);
        let word = matches!(base_mn, "ahik" | "alhsik");
        let width = if word { 4 } else { 8 };
        let signed = matches!(base_mn, "ahik" | "aghik");
        let ty = if word { "uint32_t" } else { "uint64_t" };
        let signed_ty = if word { "int32_t" } else { "int64_t" };
        let lhs = Ex::Cast(ty, Box::new(source.clone()));
        let signed_imm = Ex::Cast(if word { "int32_t" } else { "int64_t" },
            Box::new(Ex::Cast("int16_t", Box::new(Ex::Num(immediate)))));
        let rhs = Ex::Cast(ty, Box::new(signed_imm.clone()));
        let result = bin("+", lhs.clone(), rhs.clone());
        let flags = if signed {
            Flags::SysZSignedArithmetic {
                lhs: Ex::Cast(signed_ty, Box::new(source)),
                rhs: signed_imm, result: Ex::Cast(signed_ty, Box::new(result.clone())),
                width, subtract: false,
            }
        } else if immediate < 0 {
            Flags::SysZLogicalSub { lhs, rhs: Ex::Num(-immediate), result: result.clone(), width }
        } else {
            Flags::SysZLogicalAdd { lhs, rhs, result: result.clone(), width }
        };
        let stored = if word {
            let old_dest = dc.g_rd(st, R { i: destination.i, w: 8 });
            bin("|", bin("&", old_dest, Ex::Num(-4_294_967_296)), bin("&", result, Ex::Num(0xffff_ffff)))
        } else { result };
        set(dc, st, 0, stored);
        st.flags = flags;
    };
    let sysz_high_word_arithmetic = |dc: &mut Dc, st: &mut St| {
        let Some(destination) = reg(0) else { return; };
        let left_raw = dc.g_val(st, o(1), None);
        let right_raw = dc.g_val(st, o(2), None);
        let right_high = matches!(base_mn, "ahhlr" | "alhhlr" | "shhlr" | "slhhlr");
        let signed = matches!(base_mn, "ahhhr" | "ahhlr" | "shhhr" | "shhlr");
        let subtract = matches!(base_mn, "shhhr" | "shhlr" | "slhhhr" | "slhhlr");
        let left = Ex::Cast("uint32_t", Box::new(left_raw.clone()));
        let selected = if right_high { bin(">>", right_raw, Ex::Num(32)) } else { right_raw };
        let right = Ex::Cast("uint32_t", Box::new(selected.clone()));
        let result = bin(if subtract { "-" } else { "+" }, left.clone(), right.clone());
        let flags = if signed {
            Flags::SysZSignedArithmetic {
                lhs: Ex::Cast("int32_t", Box::new(left_raw)), rhs: Ex::Cast("int32_t", Box::new(selected)),
                result: Ex::Cast("int32_t", Box::new(result.clone())), width: 4, subtract,
            }
        } else if subtract {
            Flags::SysZLogicalSub { lhs: left.clone(), rhs: right.clone(), result: result.clone(), width: 4 }
        } else {
            Flags::SysZLogicalAdd { lhs: Ex::Cast("uint32_t", Box::new(left_raw)), rhs: right.clone(), result: result.clone(), width: 4 }
        };
        let old_dest = dc.g_rd(st, R { i: destination.i, w: 8 });
        let stored = bin("|", bin("&", old_dest, Ex::Num(-4_294_967_296)), bin("&", result, Ex::Num(0xffff_ffff)));
        set(dc, st, 0, stored);
        st.flags = flags;
    };
    let sysz_signed_immediate_high = |dc: &mut Dc, st: &mut St| {
        let Some(destination) = reg(0) else { return; };
        let Some(immediate) = parse_imm(o(1)) else { return; };
        let lhs_raw = dc.g_val(st, o(0), None);
        let lhs = Ex::Cast("uint32_t", Box::new(lhs_raw.clone()));
        let rhs_signed = Ex::Cast("int32_t", Box::new(Ex::Num(immediate)));
        let rhs = Ex::Cast("uint32_t", Box::new(rhs_signed.clone()));
        let result = bin("+", lhs.clone(), rhs.clone());
        let old_dest = dc.g_rd(st, R { i: destination.i, w: 8 });
        let stored = bin("|", bin("&", old_dest, Ex::Num(-4_294_967_296)), bin("&", result.clone(), Ex::Num(0xffff_ffff)));
        set(dc, st, 0, stored);
        if base_mn == "aih" {
            st.flags = Flags::SysZSignedArithmetic {
                lhs: Ex::Cast("int32_t", Box::new(lhs_raw)), rhs: rhs_signed,
                result: Ex::Cast("int32_t", Box::new(result)), width: 4, subtract: false,
            };
        } else if base_mn == "alsih" {
            st.flags = if immediate < 0 {
                Flags::SysZLogicalSub { lhs, rhs: Ex::Num(-immediate), result, width: 4 }
            } else {
                Flags::SysZLogicalAdd { lhs, rhs, result, width: 4 }
            };
        }
    };
    let sysz_multiply = |dc: &mut Dc, st: &mut St, width: u8, rhs_signed_width: Option<u8>| {
        let destination = reg(0).expect("SystemZ multiply destination register");
        let lhs_raw = dc.g_rd(st, R { i: destination.i, w: 8 });
        let rhs_raw = if ops.len() > 1 { dc.g_val(st, o(1), None) } else { Ex::Num(0) };
        let result = if width == 4 {
            let lhs = Ex::Cast("uint32_t", Box::new(lhs_raw.clone()));
            let rhs = Ex::Cast("uint32_t", Box::new(rhs_raw));
            let low = bin("*", lhs, rhs);
            let high = bin("&", lhs_raw, Ex::Num(-4_294_967_296));
            bin("|", high, bin("&", low, Ex::Num(0xffff_ffff)))
        } else {
            let lhs = Ex::Cast("uint64_t", Box::new(lhs_raw));
            let rhs = match rhs_signed_width {
                Some(4) => Ex::Cast("uint64_t", Box::new(Ex::Cast("int32_t", Box::new(rhs_raw)))),
                Some(8) => Ex::Cast("uint64_t", Box::new(rhs_raw)),
                _ => Ex::Cast("uint64_t", Box::new(rhs_raw)),
            };
            bin("*", lhs, rhs)
        };
        set(dc, st, 0, result);
    };
    let sysz_multiply_cc = |dc: &mut Dc, st: &mut St, width: u8| {
        let Some(destination) = reg(0) else { return; };
        let multiplicand_raw = dc.g_val(st, o(2), None);
        let multiplier_raw = dc.g_val(st, o(1), None);
        let (stored, flag_result, overflow) = if width == 4 {
            let multiplicand = Ex::Cast("int64_t", Box::new(Ex::Cast("int32_t", Box::new(multiplicand_raw))));
            let multiplier = Ex::Cast("int64_t", Box::new(Ex::Cast("int32_t", Box::new(multiplier_raw))));
            let wide_product = bin("*", multiplicand, multiplier);
            let overflow = bin("||",
                bin(">", wide_product.clone(), Ex::Num(0x7fff_ffff)),
                bin("<", wide_product.clone(), Ex::Num(-0x8000_0000)));
            let low = Ex::Cast("uint32_t", Box::new(wide_product));
            let old = dc.g_rd(st, R { i: destination.i, w: 8 });
            let stored = bin("|", bin("&", old, Ex::Num(-4_294_967_296)), Ex::Cast("uint32_t", Box::new(low.clone())));
            (stored, Ex::Cast("int32_t", Box::new(low)), overflow)
        } else {
            let multiplicand = Ex::Cast("int64_t", Box::new(multiplicand_raw));
            let multiplier = Ex::Cast("int64_t", Box::new(multiplier_raw));
            let low = bin("*", Ex::Cast("uint64_t", Box::new(multiplicand.clone())), Ex::Cast("uint64_t", Box::new(multiplier.clone())));
            let high = Ex::Call(Box::new(var("__sysz_smul64_hi")), vec![multiplicand, multiplier]);
            let low_signed = Ex::Cast("int64_t", Box::new(low.clone()));
            let sign_extension = Ex::Tern(
                Box::new(bin("<", low_signed, Ex::Num(0))),
                Box::new(Ex::Num(-1)),
                Box::new(Ex::Num(0)));
            let overflow = bin("!=", high, sign_extension);
            (low.clone(), Ex::Cast("int64_t", Box::new(low)), overflow)
        };
        dc.g_wr(st, destination, stored, addr);
        st.flags = Flags::SysZSignedMultiply { result: flag_result, width, overflow };
    };
    let sysz_multiply_memory = |dc: &mut Dc, st: &mut St, width: u8, rhs_width: u8, checked: bool| {
        let Some(destination) = reg(0) else { return; };
        let Some((memory, _)) = parse_mem(fm, ops, 1) else { return; };
        let lhs_raw = dc.g_rd(st, R { i: destination.i, w: 8 });
        let rhs_raw = dc.g_mem(st, &memory, rhs_width).0;
        if width == 4 {
            let lhs = Ex::Cast("int64_t", Box::new(Ex::Cast("int32_t", Box::new(lhs_raw.clone()))));
            let rhs = Ex::Cast("int64_t", Box::new(Ex::Cast("int32_t", Box::new(rhs_raw))));
            let wide_product = bin("*", lhs, rhs);
            let overflow = bin("||",
                bin(">", wide_product.clone(), Ex::Num(0x7fff_ffff)),
                bin("<", wide_product.clone(), Ex::Num(-0x8000_0000)));
            let low = Ex::Cast("uint32_t", Box::new(wide_product));
            let stored = bin("|", bin("&", lhs_raw, Ex::Num(-4_294_967_296)), low.clone());
            dc.g_wr(st, destination, stored, addr);
            if checked {
                st.flags = Flags::SysZSignedMultiply { result: Ex::Cast("int32_t", Box::new(low)), width, overflow };
            }
        } else {
            let lhs = Ex::Cast("int64_t", Box::new(lhs_raw.clone()));
            let rhs_signed = if rhs_width == 4 {
                Ex::Cast("int64_t", Box::new(Ex::Cast("int32_t", Box::new(rhs_raw.clone()))))
            } else {
                Ex::Cast("int64_t", Box::new(rhs_raw.clone()))
            };
            let low = bin("*", Ex::Cast("uint64_t", Box::new(lhs.clone())), Ex::Cast("uint64_t", Box::new(rhs_signed.clone())));
            dc.g_wr(st, destination, low.clone(), addr);
            if checked {
                let high = Ex::Call(Box::new(var("__sysz_smul64_hi")), vec![lhs, rhs_signed]);
                let low_signed = Ex::Cast("int64_t", Box::new(low.clone()));
                let sign_extension = Ex::Tern(
                    Box::new(bin("<", low_signed, Ex::Num(0))),
                    Box::new(Ex::Num(-1)),
                    Box::new(Ex::Num(0)));
                st.flags = Flags::SysZSignedMultiply { result: Ex::Cast("int64_t", Box::new(low)), width, overflow: bin("!=", high, sign_extension) };
            }
        }
    };
    let sysz_multiply_logical_pair = |dc: &mut Dc, st: &mut St, word: bool| {
        let Some(first) = reg(0) else { return; };
        // These instructions specify an even/odd pair. Invalid encodings raise
        // a specification exception and are left to the generic intrinsic path.
        if first.i & 1 != 0 || first.i >= 15 { return; }
        let second = R { i: first.i + 1, w: 8 };
        let multiplicand_raw = dc.g_rd(st, second);
        let multiplier_raw = dc.g_val(st, o(1), None);
        let (multiplicand, multiplier) = if word {
            (Ex::Cast("uint64_t", Box::new(Ex::Cast("uint32_t", Box::new(multiplicand_raw)))),
             Ex::Cast("uint64_t", Box::new(Ex::Cast("uint32_t", Box::new(multiplier_raw)))))
        } else {
            (Ex::Cast("uint64_t", Box::new(multiplicand_raw)),
             Ex::Cast("uint64_t", Box::new(multiplier_raw)))
        };
        let product_low = bin("*", multiplicand.clone(), multiplier.clone());
        if word {
            let product_high = bin(">>", product_low.clone(), Ex::Num(32));
            let first_old = dc.g_rd(st, R { i: first.i, w: 8 });
            let second_old = dc.g_rd(st, second);
            let preserve_high = Ex::Num(-4_294_967_296);
            dc.g_wr(st, R { i: first.i, w: 8 }, bin("|", bin("&", first_old, preserve_high.clone()), bin("&", product_low, Ex::Num(0xffff_ffff))), addr);
            dc.g_wr(st, second, bin("|", bin("&", second_old, preserve_high), bin("&", product_high, Ex::Num(0xffff_ffff))), addr);
        } else {
            let product_high = Ex::Cast("uint64_t", Box::new(Ex::Call(Box::new(var("__sysz_umul64_hi")), vec![multiplicand, multiplier])));
            dc.g_wr(st, R { i: first.i, w: 8 }, product_low, addr);
            dc.g_wr(st, second, product_high, addr);
        }
    };
    let sysz_multiply_signed_pair = |dc: &mut Dc, st: &mut St| {
        let Some(first) = reg(0) else { return; };
        if first.i & 1 != 0 || first.i >= 15 { return; }
        let second = R { i: first.i + 1, w: 8 };
        let multiplicand = Ex::Cast("int64_t", Box::new(Ex::Cast("int32_t", Box::new(dc.g_rd(st, second)))));
        let multiplier = Ex::Cast("int64_t", Box::new(Ex::Cast("int32_t", Box::new(dc.g_val(st, o(1), None)))));
        // Signed 32x32 always fits in int64_t. Convert the product to unsigned
        // before slicing its architectural two-word representation.
        let product = Ex::Cast("uint64_t", Box::new(bin("*", multiplicand, multiplier)));
        let first_old = dc.g_rd(st, R { i: first.i, w: 8 });
        let second_old = dc.g_rd(st, second);
        let preserve_high = Ex::Num(-4_294_967_296);
        let low = bin("&", product.clone(), Ex::Num(0xffff_ffff));
        let high = bin("&", bin(">>", product, Ex::Num(32)), Ex::Num(0xffff_ffff));
        dc.g_wr(st, R { i: first.i, w: 8 }, bin("|", bin("&", first_old, preserve_high.clone()), low), addr);
        dc.g_wr(st, second, bin("|", bin("&", second_old, preserve_high), high), addr);
    };
    let sysz_multiply_storage_pair = |dc: &mut Dc, st: &mut St, width: u8, signed: bool| {
        let (Some(first), Some((memory, _))) = (reg(0), parse_mem(fm, ops, 1)) else { return; };
        if first.i & 1 != 0 || first.i >= 15 { return; }
        let second = R { i: first.i + 1, w: 8 };
        let multiplicand_raw = dc.g_rd(st, second);
        let multiplier_raw = dc.g_mem(st, &memory, width).0;
        if width == 4 {
            let (multiplicand, multiplier) = if signed {
                (Ex::Cast("int64_t", Box::new(Ex::Cast("int32_t", Box::new(multiplicand_raw)))),
                 Ex::Cast("int64_t", Box::new(Ex::Cast("int32_t", Box::new(multiplier_raw)))))
            } else {
                (Ex::Cast("uint64_t", Box::new(Ex::Cast("uint32_t", Box::new(multiplicand_raw)))),
                 Ex::Cast("uint64_t", Box::new(Ex::Cast("uint32_t", Box::new(multiplier_raw)))))
            };
            let product = Ex::Cast("uint64_t", Box::new(bin("*", multiplicand, multiplier)));
            let first_old = dc.g_rd(st, R { i: first.i, w: 8 });
            let second_old = dc.g_rd(st, second);
            let preserve_high = Ex::Num(-4_294_967_296);
            let low = bin("&", product.clone(), Ex::Num(0xffff_ffff));
            let high = bin("&", bin(">>", product, Ex::Num(32)), Ex::Num(0xffff_ffff));
            dc.g_wr(st, R { i: first.i, w: 8 }, bin("|", bin("&", first_old, preserve_high.clone()), low), addr);
            dc.g_wr(st, second, bin("|", bin("&", second_old, preserve_high), high), addr);
        } else {
            let low = bin("*", Ex::Cast("uint64_t", Box::new(multiplicand_raw.clone())), Ex::Cast("uint64_t", Box::new(multiplier_raw.clone())));
            let helper = if signed { "__sysz_smul64_hi" } else { "__sysz_umul64_hi" };
            let high_args = if signed {
                vec![Ex::Cast("int64_t", Box::new(multiplicand_raw)), Ex::Cast("int64_t", Box::new(multiplier_raw))]
            } else {
                vec![Ex::Cast("uint64_t", Box::new(multiplicand_raw)), Ex::Cast("uint64_t", Box::new(multiplier_raw))]
            };
            let high = Ex::Cast("uint64_t", Box::new(Ex::Call(Box::new(var(helper)), high_args)));
            dc.g_wr(st, R { i: first.i, w: 8 }, low, addr);
            dc.g_wr(st, second, high, addr);
        }
    };
    let sysz_multiply_signed_64_pair = |dc: &mut Dc, st: &mut St, multiplicand_raw: Ex, multiplier_raw: Ex| {
        let Some(first) = reg(0) else { return; };
        if first.i & 1 != 0 || first.i >= 15 { return; }
        let low = bin("*", Ex::Cast("uint64_t", Box::new(multiplicand_raw.clone())), Ex::Cast("uint64_t", Box::new(multiplier_raw.clone())));
        let high = Ex::Cast("uint64_t", Box::new(Ex::Call(Box::new(var("__sysz_smul64_hi")), vec![
            Ex::Cast("int64_t", Box::new(multiplicand_raw)),
            Ex::Cast("int64_t", Box::new(multiplier_raw)),
        ])));
        let second = R { i: first.i + 1, w: 8 };
        dc.g_wr(st, R { i: first.i, w: 8 }, low, addr);
        dc.g_wr(st, second, high, addr);
    };
    let sysz_divide_logical_pair = |dc: &mut Dc, st: &mut St, word: bool| {
        let Some(first) = reg(0) else { return; };
        // Divide uses the same even/odd pair constraint as pair multiply.
        if first.i & 1 != 0 || first.i >= 15 { return; }
        let second = R { i: first.i + 1, w: 8 };
        let high_raw = dc.g_rd(st, R { i: first.i, w: 8 });
        let low_raw = dc.g_rd(st, second);
        let divisor_raw = dc.g_val(st, o(1), None);
        if word {
            // DLR consumes and replaces the low 32 bits of each GPR, leaving
            // the upper halves intact. Keep its architectural divide trap even
            // when neither quotient nor remainder is later used.
            let high = Ex::Cast("uint32_t", Box::new(high_raw.clone()));
            let low = Ex::Cast("uint32_t", Box::new(low_raw.clone()));
            let divisor = Ex::Cast("uint32_t", Box::new(divisor_raw));
            let args = vec![high, low, divisor];
            st.stmts.push((addr, Stmt::Expr(Ex::Call(Box::new(var("__sysz_check_fixed_point_divide_64_by_32")), args.clone()))));
            let remainder = Ex::Call(Box::new(var("__sysz_udiv64_by32_remainder")), args.clone());
            let quotient = Ex::Call(Box::new(var("__sysz_udiv64_by32_quotient")), args);
            let preserve_high = Ex::Num(-4_294_967_296);
            dc.g_wr(st, R { i: first.i, w: 8 }, bin("|", bin("&", high_raw, preserve_high.clone()), bin("&", remainder, Ex::Num(0xffff_ffff))), addr);
            dc.g_wr(st, second, bin("|", bin("&", low_raw, preserve_high), bin("&", quotient, Ex::Num(0xffff_ffff))), addr);
        } else {
            let high = Ex::Cast("uint64_t", Box::new(high_raw));
            let low = Ex::Cast("uint64_t", Box::new(low_raw));
            let divisor = Ex::Cast("uint64_t", Box::new(divisor_raw));
            let args = vec![high, low, divisor];
            st.stmts.push((addr, Stmt::Expr(Ex::Call(Box::new(var("__sysz_check_fixed_point_divide_128_by_64")), args.clone()))));
            let remainder = Ex::Call(Box::new(var("__sysz_udiv128_by64_remainder")), args.clone());
            let quotient = Ex::Call(Box::new(var("__sysz_udiv128_by64_quotient")), args);
            dc.g_wr(st, R { i: first.i, w: 8 }, Ex::Cast("uint64_t", Box::new(remainder)), addr);
            dc.g_wr(st, second, Ex::Cast("uint64_t", Box::new(quotient)), addr);
        }
    };
    let sysz_divide_signed_single = |dc: &mut Dc, st: &mut St, word_divisor: bool| {
        let Some(first) = reg(0) else { return; };
        if first.i & 1 != 0 || first.i >= 15 { return; }
        let second = R { i: first.i + 1, w: 8 };
        let dividend_raw = dc.g_rd(st, second);
        let divisor_raw = dc.g_val(st, o(1), None);
        let dividend = Ex::Cast("int64_t", Box::new(dividend_raw));
        let divisor = if word_divisor {
            Ex::Cast("int64_t", Box::new(Ex::Cast("int32_t", Box::new(divisor_raw))))
        } else {
            Ex::Cast("int64_t", Box::new(divisor_raw))
        };
        let args = vec![dividend, divisor];
        let width = if word_divisor { "64_by_32" } else { "64_by_64" };
        st.stmts.push((addr, Stmt::Expr(Ex::Call(Box::new(var(&format!("__sysz_check_fixed_point_divide_{width}_signed"))), args.clone()))));
        let remainder = Ex::Call(Box::new(var("__sysz_sdiv64_remainder")), args.clone());
        let quotient = Ex::Call(Box::new(var("__sysz_sdiv64_quotient")), args);
        dc.g_wr(st, R { i: first.i, w: 8 }, Ex::Cast("int64_t", Box::new(remainder)), addr);
        dc.g_wr(st, second, Ex::Cast("int64_t", Box::new(quotient)), addr);
    };
    match (fm, base_mn) {
        (Fam::SysZ, m) if matches!(m, "ark" | "agrk" | "srk" | "sgrk" | "alrk" | "algrk" | "slrk" | "slgrk" | "nrk" | "ngrk" | "ork" | "ogrk" | "xrk" | "xgrk") && ops.len() >= 3 => sysz_distinct_arithmetic(dc, st),
        (Fam::SysZ, "ahik" | "aghik" | "alhsik" | "alghsik") if ops.len() >= 3 => sysz_distinct_immediate(dc, st),
        (Fam::SysZ, "ahhhr" | "ahhlr" | "alhhhr" | "alhhlr" | "shhhr" | "shhlr" | "slhhhr" | "slhhlr") if ops.len() >= 3 => sysz_high_word_arithmetic(dc, st),
        (Fam::SysZ, "aih" | "alsih" | "alsihn") if ops.len() >= 2 => sysz_signed_immediate_high(dc, st),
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
        (Fam::M680x, m) if m.starts_with("ld") && !ops.is_empty() => {
            let destination_name = match base_mn { "lda" => "a", "ldb" => "b", "ldd" => "d", "ldx" => "x", "ldy" => "y", "ldu" => "u", "lds" => "s", _ => return };
            let Some(destination) = parse_reg(fm, destination_name) else { return; };
            let size = destination.w;
            if let Some((memory, _)) = parse_mem(fm, ops, 0).filter(|_| !o(0).starts_with('#')) {
                dc.g_load(st, Some(destination), &memory, size, false, addr);
            } else {
                let value = dc.g_val(st, o(0), None);
                dc.g_wr(st, destination, value, addr);
            }
            st.flags = Flags::Op(dc.g_rd(st, destination));
        }
        (Fam::M680x, m) if m.starts_with("st") && !ops.is_empty() => {
            let source_name = match base_mn { "sta" => "a", "stb" => "b", "std" => "d", "stx" => "x", "sty" => "y", "stu" => "u", "sts" => "s", _ => return };
            if let (Some(source), Some((memory, _))) = (parse_reg(fm, source_name), parse_mem(fm, ops, 0)) {
                let value = dc.g_rd(st, source);
                dc.g_store(st, value, Some(source), &memory, source.w, addr);
            }
        }
        (Fam::M680x, "leax" | "leay" | "leau" | "leas") if !ops.is_empty() => {
            let destination_name = match base_mn { "leax" => "x", "leay" => "y", "leau" => "u", _ => "s" };
            if let (Some((memory, _)), Some(destination)) = (parse_mem(fm, ops, 0), parse_reg(fm, destination_name)) {
                let value = dc.g_addr(st, &memory);
                dc.g_wr(st, destination, value, addr);
                if matches!(destination_name, "x" | "y") {
                    st.flags = Flags::Op(dc.g_rd(st, destination));
                }
            }
        }
        (Fam::M680x, "tfr" | "exg") if ops.len() >= 2 => {
            if let (Some(source), Some(destination)) = (reg(0), reg(1)) {
                let source_value = dc.g_rd(st, source);
                let old_destination = (base_mn == "exg").then(|| dc.g_rd(st, destination));
                dc.g_wr(st, destination, source_value, addr);
                if let Some(old_destination) = old_destination { dc.g_wr(st, source, old_destination, addr); }
                if destination.i == 7 || base_mn == "exg" && source.i == 7 {
                    st.flags = Flags::None;
                }
            }
        }
        (Fam::M680x, "andcc" | "orcc") if !ops.is_empty() => {
            if let Some(cc) = parse_reg(fm, "cc") {
                let old = dc.g_rd(st, cc);
                let mask = dc.g_val(st, o(0), None);
                let value = if base_mn == "andcc" { bin("&", old, mask) } else { bin("|", old, mask) };
                dc.g_wr(st, cc, value, addr);
                // These instructions modify the condition-code register itself;
                // the previous abstract arithmetic flags are no longer valid.
                st.flags = Flags::None;
            }
        }
        (Fam::M680x, "cmpa" | "cmpb" | "cmpd" | "cmpx" | "cmpy" | "cmpu" | "cmps") if !ops.is_empty() => {
            let destination_name = match base_mn { "cmpa" => "a", "cmpb" => "b", "cmpd" => "d", "cmpx" => "x", "cmpy" => "y", "cmpu" => "u", _ => "s" };
            if let Some(destination) = parse_reg(fm, destination_name) {
                let left = dc.g_rd(st, destination);
                let right = if !o(0).starts_with('#') {
                    parse_mem(fm, ops, 0).map(|(memory, _)| dc.g_mem(st, &memory, destination.w).0)
                        .unwrap_or_else(|| dc.g_val(st, o(0), None))
                } else { dc.g_val(st, o(0), None) };
                st.flags = Flags::Cmp(left, right);
            }
        }
        (Fam::M680x, m) if matches!(m, "adda" | "addb" | "addd" | "adca" | "adcb" | "suba" | "subb" | "subd" | "sbca" | "sbcb" | "anda" | "andb" | "ora" | "orb" | "eora" | "eorb") && !ops.is_empty() => {
            let destination_name = match m.chars().last().unwrap_or('a') {
                'a' => "a", 'b' => "b", _ => "d",
            };
            if let Some(destination) = parse_reg(fm, destination_name) {
                let left = dc.g_rd(st, destination);
                let right = if !o(0).starts_with('#') {
                    parse_mem(fm, ops, 0).map(|(memory, _)| dc.g_mem(st, &memory, destination.w).0)
                        .unwrap_or_else(|| dc.g_val(st, o(0), None))
                } else { dc.g_val(st, o(0), None) };
                let operation = if m.starts_with("add") { "+" }
                    else if m.starts_with("sub") { "-" }
                    else if m.starts_with("and") { "&" }
                    else if m.starts_with("or") { "|" } else { "^" };
                let carry = Ex::Raw("__m6809_C".into());
                let result = if matches!(m, "adca" | "adcb") {
                    bin("+", bin("+", left, right), carry)
                } else if matches!(m, "sbca" | "sbcb") {
                    bin("-", bin("-", left, right), carry)
                } else { bin(operation, left, right) };
                dc.g_wr(st, destination, result.clone(), addr);
                st.flags = Flags::Op(dc.g_rd(st, destination));
            }
        }
        (Fam::M680x, "mul") => {
            let a = dc.g_val(st, "a", None);
            let b = dc.g_val(st, "b", None);
            dc.g_wr(st, R { i: 2, w: 2 }, Ex::Cast("uint16_t", Box::new(bin("*", a, b))), addr);
            st.flags = Flags::Op(dc.g_rd(st, R { i: 2, w: 2 }));
        }
        (Fam::M680x, "sex") => {
            let b = Ex::Cast("int8_t", Box::new(dc.g_val(st, "b", None)));
            let high = Ex::Tern(Box::new(bin("<", b.clone(), Ex::Num(0))), Box::new(Ex::Num(0xff)), Box::new(Ex::Num(0)));
            let low = Ex::Cast("uint8_t", Box::new(dc.g_val(st, "b", None)));
            dc.g_wr(st, R { i: 0, w: 1 }, high, addr);
            dc.g_wr(st, R { i: 1, w: 1 }, low, addr);
            let d = dc.g_rd(st, R { i: 2, w: 2 });
            st.flags = Flags::Op(d);
        }
        (Fam::M680x, "abx") => {
            let x = dc.g_val(st, "x", None);
            let b = dc.g_val(st, "b", None);
            dc.g_wr(st, R { i: 3, w: 2 }, bin("+", x, Ex::Cast("uint16_t", Box::new(b))), addr);
        }
        (Fam::M680x, "daa") => {
            let a = dc.g_val(st, "a", None);
            let result = Ex::Call(Box::new(var("__m6809_decimal_adjust")), vec![a, Ex::Raw("__m6809_CC".into())]);
            dc.g_wr(st, R { i: 0, w: 1 }, result.clone(), addr);
            st.flags = Flags::Op(result);
        }
        (Fam::M680x, "clr" | "inc" | "dec" | "neg" | "com" | "tst" | "asl" | "asr" | "lsr" | "lsl" | "rol" | "ror") if !ops.is_empty() => {
            let memory = parse_mem(fm, ops, 0);
            let width = 1;
            let (old, destination) = if let Some((memory, _)) = memory {
                (dc.g_mem(st, &memory, width).0, Some(memory))
            } else if let Some(register) = parse_reg(fm, o(0)) {
                (dc.g_rd(st, register), None)
            } else { return; };
            let carry = Ex::Raw("__m6809_C".into());
            let result = match base_mn {
                "clr" => Ex::Num(0),
                "inc" => bin("+", old.clone(), Ex::Num(1)),
                "dec" => bin("-", old.clone(), Ex::Num(1)),
                "neg" => bin("-", Ex::Num(0), old.clone()),
                "com" => Ex::Un("~", Box::new(old.clone())),
                "asl" | "lsl" => bin("<<", old.clone(), Ex::Num(1)),
                "lsr" => bin(">>", Ex::Cast("uint8_t", Box::new(old.clone())), Ex::Num(1)),
                "asr" => bin(">>", Ex::Cast("int8_t", Box::new(old.clone())), Ex::Num(1)),
                "rol" => Ex::Call(Box::new(var("__m6809_rol8")), vec![old.clone(), carry]),
                "ror" => Ex::Call(Box::new(var("__m6809_ror8")), vec![old.clone(), carry]),
                _ => old.clone(),
            };
            let result = Ex::Cast("uint8_t", Box::new(result));
            st.flags = Flags::Op(result.clone());
            if base_mn != "tst" {
                if let Some(memory) = destination { dc.g_store(st, result, None, &memory, width, addr); }
                else if let Some(register) = parse_reg(fm, o(0)) { dc.g_wr(st, register, result, addr); }
            }
        }
        (Fam::M680x, "asla" | "aslb" | "lsla" | "lslb" | "asra" | "asrb" | "lsra" | "lsrb" | "rola" | "rolb" | "rora" | "rorb") => {
            let register = parse_reg(fm, if base_mn.ends_with('a') { "a" } else { "b" }).unwrap();
            let old = dc.g_rd(st, register);
            let result = match base_mn {
                "asla" | "aslb" | "lsla" | "lslb" => bin("<<", old.clone(), Ex::Num(1)),
                "lsra" | "lsrb" => bin(">>", Ex::Cast("uint8_t", Box::new(old.clone())), Ex::Num(1)),
                "asra" | "asrb" => bin(">>", Ex::Cast("int8_t", Box::new(old.clone())), Ex::Num(1)),
                "rola" | "rolb" => Ex::Call(Box::new(var("__m6809_rol8")), vec![old.clone(), Ex::Raw("__m6809_C".into())]),
                _ => Ex::Call(Box::new(var("__m6809_ror8")), vec![old.clone(), Ex::Raw("__m6809_C".into())]),
            };
            dc.g_wr(st, register, result, addr);
            st.flags = Flags::Op(dc.g_rd(st, register));
        }
        (Fam::M680x, "inca" | "incb" | "deca" | "decb" | "nega" | "negb" | "coma" | "comb" | "clra" | "clrb" | "tsta" | "tstb") => {
            let destination = if base_mn.ends_with('a') { parse_reg(fm, "a") } else { parse_reg(fm, "b") };
            if let Some(destination) = destination {
                let old = dc.g_rd(st, destination);
                let result = match base_mn { "inca" | "incb" => bin("+", old.clone(), Ex::Num(1)), "deca" | "decb" => bin("-", old.clone(), Ex::Num(1)), "nega" | "negb" => bin("-", Ex::Num(0), old.clone()), "coma" | "comb" => Ex::Un("~", Box::new(old)), "tsta" | "tstb" => old, _ => Ex::Num(0) };
                if !matches!(base_mn, "tsta" | "tstb") { dc.g_wr(st, destination, result, addr); }
                st.flags = Flags::Op(dc.g_rd(st, destination));
            }
        }
        (Fam::M680x, "bita" | "bitb") if !ops.is_empty() => {
            let register = parse_reg(fm, if base_mn == "bita" { "a" } else { "b" }).unwrap();
            let left = dc.g_rd(st, register);
            let right = if !o(0).starts_with('#') {
                parse_mem(fm, ops, 0).map(|(memory, _)| dc.g_mem(st, &memory, 1).0)
                    .unwrap_or_else(|| dc.g_val(st, o(0), None))
            } else { dc.g_val(st, o(0), None) };
            st.flags = Flags::Cmp(bin("&", left, right), Ex::Num(0));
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
        (Fam::Sparc, m) if sparc_movr_condition(m).is_some() && ops.len() >= 3 => {
            let condition = sparc_movr_condition(m).unwrap();
            let register = dc.g_val(st, o(1), None);
            let signed_type = if dc.bin.arch == Arch::Sparc64 { "int64_t" } else { "int32_t" };
            let signed = Ex::Cast(signed_type, Box::new(register.clone()));
            let condition = match condition {
                "e" => bin("==", register, Ex::Num(0)),
                "lez" => bin("<=", signed, Ex::Num(0)),
                "lz" => bin("<", signed, Ex::Num(0)),
                "nz" => bin("!=", register, Ex::Num(0)),
                "gz" => bin(">", signed, Ex::Num(0)),
                _ => bin(">=", signed, Ex::Num(0)),
            };
            let destination = reg(0);
            let old = destination.map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Raw("?".into()));
            let value = dc.g_val(st, o(2), None);
            set(dc, st, 0, Ex::Tern(Box::new(condition), Box::new(value), Box::new(old)));
        }
        (Fam::Sparc, m) if sparc_movcc_condition(m).is_some() && ops.len() >= 3 => {
            let condition = sparc_movcc_condition(m).unwrap();
            let branch = match condition { "a" => "ba".to_string(), "n" => "bn".to_string(), other => format!("b{other}") };
            let condition = g_condition(dc, st, Fam::Sparc, &branch, ops, addr);
            let destination = reg(0);
            let old = destination.map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Raw("?".into()));
            let value = dc.g_val(st, o(2), None);
            set(dc, st, 0, Ex::Tern(Box::new(condition), Box::new(value), Box::new(old)));
        }
        (Fam::Sparc, m) if sparc_fmovcc_condition(m).is_some() && ops.len() >= 3 => {
            let (width, condition) = sparc_fmovcc_condition(m).unwrap();
            let floating = ops.iter().any(|operand| operand.trim().starts_with("%fcc"));
            let condition = if floating {
                let alias = match condition {
                    "a" => "a", "n" => "n", "u" => "u", "g" => "g", "ug" => "ug", "l" => "l", "ul" => "ul",
                    "lg" => "lg", "ne" => "ne", "e" => "e", "ue" => "ue", "ge" => "ge", "uge" => "uge", "le" => "le", "ule" => "ule", "o" => "o",
                    _ => return,
                };
                g_condition(dc, st, Fam::Sparc, &format!("fb{alias}"), ops, addr)
            } else {
                let branch = match condition { "a" => "ba".to_string(), "n" => "bn".to_string(), other => format!("b{other}") };
                g_condition(dc, st, Fam::Sparc, &branch, ops, addr)
            };
            let Some(mut destination) = reg(0) else { return; };
            destination.w = width;
            let mut old = dc.g_rd(st, destination);
            if width == 4 { old = Ex::Cast("float", Box::new(old)); }
            else { old = Ex::Cast("double", Box::new(old)); }
            let mut value = dc.g_val(st, o(2), None);
            value = Ex::Cast(if width == 4 { "float" } else { "double" }, Box::new(value));
            dc.g_wr(st, destination, Ex::Tern(Box::new(condition), Box::new(value), Box::new(old)), addr);
        }
        (Fam::Sparc, m) if sparc_fmovr_condition(m).is_some() && ops.len() >= 3 => {
            let (width, condition) = sparc_fmovr_condition(m).unwrap();
            let register = dc.g_val(st, o(1), None);
            let signed_type = if dc.bin.arch == Arch::Sparc64 { "int64_t" } else { "int32_t" };
            let signed = Ex::Cast(signed_type, Box::new(register.clone()));
            let condition = match condition {
                "e" => bin("==", register, Ex::Num(0)),
                "lez" => bin("<=", signed, Ex::Num(0)),
                "lz" => bin("<", signed, Ex::Num(0)),
                "nz" => bin("!=", register, Ex::Num(0)),
                "gz" => bin(">", signed, Ex::Num(0)),
                _ => bin(">=", signed, Ex::Num(0)),
            };
            let Some(mut destination) = reg(0) else { return; };
            destination.w = width;
            let ty = if width == 4 { "float" } else { "double" };
            let old = Ex::Cast(ty, Box::new(dc.g_rd(st, destination)));
            let value = Ex::Cast(ty, Box::new(dc.g_val(st, o(2), None)));
            dc.g_wr(st, destination, Ex::Tern(Box::new(condition), Box::new(value), Box::new(old)), addr);
        }
        (Fam::A64, "mov" | "movz" | "fmov") | (Fam::A32, "mov" | "movw") | (Fam::Rv, "mv" | "c.mv" | "li" | "c.li") | (Fam::Mips, "move" | "li") | (Fam::Ppc, "mr" | "li" | "lis") | (Fam::M68k, "move" | "moveq") | (Fam::Sparc, "mov") | (Fam::SysZ, "lgr" | "lr" | "lghi" | "lgfi" | "lhi" | "lfi" | "larl" | "lbr" | "lhr" | "llcr" | "llhr" | "lgbr" | "lghr" | "lgfr" | "llgcr" | "llghr" | "llgfr" | "lrvr" | "lrvgr" | "iihf" | "iilf" | "iihh" | "iihl" | "iilh" | "iill") => {
            let mut v = dc.g_val(st, o(1), None);
            if fm == Fam::SysZ {
                if matches!(base_mn, "iihf" | "iilf" | "iihh" | "iihl" | "iilh" | "iill") {
                    if let Some(destination) = reg(0) {
                        let old = dc.g_rd(st, R { i: destination.i, w: 8 });
                        let immediate = dc.g_val(st, o(1), None);
                        let (shift, width) = match base_mn {
                            "iihf" => (32, 32), "iilf" => (0, 32),
                            "iihh" => (48, 16), "iihl" => (32, 16),
                            "iilh" => (16, 16), _ => (0, 16),
                        };
                        v = sysz_insert_immediate(old, immediate, shift, width);
                    }
                } else if let Some((width, signed, preserve_high)) = sysz_register_load_shape(base_mn) {
                    if let Some(destination) = reg(0) {
                        let source_type = match (width, signed) {
                            (1, true) => "int8_t", (1, false) => "uint8_t",
                            (2, true) => "int16_t", (2, false) => "uint16_t",
                            (4, true) => "int32_t", _ => "uint32_t",
                        };
                        if matches!(base_mn, "lrvr" | "lrvgr") {
                            v = sysz_reverse_bytes(v, width);
                        }
                        let loaded = Ex::Cast(source_type, Box::new(v));
                        if preserve_high {
                            let old = dc.g_rd(st, R { i: destination.i, w: 8 });
                            let high = bin("&", old, Ex::Num(-4_294_967_296));
                            v = bin("|", high, Ex::Cast("uint32_t", Box::new(loaded)));
                        } else {
                            v = loaded;
                        }
                    }
                } else {
                    match base_mn {
                        // LHI updates the low fullword and leaves the high
                        // fullword of the 64-bit GPR untouched.
                        "lhi" => {
                            if let Some(destination) = reg(0) {
                                let old = dc.g_rd(st, R { i: destination.i, w: 8 });
                                let low = Ex::Cast("uint32_t", Box::new(Ex::Cast("int16_t", Box::new(v))));
                                let high = bin("&", old, Ex::Num(-4_294_967_296));
                                v = bin("|", high, low);
                            }
                        }
                        // LFI sign-extends a fullword immediate to the whole GPR.
                        "lfi" => v = Ex::Cast("int32_t", Box::new(v)),
                        _ => {}
                    }
                }
            }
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
        (Fam::Sparc, "sethi") if ops.len() >= 2 => {
            let value = dc.g_val(st, o(1), None);
            set(dc, st, 0, bin("<<", value, Ex::Num(10)));
        }
        (Fam::Sparc, "smul" | "umul" | "smulcc" | "umulcc") if ops.len() >= 3 && reg(0).is_some() => {
            let signed = matches!(base_mn, "smul" | "smulcc");
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            let (left, right) = if signed {
                (Ex::Cast("int64_t", Box::new(Ex::Cast("int32_t", Box::new(left)))),
                 Ex::Cast("int64_t", Box::new(Ex::Cast("int32_t", Box::new(right)))))
            } else {
                (Ex::Cast("uint64_t", Box::new(Ex::Cast("uint32_t", Box::new(left)))),
                 Ex::Cast("uint64_t", Box::new(Ex::Cast("uint32_t", Box::new(right)))))
            };
            let product = bin("*", left, right);
            let low = Ex::Cast("uint32_t", Box::new(product.clone()));
            let high = Ex::Cast("uint32_t", Box::new(bin(">>", product, Ex::Num(32))));
            dc.g_wr(st, R { i: 32, w: 4 }, high, addr);
            let destination_value = if dc.bin.arch == Arch::Sparc64 {
                if signed {
                    Ex::Cast("int64_t", Box::new(Ex::Cast("int32_t", Box::new(low.clone()))))
                } else {
                    Ex::Cast("uint32_t", Box::new(low.clone()))
                }
            } else {
                low.clone()
            };
            set(dc, st, 0, destination_value);
            if matches!(base_mn, "smulcc" | "umulcc") {
                st.flags = Flags::SparcMultiply { result: low };
            }
        }
        (Fam::Sparc, "rd") if ops.len() >= 2 && reg(1).is_some_and(|register| register.i == 32) => {
            let value = dc.g_rd(st, R { i: 32, w: 4 });
            set(dc, st, 0, Ex::Cast("uint32_t", Box::new(value)));
        }
        (Fam::Sparc, "wr") if ops.len() >= 3 && reg(0).is_some_and(|register| register.i == 32) => {
            let value = bin("^", dc.g_val(st, o(1), None), dc.g_val(st, o(2), None));
            dc.g_wr(st, R { i: 32, w: 4 }, Ex::Cast("uint32_t", Box::new(value)), addr);
        }
        (Fam::Sparc, "sdiv" | "udiv" | "sdivcc" | "udivcc") if ops.len() >= 3 && reg(0).is_some() => {
            let signed = matches!(mn, "sdiv" | "sdivcc");
            let condition_codes = matches!(mn, "sdivcc" | "udivcc");
            let arguments = vec![
                dc.g_rd(st, R { i: 32, w: 4 }),
                Ex::Cast("uint32_t", Box::new(dc.g_val(st, o(1), None))),
                Ex::Cast(if signed { "int32_t" } else { "uint32_t" }, Box::new(dc.g_val(st, o(2), None))),
            ];
            let operation = if signed { "sdiv" } else { "udiv" };
            let quotient = Ex::Call(Box::new(var(&format!("__sparc_{operation}32"))), arguments.clone());
            let destination_value = if dc.bin.arch == Arch::Sparc64 && signed {
                Ex::Cast("int64_t", Box::new(Ex::Cast("int32_t", Box::new(quotient.clone()))))
            } else {
                Ex::Cast("uint32_t", Box::new(quotient.clone()))
            };
            set(dc, st, 0, destination_value);
            if condition_codes {
                let result = Ex::Cast("uint32_t", Box::new(quotient));
                let overflow = Ex::Call(Box::new(var(&format!("__sparc_{operation}32_overflow"))), arguments);
                st.flags = Flags::SparcDivide { result, overflow };
            }
            // The architecture leaves Y undefined after divide. Forget any
            // previously tracked value so later RDY does not reuse stale data.
            st.env.remove(&32);
            st.modified.insert(32);
        }
        (Fam::Sparc, "mulx" | "sdivx" | "udivx") if ops.len() >= 3 && dc.bin.arch == Arch::Sparc64 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            let helper = match base_mn {
                "mulx" => "__sparc_mulx",
                "sdivx" => "__sparc_sdivx",
                _ => "__sparc_udivx",
            };
            set(dc, st, 0, Ex::Call(Box::new(var(helper)), vec![left, right]));
        }
        (Fam::SysZ, "mdebr" | "mdeb") if ops.len() >= 2 => {
            if let Some(destination) = reg(0) {
                let source = if let Some((memory, _)) = parse_mem(fm, ops, 1) {
                    dc.g_mem(st, &memory, 4).0
                } else {
                    dc.g_val(st, o(1), None)
                };
                let product = bin(
                    "*",
                    Ex::Cast("double", Box::new(dc.g_rd(st, destination))),
                    Ex::Cast("double", Box::new(Ex::Cast("float", Box::new(source)))),
                );
                dc.g_wr(st, destination, Ex::Cast("double", Box::new(product)), addr);
            }
        }
        (Fam::SysZ, m) if matches!(m, "maebr" | "madbr" | "msebr" | "msdbr" | "maeb" | "madb" | "mseb" | "msdb") && ops.len() >= 3 => {
            if let (Some(destination), Some(multiplier)) = (reg(0), reg(1)) {
                let single = matches!(base_mn, "maebr" | "msebr" | "maeb" | "mseb");
                let ty = if single { "float" } else { "double" };
                let width = if single { 4 } else { 8 };
                let source = if let Some((memory, _)) = parse_mem(fm, ops, 2) {
                    dc.g_mem(st, &memory, width).0
                } else {
                    dc.g_val(st, o(2), None)
                };
                let multiplier = dc.g_rd(st, multiplier);
                let addend = dc.g_rd(st, destination);
                let operation = if matches!(base_mn, "msebr" | "msdbr" | "mseb" | "msdb") { "fms" } else { "fma" };
                let precision = if single { "s" } else { "d" };
                let intrinsic = format!("__sysz_bfp_{operation}_{precision}");
                let result = Ex::Call(
                    Box::new(var(&intrinsic)),
                    vec![
                        Ex::Cast(ty, Box::new(multiplier)),
                        Ex::Cast(ty, Box::new(source)),
                        Ex::Cast(ty, Box::new(addend)),
                    ],
                );
                dc.g_wr(st, destination, Ex::Cast(ty, Box::new(result)), addr);
            }
        }
        (Fam::SysZ, m) if matches!(m, "aebr" | "aeb" | "adbr" | "adb" | "sebr" | "seb" | "sdbr" | "sdb" | "meebr" | "meeb" | "mdbr" | "mdb" | "debr" | "deb" | "ddbr" | "ddb") && ops.len() >= 2 => {
            if let Some(destination) = reg(0) {
                let single = matches!(base_mn, "aebr" | "aeb" | "sebr" | "seb" | "meebr" | "meeb" | "debr" | "deb");
                let ty = if single { "float" } else { "double" };
                let left = dc.g_rd(st, destination);
                let right = if let Some((memory, _)) = parse_mem(fm, ops, 1) {
                    dc.g_mem(st, &memory, if single { 4 } else { 8 }).0
                } else {
                    dc.g_val(st, o(1), None)
                };
                let operator = match base_mn {
                    "aebr" | "aeb" | "adbr" | "adb" => "+",
                    "sebr" | "seb" | "sdbr" | "sdb" => "-",
                    "meebr" | "meeb" | "mdbr" | "mdb" => "*",
                    _ => "/",
                };
                let result = Ex::Cast(ty, Box::new(bin(operator, left, right)));
                dc.g_wr(st, destination, result.clone(), addr);
                if matches!(base_mn, "aebr" | "aeb" | "adbr" | "adb" | "sebr" | "seb" | "sdbr" | "sdb") {
                    sysz_bfp_snapshot(st, addr, "__sysz_bfp_result_cc", vec![result]);
                }
            }
        }
        (Fam::SysZ, "cebr" | "ceb" | "cdbr" | "cdb") if ops.len() >= 2 => {
            let left = dc.g_val(st, o(0), None);
            let single = matches!(base_mn, "cebr" | "ceb");
            let right = if let Some((memory, _)) = parse_mem(fm, ops, 1) {
                dc.g_mem(st, &memory, if single { 4 } else { 8 }).0
            } else {
                dc.g_val(st, o(1), None)
            };
            sysz_bfp_snapshot(st, addr, "__sysz_bfp_compare_cc", vec![left, right]);
        }
        (Fam::SysZ, m) if matches!(m, "ltebr" | "lteb" | "ltdbr" | "ltdb" | "lpebr" | "lpeb" | "lpdbr" | "lpdb" | "lnebr" | "lneb" | "lndbr" | "lndb" | "lcebr" | "lceb" | "lcdbr" | "lcdb") && ops.len() >= 2 => {
            if let Some(destination) = reg(0) {
                let single = matches!(base_mn, "ltebr" | "lteb" | "lpebr" | "lpeb" | "lnebr" | "lneb" | "lcebr" | "lceb");
                let ty = if single { "float" } else { "double" };
                let source = if let Some((memory, _)) = parse_mem(fm, ops, 1) {
                    dc.g_mem(st, &memory, if single { 4 } else { 8 }).0
                } else {
                    dc.g_val(st, o(1), None)
                };
                let value = match base_mn {
                    "lpebr" | "lpeb" | "lpdbr" | "lpdb" => Ex::Call(Box::new(var("__sysz_bfp_load_positive")), vec![source]),
                    "lnebr" | "lneb" | "lndbr" | "lndb" => Ex::Call(Box::new(var("__sysz_bfp_load_negative")), vec![source]),
                    "lcebr" | "lceb" | "lcdbr" | "lcdb" => Ex::Call(Box::new(var("__sysz_bfp_load_complement")), vec![source]),
                    _ => source,
                };
                let result = Ex::Cast(ty, Box::new(value));
                dc.g_wr(st, destination, result.clone(), addr);
                sysz_bfp_snapshot(st, addr, "__sysz_bfp_result_cc", vec![result]);
            }
        }
        (Fam::SysZ, "ldgr") if ops.len() >= 2 => {
            if let Some(destination) = reg(0) {
                let bits = dc.g_val(st, o(1), None);
                dc.g_wr(st, destination, Ex::Call(Box::new(var("__sysz_bits_to_double")), vec![bits]), addr);
            }
        }
        (Fam::SysZ, "lgdr") if ops.len() >= 2 => {
            if let Some(destination) = reg(0) {
                let source = dc.g_val(st, o(1), None);
                dc.g_wr(st, destination, Ex::Call(Box::new(var("__sysz_double_to_bits")), vec![source]), addr);
            }
        }
        (Fam::SysZ, "ldebr" | "ldeb") if ops.len() >= 2 => {
            if let Some(destination) = reg(0) {
                let source = if base_mn == "ldeb" {
                    if let Some((memory, _)) = parse_mem(fm, ops, 1) { dc.g_mem(st, &memory, 4).0 }
                    else { dc.g_val(st, o(1), None) }
                } else { dc.g_val(st, o(1), None) };
                dc.g_wr(st, destination, Ex::Cast("double", Box::new(Ex::Cast("float", Box::new(source)))), addr);
            }
        }
        (Fam::SysZ, m) if matches!(m, "ler" | "ldr" | "le" | "ley" | "ld" | "ldy") && ops.len() >= 2 => {
            if let Some(destination) = reg(0) {
                let single = matches!(base_mn, "ler" | "le" | "ley");
                let width = if single { 4 } else { 8 };
                let source = if let Some((memory, _)) = parse_mem(fm, ops, 1) { dc.g_mem(st, &memory, width).0 }
                    else { dc.g_val(st, o(1), None) };
                dc.g_wr(st, destination, Ex::Cast(if single { "float" } else { "double" }, Box::new(source)), addr);
            }
        }
        (Fam::SysZ, m) if matches!(m, "cfebr" | "cfebra" | "cfdbr" | "cfdbra" | "cgebr" | "cgebra" | "cgdbr" | "cgdbra") && ops.len() >= 3 => {
            if let Some(destination) = reg(0) {
                let long_result = matches!(base_mn, "cgebr" | "cgebra" | "cgdbr" | "cgdbra");
                let source_index = 2;
                let source = dc.g_val(st, o(source_index), None);
                let rounding = Some(Ex::Raw(o(1).to_string()));
                let intrinsic = if long_result { "__sysz_bfp_to_i64" } else { "__sysz_bfp_to_i32" };
                let mut args = vec![source];
                if let Some(rounding) = rounding { args.push(rounding); }
                let converted = Ex::Call(Box::new(var(intrinsic)), args);
                if long_result {
                    dc.g_wr(st, destination, Ex::Cast("int64_t", Box::new(converted)), addr);
                } else {
                    // A 32-bit conversion replaces only the low fullword of
                    // the architectural GPR; the other 32 bits are retained.
                    let old = dc.g_rd(st, R { i: destination.i, w: 8 });
                    let high = bin("&", old, Ex::Num(-4_294_967_296));
                    let low = Ex::Cast("uint32_t", Box::new(converted));
                    dc.g_wr(st, destination, bin("|", high, low), addr);
                }
            }
        }
        (Fam::SysZ, m) if matches!(m, "cefbr" | "cefbra" | "cdfbr" | "cdfbra" | "cegbr" | "cegbra" | "cdgbr" | "cdgbra" | "celfbr" | "cdlfbr" | "celgbr" | "cdlgbr") && ops.len() >= 2 => {
            if let Some(destination) = reg(0) {
                let double = matches!(base_mn, "cdfbr" | "cdfbra" | "cdgbr" | "cdgbra" | "cdlfbr" | "cdlgbr");
                let long_source = matches!(base_mn, "cegbr" | "cegbra" | "cdgbr" | "cdgbra" | "celgbr" | "cdlgbr");
                let unsigned_source = matches!(base_mn, "celfbr" | "cdlfbr" | "celgbr" | "cdlgbr");
                let source_index = if ops.len() >= 3 { 2 } else { 1 };
                let source = dc.g_val(st, o(source_index), None);
                let source_ty = match (long_source, unsigned_source) {
                    (false, false) => "int32_t", (true, false) => "int64_t",
                    (false, true) => "uint32_t", (true, true) => "uint64_t",
                };
                let mut args = vec![Ex::Cast(source_ty, Box::new(source))];
                if source_index == 2 { args.push(Ex::Raw(o(1).to_string())); }
                let suffix = if double { "double" } else { "float" };
                let intrinsic = if unsigned_source { "__sysz_bfp_from_u" } else { "__sysz_bfp_from_i" };
                let converted = Ex::Call(Box::new(var(&format!("{intrinsic}_{suffix}"))), args);
                dc.g_wr(st, destination, Ex::Cast(if double { "double" } else { "float" }, Box::new(converted)), addr);
            }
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
        (Fam::Sparc, "fcmps" | "fcmpes" | "fcmpd" | "fcmped") if ops.len() >= 2 => {
            let width = if base_mn.ends_with('s') { 4 } else { 8 };
            let sources = ops.iter().filter_map(|operand| parse_reg(fm, operand)).collect::<Vec<_>>();
            if sources.len() >= 2 {
                let mut left_reg = sources[0];
                let mut right_reg = sources[1];
                left_reg.w = width;
                right_reg.w = width;
                let left = dc.g_rd(st, left_reg);
                let right = dc.g_rd(st, right_reg);
                let fcc = sparc_fcc_index(ops);
                let compare_kind = if base_mn.starts_with("fcmpe") { "fcmpe" } else { "fcmp" };
                let precision = if width == 4 { "s" } else { "d" };
                let code = Ex::Call(Box::new(var(&format!("__sparc_{compare_kind}_{precision}"))), vec![left, right]);
                let code_name = var(&format!("sparc_fcc{fcc}_{addr:x}"));
                st.stmts.push((addr, Stmt::Assign(code_name.clone(), code)));
                st.sparc_fcc[fcc as usize] = Some(code_name);
            }
        }
        (Fam::Sparc, m) if sparc_float_conversion_types(m).is_some() && ops.len() >= 2 => {
            if let (Some(mut source), Some(mut destination)) = (reg(0), reg(1)) {
                let (source_type, destination_type) = sparc_float_conversion_types(base_mn).unwrap();
                let width = |ty: &str| if matches!(ty, "double" | "int64_t") { 8 } else { 4 };
                source.w = width(source_type);
                destination.w = width(destination_type);
                let value = dc.g_rd(st, source);
                // These operations read/write the FSR's rounding and exception
                // state. Keep them as explicit architectural intrinsics.
                let converted = Ex::Call(Box::new(var(&format!("__sparc_{base_mn}"))), vec![value]);
                dc.g_wr(st, destination, converted, addr);
            }
        }
        (Fam::Sparc, "fsmuld") if ops.len() >= 3 => {
            if let (Some(mut left_reg), Some(mut right_reg), Some(mut destination)) = (reg(0), reg(1), reg(2)) {
                left_reg.w = 4;
                right_reg.w = 4;
                destination.w = 8;
                let left = Ex::Cast("double", Box::new(dc.g_rd(st, left_reg)));
                let right = Ex::Cast("double", Box::new(dc.g_rd(st, right_reg)));
                dc.g_wr(st, destination, bin("*", left, right), addr);
            }
        }
        (Fam::Sparc, "fmovs" | "fmovd" | "fnegs" | "fnegd" | "fabss" | "fabsd" | "fsqrts" | "fsqrtd") if ops.len() >= 2 => {
            if let (Some(mut source), Some(mut destination)) = (reg(0), reg(1)) {
                let double = base_mn.ends_with('d');
                let width = if double { 8 } else { 4 };
                source.w = width;
                destination.w = width;
                let value = dc.g_rd(st, source);
                let lifted = match base_mn {
                    "fmovs" | "fmovd" => value,
                    "fnegs" | "fnegd" => bin("-", Ex::Num(0), value),
                    "fabss" => Ex::Call(Box::new(var("fabsf")), vec![value]),
                    "fabsd" => Ex::Call(Box::new(var("fabs")), vec![value]),
                    "fsqrts" => Ex::Call(Box::new(var("sqrtf")), vec![value]),
                    "fsqrtd" => Ex::Call(Box::new(var("sqrt")), vec![value]),
                    _ => unreachable!("guarded SPARC unary floating operation"),
                };
                dc.g_wr(st, destination, lifted, addr);
            }
        }
        (Fam::Sparc, "fadds" | "faddd" | "fsubs" | "fsubd" | "fmuls" | "fmuld" | "fdivs" | "fdivd") if ops.len() >= 3 => {
            let Some(mut left_reg) = reg(1) else { return; };
            let Some(mut right_reg) = reg(2) else { return; };
            let Some(mut destination) = reg(0) else { return; };
            let width = if base_mn.ends_with('d') { 8 } else { 4 };
            left_reg.w = width;
            right_reg.w = width;
            destination.w = width;
            let left = dc.g_rd(st, left_reg);
            let right = dc.g_rd(st, right_reg);
            let operator = match base_mn {
                "fadds" | "faddd" => "+",
                "fsubs" | "fsubd" => "-",
                "fmuls" | "fmuld" => "*",
                _ => "/",
            };
            dc.g_wr(st, destination, bin(operator, left, right), addr);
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
        (Fam::A64, "fmadd" | "fmsub" | "fnmadd" | "fnmsub") if ops.len() >= 4 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            let addend = dc.g_val(st, o(3), None);
            let stem = base_mn;
            let subtract_addend = matches!(stem, "fmsub" | "fnmsub");
            let negate_result = matches!(stem, "fnmadd" | "fnmsub");
            let addend = if subtract_addend { Ex::Un("-", Box::new(addend)) } else { addend };
            let helper = if reg(0).is_some_and(|r| r.w == 4) { "fmaf" } else { "fma" };
            let fused = Ex::Call(Box::new(var(helper)), vec![left, right, addend]);
            set(dc, st, 0, if negate_result { Ex::Un("-", Box::new(fused)) } else { fused });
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
        (Fam::A64, "fmin" | "fmax" | "fminnm" | "fmaxnm") if ops.len() >= 3 && reg(0).is_some_and(|r| matches!(r.w, 2 | 4 | 8)) => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let width = reg(0).map(|r| r.w).unwrap_or(8);
            let helper = a64_float_minmax_helper(base_mn).unwrap_or("fmin");
            let helper = format!("__a64_{helper}_f{}", width * 8);
            set(dc, st, 0, Ex::Call(Box::new(var(&helper)), vec![a, b]));
        }
        (Fam::A64, "fneg" | "fabs" | "fsqrt") if ops.len() >= 2 && reg(0).is_some_and(|r| matches!(r.w, 2 | 4 | 8)) => {
            let a = dc.g_val(st, o(1), None);
            let width = reg(0).map(|r| r.w).unwrap_or(8);
            let v = match base_mn {
                "fneg" if width == 2 => Ex::Call(Box::new(var("__a64_fneg_f16")), vec![a]),
                "fneg" => Ex::Un("-", Box::new(a)),
                "fabs" if width == 2 => Ex::Call(Box::new(var("__a64_fabs_f16")), vec![a]),
                "fsqrt" if width == 2 => Ex::Call(Box::new(var("__a64_fsqrt_f16")), vec![a]),
                "fabs" => Ex::Call(Box::new(var(if width == 4 { "fabsf" } else { "fabs" })), vec![a]),
                _ => Ex::Call(Box::new(var(if width == 4 { "sqrtf" } else { "sqrt" })), vec![a]),
            };
            set(dc, st, 0, v);
        }
        (Fam::A64, "frintn" | "frintm" | "frintp" | "frintz" | "frinta" | "frinti" | "frintx") if ops.len() >= 2 && reg(0).is_some_and(|r| matches!(r.w, 2 | 4 | 8)) => {
            let width = reg(0).map(|r| r.w).unwrap_or(8);
            if width == 2 {
                let helper = format!("__a64_{}_f16", base_mn);
                let value = dc.g_val(st, o(1), None);
                set(dc, st, 0, Ex::Call(Box::new(var(&helper)), vec![value]));
            } else {
                let single = width == 4;
                let helper = match base_mn {
                    "frintm" => "floor", "frintp" => "ceil", "frintz" => "trunc",
                    "frinta" => "round", "frintn" => "__a64_frintn",
                    "frinti" | "frintx" => "nearbyint",
                    _ => unreachable!("guarded AArch64 scalar rounding mnemonic"),
                };
                let helper = if single { format!("{helper}f") } else { helper.to_string() };
                let value = dc.g_val(st, o(1), None);
                set(dc, st, 0, Ex::Call(Box::new(var(&helper)), vec![value]));
            }
        }
        (Fam::A64, "scvtf" | "ucvtf" | "fcvtzs" | "fcvtzu" | "fcvtas" | "fcvtau" | "fcvtms" | "fcvtmu" | "fcvtps" | "fcvtpu" | "fcvtns" | "fcvtnu" | "fcvt") if ops.len() >= 2 => {
            let source = dc.g_val(st, o(1), None);
            let dst_width = reg(0).map(|r| r.w).unwrap_or(8);
            let src_width = reg(1).map(|r| r.w).unwrap_or(8);
            let converted = match base_mn {
                "scvtf" | "ucvtf" => {
                    let source_ty = match (base_mn == "ucvtf", src_width) {
                        (false, 4) => "int32_t", (false, _) => "int64_t",
                        (true, 4) => "uint32_t", (true, _) => "uint64_t",
                    };
                    let target_ty = a64_float_type(dst_width);
                    let integer_source = Ex::Cast(source_ty, Box::new(source));
                    let value = Ex::Cast(target_ty, Box::new(integer_source.clone()));
                    if let Some(fbits) = ops.get(2).and_then(|op| parse_imm(op)) {
                        let source_format = match (base_mn == "ucvtf", src_width) {
                            (false, 4) => "s32", (false, _) => "s64",
                            (true, 4) => "u32", (true, _) => "u64",
                        };
                        let dest_format = match dst_width { 2 => "f16", 4 => "f32", _ => "f64" };
                        Ex::Call(Box::new(var(&format!("__a64_{base_mn}_{source_format}_to_{dest_format}_fixed"))), vec![integer_source, Ex::Num(fbits)])
                    } else {
                        value
                    }
                }
                "fcvt" => Ex::Cast(a64_float_type(dst_width), Box::new(source)),
                "fcvtzs" | "fcvtzu" | "fcvtas" | "fcvtau" | "fcvtms" | "fcvtmu" | "fcvtps" | "fcvtpu" | "fcvtns" | "fcvtnu" => {
                    let unsigned = matches!(base_mn, "fcvtzu" | "fcvtau" | "fcvtmu" | "fcvtpu" | "fcvtnu");
                    let source_format = match src_width { 2 => "f16", 4 => "f32", _ => "f64" };
                    let destination_format = match (unsigned, dst_width == 4) {
                        (true, true) => "u32", (true, false) => "u64",
                        (false, true) => "s32", (false, false) => "s64",
                    };
                    // Keep the architecture conversion explicit: C casts do not
                    // model A64's defined NaN and out-of-range results.
                    let intrinsic = format!("__a64_{}_{}_to_{}", base_mn, source_format, destination_format);
                    let result = Ex::Call(Box::new(var(&intrinsic)), vec![source]);
                    if dst_width == 4 { Ex::Cast("uint32_t", Box::new(result)) } else { result }
                }
                _ => source,
            };
            set(dc, st, 0, converted);
        }
        (Fam::A64, "fcmp" | "fcmpe") if ops.len() >= 2 => {
            let a = dc.g_val(st, o(0), None);
            let b = dc.g_val(st, o(1), None);
            st.flags = a64_fp_compare_flags(a, b);
        }
        (Fam::A64, "fccmp" | "fccmpe") if ops.len() >= 4 => {
            if let (Some(condition), Some(fallback)) = (cc_of(o(3)), parse_imm(o(2))) {
                let execute = cc_expr(condition, &st.flags);
                let compared = a64_fp_compare_flags(dc.g_val(st, o(0), None), dc.g_val(st, o(1), None));
                if let Flags::A64Nzcv { n, z, c, v } = compared {
                    let choose = |value: Ex, bit: u32| Ex::Tern(
                        Box::new(execute.clone()),
                        Box::new(value),
                        Box::new(Ex::Num(i64::from((fallback as u32 >> bit) & 1))),
                    );
                    st.flags = Flags::A64Nzcv { n: choose(n, 3), z: choose(z, 2), c: choose(c, 1), v: choose(v, 0) };
                }
            }
        }
        (Fam::A64, "ccmp" | "ccmn") if ops.len() >= 4 => {
            if let (Some(width), Some(cc), Some(fallback)) = (
                reg(0).map(|r| if r.w == 4 { 4 } else { 8 }),
                cc_of(o(3)),
                parse_imm(o(2)),
            ) {
                let execute = cc_expr(cc, &st.flags);
                let unsigned_ty = if width == 4 { "uint32_t" } else { "uint64_t" };
                let signed_ty = if width == 4 { "int32_t" } else { "int64_t" };
                let sign_bit = if width == 4 { Ex::Num(0x8000_0000) } else { Ex::Num(i64::MIN) };
                let lhs = Ex::Cast(unsigned_ty, Box::new(dc.g_val(st, o(0), None)));
                let rhs = Ex::Cast(unsigned_ty, Box::new(dc.g_val(st, o(1), None)));
                let add = base_mn == "ccmn";
                let result = Ex::Cast(unsigned_ty, Box::new(bin(if add { "+" } else { "-" }, lhs.clone(), rhs.clone())));
                let n = Ex::Bin("<", Box::new(Ex::Cast(signed_ty, Box::new(result.clone()))), Box::new(Ex::Num(0)));
                let z = Ex::Bin("==", Box::new(result.clone()), Box::new(Ex::Num(0)));
                let c = if add {
                    if width == 4 {
                        let sum = bin("+", Ex::Cast("uint64_t", Box::new(lhs.clone())), Ex::Cast("uint64_t", Box::new(rhs.clone())));
                        Ex::Bin(">", Box::new(sum), Box::new(Ex::Num(0xffff_ffff)))
                    } else {
                        let max = Ex::Cast("uint64_t", Box::new(Ex::Num(-1)));
                        Ex::Bin(">", Box::new(lhs.clone()), Box::new(bin("-", max, rhs.clone())))
                    }
                } else {
                    Ex::Bin(">=", Box::new(lhs.clone()), Box::new(rhs.clone()))
                };
                let overflow_bits = if add {
                    bin("&", bin("&", bin("^", lhs.clone(), result.clone()), bin("^", rhs.clone(), result.clone())), sign_bit)
                } else {
                    bin("&", bin("&", bin("^", lhs.clone(), rhs.clone()), bin("^", lhs, result)), sign_bit)
                };
                let v = Ex::Bin("!=", Box::new(overflow_bits), Box::new(Ex::Num(0)));
                let choose = |computed: Ex, bit: u32| Ex::Tern(
                    Box::new(execute.clone()),
                    Box::new(computed),
                    Box::new(Ex::Num(i64::from((fallback as u32 >> bit) & 1))),
                );
                st.flags = Flags::A64Nzcv { n: choose(n, 3), z: choose(z, 2), c: choose(c, 1), v: choose(v, 0) };
            }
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
        // AArch64 bitfield instructions use two masks: wmask selects rotated
        // source bits, and tmask selects the destination field/extension. The
        // aliases use different immediate conventions, so normalize them to
        // immr/imms before applying the architectural operation.
        (Fam::A64, "ubfx" | "sbfx" | "ubfm" | "sbfm" | "ubfiz" | "sbfiz") if ops.len() >= 4 => {
            let bits = reg(0).map(|r| if r.w <= 4 { 32 } else { 64 }).unwrap_or(64);
            let first = parse_imm(o(2)).unwrap_or(-1);
            let second = parse_imm(o(3)).unwrap_or(-1);
            let normalized = match base_mn {
                "ubfx" | "sbfx" => {
                    (first >= 0 && second > 0 && first + second <= bits as i64)
                        .then_some((first, first + second - 1))
                }
                "ubfiz" | "sbfiz" => {
                    (first >= 0 && second > 0 && first + second <= bits as i64)
                        .then_some(((bits as i64 - first) % bits as i64, second - 1))
                }
                _ => (first >= 0 && second >= 0 && first < bits as i64 && second < bits as i64)
                    .then_some((first, second)),
            };
            if let Some((immr, imms)) = normalized {
                let src = dc.g_val(st, o(1), None);
                let full = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
                let width_mask = |count: u32| if count >= bits { full } else if count == 0 { 0 } else { (1u64 << count) - 1 };
                let r = immr as u32;
                let s = imms as u32;
                let diff = (s + bits - r) % bits;
                let wmask = width_mask(s + 1).rotate_right(r) & full;
                let tmask = width_mask(diff + 1);
                let src = bin("&", src, Ex::Num(full as i64));
                let rotated = if r == 0 { src.clone() } else {
                    bin("|", bin(">>", src.clone(), Ex::Num(r as i64)), bin("<<", src, Ex::Num((bits - r) as i64)))
                };
                let selected = bin("&", rotated, Ex::Num(wmask as i64));
                let result = if matches!(base_mn, "sbfm" | "sbfx" | "sbfiz") {
                    let sign = bin("&", bin(">>", dc.g_val(st, o(1), None), Ex::Num(s as i64)), Ex::Num(1));
                    let extension = bin("&", bin("-", Ex::Num(0), sign), Ex::Num((full & !tmask) as i64));
                    bin("|", extension, bin("&", selected, Ex::Num(tmask as i64)))
                } else {
                    bin("&", selected, Ex::Num(tmask as i64))
                };
                set(dc, st, 0, result);
            } else {
                st.stmts.push((addr, Stmt::Comment(format!("{mn} {}", ops.join(", ")))));
            }
        }
        (Fam::A64, "bfm" | "bfi" | "bfxil" | "bfc") if ops.len() >= 3 => {
            let bits = reg(0).map(|r| if r.w <= 4 { 32 } else { 64 }).unwrap_or(64);
            let normalized = if base_mn == "bfc" {
                let lsb = parse_imm(o(1)).unwrap_or(-1);
                let width = parse_imm(o(2)).unwrap_or(-1);
                (lsb >= 0 && width > 0 && lsb + width <= bits as i64)
                    .then_some(((bits as i64 - lsb) % bits as i64, width - 1))
            } else if matches!(base_mn, "bfi" | "bfxil") {
                let lsb = parse_imm(o(2)).unwrap_or(-1);
                let width = parse_imm(o(3)).unwrap_or(-1);
                if base_mn == "bfxil" {
                    (lsb >= 0 && width > 0 && lsb + width <= bits as i64)
                        .then_some((lsb, lsb + width - 1))
                } else {
                    (lsb >= 0 && width > 0 && lsb + width <= bits as i64)
                        .then_some(((bits as i64 - lsb) % bits as i64, width - 1))
                }
            } else {
                let immr = parse_imm(o(2)).unwrap_or(-1);
                let imms = parse_imm(o(3)).unwrap_or(-1);
                (immr >= 0 && imms >= 0 && immr < bits as i64 && imms < bits as i64)
                    .then_some((immr, imms))
            };
            if let Some((immr, imms)) = normalized {
                let dst = dc.g_val(st, o(0), None);
                let src = if base_mn == "bfc" { Ex::Num(0) } else { dc.g_val(st, o(1), None) };
                let full = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
                let width_mask = |count: u32| if count >= bits { full } else if count == 0 { 0 } else { (1u64 << count) - 1 };
                let r = immr as u32;
                let s = imms as u32;
                let diff = (s + bits - r) % bits;
                let wmask = width_mask(s + 1).rotate_right(r) & full;
                let tmask = width_mask(diff + 1);
                let src = bin("&", src, Ex::Num(full as i64));
                let rotated = if r == 0 { src.clone() } else {
                    bin("|", bin(">>", src.clone(), Ex::Num(r as i64)), bin("<<", src, Ex::Num((bits - r) as i64)))
                };
                let bot = bin("|", bin("&", dst.clone(), Ex::Num((full & !wmask) as i64)), bin("&", rotated, Ex::Num(wmask as i64)));
                let result = bin("|", bin("&", dst, Ex::Num((full & !tmask) as i64)), bin("&", bot, Ex::Num(tmask as i64)));
                set(dc, st, 0, result);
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
        (Fam::Sparc, "addcc" | "subcc" | "addx" | "addxcc" | "addc" | "addccc" | "subx" | "subxcc" | "subc" | "subccc") if ops.len() >= 3 => {
            let lhs = dc.g_val(st, o(1), None);
            let rhs = dc.g_val(st, o(2), None);
            let subtract = matches!(base_mn, "subcc" | "subx" | "subxcc" | "subc" | "subccc");
            let uses_carry = matches!(base_mn, "addx" | "addxcc" | "addc" | "addccc" | "subx" | "subxcc" | "subc" | "subccc");
            let sets_flags = matches!(base_mn, "addcc" | "subcc" | "addxcc" | "addccc" | "subxcc" | "subccc");
            let width = if dc.bin.arch == Arch::Sparc32 { 4 } else { 8 };
            let ty = if width == 4 { "uint32_t" } else { "uint64_t" };
            let lhs = Ex::Cast(ty, Box::new(lhs));
            let rhs = Ex::Cast(ty, Box::new(rhs));
            let carry_in = uses_carry.then(|| {
                if matches!(st.flags, Flags::None) { Ex::Raw("__sparc_icc_carry()".into()) }
                else if let Flags::SparcArithmetic { lhs, rhs, result, subtract, carry_in, .. } = &st.flags {
                    cc_expr(CC::b, &Flags::SparcArithmetic {
                        lhs: lhs.clone(), rhs: rhs.clone(), result: result.clone(), subtract: *subtract,
                        carry_in: carry_in.clone(), width: 4,
                    })
                } else { cc_expr(CC::b, &st.flags) }
            });
            let effective_rhs = carry_in.clone().map(|carry| bin("+", rhs.clone(), carry)).unwrap_or_else(|| rhs.clone());
            let result = bin(if subtract { "-" } else { "+" }, lhs.clone(), effective_rhs);
            if sets_flags {
                st.flags = Flags::SparcArithmetic { lhs, rhs, result: result.clone(), subtract, carry_in, width };
            }
            set(dc, st, 0, result);
        }
        (Fam::Sparc, "andcc" | "andncc" | "orcc" | "orncc" | "xorcc" | "xnorcc") if ops.len() >= 3 => {
            let width = if dc.bin.arch == Arch::Sparc32 { 4 } else { 8 };
            let ty = if width == 4 { "uint32_t" } else { "uint64_t" };
            let lhs = Ex::Cast(ty, Box::new(dc.g_val(st, o(1), None)));
            let rhs = Ex::Cast(ty, Box::new(dc.g_val(st, o(2), None)));
            let result = match base_mn {
                "andcc" => bin("&", lhs, rhs),
                "andncc" => bin("&", lhs, Ex::Un("~", Box::new(rhs))),
                "orcc" => bin("|", lhs, rhs),
                "orncc" => bin("|", lhs, Ex::Un("~", Box::new(rhs))),
                "xorcc" => bin("^", lhs, rhs),
                _ => Ex::Un("~", Box::new(bin("^", lhs, rhs))),
            };
            st.flags = Flags::SparcLogical { result: result.clone(), width };
            set(dc, st, 0, result);
        }
        (Fam::A64 | Fam::A32, "add") | (Fam::Rv, "add" | "addi" | "c.add" | "c.addi") | (Fam::Mips, "add" | "addu" | "addi" | "addiu" | "daddu" | "daddiu") | (Fam::Ppc, "add" | "addi" | "addis" | "addic" | "addic.") | (Fam::M68k, "add" | "adda" | "addq") | (Fam::Sparc, "add") | (Fam::SysZ, "ar" | "agr" | "agfr" | "ahi" | "aghi") => {
            if fm == Fam::SysZ {
                sysz_signed_arith(dc, st, false);
            } else if fm == Fam::Ppc && base_mn == "addis" {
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
        (Fam::A64 | Fam::A32, "sub") | (Fam::Rv, "sub" | "c.sub") | (Fam::Mips, "sub" | "subu" | "dsubu") | (Fam::M68k, "sub" | "suba" | "subq") | (Fam::Sparc, "sub") | (Fam::SysZ, "sr" | "sgr" | "sgfr") => {
            if fm == Fam::SysZ { sysz_signed_arith(dc, st, true); }
            else { arith(dc, st, "-", fm == Fam::M68k && base_mn != "suba"); }
        }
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
        (Fam::SysZ, "msr") if ops.len() >= 2 => sysz_multiply(dc, st, 4, Some(4)),
        (Fam::SysZ, "msgr") if ops.len() >= 2 => sysz_multiply(dc, st, 8, Some(8)),
        (Fam::SysZ, "msgfr") if ops.len() >= 2 => sysz_multiply(dc, st, 8, Some(4)),
        (Fam::SysZ, "mhi" | "msfi") if ops.len() >= 2 => sysz_multiply(dc, st, 4, None),
        (Fam::SysZ, "mghi" | "msgfi") if ops.len() >= 2 => sysz_multiply(dc, st, 8, Some(if base_mn == "mghi" { 2 } else { 4 })),
        (Fam::SysZ, "msrkc") if ops.len() >= 3 => sysz_multiply_cc(dc, st, 4),
        (Fam::SysZ, "msgrkc") if ops.len() >= 3 => sysz_multiply_cc(dc, st, 8),
        (Fam::SysZ, "ms" | "msy") if ops.len() >= 2 => sysz_multiply_memory(dc, st, 4, 4, false),
        (Fam::SysZ, "msc") if ops.len() >= 2 => sysz_multiply_memory(dc, st, 4, 4, true),
        (Fam::SysZ, "msg") if ops.len() >= 2 => sysz_multiply_memory(dc, st, 8, 8, false),
        (Fam::SysZ, "msgf") if ops.len() >= 2 => sysz_multiply_memory(dc, st, 8, 4, false),
        (Fam::SysZ, "msgc") if ops.len() >= 2 => sysz_multiply_memory(dc, st, 8, 8, true),
        (Fam::SysZ, "mlgr") if ops.len() >= 2 => sysz_multiply_logical_pair(dc, st, false),
        (Fam::SysZ, "mlr") if ops.len() >= 2 => sysz_multiply_logical_pair(dc, st, true),
        (Fam::SysZ, "mr") if ops.len() >= 2 => sysz_multiply_signed_pair(dc, st),
        (Fam::SysZ, "m" | "mfy") if ops.len() >= 2 => sysz_multiply_storage_pair(dc, st, 4, true),
        (Fam::SysZ, "mg") if ops.len() >= 2 => sysz_multiply_storage_pair(dc, st, 8, true),
        (Fam::SysZ, "ml") if ops.len() >= 2 => sysz_multiply_storage_pair(dc, st, 4, false),
        (Fam::SysZ, "mlg") if ops.len() >= 2 => sysz_multiply_storage_pair(dc, st, 8, false),
        (Fam::SysZ, "mgrk") if ops.len() >= 3 => {
            let multiplicand = dc.g_val(st, o(2), None);
            let multiplier = dc.g_val(st, o(1), None);
            sysz_multiply_signed_64_pair(dc, st, multiplicand, multiplier);
        }
        (Fam::SysZ, "dlgr") if ops.len() >= 2 => sysz_divide_logical_pair(dc, st, false),
        (Fam::SysZ, "dlr") if ops.len() >= 2 => sysz_divide_logical_pair(dc, st, true),
        (Fam::SysZ, "dsgr") if ops.len() >= 2 => sysz_divide_signed_single(dc, st, false),
        (Fam::SysZ, "dsgfr") if ops.len() >= 2 => sysz_divide_signed_single(dc, st, true),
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
        (Fam::SysZ, "nr" | "ngr") => sysz_logical_regs(dc, st, "&"),
        (Fam::Sparc, "andn") if ops.len() >= 3 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            set(dc, st, 0, bin("&", left, Ex::Un("~", Box::new(right))));
        }
        (Fam::A64 | Fam::A32, "and") | (Fam::Rv | Fam::Mips, "and" | "andi") | (Fam::Rv, "c.and" | "c.andi") | (Fam::Ppc, "and" | "and." | "andi." | "andis.") | (Fam::M68k, "and") | (Fam::Sparc, "and") => arith(dc, st, "&", fm == Fam::M68k || fm == Fam::Ppc && matches!(base_mn, "and." | "andi." | "andis.")),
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
        (Fam::SysZ, "or" | "ogr") => sysz_logical_regs(dc, st, "|"),
        (Fam::Sparc, "orn") if ops.len() >= 3 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            set(dc, st, 0, bin("|", left, Ex::Un("~", Box::new(right))));
        }
        (Fam::A64 | Fam::A32, "orr") | (Fam::Rv | Fam::Mips, "or" | "ori") | (Fam::Rv, "c.or") | (Fam::Ppc, "or" | "or." | "ori" | "oris") | (Fam::M68k, "or") | (Fam::Sparc, "or") => {
            if fm == Fam::Ppc && base_mn == "oris" {
                let a = dc.g_val(st, o(1), None);
                let b = dc.g_val(st, o(2), None);
                set(dc, st, 0, bin("|", a, match b { Ex::Num(n) => Ex::Num(n << 16), x => x }));
            } else {
                arith(dc, st, "|", fm == Fam::M68k || fm == Fam::Ppc && base_mn == "or.")
            }
        }
        (Fam::SysZ, "xr" | "xgr") => sysz_logical_regs(dc, st, "^"),
        (Fam::Sparc, "xnor") if ops.len() >= 3 => {
            let left = dc.g_val(st, o(1), None);
            let right = dc.g_val(st, o(2), None);
            set(dc, st, 0, Ex::Un("~", Box::new(bin("^", left, right))));
        }
        (Fam::A64 | Fam::A32, "eor") | (Fam::Rv | Fam::Mips, "xor" | "xori") | (Fam::Rv, "c.xor") | (Fam::Ppc, "xor" | "xor." | "xori") | (Fam::M68k, "eor") | (Fam::Sparc, "xor") => arith(dc, st, "^", fm == Fam::M68k || fm == Fam::Ppc && base_mn == "xor."),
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
        (Fam::A64, "fcvtl" | "fcvtl2" | "fcvtn" | "fcvtn2" | "frintn" | "frintm" | "frintp" | "frintz" | "frinta" | "frinti" | "frintx") if ops.len() >= 2 => {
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
        (Fam::A64, "fmulx" | "fabd") if ops.len() >= 3 && reg(0).is_some_and(|r| matches!(r.w, 2 | 4 | 8)) => {
            let a = dc.g_val(st, o(1), None);
            let b = dc.g_val(st, o(2), None);
            let width = reg(0).map(|r| r.w).unwrap_or(8);
            let helper = format!("__a64_{}_f{}", base_mn, width * 8);
            set(dc, st, 0, Ex::Call(Box::new(var(&helper)), vec![a, b]));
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
        (Fam::Sparc, "sll" | "srl" | "sra" | "sllx" | "srlx" | "srax") if ops.len() >= 3 => {
            let extended = matches!(base_mn, "sllx" | "srlx" | "srax");
            let width = if extended { 8 } else { 4 };
            let shift_bits = if extended { 63 } else { 31 };
            let value = dc.g_val(st, o(1), None);
            let amount = dc.g_val(st, o(2), None);
            let (_, amount) = unsigned_operands(width, Ex::Num(0), amount);
            let amount = bin("&", amount, Ex::Num(shift_bits));
            let result = match base_mn {
                "sll" | "sllx" => bin("<<", Ex::Cast(if extended { "uint64_t" } else { "uint32_t" }, Box::new(value)), amount),
                "srl" | "srlx" => bin(">>", Ex::Cast(if extended { "uint64_t" } else { "uint32_t" }, Box::new(value)), amount),
                _ => bin(">>", Ex::Cast(if extended { "int64_t" } else { "int32_t" }, Box::new(value)), amount),
            };
            set(dc, st, 0, result);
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
            let cond = if m == "st" { Ex::Num(1) } else if m == "sf" { Ex::Num(0) } else { g_condition(dc, st, fm, &m[1..], ops, addr) };
            let value = if m == "st" { Ex::Num(1) } else if m == "sf" { Ex::Num(0) } else { Ex::Tern(Box::new(cond), Box::new(Ex::Num(1)), Box::new(Ex::Num(0))) };
            set(dc, st, 0, value);
        }
        (Fam::M68k, "cmp" | "cmpi") if ops.len() >= 2 => {
            let source = m68k_value(dc, st, 0);
            let destination = m68k_value(dc, st, 1);
            st.flags = Flags::Cmp(destination, source);
        }
        (Fam::A64 | Fam::A32, "cmp") | (Fam::Sparc, "cmp") => {
            let (a, b) = (dc.g_val(st, o(0), None), shifted(dc, st, 1));
            st.flags = Flags::Cmp(a, b);
        }
        (Fam::SysZ, "cr" | "cgr" | "chhr" | "chlr") if ops.len() >= 2 => {
            let width = if matches!(base_mn, "cr" | "chhr" | "chlr") { 4 } else { 8 };
            let ty = if width == 4 { "int32_t" } else { "int64_t" };
            let a = Ex::Cast(ty, Box::new(dc.g_val(st, o(0), None)));
            let raw_b = dc.g_val(st, o(1), None);
            let raw_b = if base_mn == "chlr" { bin(">>", raw_b, Ex::Num(32)) } else { raw_b };
            let b = Ex::Cast(ty, Box::new(raw_b));
            st.flags = Flags::Cmp(a, b);
        }
        (Fam::SysZ, "clhhr" | "clhlr") if ops.len() >= 2 => {
            let a = Ex::Cast("uint32_t", Box::new(dc.g_val(st, o(0), None)));
            let raw_b = dc.g_val(st, o(1), None);
            let raw_b = if base_mn == "clhlr" { bin(">>", raw_b, Ex::Num(32)) } else { raw_b };
            let b = Ex::Cast("uint32_t", Box::new(raw_b));
            st.flags = Flags::UCmp(a, b);
        }
        (Fam::SysZ, "ltgr" | "ltgfr" | "ltr") if ops.len() >= 2 => {
            if let Some(destination) = reg(0) {
                let source = dc.g_val(st, o(1), None);
                let (width, preserve_high) = match base_mn {
                    "ltr" => (4, true),
                    "ltgfr" => (4, false),
                    _ => (8, false),
                };
                let loaded = if width == 4 { Ex::Cast("int32_t", Box::new(source)) } else { source };
                let (stored, compared) = if preserve_high {
                    let old = dc.g_rd(st, R { i: destination.i, w: 8 });
                    let high = bin("&", old, Ex::Num(-4_294_967_296));
                    let low = Ex::Cast("uint32_t", Box::new(loaded.clone()));
                    (bin("|", high, low.clone()), Ex::Cast("int32_t", Box::new(low)))
                } else {
                    (loaded.clone(), loaded)
                };
                dc.g_wr(st, destination, stored, addr);
                st.flags = Flags::Cmp(compared, Ex::Num(0));
            }
        }
        (Fam::SysZ, "loc" | "locg" | "locr" | "locgr" | "locfh" | "locfhr") if ops.len() >= 3 => {
            if let Some(destination) = reg(0) {
                let mask = parse_imm(o(2)).and_then(|value| u8::try_from(value).ok()).unwrap_or(0);
                let unsigned_compare = matches!(st.flags, Flags::UCmp(..));
                let condition = sysz_condition_mask(mask, unsigned_compare, &st.flags).unwrap_or(Ex::Num(0));
                let old = dc.g_rd(st, R { i: destination.i, w: 8 });
                let word = matches!(base_mn, "loc" | "locr");
                let high_word = matches!(base_mn, "locfh" | "locfhr");
                let source = if matches!(base_mn, "loc" | "locg" | "locfh") {
                    parse_mem(fm, ops, 1).map(|(memory, _)| dc.g_mem(st, &memory, if word || high_word { 4 } else { 8 }).0)
                        .unwrap_or_else(|| Ex::Raw(o(1).to_string()))
                } else { dc.g_val(st, o(1), None) };
                let result = if word {
                    let old_high = bin("&", old.clone(), Ex::Num(-4_294_967_296));
                    let selected = Ex::Tern(
                        Box::new(condition),
                        Box::new(Ex::Cast("uint32_t", Box::new(source))),
                        Box::new(Ex::Cast("uint32_t", Box::new(old))),
                    );
                    bin("|", old_high, selected)
                } else if high_word {
                    let old_low = bin("&", old.clone(), Ex::Num(0xffff_ffff));
                    let old_high = Ex::Cast("uint32_t", Box::new(bin(">>", Ex::Cast("uint64_t", Box::new(old)), Ex::Num(32))));
                    let selected = Ex::Tern(
                        Box::new(condition),
                        Box::new(Ex::Cast("uint32_t", Box::new(source))),
                        Box::new(old_high),
                    );
                    let inserted = bin("<<", Ex::Cast("uint64_t", Box::new(selected)), Ex::Num(32));
                    bin("|", old_low, inserted)
                } else {
                    Ex::Tern(Box::new(condition), Box::new(source), Box::new(old))
                };
                dc.g_wr(st, destination, result, addr);
            }
        }
        (Fam::SysZ, "stoc" | "stocg" | "stocfh") if ops.len() >= 3 => {
            if let (Some(source), Some((memory, _))) = (reg(0), parse_mem(fm, ops, 1)) {
                let mask = parse_imm(o(2)).and_then(|value| u8::try_from(value).ok()).unwrap_or(0);
                let unsigned_compare = matches!(st.flags, Flags::UCmp(..));
                let condition = sysz_condition_mask(mask, unsigned_compare, &st.flags).unwrap_or(Ex::Num(0));
                let register = dc.g_rd(st, R { i: source.i, w: 8 });
                let (width, value) = match base_mn {
                    "stocg" => (8, register),
                    "stocfh" => (4, Ex::Cast("uint32_t", Box::new(bin(">>", register, Ex::Num(32))))),
                    _ => (4, Ex::Cast("uint32_t", Box::new(register))),
                };
                let previous = dc.g_mem(st, &memory, width).0;
                dc.g_store(st, Ex::Tern(Box::new(condition), Box::new(value), Box::new(previous)), None, &memory, width, addr);
                // STOC variants leave the condition code unchanged.
            }
        }
        (Fam::SysZ, "c" | "cy" | "cg" | "cgf" | "ch" | "chy" | "cgh" | "chf" | "cl" | "cly" | "clg" | "clgf" | "clhf") if ops.len() >= 2 => {
            if let (Some(_), Some((memory, _))) = (reg(0), parse_mem(fm, ops, 1)) {
                let (register_width, memory_width, signed, logical) = match base_mn {
                    "c" | "cy" => (4, 4, true, false),
                    "cg" => (8, 8, true, false),
                    "cgf" => (8, 4, true, false),
                    "ch" | "chy" => (4, 2, true, false),
                    "cgh" => (8, 2, true, false),
                    "chf" => (4, 4, true, false),
                    "cl" | "cly" => (4, 4, false, true),
                    "clg" => (8, 8, false, true),
                    "clgf" => (8, 4, false, true),
                    "clhf" => (4, 4, false, true),
                    _ => unreachable!("guarded SystemZ compare mnemonic"),
                };
                let left_type = match (register_width, signed) {
                    (4, true) => "int32_t", (4, false) => "uint32_t",
                    (8, true) => "int64_t", _ => "uint64_t",
                };
                let right_type = match (memory_width, signed) {
                    (2, true) => Some("int16_t"), (4, true) => Some("int32_t"),
                    (2, false) => Some("uint16_t"), (4, false) => Some("uint32_t"),
                    _ => None,
                };
                let left = Ex::Cast(left_type, Box::new(dc.g_val(st, o(0), None)));
                let mut right = dc.g_mem(st, &memory, memory_width).0;
                if let Some(ty) = right_type { right = Ex::Cast(ty, Box::new(right)); }
                st.flags = if logical { Flags::UCmp(left, right) } else { Flags::Cmp(left, right) };
            }
        }
        (Fam::SysZ, "chrl" | "cghrl" | "clghrl" | "clhrl" | "cgrl" | "clgrl" | "cgfrl" | "crl" | "clgfrl" | "clrl") if ops.len() >= 2 => {
            if let (Some(_), Some(target)) = (reg(0), parse_imm(o(1))) {
                let (register_width, memory_width, signed) = match base_mn {
                    "chrl" => (4, 2, true),
                    "cghrl" => (8, 2, true),
                    "clghrl" => (8, 2, false),
                    "clhrl" => (4, 2, false),
                    "cgrl" => (8, 8, true),
                    "clgrl" => (8, 8, false),
                    "cgfrl" => (8, 4, true),
                    "crl" => (4, 4, true),
                    "clgfrl" => (8, 4, false),
                    "clrl" => (4, 4, false),
                    _ => unreachable!("guarded SystemZ relative compare mnemonic"),
                };
                let ty = match (register_width, signed) {
                    (4, true) => "int32_t", (4, false) => "uint32_t",
                    (8, true) => "int64_t", (8, false) => "uint64_t",
                    _ => unreachable!(),
                };
                let memory_ty = match (memory_width, signed) {
                    (2, true) => "int16_t", (2, false) => "uint16_t",
                    (4, true) => "int32_t", (4, false) => "uint32_t",
                    _ => ty,
                };
                let left = Ex::Cast(ty, Box::new(dc.g_val(st, o(0), None)));
                let (memory, _) = dc.g_mem_at(Ex::Num(target), memory_width);
                let right = Ex::Cast(memory_ty, Box::new(memory));
                st.flags = if signed { Flags::Cmp(left, right) } else { Flags::UCmp(left, right) };
            }
        }
        (Fam::SysZ, "clr" | "clgr") if ops.len() >= 2 => {
            let ty = if base_mn == "clr" { "uint32_t" } else { "uint64_t" };
            let a = Ex::Cast(ty, Box::new(dc.g_val(st, o(0), None)));
            let b = Ex::Cast(ty, Box::new(dc.g_val(st, o(1), None)));
            st.flags = Flags::UCmp(a, b);
        }
        (Fam::SysZ, "chi" | "cghi" | "cfi" | "cgfi" | "clfi" | "clgfi" | "cih" | "clih") if ops.len() >= 2 => {
            // Immediate compare instructions use different operand widths and
            // signedness. Preserve those distinctions so a following `j*` or
            // `brc` is based on the same comparison the processor performed.
            let width = if matches!(base_mn, "chi" | "cfi" | "clfi" | "cih" | "clih") { 4 } else { 8 };
            let lhs = dc.g_val(st, o(0), None);
            let rhs = dc.g_val(st, o(1), None);
            let ty = match (width, matches!(base_mn, "clfi" | "clgfi" | "clih")) {
                (4, true) => "uint32_t",
                (8, true) => "uint64_t",
                (4, false) => "int32_t",
                _ => "int64_t",
            };
            let lhs = Ex::Cast(ty, Box::new(lhs));
            let rhs = Ex::Cast(ty, Box::new(rhs));
            st.flags = if matches!(base_mn, "clfi" | "clgfi" | "clih") {
                Flags::UCmp(lhs, rhs)
            } else {
                Flags::Cmp(lhs, rhs)
            };
        }
        (Fam::SysZ, "afi" | "agfi" | "alfi" | "algfi" | "slfi" | "slgfi") if ops.len() >= 2 => {
            let fullword = matches!(base_mn, "afi" | "alfi" | "slfi");
            let logical = matches!(base_mn, "alfi" | "algfi" | "slfi" | "slgfi");
            let subtract = matches!(base_mn, "slfi" | "slgfi");
            let lhs_raw = dc.g_val(st, o(0), None);
            let rhs_raw = dc.g_val(st, o(1), None);
            let (lhs_type, rhs_type) = match (fullword, logical) {
                (true, true) => ("uint32_t", "uint32_t"),
                (true, false) => ("int32_t", "int32_t"),
                (false, true) => ("uint64_t", "uint32_t"),
                (false, false) => ("int64_t", "int32_t"),
            };
            let lhs = Ex::Cast(lhs_type, Box::new(lhs_raw.clone()));
            let rhs = Ex::Cast(rhs_type, Box::new(rhs_raw));
            let low_result = bin(if subtract { "-" } else { "+" }, lhs.clone(), rhs.clone());
            let result_for_flags = if fullword { Ex::Cast("int32_t", Box::new(low_result.clone())) } else { low_result.clone() };
            let stored = if fullword {
                let old_high = bin("&", lhs_raw, Ex::Num(0xffff_ffff_0000_0000u64 as i64));
                let low = bin("&", low_result, Ex::Num(0xffff_ffff));
                bin("|", old_high, low)
            } else { low_result };
            set(dc, st, 0, stored);
            st.flags = if subtract && logical {
                Flags::SysZLogicalSub { lhs, rhs, result: result_for_flags, width: if fullword { 4 } else { 8 } }
            } else if logical {
                Flags::SysZLogicalAdd { lhs, rhs, result: result_for_flags, width: if fullword { 4 } else { 8 } }
            } else {
                Flags::SysZSignedArithmetic { lhs, rhs, result: result_for_flags, width: if fullword { 4 } else { 8 }, subtract }
            };
        }
        (Fam::SysZ, "alcr" | "alcgr" | "slbr" | "slbgr") if ops.len() >= 2 => {
            if let Some(destination) = reg(0) {
                let width = if matches!(base_mn, "alcr" | "slbr") { 4 } else { 8 };
                let ty = if width == 4 { "uint32_t" } else { "uint64_t" };
                let lhs_full = dc.g_rd(st, R { i: destination.i, w: 8 });
                let lhs = Ex::Cast(ty, Box::new(lhs_full.clone()));
                let rhs = dc.g_val(st, o(1), None);
                let rhs = Ex::Cast(ty, Box::new(rhs));
                let subtract = matches!(base_mn, "slbr" | "slbgr");
                let cc_carry = super::sysz_cc_carry_bit(&st.flags);
                let carry_in = if subtract { Ex::Un("!", Box::new(cc_carry)) } else { cc_carry };
                let result = if subtract {
                    bin("-", bin("-", lhs.clone(), rhs.clone()), carry_in.clone())
                } else {
                    bin("+", bin("+", lhs.clone(), rhs.clone()), carry_in.clone())
                };
                if width == 4 {
                    let high = bin("&", lhs_full, Ex::Num(0xffff_ffff_0000_0000u64 as i64));
                    let low = bin("&", result.clone(), Ex::Num(0xffff_ffff));
                    set(dc, st, 0, bin("|", high, low));
                } else {
                    set(dc, st, 0, result.clone());
                }
                st.flags = if subtract {
                    Flags::SysZLogicalSubBorrow { lhs, rhs, borrow_in: carry_in, result: Ex::Cast(ty, Box::new(result)), width }
                } else {
                    Flags::SysZLogicalAddCarry { lhs, rhs, carry_in, result: Ex::Cast(ty, Box::new(result)), width }
                };
            }
        }
        (Fam::SysZ, "alc" | "alcg" | "slb" | "slbg") if ops.len() >= 2 => {
            if let (Some(destination), Some((memory, _))) = (reg(0), parse_mem(fm, ops, 1)) {
                let width = if matches!(base_mn, "alc" | "slb") { 4 } else { 8 };
                let ty = if width == 4 { "uint32_t" } else { "uint64_t" };
                let lhs_full = dc.g_rd(st, R { i: destination.i, w: 8 });
                let lhs = Ex::Cast(ty, Box::new(lhs_full.clone()));
                let rhs = Ex::Cast(ty, Box::new(dc.g_mem(st, &memory, width).0));
                let subtract = matches!(base_mn, "slb" | "slbg");
                let cc_carry = super::sysz_cc_carry_bit(&st.flags);
                let carry_in = if subtract { Ex::Un("!", Box::new(cc_carry)) } else { cc_carry };
                let result = if subtract {
                    bin("-", bin("-", lhs.clone(), rhs.clone()), carry_in.clone())
                } else {
                    bin("+", bin("+", lhs.clone(), rhs.clone()), carry_in.clone())
                };
                if width == 4 {
                    let high = bin("&", lhs_full, Ex::Num(0xffff_ffff_0000_0000u64 as i64));
                    let low = bin("&", result.clone(), Ex::Num(0xffff_ffff));
                    dc.g_wr(st, destination, bin("|", high, low), addr);
                } else {
                    dc.g_wr(st, destination, result.clone(), addr);
                }
                st.flags = if subtract {
                    Flags::SysZLogicalSubBorrow { lhs, rhs, borrow_in: carry_in, result: Ex::Cast(ty, Box::new(result)), width }
                } else {
                    Flags::SysZLogicalAddCarry { lhs, rhs, carry_in, result: Ex::Cast(ty, Box::new(result)), width }
                };
            }
        }
        (Fam::SysZ, "alr" | "algr" | "algfr" | "slr" | "slgr" | "slgfr") if ops.len() >= 2 => {
            let width = if matches!(base_mn, "alr" | "slr") { 4 } else { 8 };
            let ty = if width == 4 { "uint32_t" } else { "uint64_t" };
            let lhs = Ex::Cast(ty, Box::new(dc.g_val(st, o(0), None)));
            let rhs_raw = dc.g_val(st, o(1), None);
            let rhs = if matches!(base_mn, "algfr" | "slgfr") {
                Ex::Cast("uint64_t", Box::new(Ex::Cast("uint32_t", Box::new(rhs_raw))))
            } else {
                Ex::Cast(ty, Box::new(rhs_raw))
            };
            let subtract = matches!(base_mn, "slr" | "slgr" | "slgfr");
            let result = bin(if subtract { "-" } else { "+" }, lhs.clone(), rhs.clone());
            if width == 4 {
                let old = dc.g_val(st, o(0), None);
                let high = bin("&", old, Ex::Num(0xffff_ffff_0000_0000u64 as i64));
                let low = bin("&", result.clone(), Ex::Num(0xffff_ffff));
                set(dc, st, 0, bin("|", high, low));
                st.flags = if subtract {
                    Flags::SysZLogicalSub { lhs, rhs, result: Ex::Cast("uint32_t", Box::new(result)), width: 4 }
                } else {
                    Flags::SysZLogicalAdd { lhs, rhs, result: Ex::Cast("uint32_t", Box::new(result)), width: 4 }
                };
            } else {
                set(dc, st, 0, result.clone());
                st.flags = if subtract {
                    Flags::SysZLogicalSub { lhs, rhs, result: result.clone(), width: 8 }
                } else {
                    Flags::SysZLogicalAdd { lhs, rhs, result, width: 8 }
                };
            }
        }
        (Fam::SysZ, "sllg" | "srlg" | "srag") if ops.len() >= 3 => {
            let shift = parse_mem(fm, ops, 2).map(|(memory, _)| dc.g_addr(st, &memory))
                .or_else(|| parse_imm(o(2)).map(Ex::Num));
            if let (Some(destination), Some(source), Some(shift)) = (reg(0), reg(1), shift) {
                let value = dc.g_rd(st, R { i: source.i, w: 8 });
                let amount = bin("&", shift, Ex::Num(63));
                let operator = match base_mn { "sllg" => "<<", "srlg" => ">>", _ => ">>" };
                let value = if base_mn == "srag" {
                    bin(operator, Ex::Cast("int64_t", Box::new(value)), amount)
                } else if base_mn == "srlg" {
                    bin(operator, Ex::Cast("uint64_t", Box::new(value)), amount)
                } else {
                    bin(operator, value, amount)
                };
                if base_mn == "srag" {
                    st.flags = Flags::Op(value.clone());
                }
                dc.g_wr(st, destination, value, addr);
            }
        }
        (Fam::SysZ, "sllk" | "srlk" | "srak" | "slak") if ops.len() >= 3 => {
            let shift = parse_mem(fm, ops, 2).map(|(memory, _)| dc.g_addr(st, &memory));
            if let (Some(destination), Some(source), Some(shift)) = (reg(0), reg(1), shift) {
                let source = dc.g_rd(st, R { i: source.i, w: 8 });
                let old_destination = dc.g_rd(st, R { i: destination.i, w: 8 });
                let amount = bin("&", shift, Ex::Num(63));
                if base_mn == "slak" {
                    let input = Ex::Cast("uint32_t", Box::new(source));
                    let sign = bin("&", input.clone(), Ex::Num(0x8000_0000));
                    let numeric = bin("&", input, Ex::Num(0x7fff_ffff));
                    let count = amount.clone();
                    let all_bits = bin(">=", count.clone(), Ex::Num(31));
                    let no_bits = bin("==", count.clone(), Ex::Num(0));
                    let shifted_out = Ex::Tern(
                        Box::new(all_bits.clone()),
                        Box::new(numeric.clone()),
                        Box::new(Ex::Tern(
                            Box::new(no_bits.clone()),
                            Box::new(Ex::Num(0)),
                            Box::new(bin(">>", numeric.clone(), bin("-", Ex::Num(31), count.clone()))),
                        )),
                    );
                    let shifted_mask = Ex::Tern(
                        Box::new(all_bits.clone()),
                        Box::new(Ex::Num(0x7fff_ffff)),
                        Box::new(Ex::Tern(
                            Box::new(no_bits),
                            Box::new(Ex::Num(0)),
                            Box::new(bin("-", bin("<<", Ex::Num(1), count.clone()), Ex::Num(1))),
                        )),
                    );
                    let expected_out = Ex::Tern(
                        Box::new(bin("!=", sign.clone(), Ex::Num(0))),
                        Box::new(shifted_mask),
                        Box::new(Ex::Num(0)),
                    );
                    let overflow = bin("!=", shifted_out, expected_out);
                    let shifted = Ex::Tern(
                        Box::new(all_bits),
                        Box::new(Ex::Num(0)),
                        Box::new(bin("&", bin("<<", numeric, count), Ex::Num(0x7fff_ffff))),
                    );
                    let low = Ex::Cast("uint32_t", Box::new(bin("|", sign, shifted)));
                    let result = bin(
                        "|",
                        bin("&", old_destination, Ex::Num(-4_294_967_296)),
                        bin("&", low.clone(), Ex::Num(0xffff_ffff)),
                    );
                    dc.g_wr(st, destination, result, addr);
                    st.flags = Flags::SysZArithmeticShiftLeft {
                        result: Ex::Cast("int32_t", Box::new(low)),
                        width: 4,
                        overflow,
                    };
                    return;
                }
                let input = if base_mn == "srak" {
                    Ex::Cast("int32_t", Box::new(source))
                } else {
                    Ex::Cast("uint32_t", Box::new(source))
                };
                let operator = if base_mn == "sllk" { "<<" } else { ">>" };
                let shifted = bin(operator, input.clone(), amount.clone());
                let low_result = if base_mn == "srak" {
                    let overshift = bin(">>", input.clone(), Ex::Num(31));
                    Ex::Tern(Box::new(bin(">=", amount, Ex::Num(32))), Box::new(overshift), Box::new(shifted))
                } else {
                    Ex::Tern(Box::new(bin(">=", amount, Ex::Num(32))), Box::new(Ex::Num(0)), Box::new(shifted))
                };
                let high = bin("&", old_destination, Ex::Num(-4_294_967_296));
                let low_result = Ex::Cast("uint32_t", Box::new(low_result));
                let result = bin("|", high, bin("&", low_result.clone(), Ex::Num(0xffff_ffff)));
                dc.g_wr(st, destination, result, addr);
                if base_mn == "srak" {
                    st.flags = Flags::Op(Ex::Cast("int32_t", Box::new(low_result)));
                }
            }
        }
        (Fam::SysZ, "rll" | "rllg") if ops.len() >= 3 => {
            let shift = parse_mem(fm, ops, 2).map(|(memory, _)| dc.g_addr(st, &memory))
                .or_else(|| parse_imm(o(2)).map(Ex::Num));
            if let (Some(destination), Some(source), Some(shift)) = (reg(0), reg(1), shift) {
                let word = base_mn == "rll";
                let bit_width = if word { 32 } else { 64 };
                let amount = bin("&", shift, Ex::Num(bit_width - 1));
                let source = dc.g_rd(st, R { i: source.i, w: 8 });
                let input = if word { Ex::Cast("uint32_t", Box::new(source)) } else { source };
                let opposite = bin("&", bin("-", Ex::Num(bit_width), amount.clone()), Ex::Num(bit_width - 1));
                let rotated = bin("|", bin("<<", input.clone(), amount), bin(">>", input, opposite));
                if word {
                    // RLL writes the low word of R1 and preserves its high
                    // word.
                    let old = dc.g_rd(st, R { i: destination.i, w: 8 });
                    let high = bin("&", old, Ex::Num(-4_294_967_296));
                    let low = Ex::Cast("uint32_t", Box::new(rotated));
                    dc.g_wr(st, destination, bin("|", high, low), addr);
                } else {
                    dc.g_wr(st, destination, Ex::Cast("uint64_t", Box::new(rotated)), addr);
                }
            }
        }
        (Fam::SysZ, "sll" | "srl" | "sra") if ops.len() >= 2 => {
            let shift = parse_mem(fm, ops, 1).map(|(memory, _)| dc.g_addr(st, &memory))
                .or_else(|| parse_imm(o(1)).map(Ex::Num));
            if let (Some(destination), Some(shift)) = (reg(0), shift) {
                let old = dc.g_rd(st, R { i: destination.i, w: 8 });
                // SystemZ uses the low six bits of the address as a shift
                // count. For 32-bit operands, counts 32–63 shift all bits
                // out (or replicate the sign for SRA); they are not reduced
                // modulo 32.
                let amount = bin("&", shift, Ex::Num(63));
                let input = match base_mn {
                    "sra" => Ex::Cast("int32_t", Box::new(old.clone())),
                    _ => Ex::Cast("uint32_t", Box::new(old.clone())),
                };
                let operator = if base_mn == "sll" { "<<" } else { ">>" };
                let shifted = bin(operator, input, amount.clone());
                let overshift = if base_mn == "sra" {
                    bin(">>", Ex::Cast("int32_t", Box::new(old.clone())), Ex::Num(31))
                } else {
                    Ex::Num(0)
                };
                let low = Ex::Tern(
                    Box::new(bin(">=", amount, Ex::Num(32))),
                    Box::new(overshift),
                    Box::new(shifted),
                );
                let high = bin("&", old, Ex::Num(0xffff_ffff_0000_0000u64 as i64));
                let result = bin("|", high, bin("&", low.clone(), Ex::Num(0xffff_ffff)));
                if base_mn == "sra" {
                    st.flags = Flags::Op(Ex::Cast("int32_t", Box::new(low)));
                }
                dc.g_wr(st, destination, result, addr);
            }
        }
        (Fam::SysZ, "risbg" | "risbgn" | "risbhg" | "risblg") if ops.len() >= 4 => {
            if let (Some(destination), Some(source), Some(start_field), Some(end_field)) = (
                reg(0), reg(1), parse_imm(o(2)), parse_imm(o(3)),
            ) {
                let rotate = ops.get(4).and_then(|operand| parse_imm(operand)).unwrap_or(0);
                let (start, end, region) = match base_mn {
                    "risbhg" => ((start_field as u8) & 31, (end_field as u8) & 31, 0xffff_ffff_0000_0000u64),
                    "risblg" => (32 | ((start_field as u8) & 31), 32 | ((end_field as u8) & 31), 0x0000_0000_ffff_ffffu64),
                    _ => ((start_field as u8) & 63, (end_field as u8) & 63, u64::MAX),
                };
                let mask = sysz_bit_range_mask(start, end);
                let old = dc.g_rd(st, R { i: destination.i, w: 8 });
                let value = dc.g_rd(st, R { i: source.i, w: 8 });
                let amount = Ex::Num(rotate & 63);
                let reverse = bin("&", bin("-", Ex::Num(64), amount.clone()), Ex::Num(63));
                let rotated = bin("|", bin("<<", value.clone(), amount), bin(">>", value, reverse));
                let selected = bin("&", rotated, Ex::Num(mask as i64));
                let zero_remaining = (end_field as u8 & 0x80) != 0;
                let preserved = if zero_remaining { bin("&", old.clone(), Ex::Num(!(region as i64))) }
                    else { bin("&", old, Ex::Num(!(mask as i64))) };
                let result = bin("|", preserved, selected);
                dc.g_wr(st, destination, result.clone(), addr);
                if base_mn == "risbg" {
                    st.flags = Flags::Cmp(Ex::Cast("int64_t", Box::new(result)), Ex::Num(0));
                }
            }
        }
        (Fam::SysZ, "rnsbg" | "rosbg" | "rxsbg") if ops.len() >= 4 => {
            if let (Some(destination), Some(source), Some(start_field), Some(end_field)) = (
                reg(0), reg(1), parse_imm(o(2)), parse_imm(o(3)),
            ) {
                let rotate = ops.get(4).and_then(|operand| parse_imm(operand)).unwrap_or(0);
                let start = (start_field as u8) & 63;
                let end = (end_field as u8) & 63;
                let mask = sysz_bit_range_mask(start, end);
                let old = dc.g_rd(st, R { i: destination.i, w: 8 });
                let value = dc.g_rd(st, R { i: source.i, w: 8 });
                let amount = Ex::Num(rotate & 63);
                let reverse = bin("&", bin("-", Ex::Num(64), amount.clone()), Ex::Num(63));
                let rotated = bin("|", bin("<<", value.clone(), amount), bin(">>", value, reverse));
                let selected = bin("&", rotated, Ex::Num(mask as i64));
                let operation = match base_mn {
                    "rnsbg" => "&", "rosbg" => "|", _ => "^",
                };
                let selected_result = bin("&", bin(operation, old.clone(), selected), Ex::Num(mask as i64));
                if start_field as u8 & 0x80 == 0 {
                    let preserved = bin("&", old, Ex::Num(!(mask as i64)));
                    dc.g_wr(st, destination, bin("|", preserved, selected_result.clone()), addr);
                }
                st.flags = Flags::SysZLogicalResult { result: selected_result };
            }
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
        (Fam::SysZ, "lmd") if ops.len() >= 4 => {
            if let (Some(first), Some(last), Some((low_memory, _)), Some((high_memory, _))) = (
                reg(0), reg(1), parse_mem(fm, ops, 2), parse_mem(fm, ops, 3),
            ) {
                // LMD reads both address operands before changing any GPR,
                // because either address can use a register in the range.
                let low_base = dc.g_addr(st, &low_memory);
                let high_base = dc.g_addr(st, &high_memory);
                for (slot, register) in sysz_register_range(first.i, last.i).into_iter().enumerate() {
                    let offset = Ex::Num((slot as i64) * 4);
                    let low_address = bin("+", low_base.clone(), offset.clone());
                    let high_address = bin("+", high_base.clone(), offset);
                    let (low_location, _) = dc.g_mem_at(low_address, 4);
                    let (high_location, _) = dc.g_mem_at(high_address, 4);
                    let low = Ex::Cast("uint32_t", Box::new(low_location));
                    let high = bin("<<", Ex::Cast("uint64_t", Box::new(high_location)), Ex::Num(32));
                    dc.g_wr(st, R { i: register, w: 8 }, bin("|", high, low), addr);
                }
            }
        }
        (Fam::SysZ, "lm" | "lmy" | "lmh" | "stm" | "stmy" | "stmh") if ops.len() >= 3 => {
            if let (Some(first), Some(last), Some((memory, _))) = (reg(0), reg(1), parse_mem(fm, ops, 2)) {
                let registers = sysz_register_range(first.i, last.i);
                let is_load = matches!(base_mn, "lm" | "lmy" | "lmh");
                let high_word = matches!(base_mn, "lmh" | "stmh");
                let base = is_load.then(|| dc.g_addr(st, &memory));
                for (slot, register) in registers.into_iter().enumerate() {
                    let offset = (slot as i64) * 4;
                    if let Some(base) = &base {
                        let address = bin("+", base.clone(), Ex::Num(offset));
                        let destination = R { i: register, w: 8 };
                        if let Some(frame_offset) = frame_off(&address) {
                            if dc.spills.contains(&frame_offset) && dc.g_is_spill_reg(destination) { continue; }
                        }
                        let (location, _) = dc.g_mem_at(address, 4);
                        let old = dc.g_rd(st, destination);
                        if high_word {
                            let low = bin("&", old, Ex::Num(0xffff_ffff));
                            let high = bin("<<", Ex::Cast("uint64_t", Box::new(location)), Ex::Num(32));
                            dc.g_wr(st, destination, bin("|", low, high), addr);
                        } else {
                            let high = bin("&", old, Ex::Num(-4_294_967_296));
                            let low = Ex::Cast("uint32_t", Box::new(location));
                            dc.g_wr(st, destination, bin("|", high, low), addr);
                        }
                    } else {
                        let mem = M { disp: memory.disp.saturating_add(offset), ..memory.clone()};
                        let source = R { i: register, w: 8 };
                        let raw = dc.g_rd(st, source);
                        let value = if high_word {
                            Ex::Cast("uint32_t", Box::new(bin(">>", raw, Ex::Num(32))))
                        } else {
                            // The four-byte lvalue truncates the value; keep
                            // the source expression unwrapped so stack-save
                            // recognition can still identify untouched GPRs.
                            raw
                        };
                        dc.g_store(st, value, Some(source), &mem, 4, addr);
                    }
                }
            }
        }
        (Fam::SysZ, "lmg" | "stmg") if ops.len() >= 3 => {
            if let (Some(first), Some(last), Some((memory, _))) = (reg(0), reg(1), parse_mem(fm, ops, 2)) {
                let registers = sysz_register_range(first.i, last.i);
                if base_mn == "lmg" {
                    // LMG computes its base address before changing any register;
                    // this matters when the base register is part of the range.
                    let base = dc.g_addr(st, &memory);
                    for (slot, register) in registers.into_iter().enumerate() {
                        let address = bin("+", base.clone(), Ex::Num((slot as i64) * 8));
                        dc.g_load_at(st, Some(R { i: register, w: 8 }), address, 8, false, addr);
                    }
                } else {
                    for (slot, register) in registers.into_iter().enumerate() {
                        let mem = M { disp: memory.disp.saturating_add((slot as i64) * 8), ..memory.clone()};
                        let source = R { i: register, w: 8 };
                        let value = dc.g_rd(st, source);
                        dc.g_store(st, value, Some(source), &mem, 8, addr);
                    }
                }
            }
        }
        (Fam::SysZ, "mvc") if ops.len() >= 2 => {
            if let (Some((destination, _)), Some((source, _)), Some(length)) =
                (parse_mem(fm, ops, 0), parse_mem(fm, ops, 1), ops.first().and_then(|op| sysz_ss_length(op)))
            {
                let destination = dc.g_addr(st, &destination);
                let source = dc.g_addr(st, &source);
                st.stmts.push((addr, Stmt::Expr(Ex::Call(
                    Box::new(var("__sysz_mvc")),
                    vec![destination, source, Ex::Num(i64::from(length))],
                ))));
            }
        }
        (Fam::SysZ, "mvn" | "mvz" | "tr") if ops.len() >= 2 => {
            if let (Some((destination, _)), Some((source_or_table, _)), Some(length)) =
                (parse_mem(fm, ops, 0), parse_mem(fm, ops, 1), ops.first().and_then(|op| sysz_ss_length(op)))
            {
                let destination = dc.g_addr(st, &destination);
                let source_or_table = dc.g_addr(st, &source_or_table);
                st.stmts.push((addr, Stmt::Expr(Ex::Call(
                    Box::new(var(&format!("__sysz_{base_mn}"))),
                    vec![destination, source_or_table, Ex::Num(i64::from(length))],
                ))));
            }
        }
        (Fam::SysZ, "clc") if ops.len() >= 2 => {
            if let (Some((left, _)), Some((right, _)), Some(length)) =
                (parse_mem(fm, ops, 0), parse_mem(fm, ops, 1), ops.first().and_then(|op| sysz_ss_length(op)))
            {
                let left = dc.g_addr(st, &left);
                let right = dc.g_addr(st, &right);
                let compared = Ex::Call(Box::new(var("memcmp")), vec![left, right, Ex::Num(i64::from(length))]);
                let snapshot = var(&format!("sysz_cc_{addr:x}"));
                st.stmts.push((addr, Stmt::Assign(snapshot.clone(), compared)));
                st.flags = Flags::Cmp(snapshot, Ex::Num(0));
            }
        }
        (Fam::SysZ, "nc" | "oc" | "xc") if ops.len() >= 2 => {
            if let (Some((destination, _)), Some((source, _)), Some(length)) =
                (parse_mem(fm, ops, 0), parse_mem(fm, ops, 1), ops.first().and_then(|op| sysz_ss_length(op)))
            {
                let destination = dc.g_addr(st, &destination);
                let source = dc.g_addr(st, &source);
                let count = Ex::Num(i64::from(length));
                // This intrinsic performs the bytewise storage operation and
                // returns 0 when the complete destination field is zero, else 1.
                let result = Ex::Call(Box::new(var(&format!("__sysz_{base_mn}"))), vec![destination, source, count]);
                let snapshot = var(&format!("sysz_cc_{addr:x}"));
                st.stmts.push((addr, Stmt::Assign(snapshot.clone(), result)));
                st.flags = Flags::SysZLogicalResult { result: snapshot };
            }
        }
        (Fam::SysZ, "trt") if ops.len() >= 2 => {
            if let (Some((field, _)), Some((table, _)), Some(length)) =
                (parse_mem(fm, ops, 0), parse_mem(fm, ops, 1), ops.first().and_then(|op| sysz_ss_length(op)))
            {
                let field = dc.g_addr(st, &field);
                let table = dc.g_addr(st, &table);
                let result = var(&format!("sysz_trt_result_{addr:x}"));
                st.stmts.push((addr, Stmt::Assign(result.clone(), Ex::Call(
                    Box::new(var("__sysz_trt")),
                    vec![field, table, Ex::Num(i64::from(length))],
                ))));
                let found = Ex::Call(Box::new(var("__sysz_trt_found")), vec![result.clone()]);
                if let Some(register) = parse_reg(fm, "r1") {
                    let old = dc.g_rd(st, register);
                    let address = Ex::Call(Box::new(var("__sysz_trt_address")), vec![result.clone()]);
                    dc.g_wr(st, register, Ex::Tern(Box::new(found.clone()), Box::new(address), Box::new(old)), addr);
                }
                if let Some(register) = parse_reg(fm, "r2") {
                    let old = dc.g_rd(st, register);
                    let high = bin("&", old.clone(), Ex::Num(-256));
                    let function = Ex::Call(Box::new(var("__sysz_trt_function")), vec![result.clone()]);
                    let updated = bin("|", high, Ex::Cast("uint8_t", Box::new(function)));
                    dc.g_wr(st, register, Ex::Tern(Box::new(found), Box::new(updated), Box::new(old)), addr);
                }
                st.flags = Flags::SysZTranslateTest { result };
            }
        }
        (Fam::SysZ, "cli") if ops.len() >= 2 => {
            if let (Some((memory, _)), Some(immediate)) = (parse_mem(fm, ops, 0), parse_imm(o(1))) {
                let value = dc.g_mem(st, &memory, 1).0;
                st.flags = Flags::UCmp(
                    Ex::Cast("uint8_t", Box::new(value)),
                    Ex::Cast("uint8_t", Box::new(Ex::Num(immediate))),
                );
            }
        }
        (Fam::SysZ, "tm" | "tmy") if ops.len() >= 2 => {
            if let (Some((memory, _)), Some(mask)) = (parse_mem(fm, ops, 0), parse_imm(o(1))) {
                let value = dc.g_mem(st, &memory, 1).0;
                let result = Ex::Call(Box::new(var("__sysz_test_mask_cc")), vec![
                    Ex::Cast("uint8_t", Box::new(value)),
                    Ex::Cast("uint8_t", Box::new(Ex::Num(mask))),
                ]);
                let snapshot = var(&format!("sysz_cc_{addr:x}"));
                st.stmts.push((addr, Stmt::Assign(snapshot.clone(), result)));
                st.flags = Flags::SysZTestMask { result: snapshot, cc2_possible: false };
            }
        }
        (Fam::SysZ, "tmhh" | "tmhl" | "tmlh" | "tmll" | "tmh" | "tml") if ops.len() >= 2 => {
            if let (Some(_register), Some(mask)) = (reg(0), parse_imm(o(1))) {
                let shift = match base_mn { "tmhh" => 48, "tmhl" => 32, "tmlh" | "tmh" => 16, _ => 0 };
                let value = dc.g_val(st, o(0), None);
                let word = bin("&", bin(">>", value, Ex::Num(shift)), Ex::Num(0xffff));
                let result = Ex::Call(Box::new(var("__sysz_test_mask16_cc")), vec![
                    Ex::Cast("uint16_t", Box::new(word)),
                    Ex::Cast("uint16_t", Box::new(Ex::Num(mask))),
                ]);
                let snapshot = var(&format!("sysz_cc_{addr:x}"));
                st.stmts.push((addr, Stmt::Assign(snapshot.clone(), result)));
                st.flags = Flags::SysZTestMask { result: snapshot, cc2_possible: true };
            }
        }
        (Fam::SysZ, "icm" | "icmy" | "icmh") if ops.len() >= 3 => {
            if let (Some(destination), Some(mask), Some((memory, _))) = (reg(0), parse_imm(o(1)), parse_mem(fm, ops, 2)) {
                let mask = (mask as u8) & 0x0f;
                let high_half = base_mn == "icmh";
                let mut value = dc.g_rd(st, R { i: destination.i, w: 8 });
                let base = dc.g_addr(st, &memory);
                let mut byte_offset = 0_i64;
                let mut inserted = Vec::new();
                for slot in 0..4_u32 {
                    if mask & (1 << (3 - slot)) == 0 { continue; }
                    let address = if byte_offset == 0 { base.clone() } else { bin("+", base.clone(), Ex::Num(byte_offset)) };
                    let (loaded, _) = dc.g_mem_at(address, 1);
                    let byte = var(&format!("sysz_icm_byte_{addr:x}_{slot}"));
                    st.stmts.push((addr, Stmt::Assign(byte.clone(), loaded)));
                    let shift = if high_half { 56 - slot * 8 } else { 24 - slot * 8 };
                    let clear = !(0xff_i64 << shift);
                    let inserted_byte = bin("<<", Ex::Cast("uint64_t", Box::new(byte.clone())), Ex::Num(i64::from(shift)));
                    value = bin("|", bin("&", value, Ex::Num(clear)), inserted_byte);
                    inserted.push(byte);
                    byte_offset += 1;
                }
                dc.g_wr(st, destination, value, addr);
                let mut cc_args = vec![Ex::Num(i64::from(mask))];
                cc_args.extend(inserted);
                let snapshot = var(&format!("sysz_cc_{addr:x}"));
                st.stmts.push((addr, Stmt::Assign(snapshot.clone(), Ex::Call(Box::new(var("__sysz_icm_cc")), cc_args))));
                st.flags = Flags::SysZTestMask { result: snapshot, cc2_possible: true };
            }
        }
        (Fam::SysZ, m) if sysz_load_shape(m).is_some() || sysz_reverse_load_width(m).is_some() => {
            if let (Some((memory, _)), Some(destination)) = (parse_mem(fm, ops, 1), reg(0)) {
                let (width, signed, preserve_high) = sysz_load_shape(m).unwrap_or_else(|| (sysz_reverse_load_width(m).expect("guarded SystemZ byte-reverse load"), false, true));
                let reverse = sysz_reverse_load_width(m).is_some();
                if preserve_high {
                    let old = dc.g_rd(st, R { i: destination.i, w: 8 });
                    let address = dc.g_addr(st, &memory);
                    let (lv, _) = dc.g_mem_at(address, width);
                    let lv = if reverse { sysz_reverse_bytes(lv, width) } else { lv };
                    let loaded = if signed && width < 4 {
                        Ex::Cast(match width { 1 => "int8_t", _ => "int16_t" }, Box::new(lv))
                    } else { lv };
                    let high_mask = if reverse { -1_i64 << (u32::from(width) * 8) } else { -4_294_967_296 };
                    let high = bin("&", old, Ex::Num(high_mask));
                    let low_type = match width { 1 => "uint8_t", 2 => "uint16_t", _ => "uint32_t" };
                    let low = Ex::Cast(low_type, Box::new(loaded));
                    dc.g_wr(st, destination, bin("|", high, low), addr);
                    dc.g_writeback(st, &memory, addr);
                } else {
                    if reverse {
                        let address = dc.g_addr(st, &memory);
                        let (lv, _) = dc.g_mem_at(address, width);
                        dc.g_wr(st, destination, sysz_reverse_bytes(lv, width), addr);
                        dc.g_writeback(st, &memory, addr);
                    } else {
                        dc.g_load(st, Some(destination), &memory, width, signed, addr);
                    }
                }
            }
        }
        (Fam::SysZ, "ic" | "icy") if ops.len() >= 2 => {
            if let (Some(destination), Some((memory, _))) = (reg(0), parse_mem(fm, ops, 1)) {
                let old = dc.g_rd(st, R { i: destination.i, w: 8 });
                let address = dc.g_addr(st, &memory);
                let (loaded, _) = dc.g_mem_at(address, 1);
                let high = bin("&", old, Ex::Num(-256));
                let low = Ex::Cast("uint8_t", Box::new(loaded));
                dc.g_wr(st, destination, bin("|", high, low), addr);
            }
        }
        (Fam::SysZ, m) if sysz_load_test_shape(m).is_some() => {
            if let (Some(destination), Some((memory, _))) = (reg(0), parse_mem(fm, ops, 1)) {
                let (width, signed, preserve_high) = sysz_load_test_shape(m).expect("guarded SystemZ load-and-test mnemonic");
                if preserve_high {
                    let old = dc.g_rd(st, R { i: destination.i, w: 8 });
                    let address = dc.g_addr(st, &memory);
                    let (lv, _) = dc.g_mem_at(address, width);
                    let high = bin("&", old, Ex::Num(-4_294_967_296));
                    let low = Ex::Cast("uint32_t", Box::new(Ex::Cast("int32_t", Box::new(lv.clone()))));
                    dc.g_wr(st, destination, bin("|", high, low), addr);
                    dc.g_writeback(st, &memory, addr);
                } else {
                    dc.g_load(st, Some(destination), &memory, width, signed, addr);
                }
                let value = dc.g_rd(st, R { i: destination.i, w: 8 });
                let compared = if preserve_high { Ex::Cast("int32_t", Box::new(value)) } else { value };
                st.flags = Flags::Cmp(compared, Ex::Num(0));
            }
        }
        (Fam::SysZ, "ms" | "msy" | "msg" | "msgf") if ops.len() >= 2 => {
            if let (Some(destination), Some((memory, _))) = (reg(0), parse_mem(fm, ops, 1)) {
                let full = dc.g_rd(st, R { i: destination.i, w: 8 });
                let width = if matches!(base_mn, "ms" | "msy" | "msgf") { 4 } else { 8 };
                let rhs_raw = dc.g_mem(st, &memory, width).0;
                let result = if width == 4 && base_mn != "msgf" {
                    let lhs = Ex::Cast("uint32_t", Box::new(full.clone()));
                    let rhs = Ex::Cast("uint32_t", Box::new(rhs_raw));
                    let low = bin("*", lhs, rhs);
                    let high = bin("&", full, Ex::Num(-4_294_967_296));
                    bin("|", high, bin("&", low, Ex::Num(0xffff_ffff)))
                } else {
                    let lhs = Ex::Cast("uint64_t", Box::new(full));
                    let rhs = if base_mn == "msgf" {
                        Ex::Cast("uint64_t", Box::new(Ex::Cast("int32_t", Box::new(rhs_raw))))
                    } else { Ex::Cast("uint64_t", Box::new(rhs_raw)) };
                    bin("*", lhs, rhs)
                };
                dc.g_wr(st, destination, result, addr);
            }
        }
        (Fam::SysZ, "stcm" | "stcmy" | "stcmh") if ops.len() >= 3 => {
            if let (Some(source), Some(mask), Some((memory, _))) = (reg(0), parse_imm(o(1)), parse_mem(fm, ops, 2)) {
                let mask = (mask as u8) & 0x0f;
                let high_half = base_mn == "stcmh";
                let value = dc.g_rd(st, source);
                let mut byte_offset = 0_i64;
                for slot in 0..4_u32 {
                    if mask & (1 << (3 - slot)) == 0 { continue; }
                    let shift = if high_half { 56 - slot * 8 } else { 24 - slot * 8 };
                    let address = M { disp: memory.disp.saturating_add(byte_offset), ..memory.clone()};
                    let byte = Ex::Cast("uint8_t", Box::new(bin(">>", value.clone(), Ex::Num(i64::from(shift)))));
                    dc.g_store(st, byte, None, &address, 1, addr);
                    byte_offset += 1;
                }
            }
        }
        (Fam::SysZ, "ni" | "niy" | "oi" | "oiy" | "xi" | "xiy") if ops.len() >= 2 => {
            if let (Some((memory, _)), Some(immediate)) = (parse_mem(fm, ops, 0), parse_imm(o(1))) {
                let old = Ex::Cast("uint8_t", Box::new(dc.g_mem(st, &memory, 1).0));
                let imm = Ex::Cast("uint8_t", Box::new(Ex::Num(immediate)));
                let operator = match base_mn {
                    "ni" | "niy" => "&",
                    "oi" | "oiy" => "|",
                    _ => "^",
                };
                let snapshot = var(&format!("sysz_byte_result_{addr:x}"));
                let result = Ex::Cast("uint8_t", Box::new(bin(operator, old, imm)));
                st.stmts.push((addr, Stmt::Assign(snapshot.clone(), result)));
                dc.g_store(st, snapshot.clone(), None, &memory, 1, addr);
                st.flags = Flags::SysZLogicalResult { result: snapshot };
            }
        }
        (Fam::SysZ, "mvi" | "mviy") if ops.len() >= 2 => {
            if let (Some((memory, _)), Some(immediate)) = (parse_mem(fm, ops, 0), parse_imm(o(1))) {
                dc.g_store(st, Ex::Cast("uint8_t", Box::new(Ex::Num(immediate))), None, &memory, 1, addr);
            }
        }
        (Fam::SysZ, m) if matches!(m, "st" | "sty" | "stg" | "stc" | "sth" | "strvh" | "strv" | "strvg") => {
            if let Some((memory, _)) = parse_mem(fm, ops, 1) {
                let source = reg(0);
                let value = source.map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                let width = match m { "stc" => 1, "sth" => 2, "st" | "sty" => 4, _ => 8 };
                let width = match m { "strvh" => 2, "strv" => 4, _ => width };
                let value = if matches!(m, "strvh" | "strv" | "strvg") { sysz_reverse_bytes(value, width) } else { value };
                dc.g_store(st, value, source, &memory, width, addr);
            }
        }
        (Fam::SysZ, m) if matches!(m, "ste" | "stey" | "std" | "stdy") => {
            if let (Some(source), Some((memory, _))) = (reg(0), parse_mem(fm, ops, 1)) {
                let single = matches!(base_mn, "ste" | "stey");
                let ty = if single { "float" } else { "double" };
                let width = if single { 4 } else { 8 };
                let value = Ex::Cast(ty, Box::new(dc.g_rd(st, source)));
                dc.g_store(st, value, Some(source), &memory, width, addr);
            }
        }
        (Fam::SysZ, m) if matches!(m, "sqebr" | "sqeb" | "sqdbr" | "sqdb") && ops.len() >= 2 => {
            if let Some(destination) = reg(0) {
                let single = matches!(base_mn, "sqebr" | "sqeb");
                let ty = if single { "float" } else { "double" };
                let source = if let Some((memory, _)) = parse_mem(fm, ops, 1) {
                    dc.g_mem(st, &memory, if single { 4 } else { 8 }).0
                } else { dc.g_val(st, o(1), None) };
                let sqrt = if single { "sqrtf" } else { "sqrt" };
                dc.g_wr(st, destination, Ex::Cast(ty, Box::new(Ex::Call(Box::new(var(sqrt)), vec![Ex::Cast(ty, Box::new(source))]))), addr);
            }
        }
        (Fam::SysZ, "lay" | "la") if ops.len() >= 2 => {
            if let (Some((memory, _)), Some(destination)) = (parse_mem(fm, ops, 1), reg(0)) {
                let value = dc.g_addr(st, &memory);
                dc.g_wr(st, destination, value, addr);
            }
        }
        (Fam::SysZ, "a" | "ah" | "ahy" | "ag" | "agh" | "agf" | "s" | "sh" | "shy" | "sg" | "sgh" | "sgf" | "slg" | "slgf" | "al" | "alg" | "algf" | "ng" | "og" | "xg") if ops.len() >= 2 => {
            if let (Some(destination), Some((memory, _))) = (reg(0), parse_mem(fm, ops, 1)) {
                let (width, signed, operator) = match base_mn {
                    "ah" | "ahy" | "agh" => (2, true, "+"),
                    "sh" | "shy" | "sgh" => (2, true, "-"),
                    "ag" | "sg" | "slg" | "alg" | "ng" | "og" | "xg" => (8, false, match base_mn {
                        "ag" => "+", "sg" | "slg" => "-", "alg" => "+", "ng" => "&", "og" => "|", _ => "^",
                    }),
                    "agf" | "sgf" => (4, true, if base_mn == "agf" { "+" } else { "-" }),
                    "slgf" | "algf" => (4, false, if base_mn == "slgf" { "-" } else { "+" }),
                    "a" | "s" | "al" => (4, base_mn != "al", if base_mn == "s" { "-" } else { "+" }),
                    _ => unreachable!("guarded SystemZ memory arithmetic mnemonic"),
                };
                let left_full = dc.g_rd(st, R { i: destination.i, w: 8 });
                let word_result = matches!(base_mn, "a" | "ah" | "ahy" | "s" | "sh" | "shy" | "al");
                let left = if word_result {
                    Ex::Cast(if signed { "int32_t" } else { "uint32_t" }, Box::new(left_full.clone()))
                } else if matches!(base_mn, "slg" | "alg" | "slgf" | "algf") {
                    Ex::Cast("uint64_t", Box::new(left_full.clone()))
                } else if matches!(base_mn, "ag" | "agf" | "sg" | "sgf") {
                    Ex::Cast("int64_t", Box::new(left_full.clone()))
                } else { left_full.clone() };
                let mut right = dc.g_mem(st, &memory, width).0;
                if signed {
                    right = Ex::Cast(if width == 2 { "int16_t" } else { "int32_t" }, Box::new(right));
                } else if width == 8 && matches!(base_mn, "slg" | "alg") {
                    right = Ex::Cast("uint64_t", Box::new(right));
                } else if width == 8 && matches!(base_mn, "sg" | "ag") {
                    right = Ex::Cast("int64_t", Box::new(right));
                } else if width == 4 && (destination.w == 8 || matches!(base_mn, "al" | "slgf" | "algf")) {
                    right = Ex::Cast("uint32_t", Box::new(right));
                }
                let mut result = bin(operator, left.clone(), right.clone());
                let flags_result = if word_result { Ex::Cast("int32_t", Box::new(result.clone())) } else { result.clone() };
                if word_result {
                    let high = bin("&", left_full, Ex::Num(0xffff_ffff_0000_0000u64 as i64));
                    result = bin("|", high, bin("&", result, Ex::Num(0xffff_ffff)));
                }
                dc.g_wr(st, destination, result, addr);
                st.flags = if matches!(base_mn, "al" | "alg" | "algf") {
                    Flags::SysZLogicalAdd { lhs: left, rhs: right, result: flags_result, width: if word_result { 4 } else { 8 } }
                } else if matches!(base_mn, "slg" | "slgf") {
                    Flags::SysZLogicalSub { lhs: left, rhs: right, result: flags_result, width: 8 }
                } else if matches!(base_mn, "a" | "ah" | "ahy" | "agh" | "ag" | "agf" | "s" | "sh" | "shy" | "sgh" | "sg" | "sgf") {
                    Flags::SysZSignedArithmetic { lhs: left, rhs: right, result: flags_result, width: if word_result { 4 } else { 8 }, subtract: operator == "-" }
                } else {
                    Flags::Op(flags_result)
                };
            }
        }
        (Fam::Sparc, m) if matches!(m, "ld" | "ldx" | "lduw" | "ldsw" | "ldub" | "lduh" | "ldsb" | "ldsh" | "ldd") => {
            if let Some((memory, _)) = parse_mem(fm, ops, 1) {
                let width = match m { "ldub" | "ldsb" => 1, "lduh" | "ldsh" => 2, "lduw" | "ldsw" => 4, "ldd" => 8, _ => reg(0).map(|r| r.w).unwrap_or(4) };
                dc.g_load(st, reg(0), &memory, width, matches!(m, "ldsb" | "ldsh" | "ldsw"), addr);
            }
        }
        (Fam::Sparc, m) if matches!(m, "st" | "stx" | "stb" | "sth" | "std") => {
            if let Some((memory, _)) = parse_mem(fm, ops, 1) {
                let source = reg(0);
                let value = source.map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                let width = match m { "stb" => 1, "sth" => 2, "std" => 8, _ => source.map(|r| r.w).unwrap_or(4) };
                dc.g_store(st, value, source, &memory, width, addr);
            }
        }
        (Fam::A64, "ldp" | "stp") | (Fam::A32, "ldrd" | "strd") => {
            let is_load = base_mn.starts_with("ld");
            let (r1, r2) = (reg(0), reg(1));
            if let Some((m, _)) = parse_mem(fm, ops, 2) {
                let size = r1.map(|r| r.w).unwrap_or(8);
                let m2 = M { disp: m.disp + size as i64, pre: false, post: None, ..m.clone()};
                if is_load {
                    let m1 = M { pre: false, post: None, ..m.clone()};
                    dc.g_load(st, r1, &m1, size, false, addr);
                    dc.g_load(st, r2, &m2, size, false, addr);
                    dc.g_writeback(st, &m, addr);
                } else {
                    let v1 = r1.map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                    let v2 = r2.map(|r| dc.g_rd(st, r)).unwrap_or(Ex::Num(0));
                    let m1 = M { pre: false, post: None, ..m.clone()};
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
