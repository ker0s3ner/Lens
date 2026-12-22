"""Check fixed-offset Rust tagged variants against compiler-emitted DWARF."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--rustc", default="rustc")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-rust-variants-") as directory:
        root = Path(directory)
        source = root / "probe.rs"
        source.write_text("""
#![crate_type = "lib"]
#[repr(C, u8)]
pub enum Message { Empty, Count(i32), Pair { x: u16, y: u32 } }
#[repr(C)]
pub struct Niche { pub x: u32, pub y: std::num::NonZeroU32 }
#[no_mangle] pub fn read_niche(x: &Option<Niche>) -> u32 {
    match x { Some(n) => n.x + n.y.get(), None => 0 }
}
#[repr(C, i16)]
pub enum Signed { Neg(i32) = -3, Pos(u8) = 7 }
#[no_mangle] pub fn read_optional(x: Option<&u32>) -> u32 {
    match x { Some(value) => *value, None => 0 }
}
#[no_mangle] pub fn read_signed(x: &Signed) -> i32 {
    match x { Signed::Neg(v) => *v, Signed::Pos(v) => *v as i32 }
}
#[no_mangle] #[inline(never)]
pub fn read(m: &Message) -> i32 {
    match m {
        Message::Empty => 0,
        Message::Count(n) => *n,
        Message::Pair { x, y } => *x as i32 + *y as i32,
    }
}
""")
        for opt in (0, 1, 2):
            obj = root / f"probe{opt}.o"
            subprocess.run([args.rustc, "--crate-name", "lens_variant", "-C", "debuginfo=2",
                            "-C", f"opt-level={opt}", "--emit=obj", str(source), "-o", str(obj)], check=True)
            report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
            records = {row["name"]: row for row in report["debug_type_records"]}
            name = "lens_variant::Message"
            parent = records[name]
            union = records[name + "__variants"]
            tag = records[name + "__tag_type"]
            assert parent["fields"][0]["ty"] == "union " + name + "__variants", parent
            assert union["is_union"] and all(field["off"] == 0 for field in union["fields"]), union
            assert {v["name"]: v["value"] for v in tag["enum_values"]} == {"Empty": 0, "Count": 1, "Pair": 2}, tag
            assert tag["size"] == 1 and parent["size"] == union["size"] == 12, (parent, union, tag)
            assert records[name + "::Empty"]["size"] == 12
            assert [(f["name"], f["off"]) for f in records[name + "::Count"]["fields"]] == [("__0", 4)]
            assert [(f["name"], f["off"]) for f in records[name + "::Pair"]["fields"]] == [("x", 4), ("y", 8)]
            signed = records["lens_variant::Signed__tag_type"]
            assert signed["size"] == 2, signed
            assert {v["name"]: v["value"] for v in signed["enum_values"]} == {"Neg": -3, "Pos": 7}, signed
            offset_name = "Option<lens_variant::Niche>"
            offset_views = records[offset_name + "__variants"]
            offset_tag = records[offset_name + "__tag_view"]
            assert offset_views["is_union"] and all(f["off"] == 0 for f in offset_views["fields"]), offset_views
            assert [(f["name"], f["off"], f["size"]) for f in offset_tag["fields"]] == [("__tag", 4, 4)], offset_tag
            assert records[offset_name + "__tag_type"]["enum_values"] == [{"name": "None", "value": 0}]
            niche_name = "core::option::Option<&u32>"
            niche = records[niche_name + "__variants"]
            views = {field["name"]: field for field in niche["fields"]}
            assert niche["is_union"] and views["__tag"]["ty"] == "u64", niche
            assert {"None", "Some"} <= views.keys(), niche
            assert records[niche_name + "__tag_type"]["enum_values"] == [{"name": "None", "value": 0}], niche
    print("Rust tagged variant layouts passed")


if __name__ == "__main__":
    main()
