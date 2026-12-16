//! Local stdio MCP server for Lens binary analysis and per-file annotations.
//!
//! Run `lens mcp /path/to/program` and register that command with Codex or
//! Claude Code. The server never starts a network listener and writes protocol
//! messages only to stdout. Annotation tools update Lens project notes, never
//! the executable bytes.

use crate::{analysis, app, decomp, detect, loader, protos, store};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::{atomic::AtomicU32, Arc};

struct Session {
    bin: loader::Binary,
    an: analysis::Analysis,
    det: detect::Detection,
    names: std::collections::HashMap<u64, (String, analysis::NameKind)>,
    ann: store::Annotations,
    types: Vec<crate::types::StructDef>,
    /// Folder shared with a running Lens window; None for a stand-alone server.
    bridge: Option<PathBuf>,
}

impl Session {
    fn new(path: &str) -> Result<Self, String> {
        let bin = loader::load(path)?;
        let ann = store::load_annotations(&bin.path, bin.file_size);
        let mut types = bin.debug_structs.clone();
        for user_type in &ann.structs {
            if let Some(existing) = types.iter_mut().find(|ty| ty.name == user_type.name) {
                *existing = user_type.clone();
            } else {
                types.push(user_type.clone());
            }
        }
        types.sort_by(|left, right| left.name.to_lowercase().cmp(&right.name.to_lowercase()));
        protos::set_user(&format!("{}\n{}", bin.debug_protos, ann.protos));
        let an = analysis::analyze(
            &bin,
            &analysis::Settings {
                min_string_len: 5,
                extra_functions: ann.functions.clone(),
                data_defs: ann.data_defs.clone(),
            },
            Arc::new(AtomicU32::new(0)),
        );
        let det = detect::detect(&bin, &an);
        let names = app::build_names(&an, &ann, &det, &bin);
        Ok(Self {
            bin,
            an,
            det,
            names,
            ann,
            types,
            bridge: None,
        })
    }

    /// The window may have changed notes since this server started.
    fn reload_notes(&mut self) {
        let ann = store::load_annotations(&self.bin.path, self.bin.file_size);
        let mut types = self.bin.debug_structs.clone();
        for user_type in &ann.structs {
            types.retain(|ty| ty.name != user_type.name);
            types.push(user_type.clone());
        }
        types.sort_by(|left, right| left.name.to_lowercase().cmp(&right.name.to_lowercase()));
        protos::set_user(&format!("{}\n{}", self.bin.debug_protos, ann.protos));
        self.names = app::build_names(&self.an, &ann, &self.det, &self.bin);
        self.types = types;
        self.ann = ann;
    }

    fn tell_window(&self, command: Value) -> Result<(), String> {
        let dir = self.bridge.as_ref().ok_or("no Lens window is connected")?;
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("commands.jsonl"))
            .map_err(|_| "the Lens window is no longer waiting for this request")?;
        writeln!(file, "{command}").map_err(|error| error.to_string())
    }

    fn call(&mut self, name: &str, args: &Value) -> Result<String, String> {
        if self.bridge.is_some() { self.reload_notes(); }
        match name {
            "lens_get_app_state" => {
                let dir = self.bridge.as_ref().ok_or("no Lens window is connected")?;
                std::fs::read_to_string(dir.join("state.json")).map_err(|_| "the Lens window has not reported its state".into())
            }
            "lens_goto" => {
                let target = args.get("address").and_then(Value::as_str).ok_or("address is required")?;
                let address = self.names.iter().find(|(_, value)| value.0 == target).map(|(address, _)| *address)
                    .map_or_else(|| parse_addr(target), Ok)?;
                if !self.bin.is_mapped(address) { return Err("address is not mapped in the loaded binary".into()); }
                let view = args.get("view").and_then(Value::as_str);
                self.tell_window(json!({"op":"goto","address":address,"view":view}))?;
                Ok(json!({"address":format!("0x{address:X}"),"shown":true}).to_string())
            }
            "lens_get_binary_info" => Ok(serde_json::to_string_pretty(&json!({
                "file": self.bin.file_name, "path": self.bin.path, "format": self.det.kind,
                "architecture": self.det.arch, "bits": self.det.bits, "entry_point": self.det.main.as_ref().map(|x| x.0).or(self.bin.entry),
                "sha256": self.det.sha256, "function_count": self.an.functions.values().filter(|f| f.kind != analysis::FuncKind::Import).count(),
                "string_count": self.an.strings.len(), "imports": self.bin.imports.len()
            })).unwrap_or_default()),
            "lens_list_functions" => {
                let query = args.get("query").and_then(Value::as_str).unwrap_or("").to_lowercase();
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let mut rows: Vec<(u64, Value)> = self.an.functions.values().filter(|f| f.kind != analysis::FuncKind::Import)
                    .filter_map(|f| {
                        let name = self.names.get(&f.start).map(|v| v.0.as_str()).unwrap_or("");
                        if !query.is_empty() && !name.to_lowercase().contains(&query) && !address_matches_query(f.start, &query) { return None; }
                        let prototype = protos::find(name).map(|proto| proto.signature());
                        Some((f.start, json!({"address": format!("0x{:X}", f.start), "name": name, "prototype": prototype, "size": f.end.saturating_sub(f.start), "blocks": f.blocks.len(), "instructions": f.insn_count, "calls": f.calls.len()})))
                    }).collect();
                rows.sort_unstable_by_key(|(address, _)| *address);
                let total = rows.len();
                let rows: Vec<Value> = rows.into_iter().skip(offset).take(limit).map(|(_, row)| row).collect();
                Ok(page_result(rows, total, offset, limit))
            }
            "lens_rename_function" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                if !self.an.functions.contains_key(&address) {
                    return Err("address is not a function start".into());
                }
                let name = args.get("name").and_then(Value::as_str).ok_or("name is required")?.trim();
                if name.is_empty() || name.chars().count() > 256 || name.len() > 1024 || name.chars().any(char::is_control) {
                    return Err("name must contain 1–256 non-control characters and at most 1024 UTF-8 bytes".into());
                }
                let mut updated = self.ann.clone();
                updated.names.insert(address, name.to_string());
                store::save_annotations_checked(&self.bin.path, self.bin.file_size, &updated)?;
                if self.bridge.is_some() { self.tell_window(json!({"op":"notes"}))?; }
                let kind = if self.an.functions.get(&address).is_some_and(|function| function.kind == analysis::FuncKind::Import) {
                    analysis::NameKind::Import
                } else {
                    analysis::NameKind::Function
                };
                self.ann = updated;
                self.names.insert(address, (name.to_string(), kind));
                Ok(serde_json::to_string_pretty(&json!({"address":format!("0x{address:X}"),"name":name,"saved":true})).unwrap_or_default())
            }
            "lens_set_comment" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                if !self.bin.is_mapped(address) {
                    return Err("address is not mapped in the loaded binary".into());
                }
                let comment = args.get("comment").and_then(Value::as_str).ok_or("comment is required")?;
                if comment.chars().count() > 4096 || comment.len() > 16384 || comment.chars().any(|character| character == '\0' || (character.is_control() && character != '\n' && character != '\t' && character != '\r')) {
                    return Err("comment must be at most 4096 Unicode characters and 16384 UTF-8 bytes, with no unsupported control characters".into());
                }
                let mut updated = self.ann.clone();
                if comment.trim().is_empty() {
                    updated.comments.remove(&address);
                } else {
                    updated.comments.insert(address, comment.to_string());
                }
                store::save_annotations_checked(&self.bin.path, self.bin.file_size, &updated)?;
                if self.bridge.is_some() { self.tell_window(json!({"op":"notes"}))?; }
                self.ann = updated;
                Ok(serde_json::to_string_pretty(&json!({"address":format!("0x{address:X}"),"comment":comment,"saved":true})).unwrap_or_default())
            }
            "lens_list_imports" => {
                let query = args.get("query").and_then(Value::as_str).unwrap_or("").to_lowercase();
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let mut rows: Vec<&loader::Import> = self.bin.imports.iter().filter(|imp| {
                    query.is_empty() || imp.name.to_lowercase().contains(&query) || imp.library.to_lowercase().contains(&query)
                }).collect();
                rows.sort_unstable_by_key(|imp| (imp.slot, imp.library.as_str(), imp.name.as_str()));
                let total = rows.len();
                let rows: Vec<Value> = rows.into_iter().skip(offset).take(limit)
                    .map(|imp| json!({"slot": format!("0x{:X}", imp.slot), "name": imp.name, "library": imp.library})).collect();
                Ok(page_result(rows, total, offset, limit))
            }
            "lens_list_exports" => {
                let query = args.get("query").and_then(Value::as_str).unwrap_or("").to_lowercase();
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let mut rows: Vec<&loader::Export> = self.bin.exports.iter().filter(|export| {
                    query.is_empty() || export.name.to_lowercase().contains(&query) || address_matches_query(export.addr, &query)
                }).collect();
                rows.sort_unstable_by_key(|export| (export.addr, export.name.as_str()));
                let total = rows.len();
                let rows: Vec<Value> = rows.into_iter().skip(offset).take(limit)
                    .map(|export| json!({"address": format!("0x{:X}", export.addr), "name": export.name})).collect();
                Ok(page_result(rows, total, offset, limit))
            }
            "lens_list_segments" => {
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let total = self.bin.segments.len();
                let rows: Vec<Value> = self.bin.segments.iter().skip(offset).take(limit).map(|segment| {
                    json!({
                        "name": segment.name,
                        "start": format!("0x{:X}", segment.start),
                        "end": format!("0x{:X}", segment.end()),
                        "size": segment.size,
                        "file_size": segment.file_len,
                        "executable": segment.exec,
                        "writable": segment.write,
                    })
                }).collect();
                Ok(page_result(rows, total, offset, limit))
            }
            "lens_list_types" => {
                let query = args.get("query").and_then(Value::as_str).unwrap_or("").to_lowercase();
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50).clamp(1, 50) as usize;
                let matching: Vec<&crate::types::StructDef> = self.types.iter()
                    .filter(|ty| query.is_empty() || ty.name.to_lowercase().contains(&query))
                    .collect();
                let total = matching.len();
                let rows: Vec<Value> = matching.into_iter().skip(offset).take(limit).map(|ty| {
                    let kind = if ty.is_enum { "enum" } else if ty.is_union { "union" } else if ty.alias_of.is_some() { "alias" } else { "struct" };
                    let fields: Vec<Value> = ty.fields.iter().take(128).map(|field| json!({
                        "offset": field.off,
                        "name": field.name,
                        "type": field.ty,
                        "size": field.size,
                        "bit_offset": field.bit_offset,
                        "bit_width": field.bit_width,
                    })).collect();
                    let enum_values: Vec<Value> = ty.enum_values.iter().take(128).map(|value| json!({"name":value.name,"value":value.value})).collect();
                    json!({
                        "name": ty.name,
                        "kind": kind,
                        "size": ty.size,
                        "alignment": ty.alignment,
                        "alias_of": ty.alias_of,
                        "fields": fields,
                        "fields_truncated": ty.fields.len() > 128,
                        "enum_values": enum_values,
                        "enum_values_truncated": ty.enum_values.len() > 128,
                    })
                }).collect();
                Ok(serde_json::to_string_pretty(&json!({
                    "types": rows,
                    "total": total,
                    "offset": offset,
                    "limit": limit,
                    "has_more": offset.saturating_add(limit) < total,
                })).unwrap_or_default())
            }
            "lens_add_type" => {
                let declaration = args.get("declaration").and_then(Value::as_str).ok_or("declaration is required")?;
                if declaration.chars().count() > 32768 || declaration.len() > 65536 {
                    return Err("type declaration must be at most 32768 Unicode characters and 65536 UTF-8 bytes".into());
                }
                let definition = crate::types::parse_c_for_binary(declaration, &self.bin, &self.types)?;
                let mut updated = self.ann.clone();
                if let Some(existing) = updated.structs.iter_mut().find(|existing| existing.name == definition.name) {
                    *existing = definition.clone();
                } else {
                    updated.structs.push(definition.clone());
                }
                store::save_annotations_checked(&self.bin.path, self.bin.file_size, &updated)?;
                if self.bridge.is_some() { self.tell_window(json!({"op":"notes"}))?; }
                self.ann = updated;
                if let Some(existing) = self.types.iter_mut().find(|existing| existing.name == definition.name) {
                    *existing = definition.clone();
                } else {
                    self.types.push(definition.clone());
                }
                self.types.sort_by(|left, right| left.name.to_lowercase().cmp(&right.name.to_lowercase()));
                let kind = if definition.is_enum { "enum" } else if definition.is_union { "union" } else if definition.alias_of.is_some() { "alias" } else { "struct" };
                Ok(serde_json::to_string_pretty(&json!({"name":definition.name,"kind":kind,"size":definition.size,"fields":definition.fields.len(),"saved":true})).unwrap_or_default())
            }
            "lens_apply_type" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                if !self.bin.is_mapped(address) {
                    return Err("address is not mapped in the loaded binary".into());
                }
                let type_name = args.get("type_name").and_then(Value::as_str).ok_or("type_name is required")?.trim();
                if type_name.is_empty() || type_name.chars().count() > 256 || type_name.len() > 1024 {
                    return Err("type_name must contain 1–256 characters and at most 1024 UTF-8 bytes".into());
                }
                if !self.ann.structs.iter().any(|definition| definition.name == type_name) {
                    return Err("type_name is not a user-defined Lens type; add or import it first".into());
                }
                let mut updated = self.ann.clone();
                if let Some(existing) = updated.applied.iter_mut().find(|(old_address, _)| *old_address == address) {
                    existing.1 = type_name.to_string();
                } else {
                    updated.applied.push((address, type_name.to_string()));
                }
                store::save_annotations_checked(&self.bin.path, self.bin.file_size, &updated)?;
                if self.bridge.is_some() { self.tell_window(json!({"op":"notes"}))?; }
                self.ann = updated;
                Ok(serde_json::to_string_pretty(&json!({"address":format!("0x{address:X}"),"type_name":type_name,"saved":true})).unwrap_or_default())
            }
            "lens_decompile_function" => {
                let addr = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let f = self.an.function_containing(addr).ok_or("no function contains that address")?;
                if f.kind == analysis::FuncKind::Import { return Err("imports do not have a function body".into()); }
                let d = decomp::decompile_with_variable_types(&self.bin, &self.an, &self.names, f, self.det.conv, "", &self.ann.structs, &self.ann.var_types);
                let text = decomp::render_text(&d);
                let mut chars = text.chars();
                let bounded: String = chars.by_ref().take(60_000).collect();
                if chars.next().is_some() {
                    Ok(format!("{bounded}\n\n[Decompiler output truncated by Lens at 60,000 characters.]"))
                } else {
                    Ok(bounded)
                }
            }
            "lens_disassemble" => {
                let addr = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                if !self.bin.is_exec(addr) { return Err("address is not in executable memory".into()); }
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(64).clamp(1, 200) as usize;
                let requested = limit.saturating_mul(16);
                let segment = self.bin.segment_of(addr).ok_or("address is not in executable memory")?;
                let segment_bytes = usize::try_from(segment.end().saturating_sub(addr)).unwrap_or(requested);
                let span = requested.min(segment_bytes);
                let mut readable = span;
                for offset in 1..span {
                    let Some(current) = addr.checked_add(offset as u64) else { readable = offset; break };
                    if !self.bin.is_exec(current) { readable = offset; break; }
                }
                let bytes = self.bin.read(addr, readable);
                let rows: Vec<Value> = crate::multiarch::disasm(self.bin.arch, self.bin.big_endian, bytes, addr, limit)
                    .into_iter()
                    .map(|insn| json!({
                        "address": format!("0x{:X}", insn.addr),
                        "bytes": insn.bytes.iter().map(|byte| format!("{byte:02X}")).collect::<Vec<_>>().join(" "),
                        "mnemonic": insn.mnemonic,
                        "operands": insn.ops,
                    }))
                    .collect();
                Ok(serde_json::to_string_pretty(&rows).unwrap_or_default())
            }
            "lens_read_memory" => {
                let addr = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let length = args.get("length").and_then(Value::as_u64).ok_or("length is required")?;
                if length == 0 || length > 4096 { return Err("length must be between 1 and 4096 bytes".into()); }
                if !self.bin.is_mapped(addr) { return Err("address is not in mapped memory".into()); }
                let segment = self.bin.segment_of(addr).ok_or("address is not in mapped memory")?;
                let bytes = self.bin.read_bytes(addr, length as usize);
                let hex = bytes.iter().map(|byte| format!("{byte:02X}")).collect::<Vec<_>>().join(" ");
                let ascii: String = bytes.iter().map(|byte| if (0x20..=0x7E).contains(byte) { *byte as char } else { '.' }).collect();
                Ok(serde_json::to_string_pretty(&json!({
                    "address": format!("0x{addr:X}"),
                    "requested": length,
                    "read": bytes.len(),
                    "truncated_at_segment_end": bytes.len() < length as usize,
                    "segment": segment.name,
                    "hex": hex,
                    "ascii": ascii,
                })).unwrap_or_default())
            }
            "lens_read_pointer" => {
                let addr = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let width = (self.bin.arch.bits() / 8) as u64;
                let value = self.bin.read_ptr(addr).ok_or("pointer does not fit in mapped memory")?;
                Ok(serde_json::to_string_pretty(&json!({
                    "address": format!("0x{addr:X}"),
                    "width": width,
                    "endian": if self.bin.big_endian { "big" } else { "little" },
                    "value": format!("0x{value:X}"),
                    "mapped_target": self.bin.is_mapped(value),
                })).unwrap_or_default())
            }
            "lens_search_strings" => {
                let query = args.get("query").and_then(Value::as_str).ok_or("query is required")?.to_lowercase();
                if query.is_empty() { return Err("query must not be empty".into()); }
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let mut matches: Vec<&analysis::StrLit> = self.an.strings.iter()
                    .filter(|s| s.text.to_lowercase().contains(&query)).collect();
                matches.sort_unstable_by_key(|s| s.addr);
                let total = matches.len();
                let rows: Vec<Value> = matches.into_iter().skip(offset).take(limit)
                    .map(|s| json!({"address": format!("0x{:X}", s.addr), "text": s.text, "length": s.len, "wide": s.wide})).collect();
                Ok(page_result(rows, total, offset, limit))
            }
            "lens_get_xrefs" => {
                let addr = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let mut xrefs: Vec<&analysis::Xref> = self.an.xrefs_to.get(&addr).into_iter().flatten().collect();
                xrefs.sort_unstable_by_key(|xref| (xref.from, xref.kind.label()));
                let total = xrefs.len();
                let rows: Vec<Value> = xrefs.into_iter().skip(offset).take(limit)
                    .map(|x| json!({"from": format!("0x{:X}", x.from), "kind": x.kind.label()})).collect();
                Ok(page_result(rows, total, offset, limit))
            }
            "lens_get_call_graph" => {
                let addr = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let function = self.an.function_containing(addr).ok_or("no function contains that address")?;
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let describe = |target: u64| {
                    let name = self.names.get(&target).map(|value| value.0.as_str()).unwrap_or("");
                    json!({
                        "address": format!("0x{target:X}"),
                        "name": name,
                        "prototype": protos::find(name).map(|proto| proto.signature()),
                        "import": self.an.functions.get(&target).is_some_and(|candidate| candidate.kind == analysis::FuncKind::Import),
                    })
                };
                let mut callees = function.calls.clone();
                callees.sort_unstable();
                callees.dedup();
                let mut callers = self.an.callers.get(&function.start).cloned().unwrap_or_default();
                callers.sort_unstable();
                callers.dedup();
                let total_callees = callees.len();
                let total_callers = callers.len();
                let callees: Vec<Value> = callees.into_iter().skip(offset).take(limit).map(describe).collect();
                let callers: Vec<Value> = callers.into_iter().skip(offset).take(limit).map(describe).collect();
                Ok(serde_json::to_string_pretty(&json!({
                    "function": {"address": format!("0x{:X}", function.start), "name": self.names.get(&function.start).map(|value| value.0.as_str()).unwrap_or("")},
                    "callers": callers,
                    "callees": callees,
                    "total_callers": total_callers,
                    "total_callees": total_callees,
                    "offset": offset,
                    "limit": limit,
                    "has_more_callers": offset.saturating_add(limit) < total_callers,
                    "has_more_callees": offset.saturating_add(limit) < total_callees,
                })).unwrap_or_default())
            }
            _ => Err(format!("unknown tool: {name}")),
        }
    }
}

fn parse_addr(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u64::from_str_radix(s, 16).map_err(|_| format!("invalid hexadecimal address: {s}"))
}

fn address_matches_query(address: u64, query: &str) -> bool {
    let query = query.trim().to_ascii_lowercase();
    let digits = query.strip_prefix("0x").unwrap_or(&query);
    !digits.is_empty() && format!("{address:x}").contains(digits)
}

fn page_offset(args: &Value) -> usize {
    args.get("offset")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0)
}

fn page_result(rows: Vec<Value>, total: usize, offset: usize, limit: usize) -> String {
    serde_json::to_string_pretty(&json!({
        "results": rows,
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": offset.saturating_add(limit) < total,
    })).unwrap_or_default()
}

fn read_bounded_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<bool> {
    const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
    line.clear();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(!line.is_empty());
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let count = newline.map_or(available.len(), |index| index + 1);
        if line.len().saturating_add(count) > MAX_REQUEST_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "MCP request exceeds 4 MiB"));
        }
        line.extend_from_slice(&available[..count]);
        reader.consume(count);
        if newline.is_some() {
            return Ok(true);
        }
    }
}

fn tools(window: bool) -> Value {
    let mut definitions = json!([
        {"name":"lens_get_binary_info","description":"Get metadata and analysis counts for the binary loaded by this Lens MCP server.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
        {"name":"lens_list_functions","description":"List analyzed functions, optionally filtering by name or hexadecimal address with or without a 0x prefix. The result includes a page of results plus total, offset, limit, and has_more metadata.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"additionalProperties":false}},
        {"name":"lens_list_imports","description":"List imported symbols and their library and pointer-slot address. The result includes page metadata and can be filtered by symbol or library name.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"additionalProperties":false}},
        {"name":"lens_list_exports","description":"List exported symbols by address, optionally filtering by name or hexadecimal address with or without a 0x prefix. The result includes page metadata.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"additionalProperties":false}},
        {"name":"lens_list_segments","description":"List mapped memory segments with address bounds, memory and file-backed sizes, and execution/write flags. The result includes page metadata.","inputSchema":{"type":"object","properties":{"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"additionalProperties":false}},
        {"name":"lens_list_types","description":"List recovered debug types and user-defined types with bounded struct/union fields, enum values, aliases, sizes, and alignment. Results are paginated.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":50}},"additionalProperties":false}},
        {"name":"lens_add_type","description":"Parse a C struct, union, enum, or typedef declaration using the loaded binary's ABI and save it in Lens's local per-binary type annotations. The declaration is limited to 32768 Unicode characters and 65536 UTF-8 bytes; executable bytes are never modified.","inputSchema":{"type":"object","properties":{"declaration":{"type":"string","minLength":1,"maxLength":32768}},"required":["declaration"],"additionalProperties":false}},
        {"name":"lens_apply_type","description":"Apply an existing user-defined Lens type at a mapped address and save it in local per-binary annotations. This affects Lens's data/type views only and never modifies executable bytes.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Mapped address in hex, with or without 0x prefix"},"type_name":{"type":"string","minLength":1,"maxLength":256}},"required":["address","type_name"],"additionalProperties":false}},
        {"name":"lens_decompile_function","description":"Decompile the function containing a hexadecimal address. Output is heuristic pseudocode; inferred names and types may be wrong. Output longer than 60,000 characters is truncated with an explicit notice.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address, with or without 0x prefix"}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_disassemble","description":"Disassemble up to 200 instructions from an executable hexadecimal address, stopping at marked data and executable-segment boundaries.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address, with or without 0x prefix"},"limit":{"type":"integer","minimum":1,"maximum":200}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_read_memory","description":"Read at most 4096 bytes from one mapped segment as hex and printable ASCII. Virtual zero-fill is returned as zero bytes.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address, with or without 0x prefix"},"length":{"type":"integer","minimum":1,"maximum":4096}},"required":["address","length"],"additionalProperties":false}},
        {"name":"lens_read_pointer","description":"Read one target-width, target-endian pointer from mapped memory and report whether its value points into a mapped segment.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address, with or without 0x prefix"}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_search_strings","description":"Search discovered strings in the loaded binary. Results are ordered by address and returned with total, offset, limit, and has_more metadata.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"required":["query"],"additionalProperties":false}},
        {"name":"lens_get_xrefs","description":"List references to a hexadecimal address, ordered by source address and returned with page metadata.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address, with or without 0x prefix"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_get_call_graph","description":"Get direct callers and callees for the function containing a hexadecimal address. Results are ordered by address and paginated. Known prototypes and import markers are included when available.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address, with or without 0x prefix"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_rename_function","description":"Rename a function in Lens's local per-binary annotations. Names are limited to 256 Unicode characters and 1024 UTF-8 bytes. This saves project notes and does not modify executable bytes.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Function start address in hex, with or without 0x prefix"},"name":{"type":"string","minLength":1,"maxLength":256}},"required":["address","name"],"additionalProperties":false}},
        {"name":"lens_set_comment","description":"Set or clear an analyst comment at a mapped address in Lens's local per-binary annotations. An empty comment clears it. Comments are limited to 4096 Unicode characters and 16384 UTF-8 bytes. This saves project notes and does not modify executable bytes.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Mapped address in hex, with or without 0x prefix"},"comment":{"type":"string","maxLength":4096}},"required":["address","comment"],"additionalProperties":false}}
    ]);
    if let Some(definitions) = definitions.as_array_mut() {
        if window {
            definitions.push(json!({"name":"lens_get_app_state","description":"What the person is looking at in the Lens window: cursor address, current function and view.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_goto","description":"Move the person's Lens window to an address or symbol name, optionally switching view.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address or symbol name"},"view":{"type":"string","enum":["listing","graph","pseudo","hex","calls","map","overview"]}},"required":["address"],"additionalProperties":false}}));
        }
        for definition in definitions {
            let write_annotation = matches!(definition.get("name").and_then(Value::as_str), Some("lens_rename_function" | "lens_set_comment" | "lens_add_type" | "lens_apply_type"));
            definition["annotations"] = json!({
                "readOnlyHint":!write_annotation,
                "destructiveHint":false,
                "idempotentHint":true,
                "openWorldHint":false
            });
        }
    }
    definitions
}

const MODERN_PROTOCOL: &str = "2026-07-28";
const LATEST_HANDSHAKE_PROTOCOL: &str = "2025-11-25";
const SERVER_INSTRUCTIONS: &str = "Lens provides analysis tools for the binary selected at server startup. Read tools do not alter the binary. lens_rename_function, lens_set_comment, lens_add_type, and lens_apply_type update only Lens's local per-binary annotations, never executable bytes. Addresses are hexadecimal. Pseudocode is heuristic; verify conclusions against disassembly.";

fn server_info() -> Value {
    json!({"name":"lens","version":env!("CARGO_PKG_VERSION")})
}

fn response(id: Value, mut result: Value, modern: bool) -> Value {
    if modern {
        if let Some(fields) = result.as_object_mut() {
            fields.insert("resultType".into(), json!("complete"));
            fields.insert("_meta".into(), json!({"io.modelcontextprotocol/serverInfo":server_info()}));
        }
    }
    json!({"jsonrpc":"2.0","id":id,"result":result})
}

fn dispatch(session: &mut Session, msg: Value) -> Option<Value> {
    let id = msg.get("id")?.clone();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
    let requested_version = params.get("_meta")
        .and_then(|meta| meta.get("io.modelcontextprotocol/protocolVersion"))
        .and_then(Value::as_str);
    let modern = requested_version == Some(MODERN_PROTOCOL);
    if method == "server/discover" {
        return Some(if modern {
            response(id, json!({
                "supportedVersions":[MODERN_PROTOCOL],
                "capabilities":{"tools":{"listChanged":false}},
                "instructions":SERVER_INSTRUCTIONS,
                "ttlMs":3_600_000,
                "cacheScope":"public"
            }), true)
        } else {
            json!({"jsonrpc":"2.0","id":id,"error":{"code":-32022,"message":"Unsupported protocol version","data":{"supported":[MODERN_PROTOCOL],"requested":requested_version.unwrap_or("")}}})
        });
    }
    if requested_version.is_some() && !modern {
        return Some(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32022,"message":"Unsupported protocol version","data":{"supported":[MODERN_PROTOCOL],"requested":requested_version.unwrap_or("")}}}));
    }
    Some(match method {
        "initialize" => {
            let requested = params.get("protocolVersion").and_then(Value::as_str).unwrap_or("");
            let version = match requested {
                "2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25" => requested,
                _ => LATEST_HANDSHAKE_PROTOCOL,
            };
            response(id, json!({
                "protocolVersion":version,
                "capabilities":{"tools":{"listChanged":false}},
                "serverInfo":server_info(),
                "instructions":SERVER_INSTRUCTIONS
            }), false)
        }
        "ping" => response(id, json!({}), modern),
        "tools/list" => response(id, json!({"tools":tools(session.bridge.is_some()),"ttlMs":3_600_000,"cacheScope":"public"}), modern),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            match session.call(name, params.get("arguments").unwrap_or(&Value::Null)) {
                Ok(text) => {
                    let structured = if modern { serde_json::from_str::<Value>(&text).ok() } else { None };
                    let mut result = json!({"content":[{"type":"text","text":text}],"isError":false});
                    if let Some(structured) = structured {
                        result["structuredContent"] = structured;
                    }
                    response(id, result, modern)
                }
                Err(error) => response(id, json!({"content":[{"type":"text","text":error}],"isError":true}), modern),
            }
        }
        _ => {
            json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":format!("method not found: {method}")}})
        }
    })
}

pub fn serve(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("usage: lens mcp <binary-path> [--slice arch]")?;
    let option = |name: &str| args.iter().position(|arg| arg == name).and_then(|i| args.get(i + 1)).cloned();
    *loader::SLICE_PREF.lock().unwrap() = option("--slice");
    let mut session = Session::new(path)?;
    session.bridge = option("--bridge").map(PathBuf::from);
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut line = Vec::new();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    while read_bounded_line(&mut input, &mut line).map_err(|e| e.to_string())? {
        let request = std::str::from_utf8(&line).map_err(|e| e.to_string())?;
        let value: Value = match serde_json::from_str(request) {
            Ok(value) => value,
            Err(error) => {
                writeln!(stdout, "{}", json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":error.to_string()}})).map_err(|e| e.to_string())?;
                stdout.flush().map_err(|e| e.to_string())?;
                continue;
            }
        };
        if let Some(result) = dispatch(&mut session, value) {
            writeln!(stdout, "{result}").map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_list_includes_bounded_disassembly() {
        let all_tools = tools(false);
        let tool = all_tools.as_array().unwrap().iter()
            .find(|tool| tool["name"] == "lens_disassemble")
            .expect("disassembly tool should be advertised");
        assert_eq!(tool["inputSchema"]["properties"]["limit"]["maximum"], 200);
        assert_eq!(parse_addr("0x1000"), Ok(0x1000));
        assert_eq!(page_offset(&json!({})), 0);
        assert_eq!(page_offset(&json!({"offset":12})), 12);
    }
}
