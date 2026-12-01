//! Local stdio MCP server for read-only access to Lens binary analysis.
//!
//! Run `lens mcp /path/to/program` and register that command with Codex or
//! Claude Code. The server never starts a network listener and writes protocol
//! messages only to stdout.

use crate::{analysis, app, decomp, detect, loader, protos, store};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::sync::{atomic::AtomicU32, Arc};

struct Session {
    bin: loader::Binary,
    an: analysis::Analysis,
    det: detect::Detection,
    names: std::collections::HashMap<u64, (String, analysis::NameKind)>,
    ann: store::Annotations,
}

impl Session {
    fn new(path: &str) -> Result<Self, String> {
        let bin = loader::load(path)?;
        let ann = store::load_annotations(&bin.path, bin.file_size);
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
        })
    }

    fn call(&self, name: &str, args: &Value) -> Result<String, String> {
        match name {
            "lens_get_binary_info" => Ok(serde_json::to_string_pretty(&json!({
                "file": self.bin.file_name, "path": self.bin.path, "format": self.det.kind,
                "architecture": self.det.arch, "bits": self.det.bits, "entry_point": self.det.main.as_ref().map(|x| x.0).or(self.bin.entry),
                "sha256": self.det.sha256, "function_count": self.an.functions.values().filter(|f| f.kind != analysis::FuncKind::Import).count(),
                "string_count": self.an.strings.len(), "imports": self.bin.imports.len()
            })).unwrap_or_default()),
            "lens_list_functions" => {
                let query = args.get("query").and_then(Value::as_str).unwrap_or("").to_lowercase();
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let rows: Vec<Value> = self.an.functions.values().filter(|f| f.kind != analysis::FuncKind::Import)
                    .filter_map(|f| {
                        let name = self.names.get(&f.start).map(|v| v.0.as_str()).unwrap_or("");
                        if !query.is_empty() && !name.to_lowercase().contains(&query) && !format!("{:X}", f.start).to_lowercase().contains(&query) { return None; }
                        Some(json!({"address": format!("0x{:X}", f.start), "name": name, "size": f.end.saturating_sub(f.start), "blocks": f.blocks.len(), "instructions": f.insn_count, "calls": f.calls.len()}))
                    }).skip(offset).take(limit).collect();
                Ok(serde_json::to_string_pretty(&rows).unwrap_or_default())
            }
            "lens_decompile_function" => {
                let addr = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let f = self.an.function_containing(addr).ok_or("no function contains that address")?;
                if f.kind == analysis::FuncKind::Import { return Err("imports do not have a function body".into()); }
                let d = decomp::decompile_with_variable_types(&self.bin, &self.an, &self.names, f, self.det.conv, "", &self.ann.structs, &self.ann.var_types);
                let text = decomp::render_text(&d);
                Ok(text.chars().take(60_000).collect())
            }
            "lens_search_strings" => {
                let query = args.get("query").and_then(Value::as_str).ok_or("query is required")?.to_lowercase();
                if query.is_empty() { return Err("query must not be empty".into()); }
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let rows: Vec<Value> = self.an.strings.iter().filter(|s| s.text.to_lowercase().contains(&query)).take(limit)
                    .map(|s| json!({"address": format!("0x{:X}", s.addr), "text": s.text, "length": s.len, "wide": s.wide})).collect();
                Ok(serde_json::to_string_pretty(&rows).unwrap_or_default())
            }
            "lens_get_xrefs" => {
                let addr = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let rows: Vec<Value> = self.an.xrefs_to.get(&addr).into_iter().flatten().map(|x| json!({"from": format!("0x{:X}", x.from), "kind": x.kind.label()})).collect();
                Ok(serde_json::to_string_pretty(&rows).unwrap_or_default())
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

fn tools() -> Value {
    json!([
        {"name":"lens_get_binary_info","description":"Get metadata and analysis counts for the binary loaded by this Lens MCP server.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
        {"name":"lens_list_functions","description":"List analyzed functions, optionally filtering by name or hexadecimal address. Results are paginated.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"additionalProperties":false}},
        {"name":"lens_decompile_function","description":"Decompile the function containing a hexadecimal address. Output is heuristic pseudocode; inferred names and types may be wrong.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address, with or without 0x prefix"}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_search_strings","description":"Search discovered strings in the loaded binary.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":500}},"required":["query"],"additionalProperties":false}},
        {"name":"lens_get_xrefs","description":"List references to a hexadecimal address.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address, with or without 0x prefix"}},"required":["address"],"additionalProperties":false}}
    ])
}

fn response(id: Value, result: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":result})
}

fn dispatch(session: &Session, msg: Value) -> Option<Value> {
    let id = msg.get("id")?.clone();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
    Some(match method {
        "initialize" => response(
            id,
            json!({"protocolVersion":"2024-11-05","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"lens","version":env!("CARGO_PKG_VERSION")}}),
        ),
        "ping" => response(id, json!({})),
        "tools/list" => response(id, json!({"tools":tools()})),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            match session.call(name, params.get("arguments").unwrap_or(&Value::Null)) {
                Ok(text) => response(
                    id,
                    json!({"content":[{"type":"text","text":text}],"isError":false}),
                ),
                Err(error) => response(
                    id,
                    json!({"content":[{"type":"text","text":error}],"isError":true}),
                ),
            }
        }
        _ => {
            json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":format!("method not found: {method}")}})
        }
    })
}

pub fn serve(path: Option<&str>) -> Result<(), String> {
    let path = path.ok_or("usage: lens mcp <binary-path>")?;
    let session = Session::new(path)?;
    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.len() > 4 * 1024 * 1024 {
            return Err("MCP request exceeds 4 MiB".into());
        }
        let value: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(error) => {
                writeln!(stdout, "{}", json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":error.to_string()}})).map_err(|e| e.to_string())?;
                stdout.flush().map_err(|e| e.to_string())?;
                continue;
            }
        };
        if let Some(result) = dispatch(&session, value) {
            writeln!(stdout, "{result}").map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}
