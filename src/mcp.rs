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

fn debug_storage_json(storage: crate::dwarf::DebugLocalLocation, arch: loader::Arch) -> Value {
    use crate::dwarf::DebugLocalLocation as L;
    match storage {
        L::Register(register) => json!({"kind":"register","register":register,
            "name":crate::dwarf::display_register_name(arch, register)}),
        L::EntryRegister(register) => json!({"kind":"entry_register","register":register,
            "name":crate::dwarf::display_register_name(arch, register)}),
        L::EntryRegisterOffset { register, offset, bits } => json!({"kind":"entry_register_offset",
            "register":register,"name":crate::dwarf::display_register_name(arch, register),"offset":offset,"bits":bits}),
        L::Constant { value, bits } => json!({"kind":"constant","value":value,
            "hex":format!("0x{value:X}"),"bits":bits}),
        L::Stack(offset) => json!({"kind":"stack","offset":offset}),
        L::CfaStack(offset) => json!({"kind":"cfa","offset":offset}),
        L::CodeViewVirtualFrame(offset) => json!({"kind":"codeview_virtual_frame","offset":offset}),
        L::FrameStack { register, offset } => json!({"kind":"frame","register":register,
            "name":crate::dwarf::display_register_name(arch, register),"offset":offset}),
        L::Composite => json!({"kind":"composite"}),
    }
}

/// Serialize before writing so concurrent bridge clients cannot interleave
/// fragments produced by the JSON formatter.
fn append_bridge_command(path: &std::path::Path, command: &Value) -> Result<(), String> {
    let mut line = serde_json::to_vec(command).map_err(|error| error.to_string())?;
    line.push(b'\n');
    if line.len() > crate::chat::MAX_BRIDGE_COMMAND_BYTES {
        return Err("Lens window command exceeds 8 MiB".into());
    }
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(path)
        .map_err(|_| "the Lens window is no longer waiting for this request")?;
    file.write_all(&line).map_err(|error| error.to_string())
}

fn startup_expired(total: std::time::Duration, idle: std::time::Duration) -> bool {
    total >= std::time::Duration::from_secs(900) || idle >= std::time::Duration::from_secs(120)
}

struct Session {
    bin: loader::Binary,
    an: analysis::Analysis,
    det: detect::Detection,
    names: std::collections::HashMap<u64, (String, analysis::NameKind)>,
    ann: store::Annotations,
    types: Vec<crate::types::StructDef>,
    /// Folder shared with a running Lens window; None for a stand-alone server.
    bridge: Option<PathBuf>,
    headless: bool,
    requested_slice: Option<String>,
    file_stamp: Option<(u64, std::time::SystemTime)>,
    analysis_functions: Vec<u64>,
    analysis_data_defs: std::collections::HashMap<u64, u8>,
    /// Bridges created by this server remain alive while their windows are open.
    owned_bridges: Vec<crate::chat::Bridge>,
}

impl Session {
    fn file_stamp(path: &str) -> Option<(u64, std::time::SystemTime)> {
        let metadata = std::fs::metadata(path).ok()?;
        Some((metadata.len(), metadata.modified().ok()?))
    }

    fn same_input(&self, path: &str, slice: &Option<String>) -> bool {
        if &self.requested_slice != slice || self.file_stamp.is_none()
            || Self::file_stamp(&self.bin.path) != self.file_stamp { return false; }
        let Ok(requested) = std::fs::canonicalize(path) else { return false };
        if !std::fs::canonicalize(&self.bin.path).is_ok_and(|current| current == requested) { return false; }
        let annotations = store::load_annotations(&self.bin.path, self.bin.file_size);
        annotations.functions == self.analysis_functions && annotations.data_defs == self.analysis_data_defs
    }

    fn table_catalog(&self) -> Vec<(u64, &'static str, usize)> {
        let mut tables = Vec::new();
        tables.extend(self.an.switches.iter().map(|(address, entries)| (*address, "switch", entries.len())));
        tables.extend(self.an.vtables.iter().map(|(address, entries)| (*address, "vtable", entries.len())));
        tables.extend(self.an.pointer_tables.iter().map(|(address, entries)| (*address, "pointer", entries.len())));
        tables.sort_unstable_by_key(|(address, kind, _)| (*address, *kind));
        tables
    }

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
        protos::set_sources(&bin.debug_protos, &ann.protos);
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
        let file_stamp = Self::file_stamp(&bin.path);
        let requested_slice = loader::SLICE_PREF.lock().unwrap().clone();
        let analysis_functions = ann.functions.clone();
        let analysis_data_defs = ann.data_defs.clone();
        Ok(Self {
            bin,
            an,
            det,
            names,
            ann,
            types,
            bridge: None,
            headless: false,
            requested_slice,
            file_stamp,
            analysis_functions,
            analysis_data_defs,
            owned_bridges: Vec::new(),
        })
    }

    fn open_window(&mut self, slice: Option<String>) -> Result<(), String> {
        if self.bin.source_stamp != loader::source_stamp(&self.bin.path) {
            return Err("The binary changed on disk. Call lens_open_binary again to refresh analysis.".into());
        }
        if let Some(dir) = crate::chat::Bridge::discover(&self.bin.path, &self.bin.slice) {
            self.bridge = Some(dir);
            if self.tell_window_confirmed(json!({"op":"focus"})).is_ok() { return Ok(()); }
            self.bridge = None;
        }
        let mut bridge = crate::chat::Bridge::new(&self.bin.path)
            .ok_or("could not create the window bridge")?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut command = std::process::Command::new(exe);
        let window_stderr = std::env::var_os("LENS_WINDOW_LOG")
            .and_then(|path| std::fs::OpenOptions::new().create(true).append(true).open(path).ok())
            .map(std::process::Stdio::from).unwrap_or_else(std::process::Stdio::null);
        command.arg(&self.bin.path).arg("--ui-bridge").arg(&bridge.dir).arg("--own-ui-bridge")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(window_stderr);
        if let Some(slice) = slice { command.arg("--slice").arg(slice); }
        let mut child = command.spawn().map_err(|e| format!("could not open Lens: {e}"))?;
        // A spawned process can fail before the GUI initializes. Wait for the
        // bridge handshake so the next agent operation has a connected window.
        let started = std::time::Instant::now();
        let mut last_progress = started;
        let mut progress = None;
        loop {
            let state = std::fs::read(bridge.dir.join("state.json")).ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
            let connected = state.as_ref()
                .is_some_and(|state| state["connected"] == true && state["file"].as_str() == Some(&bridge.file)
                    && state["source_stamp"].as_str() == self.bin.source_stamp.as_deref());
            if connected { break; }
            if state.as_ref().is_some_and(|state| state["connected"] == true
                && state["file"].as_str() == Some(&bridge.file)) {
                let _ = child.kill();
                let _ = child.wait();
                return Err("The binary changed during startup. Open it again to refresh analysis.".into());
            }
            if let Some(error) = state.as_ref().filter(|state| state["phase"] == "failed"
                && state["window_pid"].as_u64() == Some(u64::from(child.id()))
                && state["file"].as_str() == Some(&bridge.file))
                .and_then(|state| state["error"].as_str())
            {
                let error = error.to_string();
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Lens could not open the window: {error}"));
            }
            if let Some(state) = state.as_ref().filter(|state| state["phase"] == "loading"
                && state["window_pid"].as_u64() == Some(u64::from(child.id()))
                && state["file"].as_str() == Some(&bridge.file)) {
                if let Some(value) = state["progress"].as_u64() {
                    if progress.is_none_or(|old| value > old) {
                        progress = Some(value);
                        last_progress = std::time::Instant::now();
                    }
                }
            }
            if let Some(status) = child.try_wait().map_err(|e| format!("could not check Lens startup: {e}"))? {
                return Err(format!("Lens closed before connecting to the analysis session ({status})"));
            }
            if startup_expired(started.elapsed(), last_progress.elapsed()) {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Lens startup exceeded 120 seconds without progress or 15 minutes total".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        // Reap the window process when it closes during a long MCP session.
        let state_dir = bridge.dir.clone();
        bridge.handoff();
        std::thread::spawn(move || {
            let _ = child.wait();
            if state_dir.is_dir() {
                let _ = std::fs::write(state_dir.join("state.json"),
                    json!({"connected":false,"reason":"window closed"}).to_string());
            }
        });
        self.bridge = Some(bridge.dir.clone());
        self.owned_bridges.push(bridge);
        Ok(())
    }

    /// The window may have changed notes since this server started.
    fn reanalyze_annotations(&mut self, updated: &store::Annotations) -> Option<String> {
        self.an = analysis::analyze(&self.bin, &analysis::Settings {
            min_string_len: 5, extra_functions: updated.functions.clone(),
            data_defs: updated.data_defs.clone(),
        }, Arc::new(AtomicU32::new(0)));
        self.det = detect::detect(&self.bin, &self.an);
        self.analysis_functions = updated.functions.clone();
        self.analysis_data_defs = updated.data_defs.clone();
        self.reload_notes();
        if self.bridge.is_some() {
            self.tell_window_confirmed(json!({"op":"notes"})).err()
        } else { None }
    }

    fn reload_notes(&mut self) {
        let ann = store::load_annotations(&self.bin.path, self.bin.file_size);
        let mut types = self.bin.debug_structs.clone();
        for user_type in &ann.structs {
            types.retain(|ty| ty.name != user_type.name);
            types.push(user_type.clone());
        }
        types.sort_by(|left, right| left.name.to_lowercase().cmp(&right.name.to_lowercase()));
        protos::set_sources(&self.bin.debug_protos, &ann.protos);
        self.names = app::build_names(&self.an, &ann, &self.det, &self.bin);
        self.types = types;
        self.ann = ann;
    }

    fn tell_window(&self, command: Value) -> Result<(), String> {
        let dir = self.bridge.as_ref().ok_or("no Lens window is connected")?;
        let state = std::fs::read_to_string(dir.join("state.json")).ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok());
        if !state.as_ref().is_some_and(|state| state["connected"] == true
            && state["canonical_file"].as_str().or_else(|| state["file"].as_str())
                .is_some_and(|file| crate::chat::Bridge::same_file(file, &self.bin.path))) {
            return Err("the Lens window is no longer connected".into());
        }
        append_bridge_command(&dir.join("commands.jsonl"), &command)
    }

    fn window_connected(&self) -> bool {
        let Some(dir) = self.bridge.as_ref() else { return false };
        let Some(state) = std::fs::read(dir.join("state.json")).ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok()) else { return false };
        if state["connected"] != true || !state["canonical_file"].as_str().or_else(|| state["file"].as_str())
            .is_some_and(|file| crate::chat::Bridge::same_file(file, &self.bin.path))
            || state["slice"].as_str() != Some(&self.bin.slice)
            || state["source_stamp"].as_str() != self.bin.source_stamp.as_deref()
            || self.bin.source_stamp != loader::source_stamp(&self.bin.path) { return false; }
        #[cfg(unix)]
        {
            let Some(pid) = state["window_pid"].as_i64().filter(|pid| *pid > 0 && *pid <= i32::MAX as i64)
                else { return false };
            if unsafe { libc::kill(pid as i32, 0) } != 0 { return false; }
        }
        true
    }

    /// Reopen only for an explicit window interaction. Never retry a command
    /// that has already been queued and may still be processed.
    fn ensure_window(&mut self) -> Result<(), String> {
        if let Some(state) = self.bridge.as_ref().and_then(|dir| std::fs::read(dir.join("state.json")).ok())
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok()) {
            if state["phase"] == "file_changed" {
                return Err(format!("The Lens window switched files. Call lens_open_binary for {}.",
                    state["current_file"].as_str().unwrap_or("the current file")));
            }
        }
        if self.bin.source_stamp != loader::source_stamp(&self.bin.path) {
            return Err("The binary changed on disk. Call lens_open_binary again to refresh analysis.".into());
        }
        if self.window_connected() { return Ok(()); }
        if self.headless { return Err("window controls are unavailable in headless mode".into()); }
        self.bridge = None;
        let slice = (!self.bin.slice.is_empty()).then(|| self.bin.slice.clone());
        self.open_window(slice)
    }

    /// Wait for the window to accept a navigation or panel request. A timeout
    /// leaves the command queued, so callers must inspect state before retrying.
    fn tell_window_confirmed(&self, command: Value) -> Result<(), String> {
        self.tell_window_response(command).map(|_| ())
    }

    fn tell_window_response(&self, mut command: Value) -> Result<Value, String> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = self.bridge.as_ref().ok_or("no Lens window is connected")?;
        let id = format!("{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        command["request_id"] = json!(id);
        self.tell_window(command)?;
        let reply = dir.join(format!("reply-{id}.json"));
        // The UI thread may be rendering a large function or initializing a
        // panel. Leave time for that frame to finish before reporting a timeout.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if let Ok(bytes) = std::fs::read(&reply) {
                let _ = std::fs::remove_file(&reply);
                let response: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                return if response["accepted"] == true { Ok(response) } else {
                    Err(response["error"].as_str().unwrap_or("window rejected the request").to_string())
                };
            }
            if std::time::Instant::now() >= deadline {
                return Err("window did not acknowledge the request within 15 seconds; it may still be queued. Inspect app state before retrying".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    fn call(&mut self, name: &str, args: &Value) -> Result<String, String> {
        if self.bridge.is_some() { self.reload_notes(); }
        match name {
            "lens_get_debugger_state" => {
                self.ensure_window()?;
                Ok(self.tell_window_response(json!({"op":"debugger_state"}))?.to_string())
            }
            "lens_control_debugger" => {
                let backend = args.get("backend").and_then(Value::as_str)
                    .filter(|backend| matches!(*backend, "native" | "lldb")).ok_or("invalid backend")?;
                let pid = args.get("pid").and_then(Value::as_u64)
                    .filter(|pid| *pid > 0 && *pid <= i32::MAX as u64).ok_or("invalid PID")?;
                let operation = args.get("operation").and_then(Value::as_str)
                    .filter(|op| matches!(*op, "pause" | "resume" | "step")).ok_or("invalid operation")?;
                let count = args.get("count").map(|value| value.as_u64().ok_or("invalid count"))
                    .transpose()?.unwrap_or(1);
                if !(1..=1000).contains(&count) || (operation != "step" && count != 1) {
                    return Err("count must be 1–1000 for step and 1 for other operations".into());
                }
                self.ensure_window()?;
                Ok(self.tell_window_response(json!({"op":"debugger_control","backend":backend,
                    "pid":pid,"operation":operation,"count":count}))?.to_string())
            }
            "lens_get_window_screenshot" => {
                self.ensure_window()?;
                static CAPTURE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let id = format!("{}-{}-{}", std::process::id(),
                    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                        .map_err(|error| error.to_string())?.as_nanos(),
                    CAPTURE.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
                let dir = self.bridge.as_ref().ok_or("no Lens window is connected")?.clone();
                let path = dir.join(format!("capture-{id}.png"));
                self.tell_window_confirmed(json!({"op":"screenshot","capture_id":id}))?;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
                loop {
                    if let Ok(bytes) = std::fs::read(&path) {
                        let _ = std::fs::remove_file(&path);
                        use base64::Engine;
                        return Ok(base64::engine::general_purpose::STANDARD.encode(bytes));
                    }
                    let error_path = path.with_extension("error");
                    if let Ok(error) = std::fs::read_to_string(&error_path) {
                        let _ = std::fs::remove_file(error_path);
                        return Err(format!("window capture failed: {error}"));
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err("window capture did not finish within 15 seconds".into());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(30));
                }
            }
            "lens_define_data" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let kind = args.get("kind").and_then(Value::as_str).ok_or("kind is required")?;
                let pointer = (self.bin.bitness() / 8) as u8;
                let (code, size) = match kind {
                    "byte" => (1, 1), "word" => (2, 2), "dword" => (4, 4),
                    "qword" => (8, 8), "pointer" => (pointer | 0x80, pointer),
                    "string" => (analysis::DEF_STRING, 1),
                    "undefine" => (analysis::DEF_UNDEFINE, 1),
                    _ => return Err("unknown data kind".into()),
                };
                if !self.bin.is_mapped(address) || !address.checked_add(u64::from(size) - 1).is_some_and(|end|
                    self.bin.segment_of(end).zip(self.bin.segment_of(address)).is_some_and(|(a, b)| a.start == b.start))
                { return Err("data extent is outside a mapped segment".into()); }
                let overlaps_previous = self.an.insns.range(..=address).next_back()
                    .is_some_and(|(start, insn)| address.saturating_sub(*start) < u64::from(insn.len));
                if overlaps_previous || (0..u64::from(size)).any(|offset| self.an.insns.contains_key(&(address + offset))
                    || self.an.functions.contains_key(&(address + offset)))
                { return Err("data extent overlaps analyzed code".into()); }
                let mut updated = store::load_annotations(&self.bin.path, self.bin.file_size);
                updated.data_defs.insert(address, code);
                store::save_annotations_checked(&self.bin.path, self.bin.file_size, &updated)?;
                let window_sync_error = self.reanalyze_annotations(&updated);
                Ok(json!({"address":format!("0x{address:X}"),"kind":kind,
                    "window_connected":self.bridge.is_some(),"window_sync_error":window_sync_error}).to_string())
            }
            "lens_define_function" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                if !self.bin.is_exec(address) { return Err("address is not in executable memory".into()); }
                if self.an.functions.contains_key(&address) {
                    return Ok(json!({"address":format!("0x{address:X}"),"already_defined":true}).to_string());
                }
                let mut updated = store::load_annotations(&self.bin.path, self.bin.file_size);
                if !updated.functions.contains(&address) { updated.functions.push(address); }
                store::save_annotations_checked(&self.bin.path, self.bin.file_size, &updated)?;
                let window_sync_error = self.reanalyze_annotations(&updated);
                Ok(json!({"address":format!("0x{address:X}"),"defined":self.an.functions.contains_key(&address),
                    "window_connected":self.bridge.is_some(),"window_sync_error":window_sync_error}).to_string())
            }
            "lens_open_binary" => {
                let path = args.get("path").and_then(Value::as_str).ok_or("path is required")?;
                let slice = args.get("slice").and_then(Value::as_str).map(str::to_string);
                if self.same_input(path, &slice) {
                    self.reload_notes();
                    if !self.headless {
                        self.ensure_window()?;
                        self.tell_window_confirmed(json!({"op":"focus"}))?;
                    }
                    return Ok(json!({"file":self.bin.path,"window_requested":!self.headless,"analysis_reused":true}).to_string());
                }
                let previous_slice = {
                    let mut preference = loader::SLICE_PREF.lock().unwrap();
                    std::mem::replace(&mut *preference, slice.clone())
                };
                let result = Self::new(path).and_then(|mut next| {
                    next.headless = self.headless;
                    if !next.headless { next.open_window(slice)?; }
                    Ok(next)
                });
                let mut next = match result {
                    Ok(next) => next,
                    Err(error) => {
                        *loader::SLICE_PREF.lock().unwrap() = previous_slice;
                        self.reload_notes();
                        return Err(error);
                    }
                };
                next.owned_bridges.append(&mut self.owned_bridges);
                let result = json!({"file":next.bin.path,"window_requested":!next.headless}).to_string();
                *self = next;
                Ok(result)
            }
            "lens_get_menu_items" | "lens_activate_menu_item" => {
                let menu = args.get("menu").and_then(Value::as_str).ok_or("menu is required")?;
                if !crate::panels::WORKSPACE_MENUS.contains(&menu) { return Err("unknown workspace menu".into()); }
                let item = if name == "lens_activate_menu_item" {
                    Some(args.get("item").and_then(Value::as_str).ok_or("item is required")?)
                } else { None };
                self.ensure_window()?;
                let command = match item {
                    Some(item) => json!({"op":"menu_action","menu":menu,"item":item}),
                    None => json!({"op":"menu_items","menu":menu}),
                };
                Ok(self.tell_window_response(command)?.to_string())
            }
            "lens_listing_context" => {
                let address = match args.get("address").and_then(Value::as_str) {
                    Some(value) => {
                        let address = parse_addr(value)?;
                        if !self.bin.is_mapped(address) { return Err("address is not mapped in the loaded binary".into()); }
                        Some(address)
                    }
                    None => None,
                };
                let operation = args.get("operation").and_then(Value::as_str).ok_or("operation is required")?;
                let mut command = json!({"op":"listing_context","address":address});
                match operation {
                    "list" => (),
                    "activate" => {
                        command["item"] = json!(args.get("item").and_then(Value::as_str).ok_or("item is required")?);
                    }
                    _ => return Err("unknown listing context operation".into()),
                }
                self.ensure_window()?;
                Ok(self.tell_window_response(command)?.to_string())
            }
            "lens_open_menu" => {
                let menu = args.get("menu").and_then(Value::as_str).ok_or("menu is required")?;
                if !crate::panels::WORKSPACE_MENUS.contains(&menu) { return Err("unknown workspace menu".into()); }
                let submenu = args.get("submenu").map(|value| value.as_str().ok_or("submenu must be a string")).transpose()?;
                self.ensure_window()?;
                self.tell_window_confirmed(json!({"op":"menu","menu":menu,"submenu":submenu}))?;
                Ok(json!({"menu":menu,"submenu":submenu,"accepted":true}).to_string())
            }
            "lens_close_menu" => {
                self.ensure_window()?;
                Ok(self.tell_window_response(json!({"op":"close_menu"}))?.to_string())
            }
            "lens_focus_menu_item" => {
                let menu = args.get("menu").and_then(Value::as_str).ok_or("menu is required")?;
                let item = args.get("item").and_then(Value::as_str).ok_or("item is required")?;
                if !crate::panels::WORKSPACE_MENUS.contains(&menu) { return Err("unknown workspace menu".into()); }
                self.ensure_window()?;
                Ok(self.tell_window_response(json!({"op":"menu_focus","menu":menu,"item":item}))?.to_string())
            }
            "lens_search_command_palette" => {
                let query = args.get("query").and_then(Value::as_str).ok_or("query is required")?;
                if query.chars().count() > 256 { return Err("query is too long".into()); }
                self.ensure_window()?;
                Ok(self.tell_window_response(json!({"op":"palette_search","query":query}))?.to_string())
            }
            "lens_workspace_search" => {
                let mut command = json!({"op":"workspace_search"});
                for key in ["operation", "query", "mode", "scope", "index", "expected_query", "expected_address", "offset", "limit"] {
                    if let Some(value) = args.get(key) { command[key] = value.clone(); }
                }
                self.ensure_window()?;
                Ok(self.tell_window_response(command)?.to_string())
            }
            "lens_compare_programs" => {
                let operation = args["operation"].as_str().ok_or("operation is required")?;
                if !matches!(operation, "get" | "start") { return Err("unknown comparison operation".into()); }
                let mut command = json!({"op":"compare","operation":operation});
                for key in ["path", "offset", "limit"] {
                    if let Some(value) = args.get(key) { command[key] = value.clone(); }
                }
                self.ensure_window()?;
                Ok(self.tell_window_response(command)?.to_string())
            }
            "lens_dialog" => {
                let operation = args.get("operation").and_then(Value::as_str).ok_or("operation is required")?;
                if !matches!(operation, "get" | "set" | "submit" | "cancel") { return Err("unknown dialog operation".into()); }
                let mut command = json!({"op":"dialog","operation":operation});
                if operation != "get" {
                    command["kind"] = json!(args.get("kind").and_then(Value::as_str).ok_or("kind is required")?);
                }
                if operation == "set" {
                    command["text"] = json!(args.get("text").and_then(Value::as_str).ok_or("text is required")?);
                }
                if operation == "submit" {
                    if let Some(value) = args.get("overwrite") { command["overwrite"] = value.clone(); }
                }
                self.ensure_window()?;
                Ok(self.tell_window_response(command)?.to_string())
            }
            "lens_activate_command_palette_item" => {
                let query = args.get("query").and_then(Value::as_str).ok_or("query is required")?;
                let index = args.get("index").and_then(Value::as_u64).ok_or("index is required")?;
                let label = args.get("label").and_then(Value::as_str).ok_or("label is required")?;
                self.ensure_window()?;
                Ok(self.tell_window_response(json!({"op":"palette_activate","query":query,"index":index,"label":label}))?.to_string())
            }
            "lens_type_editor" => {
                let operation = args.get("operation").and_then(Value::as_str)
                    .ok_or("operation is required")?;
                if !matches!(operation, "get" | "set" | "add" | "select" | "apply") {
                    return Err("unknown type editor operation".into());
                }
                let mut command = json!({"op":"type_editor","operation":operation});
                for key in ["text", "expected_text", "type_name", "address"] {
                    if let Some(value) = args.get(key) { command[key] = value.clone(); }
                }
                self.ensure_window()?;
                Ok(self.tell_window_response(command)?.to_string())
            }
            "lens_prototype_editor" => {
                let operation = args.get("operation").and_then(Value::as_str)
                    .ok_or("operation is required")?;
                if !matches!(operation, "get" | "set" | "apply") {
                    return Err("unknown prototype editor operation".into());
                }
                let mut command = json!({"op":"prototypes","operation":operation});
                for key in ["text", "expected_text"] {
                    if let Some(value) = args.get(key) { command[key] = value.clone(); }
                }
                self.ensure_window()?;
                Ok(self.tell_window_response(command)?.to_string())
            }
            "lens_close_panel" => {
                let panel = args.get("panel").and_then(Value::as_str).ok_or("panel is required")?;
                let allow = args.get("allow_unapplied").and_then(Value::as_bool).unwrap_or(false);
                self.ensure_window()?;
                Ok(self.tell_window_response(json!({"op":"close_panel","panel":panel,"allow_unapplied":allow}))?.to_string())
            }
            "lens_open_panel" => {
                let panel = args.get("panel").and_then(Value::as_str).ok_or("panel is required")?;
                if !matches!(panel, "types" | "prototypes" | "lists" | "debugger" | "search" | "commands" | "settings" | "hex" | "compare" | "patches" | "script" | "xrefs" | "log" | "assistant") {
                    return Err("unknown panel".into());
                }
                self.ensure_window()?;
                self.tell_window_confirmed(json!({"op":"panel","panel":panel}))?;
                Ok(json!({"panel":panel,"accepted":true}).to_string())
            }
            "lens_set_workspace" => {
                let mut command = json!({"op":"workspace"});
                for key in ["side", "theme", "outline", "messages", "debug_variables", "debug_variable_index"] {
                    if let Some(value) = args.get(key) { command[key] = value.clone(); }
                }
                if command.as_object().is_none_or(|fields| fields.len() < 2) {
                    return Err("provide at least one workspace setting".into());
                }
                self.ensure_window()?;
                self.tell_window_confirmed(command)?;
                Ok(json!({"accepted":true,"note":"Changes are applied by the window on its next frame."}).to_string())
            }
            "lens_focus_window" => {
                self.ensure_window()?;
                self.tell_window_confirmed(json!({"op":"focus"}))?;
                Ok(json!({"accepted":true}).to_string())
            }
            "lens_control_flow" => {
                let operation = args.get("operation").and_then(Value::as_str).ok_or("operation is required")?;
                let mut command = json!({"op":"control_flow","operation":operation});
                match operation {
                    "get" => {}
                    "follow" => {
                        for key in ["expected_block", "target"] {
                            let address = args.get(key).and_then(Value::as_str).ok_or_else(|| format!("{key} is required"))?;
                            command[key] = json!(parse_addr(address)?);
                        }
                    }
                    _ => return Err("operation must be get or follow".into()),
                }
                self.ensure_window()?;
                Ok(self.tell_window_response(command)?.to_string())
            }
            "lens_get_pseudocode_rows" => {
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 200);
                self.ensure_window()?;
                Ok(self.tell_window_response(json!({"op":"pseudocode_rows","offset":offset,"limit":limit}))?.to_string())
            }
            "lens_select_pseudocode_row" => {
                let row = args.get("row").and_then(Value::as_u64).ok_or("row is required")?;
                self.ensure_window()?;
                let mut command = json!({"op":"pseudocode_row","row":row});
                for key in ["expected_function", "expected_text"] {
                    if let Some(value) = args.get(key) { command[key] = value.clone(); }
                }
                self.tell_window_confirmed(command)?;
                Ok(json!({"row":row,"accepted":true}).to_string())
            }
            "lens_goto_pseudocode_instruction" => {
                let row = args.get("row").and_then(Value::as_u64).ok_or("row is required")?;
                let function = args.get("expected_function").and_then(Value::as_str)
                    .ok_or("expected_function is required")?;
                let text = args.get("expected_text").and_then(Value::as_str)
                    .ok_or("expected_text is required")?;
                self.ensure_window()?;
                Ok(self.tell_window_response(json!({"op":"pseudocode_instruction","row":row,
                    "expected_function":function,"expected_text":text}))?.to_string())
            }
            "lens_navigate_history" => {
                let direction = args.get("direction").and_then(Value::as_str).ok_or("direction is required")?;
                if !matches!(direction, "back" | "forward") { return Err("direction must be back or forward".into()); }
                self.ensure_window()?;
                self.tell_window_confirmed(json!({"op":"history","direction":direction}))?;
                Ok(json!({"direction":direction,"accepted":true}).to_string())
            }
            "lens_get_app_state" => {
                self.ensure_window()?;
                let dir = self.bridge.as_ref().ok_or("no Lens window is connected")?;
                self.tell_window_confirmed(json!({"op":"state"}))?;
                std::fs::read_to_string(dir.join("state.json")).map_err(|_| "the Lens window has not reported its state".into())
            }
            "lens_get_current_context" => {
                let state: Value = serde_json::from_str(&self.call("lens_get_app_state", &json!({}))?)
                    .map_err(|e| format!("invalid window state: {e}"))?;
                if state["connected"] != true || !state["canonical_file"].as_str().or_else(|| state["file"].as_str())
                    .is_some_and(|file| crate::chat::Bridge::same_file(file, &self.bin.path)) {
                    return Err("the Lens window is not connected to this binary".into());
                }
                let mut context = json!({"window":state});
                if args.get("cursor_details").and_then(Value::as_bool).unwrap_or(false) {
                    let address = state["cursor"].as_str().ok_or("window did not report a cursor")?;
                    let bytes = self.call("lens_read_memory", &json!({"address":address,"length":16}))?;
                    let xrefs = self.call("lens_get_xrefs", &json!({"address":address,"limit":32}))?;
                    context["cursor_details"] = json!({
                        "memory": serde_json::from_str::<Value>(&bytes).map_err(|e| e.to_string())?,
                        "xrefs": serde_json::from_str::<Value>(&xrefs).map_err(|e| e.to_string())?,
                    });
                    // The cursor may point inside an instruction or into data.
                    // Only disassemble from a boundary established by analysis.
                    let cursor = parse_addr(address)?;
                    if let Some((&start, instruction)) = self.an.insns.range(..=cursor).next_back() {
                        if cursor - start < u64::from(instruction.len) && self.bin.is_exec(start) {
                            let text = self.call("lens_disassemble", &json!({"address":format!("0x{start:X}"),"limit":8}))?;
                            context["cursor_details"]["instruction_start"] = json!(format!("0x{start:X}"));
                            context["cursor_details"]["disassembly"] = serde_json::from_str(&text).map_err(|e| e.to_string())?;
                        }
                    }
                }
                if let Some(address) = state["function"].as_str() {
                    if args.get("pseudocode").and_then(Value::as_bool).unwrap_or(true) {
                        context["pseudocode"] = json!(self.call("lens_decompile_function", &json!({"address":address}))?);
                    }
                    if args.get("disassembly").and_then(Value::as_bool).unwrap_or(false) {
                        let text = self.call("lens_disassemble", &json!({"address":address,"limit":32}))?;
                        context["disassembly"] = serde_json::from_str(&text).map_err(|e| e.to_string())?;
                    }
                }
                Ok(context.to_string())
            }
            "lens_goto" => {
                let target = args.get("address").and_then(Value::as_str).ok_or("address is required")?;
                let address = self.names.iter().find(|(_, value)| value.0 == target).map(|(address, _)| *address)
                    .map_or_else(|| parse_addr(target), Ok)?;
                if !self.bin.is_mapped(address) { return Err("address is not mapped in the loaded binary".into()); }
                let view = args.get("view").and_then(Value::as_str);
                if view.is_some_and(|v| !matches!(v, "listing" | "graph" | "pseudo" | "hex" | "calls" | "map" | "overview")) {
                    return Err("unknown view".into());
                }
                self.ensure_window()?;
                self.tell_window_confirmed(json!({"op":"goto","address":address,"view":view}))?;
                Ok(json!({"address":format!("0x{address:X}"),"accepted":true}).to_string())
            }
            "lens_step_listing" => {
                let count = args.get("count").and_then(Value::as_i64)
                    .filter(|n| *n != 0 && (-256..=256).contains(n))
                    .ok_or("count must be between -256 and 256 and nonzero")?;
                let state: Value = serde_json::from_str(&self.call("lens_get_app_state", &json!({}))?)
                    .map_err(|e| format!("invalid window state: {e}"))?;
                if state["connected"] != true {
                    return Err("the Lens window is not connected".into());
                }
                let from = parse_addr(state["cursor"].as_str().ok_or("window has no cursor")?)?;
                if let Some(expected) = args.get("expected_cursor") {
                    let expected = expected.as_str().ok_or("expected_cursor must be a hexadecimal string")?;
                    if parse_addr(expected)? != from { return Err("the window cursor has moved".into()); }
                }
                if !self.an.insns.contains_key(&from) || !self.bin.is_exec(from) {
                    return Err("cursor is not at an analyzed instruction boundary".into());
                }
                let mut address = from;
                for _ in 0..count.unsigned_abs() {
                    let next = if count > 0 {
                        let insn = self.an.insns.get(&address).ok_or("instruction boundary missing")?;
                        address.checked_add(u64::from(insn.len)).ok_or("address overflow")?
                    } else {
                        let (&previous, insn) = self.an.insns.range(..address).next_back()
                            .ok_or("no previous analyzed instruction")?;
                        if previous.checked_add(u64::from(insn.len)) != Some(address) {
                            return Err("previous instruction is not contiguous".into());
                        }
                        previous
                    };
                    if !self.an.insns.contains_key(&next) || !self.bin.is_exec(next) {
                        return Err("step would leave contiguous analyzed code".into());
                    }
                    address = next;
                }
                self.tell_window_confirmed(json!({"op":"goto","address":address,"view":"listing","expected_cursor":from}))?;
                Ok(json!({"from":format!("0x{from:X}"),"address":format!("0x{address:X}"),
                    "count":count,"accepted":true}).to_string())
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
                        let prototype = protos::for_function(&self.bin, f.start, &analysis::display_symbol(name))
                            .map(|proto| proto.signature());
                        Some((f.start, json!({"address": format!("0x{:X}", f.start), "name": name, "prototype": prototype, "size": f.end.saturating_sub(f.start), "blocks": f.blocks.len(), "instructions": f.insn_count, "calls": f.calls.len()})))
                    }).collect();
                rows.sort_unstable_by_key(|(address, _)| *address);
                let total = rows.len();
                let rows: Vec<Value> = rows.into_iter().skip(offset).take(limit).map(|(_, row)| row).collect();
                Ok(page_result(rows, total, offset, limit))
            }
            "lens_rename_function" | "lens_set_address_name" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                if name == "lens_rename_function" && !self.an.functions.contains_key(&address) {
                    return Err("address is not a function start".into());
                }
                if !self.bin.is_mapped(address) { return Err("address is not mapped in the loaded binary".into()); }
                let function_only = name == "lens_rename_function";
                let name = args.get("name").and_then(Value::as_str).ok_or("name is required")?.trim();
                if (function_only && name.is_empty()) || name.chars().count() > 256 || name.len() > 1024 || name.chars().any(char::is_control) {
                    return Err("name must contain at most 256 non-control characters and 1024 UTF-8 bytes, and must be nonempty for function renaming".into());
                }
                let mut updated = self.ann.clone();
                if name.is_empty() { updated.names.remove(&address); }
                else { updated.names.insert(address, name.to_string()); }
                store::save_annotations_checked(&self.bin.path, self.bin.file_size, &updated)?;
                if self.bridge.is_some() { self.tell_window(json!({"op":"notes"}))?; }
                self.ann = updated;
                self.names = app::build_names(&self.an, &self.ann, &self.det, &self.bin);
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
                        || imp.version.as_ref().is_some_and(|version| version.to_lowercase().contains(&query))
                }).collect();
                rows.sort_unstable_by_key(|imp| (imp.slot, imp.library.as_str(), imp.name.as_str()));
                let total = rows.len();
                let rows: Vec<Value> = rows.into_iter().skip(offset).take(limit)
                    .map(|imp| json!({"slot": format!("0x{:X}", imp.slot), "name": imp.name, "library": imp.library, "version": imp.version})).collect();
                Ok(page_result(rows, total, offset, limit))
            }
            "lens_list_exports" => {
                let query = args.get("query").and_then(Value::as_str).unwrap_or("").to_lowercase();
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let mut rows: Vec<&loader::Export> = self.bin.exports.iter().filter(|export| {
                    query.is_empty() || export.name.to_lowercase().contains(&query) || address_matches_query(export.addr, &query)
                        || export.version.as_ref().is_some_and(|version| version.to_lowercase().contains(&query))
                        || export.forwarder.as_ref().is_some_and(|target| target.to_lowercase().contains(&query))
                        || export.ordinal.is_some_and(|ordinal| format!("#{ordinal}").contains(&query))
                }).collect();
                rows.sort_unstable_by_key(|export| (export.addr, export.name.as_str()));
                let total = rows.len();
                let rows: Vec<Value> = rows.into_iter().skip(offset).take(limit)
                    .map(|export| json!({"address": format!("0x{:X}", export.addr), "name": export.name,
                        "version": export.version, "default_version": export.default_version, "forwarder": export.forwarder, "ordinal": export.ordinal})).collect();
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
            "lens_apply_parameter_type" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let function = self.an.function_containing(address).ok_or("no function contains that address")?;
                if function.kind == analysis::FuncKind::Import { return Err("imports do not have a function body".into()); }
                let index = args.get("parameter_index").and_then(Value::as_u64).ok_or("parameter_index is required")?;
                let name = args.get("type_name").and_then(Value::as_str).ok_or("type_name is required")?;
                let definition = self.ann.structs.iter().find(|ty| ty.name == name && !ty.is_enum
                    && !ty.is_union && ty.alias_of.is_none()).ok_or("type_name must be a saved struct")?;
                let symbol = self.names.get(&function.start).map(|(name, _)| analysis::display_symbol(name))
                    .unwrap_or_else(|| format!("sub_{:X}", function.start));
                if protos::for_function(&self.bin, function.start, &symbol).is_some() {
                    return Err("this function has a declared prototype; edit its declaration instead".into());
                }
                let inferred = decomp::decompile_with_callee_summaries(&self.bin, &self.an, &self.names, function,
                    self.det.conv, "", &self.ann.structs, &self.ann.var_types);
                if index >= inferred.parameter_types.len() as u64 { return Err("parameter index is out of range".into()); }
                let ty = format!("struct {} *", definition.name);
                let start = function.start;
                let result = self.call("lens_set_variable_type", &json!({
                    "address":format!("0x{start:X}"), "variable":format!("a{}", index + 1), "type":ty
                }))?;
                Ok(result)
            }
            "lens_save_record_layout" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let function = self.an.function_containing(address).ok_or("no function contains that address")?;
                if function.kind == analysis::FuncKind::Import { return Err("imports do not have a function body".into()); }
                let index = args.get("parameter_index").and_then(Value::as_u64).ok_or("parameter_index is required")?;
                let name = args.get("name").and_then(Value::as_str).ok_or("name is required")?.trim();
                if name.is_empty() || name.len() > 128 ||
                    !name.chars().enumerate().all(|(i, c)| c == '_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit())) {
                    return Err("name must be a C identifier of at most 128 characters".into());
                }
                if self.types.iter().any(|ty| ty.name == name) {
                    return Err("a type with that name already exists".into());
                }
                let inferred = decomp::decompile_with_callee_summaries(&self.bin, &self.an, &self.names, function,
                    self.det.conv, "", &self.ann.structs, &self.ann.var_types);
                let (_, record) = inferred.inferred_records.iter().find(|(i, _)| *i as u64 == index)
                    .ok_or("no inferred record layout for that parameter")?;
                // Rename dependencies recursively, staging pointees before
                // their owners so the saved type graph stays resolvable.
                fn rename_dependencies(record: &mut crate::types::StructDef, owner: &str,
                    inferred: &[crate::types::StructDef], existing: &[crate::types::StructDef],
                    staged: &mut Vec<crate::types::StructDef>, depth: usize) -> Result<(), String> {
                    if depth > 8 { return Err("inferred type nesting is too deep".into()); }
                    for field in &mut record.fields {
                        let Some(child) = inferred.iter().find(|child|
                            field.ty == format!("struct {} *", child.name)) else { continue };
                        let child_name = format!("{owner}_{}", field.name);
                        if child_name.len() > 128 || existing.iter().chain(staged.iter()).any(|ty| ty.name == child_name) {
                            return Err("a dependent type name is too long or already exists".into());
                        }
                        let mut child = child.clone();
                        child.name = child_name.clone();
                        rename_dependencies(&mut child, &child_name, inferred, existing, staged, depth + 1)?;
                        field.ty = format!("struct {child_name} *");
                        staged.push(child);
                    }
                    Ok(())
                }
                let mut record = record.clone();
                let mut dependencies = Vec::new();
                rename_dependencies(&mut record, name, &inferred.inferred_dependencies,
                    &self.types, &mut dependencies, 0)?;
                let packed = record.alignment == 1 && record.fields.iter().any(|field| field.size > 1);
                let mut declaration = format!("struct {name}{} {{", if packed { " __attribute__((packed))" } else { "" });
                let mut end = 0u32;
                for field in &record.fields {
                    if field.off > end {
                        declaration.push_str(&format!(" uint8_t pad_{end:X}[{}];", field.off - end));
                    }
                    declaration.push_str(&format!(" {} {};", field.ty, field.name));
                    end = field.off + field.size;
                }
                let align = record.alignment.max(1);
                let natural_end = (end + align - 1) & !(align - 1);
                if record.size > natural_end {
                    declaration.push_str(&format!(" uint8_t pad_{end:X}[{}];", record.size - end));
                }
                declaration.push_str(" };");
                let mut known = self.types.clone();
                known.extend(dependencies.iter().cloned());
                let parsed = crate::types::parse_c_for_binary(&declaration, &self.bin, &known)?;
                if parsed.size != record.size || record.fields.iter().any(|field|
                    !parsed.fields.iter().any(|actual| actual.name == field.name && actual.off == field.off && actual.size == field.size))
                {
                    return Err("the inferred layout cannot be represented with the target C ABI".into());
                }
                if dependencies.is_empty() {
                    return self.call("lens_add_type", &json!({"declaration":declaration}));
                }
                // Persist the reviewed root and its pointees together.
                let mut updated = self.ann.clone();
                updated.structs.extend(dependencies.iter().cloned());
                updated.structs.push(parsed.clone());
                store::save_annotations_checked(&self.bin.path, self.bin.file_size, &updated)?;
                if self.bridge.is_some() { self.tell_window(json!({"op":"notes"}))?; }
                self.ann = updated;
                self.types.extend(dependencies);
                self.types.push(parsed.clone());
                self.types.sort_by_key(|ty| ty.name.to_lowercase());
                Ok(serde_json::to_string_pretty(&json!({"name":parsed.name,"kind":"struct",
                    "size":parsed.size,"fields":parsed.fields.len(),"saved":true})).unwrap_or_default())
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
            "lens_set_function_prototype" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let function = self.an.functions.get(&address).ok_or("address must be a function start")?;
                let name = self.names.get(&function.start).map(|(name, _)| analysis::display_symbol(name))
                    .unwrap_or_else(|| format!("sub_{:X}", function.start));
                let declaration = args.get("declaration").and_then(Value::as_str).ok_or("declaration is required")?.trim();
                if declaration.len() > 4096 || declaration.chars().any(|c| c == '\0') {
                    return Err("declaration exceeds 4096 bytes or contains a null character".into());
                }
                if !declaration.is_empty() {
                    if declaration.matches(';').count() > 1 {
                        return Err("provide a single C function declaration".into());
                    }
                    let (parsed, errors) = protos::parse(declaration);
                    if !errors.is_empty() || parsed.len() != 1 {
                        return Err(format!("invalid function declaration: {}", errors.join("; ")));
                    }
                    if parsed[0].name.trim_start_matches('_') != name.trim_start_matches('_') {
                        return Err(format!("declaration name must match the function name {name}"));
                    }
                }
                let mut updated = self.ann.clone();
                let mut retained = Vec::new();
                for part in updated.protos.split_inclusive(';') {
                    let (parsed, errors) = protos::parse(part);
                    if errors.is_empty() && parsed.len() == 1
                        && parsed[0].name.trim_start_matches('_') == name.trim_start_matches('_') {
                        continue;
                    }
                    if !part.trim().is_empty() { retained.push(part.trim().to_string()); }
                }
                if !declaration.is_empty() {
                    retained.push(format!("{};", declaration.trim_end_matches(';').trim_end()));
                }
                updated.protos = retained.join("\n");
                store::save_annotations_checked(&self.bin.path, self.bin.file_size, &updated)?;
                self.ann = updated;
                protos::set_sources(&self.bin.debug_protos, &self.ann.protos);
                if self.bridge.is_some() { self.tell_window(json!({"op":"notes"}))?; }
                Ok(json!({"address":format!("0x{address:X}"),"name":name,"declaration":declaration,"saved":true}).to_string())
            }
            "lens_rename_variable" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let function = self.an.function_containing(address).ok_or("no function contains that address")?;
                if function.kind == analysis::FuncKind::Import { return Err("imports do not have a function body".into()); }
                let variable = args.get("variable").and_then(Value::as_str).ok_or("variable is required")?;
                let name = args.get("name").and_then(Value::as_str).ok_or("name is required")?.trim();
                let identifier = |s: &str| !s.is_empty() && s.len() <= 128 &&
                    s.chars().enumerate().all(|(i, c)| c == '_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit()));
                if !identifier(variable) || (!name.is_empty() && !identifier(name)) {
                    return Err("variable and nonempty name must be C identifiers of at most 128 characters".into());
                }
                let prefix = format!("{:X}:", function.start);
                let key = format!("{prefix}{variable}");
                let mut updated = self.ann.clone();
                if name.is_empty() || name == variable { updated.vars.remove(&key); }
                else {
                    if updated.vars.iter().any(|(k, v)| k != &key && k.starts_with(&prefix) && v == name) {
                        return Err("another variable already has that name".into());
                    }
                    updated.vars.insert(key, name.to_string());
                }
                store::save_annotations_checked(&self.bin.path, self.bin.file_size, &updated)?;
                self.ann = updated;
                if self.bridge.is_some() { self.tell_window(json!({"op":"notes"}))?; }
                Ok(json!({"address":format!("0x{:X}", function.start),"variable":variable,"name":name,"saved":true}).to_string())
            }
            "lens_set_variable_type" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let function = self.an.function_containing(address).ok_or("no function contains that address")?;
                if function.kind == analysis::FuncKind::Import { return Err("imports do not have a function body".into()); }
                let variable = args.get("variable").and_then(Value::as_str).ok_or("variable is required")?;
                if variable.is_empty() || variable.len() > 128 ||
                    !variable.chars().enumerate().all(|(i, c)| c == '_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit())) {
                    return Err("variable must be a C identifier of at most 128 characters".into());
                }
                let ty = args.get("type").and_then(Value::as_str).ok_or("type is required")?.trim();
                if ty.len() > 512 || ty.chars().any(char::is_control) { return Err("type is too long or contains control characters".into()); }
                if !ty.is_empty() {
                    let result = decomp::decompile_with_callee_summaries(&self.bin, &self.an, &self.names, function,
                        self.det.conv, "", &self.ann.structs, &self.ann.var_types);
                    if let Some(current) = result.variables.iter().find(|v| v.variable == variable) {
                        decomp::validate_fixed_array_override(&current.ty, ty, &self.ann.structs, self.bin.arch.bits() / 8)?;
                    }
                }
                if !ty.is_empty() {
                    let pointer_base = ty.trim_end_matches('*').trim().trim_start_matches("const ").trim();
                    if !(ty.contains('*') && pointer_base == "void") {
                        let declaration = crate::dwarf::named_type(ty, "__lens_variable_type");
                        crate::types::parse_c_for_binary(&format!("typedef {declaration};"), &self.bin, &self.types)?;
                    }
                }
                let key = format!("{:X}:{variable}", function.start);
                let mut updated = self.ann.clone();
                if ty.is_empty() { updated.var_types.remove(&key); }
                else { updated.var_types.insert(key, ty.to_string()); }
                store::save_annotations_checked(&self.bin.path, self.bin.file_size, &updated)?;
                self.ann = updated;
                if self.bridge.is_some() { self.tell_window(json!({"op":"notes"}))?; }
                Ok(json!({"address":format!("0x{:X}", function.start),"variable":variable,"type":ty,"saved":true}).to_string())
            }
            "lens_get_function_signature" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let function = self.an.function_containing(address).ok_or("no function contains that address")?;
                let name = self.names.get(&function.start).map(|(name, _)| analysis::display_symbol(name))
                    .unwrap_or_else(|| format!("sub_{:X}", function.start));
                let known = protos::for_function(&self.bin, function.start, &name);
                let declared_name = known.as_ref().map(|proto| proto.name.clone());
                let (ret, params, variadic, source, layouts) = if let Some(proto) = known {
                    let source = if self.bin.debug_function_protos.contains_key(&function.start) {
                        "declared_or_debug"
                    } else { "declared" };
                    (Some(proto.ret), proto.params.into_iter().map(|(ty, name)| json!({"type":ty,"name":name})).collect::<Vec<_>>(),
                        Some(proto.variadic), source, Vec::<Value>::new())
                } else {
                    if function.kind == analysis::FuncKind::Import { return Err("import has no known signature".into()); }
                    let inferred = decomp::decompile_with_callee_summaries(&self.bin, &self.an, &self.names, function,
                        self.det.conv, "", &self.ann.structs, &self.ann.var_types);
                    let layouts = inferred.inferred_records.iter().map(|(index, record)| json!({
                        "parameter_index":index, "name":record.name, "size":record.size,
                        "alignment":record.alignment, "source":"inferred",
                        "fields":record.fields.iter().map(|field| json!({
                            "offset":field.off, "name":field.name, "type":field.ty, "size":field.size
                        })).collect::<Vec<_>>()
                    })).collect::<Vec<_>>();
                    (inferred.return_type, inferred.parameter_types.into_iter().map(|ty| json!({"type":ty,"name":null})).collect(),
                        None, "inferred", layouts)
                };
                let parameter_variables = params.iter().enumerate().map(|(index, param)| {
                    let generated = format!("a{}", index + 1);
                    let variable = param["name"].as_str().filter(|name| !name.is_empty()).unwrap_or(&generated);
                    let key = format!("{:X}:{variable}", function.start);
                    let display = self.ann.vars.get(&key).map(String::as_str).unwrap_or(variable);
                    json!({"index":index,"variable":variable,"name":display})
                }).collect::<Vec<_>>();
                Ok(json!({"address":format!("0x{:X}", function.start),"name":name,"declared_name":declared_name,"return_type":ret,
                    "parameters":params,"parameter_variables":parameter_variables,"variadic":variadic,"source":source,"record_layouts":layouts}).to_string())
            }
            "lens_get_debug_variables" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let function = self.an.function_containing(address).ok_or("no function contains that address")?;
                let at = args.get("at").and_then(Value::as_str).map(parse_addr).transpose()?;
                if at.is_some_and(|pc| self.an.function_containing(pc).map(|f| f.start) != Some(function.start)) {
                    return Err("at must be within the selected function".into());
                }
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let mut variables: Vec<_> = self.bin.debug_variables.iter()
                    .filter(|v| v.function == function.start)
                    .filter(|v| at.is_none_or(|pc| v.locations.iter().any(|l|
                        l.range.is_none_or(|(start, end)| start <= pc && pc < end))))
                    .collect();
                variables.sort_by(|a, b| (&a.name, a.parameter).cmp(&(&b.name, b.parameter)));
                let total = variables.len();
                let source = if variables.iter().all(|v| v.source == "DWARF") { "DWARF" }
                    else if variables.iter().all(|v| v.source == "PDB") { "PDB" } else { "mixed" };
                let rows = variables.into_iter().skip(offset).take(limit).map(|v| {
                    let locations = v.locations.iter().filter(|l| at.is_none_or(|pc|
                        l.range.is_none_or(|(start, end)| start <= pc && pc < end))).map(|l| {
                        let mut storage = debug_storage_json(l.storage, self.bin.arch);
                        if !l.pieces.is_empty() {
                            storage["pieces"] = json!(l.pieces.iter().map(|piece| json!({
                                "size_bits":piece.size_bits, "bit_offset":piece.bit_offset,
                                "storage":piece.storage.map(|s| debug_storage_json(s, self.bin.arch))
                            })).collect::<Vec<_>>());
                        }
                        json!({"range":l.range.map(|(start,end)| json!({"start":format!("0x{start:X}"),"end":format!("0x{end:X}")})),
                            "storage":storage})
                    }).collect::<Vec<_>>();
                    json!({"name":v.name,"type":v.ty,"source":v.source,"parameter":v.parameter,"locations":locations})
                }).collect::<Vec<_>>();
                Ok(json!({"address":format!("0x{:X}", function.start),"variables":rows,"source":source,
                    "total":total,"offset":offset,"limit":limit,"has_more":offset.saturating_add(limit) < total}).to_string())
            }
            "lens_get_function_variables" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let function = self.an.function_containing(address).ok_or("no function contains that address")?;
                if function.kind == analysis::FuncKind::Import { return Err("imports do not have a function body".into()); }
                let mut d = decomp::decompile_with_callee_summaries(&self.bin, &self.an, &self.names, function,
                    self.det.conv, "", &self.ann.structs, &self.ann.var_types);
                decomp::apply_variable_names(&mut d, function.start, &self.ann.vars);
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let total = d.variables.len();
                let variables = d.variables.iter().skip(offset).take(limit).map(|variable| {
                    let key = format!("{:X}:{}", function.start, variable.variable);
                    let source = if self.ann.var_types.contains_key(&key) { "annotation" }
                        else if variable.fallback { "fallback" } else { "recovered" };
                    json!({"variable":variable.variable,"name":variable.name,"type":variable.ty,"type_source":source})
                }).collect::<Vec<_>>();
                Ok(json!({"address":format!("0x{:X}", function.start),"variables":variables,
                    "total":total,"offset":offset,"limit":limit,"has_more":offset.saturating_add(limit) < total}).to_string())
            }
            "lens_get_decompilation_quality" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let function = self.an.function_containing(address).ok_or("no function contains that address")?;
                if function.kind == analysis::FuncKind::Import { return Err("imports do not have a function body".into()); }
                let result = decomp::decompile_with_callee_summaries(&self.bin, &self.an, &self.names, function,
                    self.det.conv, "", &self.ann.structs, &self.ann.var_types);
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let total = result.opaque_operations.len();
                let operations = result.opaque_operations.iter().skip(offset).take(limit)
                    .map(|(address, mnemonic)| json!({"address":format!("0x{address:X}"),"mnemonic":mnemonic}))
                    .collect::<Vec<_>>();
                Ok(json!({"function":format!("0x{:X}", function.start),"opaque_operations":operations,
                    "total":total,"offset":offset,"limit":limit,"has_more":offset.saturating_add(limit) < total,
                    "scope":"Explicit opaque lifting fallbacks only. Modeled operations and recovered types may also be approximate."}).to_string())
            }
            "lens_get_pseudocode_lines" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let function = self.an.function_containing(address).ok_or("no function contains that address")?;
                if function.kind == analysis::FuncKind::Import { return Err("imports do not have a function body".into()); }
                let mut result = decomp::decompile_with_callee_summaries(&self.bin, &self.an, &self.names, function,
                    self.det.conv, "", &self.ann.structs, &self.ann.var_types);
                decomp::apply_variable_names(&mut result, function.start, &self.ann.vars);
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let total = result.lines.len();
                let lines = result.lines.iter().enumerate().skip(offset).take(limit).map(|(index, line)| {
                    let mut chars = line.text.chars();
                    let text: String = chars.by_ref().take(4096).collect();
                    let truncated = chars.next().is_some();
                    json!({"index":index, "indent":line.indent, "text":text, "truncated":truncated,
                        "instruction_address":line.pc_addr.map(|pc| format!("0x{pc:X}"))})
                }).collect::<Vec<_>>();
                Ok(json!({"function":format!("0x{:X}", function.start), "lines":lines,
                    "total":total,"offset":offset,"limit":limit,"has_more":offset.saturating_add(limit) < total,
                    "scope":"Instruction addresses are recorded contributors when available. Generated lines have null addresses."}).to_string())
            }
            "lens_decompile_function" => {
                let addr = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let f = self.an.function_containing(addr).ok_or("no function contains that address")?;
                if f.kind == analysis::FuncKind::Import { return Err("imports do not have a function body".into()); }
                let mut d = decomp::decompile_with_callee_summaries(&self.bin, &self.an, &self.names, f, self.det.conv, "", &self.ann.structs, &self.ann.var_types);
                decomp::apply_variable_names(&mut d, f.start, &self.ann.vars);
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
                let decoded = if self.bin.arm_modes.is_empty() {
                    crate::multiarch::disasm(self.bin.arch, self.bin.big_endian, bytes, addr, limit)
                } else {
                    crate::multiarch::disasm_mapped(&self.bin, addr, limit)
                };
                let rows: Vec<Value> = decoded.into_iter()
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
            "lens_get_source_location" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let location = self.bin.source_line(address).map(|line| json!({
                    "file":line.file.as_ref(), "line":line.line, "column":line.column,
                    "start":format!("0x{:X}", line.start), "end":format!("0x{:X}", line.end)
                }));
                Ok(json!({"address":format!("0x{address:X}"),"location":location}).to_string())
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
            "lens_list_tables" => {
                let kind = table_kind(args)?;
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let tables: Vec<_> = self.table_catalog().into_iter()
                    .filter(|(_, table_kind, _)| kind.is_none_or(|k| k == *table_kind)).collect();
                let total = tables.len();
                let rows = tables.into_iter().skip(offset).take(limit).map(|(address, kind, count)| {
                    json!({"address":format!("0x{address:X}"), "kind":kind, "entries":count,
                        "name":self.an.vtable_names.get(&address)})
                }).collect();
                Ok(page_result(rows, total, offset, limit))
            }
            "lens_get_table" => {
                let address = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let kind = table_kind(args)?;
                let matches: Vec<_> = self.table_catalog().into_iter()
                    .filter(|(addr, k, _)| *addr == address && kind.is_none_or(|requested| requested == *k)).collect();
                if matches.is_empty() { return Err("no recovered table at that address and kind".into()); }
                if matches.len() != 1 { return Err("multiple table kinds at this address; specify kind".into()); }
                let (_, kind, total) = matches[0];
                let targets = match kind {
                    "switch" => &self.an.switches[&address],
                    "vtable" => &self.an.vtables[&address],
                    _ => &self.an.pointer_tables[&address],
                };
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let cases = self.an.switch_case_indices.get(&address);
                let rows = targets.iter().enumerate().skip(offset).take(limit).map(|(index, target)| {
                    json!({"index":index, "target":format!("0x{target:X}"), "name":self.names.get(target).map(|n| &n.0),
                        "executable":self.bin.is_exec(*target),
                        "case":if kind == "switch" { cases.and_then(|values| values.get(index)).copied() } else { None }})
                }).collect();
                Ok(page_result(rows, total, offset, limit))
            }
            "lens_get_control_flow" => {
                let addr = parse_addr(args.get("address").and_then(Value::as_str).ok_or("address is required")?)?;
                let function = self.an.function_containing(addr).ok_or("no function contains that address")?;
                if function.kind == analysis::FuncKind::Import { return Err("imports do not have a function body".into()); }
                let offset = page_offset(args);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 200) as usize;
                let mut blocks: Vec<_> = function.blocks.iter().collect();
                blocks.sort_unstable_by_key(|block| block.start);
                let starts: std::collections::HashSet<_> = blocks.iter().map(|block| block.start).collect();
                let total = blocks.len();
                let rows: Vec<_> = blocks.into_iter().skip(offset).take(limit).map(|block| {
                    let successors: Vec<_> = block.succs.iter().map(|(target, kind)| {
                        json!({"target": format!("0x{target:X}"), "kind": format!("{kind:?}"), "within_function": starts.contains(target)})
                    }).collect();
                    json!({"start":format!("0x{:X}", block.start), "end":format!("0x{:X}", block.end),
                        "instruction_count":block.insns.len(), "successors":successors})
                }).collect();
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
                        "prototype": protos::for_function(&self.bin, target, &analysis::display_symbol(name)).map(|proto| proto.signature()),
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

fn table_kind(args: &Value) -> Result<Option<&str>, String> {
    match args.get("kind") {
        None => Ok(None),
        Some(value) => match value.as_str() {
            Some(kind @ ("switch" | "vtable" | "pointer")) => Ok(Some(kind)),
            _ => Err("kind must be switch, vtable, or pointer".into()),
        }
    }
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

fn tools(_window: bool) -> Value {
    let mut definitions = json!([
        {"name":"lens_list_windows","description":"List live Lens windows owned by the current user, including their binary paths, slices and navigation state. Use lens_open_binary with a listed path and slice to reuse its window.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
        {"name":"lens_open_binary","description":"Analyze a local binary and open it in a Lens window. Subsequent tools use the new binary.","inputSchema":{"type":"object","properties":{"path":{"type":"string","minLength":1},"slice":{"type":"string"}},"required":["path"],"additionalProperties":false}},
        {"name":"lens_define_data","description":"Define a data item in mapped memory and reanalyze. Saves local annotations. Analyzed code cannot be overwritten.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Mapped address in hex"},"kind":{"type":"string","enum":["byte","word","dword","qword","pointer","string","undefine"]}},"required":["address","kind"],"additionalProperties":false}},
        {"name":"lens_define_function","description":"Seed analysis with a function start in executable memory. Saves a local annotation and reanalyzes the binary. Existing function starts are unchanged.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Executable address in hex"}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_get_binary_info","description":"Get metadata and analysis counts for the binary loaded by this Lens MCP server.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},
        {"name":"lens_get_debug_variables","description":"Read DWARF or PDB source variables and supported storage locations, including changing optimized locations. Address selects a function. Optional at filters locations to an instruction address. Null ranges have no explicit location-list bounds. Names are source names, not annotation identifiers. Unsupported expressions are omitted.","inputSchema":{"type":"object","properties":{"address":{"type":"string"},"at":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_get_function_variables","description":"Read local declarations from pseudocode. Each entry has a displayed name, an annotation variable identifier, a C type and a type source (annotation, recovered or fallback). Types are heuristic. Use the variable identifier with rename and type tools. Results are paginated by variable name.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address within a function"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_get_function_signature","description":"Read a function's structured return and parameter types. Declared types may come from debug information, annotations or built-ins. Inferred types and record_layouts are heuristic. Layouts include zero-based parameter indices, field offsets and storage widths. Parameter names may be unknown. parameter_variables supplies identifiers and displayed names for annotation tools.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address within a function"}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_list_functions","description":"List analyzed functions, optionally filtering by name or hexadecimal address with or without a 0x prefix. The result includes a page of results plus total, offset, limit, and has_more metadata.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"additionalProperties":false}},
        {"name":"lens_list_imports","description":"List imported symbols and their library and pointer-slot address. The result includes page metadata and can be filtered by symbol or library name.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"additionalProperties":false}},
        {"name":"lens_list_exports","description":"List exported symbols by address, optionally filtering by name or hexadecimal address with or without a 0x prefix. The result includes page metadata.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"additionalProperties":false}},
        {"name":"lens_list_segments","description":"List mapped memory segments with address bounds, memory and file-backed sizes, and execution/write flags. The result includes page metadata.","inputSchema":{"type":"object","properties":{"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"additionalProperties":false}},
        {"name":"lens_list_types","description":"List recovered debug types and user-defined types with bounded struct/union fields, enum values, aliases, sizes, and alignment. Results are paginated.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":50}},"additionalProperties":false}},
        {"name":"lens_apply_parameter_type","description":"Apply a saved struct as a pointer type to a parameter of a function without a declared prototype. Saves a local variable-type annotation. For functions with declared prototypes, edit the declaration instead.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address within the function"},"parameter_index":{"type":"integer","minimum":0},"type_name":{"type":"string","minLength":1,"maxLength":128}},"required":["address","parameter_index","type_name"],"additionalProperties":false}},
        {"name":"lens_save_record_layout","description":"Save a reviewed inferred record layout as a new user-defined type. Use lens_get_function_signature to inspect candidates first. The name must be unused. Fields retain their inferred names and storage types. Saves local annotations only.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address within the function"},"parameter_index":{"type":"integer","minimum":0,"description":"Zero-based index from record_layouts"},"name":{"type":"string","minLength":1,"maxLength":128}},"required":["address","parameter_index","name"],"additionalProperties":false}},
        {"name":"lens_add_type","description":"Parse a C struct, union, enum, or typedef declaration using the loaded binary's ABI and save it in Lens's local per-binary type annotations. The declaration is limited to 32768 Unicode characters and 65536 UTF-8 bytes; executable bytes are never modified.","inputSchema":{"type":"object","properties":{"declaration":{"type":"string","minLength":1,"maxLength":32768}},"required":["declaration"],"additionalProperties":false}},
        {"name":"lens_apply_type","description":"Apply an existing user-defined Lens type at a mapped address and save it in local per-binary annotations. This affects Lens's data/type views only and never modifies executable bytes.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Mapped address in hex, with or without 0x prefix"},"type_name":{"type":"string","minLength":1,"maxLength":256}},"required":["address","type_name"],"additionalProperties":false}},
        {"name":"lens_set_function_prototype","description":"Set a C function declaration for a function start. The declaration name must match the function name. An empty declaration removes the user override. Changes local annotations and affects calls.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Function start in hex"},"declaration":{"type":"string","maxLength":4096,"description":"One C function declaration, or empty to remove the override"}},"required":["address","declaration"],"additionalProperties":false}},
        {"name":"lens_rename_variable","description":"Rename a pseudocode variable in the containing function using its original identifier. An empty name restores the automatic name. Saves local annotations only.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address within the function"},"variable":{"type":"string","minLength":1,"maxLength":128},"name":{"type":"string","maxLength":128}},"required":["address","variable","name"],"additionalProperties":false}},
        {"name":"lens_set_variable_type","description":"Set a C type for a named pseudocode variable in the containing function. An empty type removes the override. Saves local annotations without modifying executable bytes.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address within the function"},"variable":{"type":"string","minLength":1,"maxLength":128,"description":"Variable identifier from the pseudocode"},"type":{"type":"string","maxLength":512,"description":"C type, or empty to restore inference"}},"required":["address","variable","type"],"additionalProperties":false}},
        {"name":"lens_get_decompilation_quality","description":"List instructions that used opaque decompiler fallbacks. This is a lower bound on uncertainty, not a correctness score. Results are paginated.","inputSchema":{"type":"object","properties":{"address":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_get_pseudocode_lines","description":"Read paginated pseudocode lines with recorded instruction addresses for navigation. Generated lines have null addresses. Text is heuristic and individual lines may be truncated.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex function or instruction address"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_decompile_function","description":"Decompile the function containing a hexadecimal address. Output is heuristic pseudocode; inferred names and types may be wrong. Output longer than 60,000 characters is truncated with an explicit notice.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address, with or without 0x prefix"}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_disassemble","description":"Disassemble up to 200 instructions from an executable hexadecimal address, stopping at marked data and executable-segment boundaries.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address, with or without 0x prefix"},"limit":{"type":"integer","minimum":1,"maximum":200}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_read_memory","description":"Read at most 4096 bytes from one mapped segment as hex and printable ASCII. Virtual zero-fill is returned as zero bytes.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address, with or without 0x prefix"},"length":{"type":"integer","minimum":1,"maximum":4096}},"required":["address","length"],"additionalProperties":false}},
        {"name":"lens_read_pointer","description":"Read one target-width, target-endian pointer from mapped memory and report whether its value points into a mapped segment.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address, with or without 0x prefix"}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_search_strings","description":"Search discovered strings in the loaded binary. Results are ordered by address and returned with total, offset, limit, and has_more metadata.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"required":["query"],"additionalProperties":false}},
        {"name":"lens_get_source_location","description":"Look up the DWARF source file, line, optional column and address range for an instruction. Location is null when no line information covers the address. Paths come from debug information and may not exist locally.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex instruction address"}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_get_xrefs","description":"List references to a hexadecimal address, ordered by source address and returned with page metadata.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address, with or without 0x prefix"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_list_tables","description":"List recovered switch instructions, virtual tables and pointer tables. Switch addresses identify the indirect branch. Results are heuristic and paginated.","inputSchema":{"type":"object","properties":{"kind":{"type":"string","enum":["switch","vtable","pointer"]},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"additionalProperties":false}},
        {"name":"lens_get_table","description":"Read targets from a recovered table or switch instruction. Specify kind when multiple table kinds share an address. Switch case values may be unknown.","inputSchema":{"type":"object","properties":{"address":{"type":"string"},"kind":{"type":"string","enum":["switch","vtable","pointer"]},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_get_call_graph","description":"Get direct callers and callees for the function containing a hexadecimal address. Results are ordered by address and paginated. Known prototypes and import markers are included when available.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address, with or without 0x prefix"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":500}},"required":["address"],"additionalProperties":false}},
        {"name":"lens_set_address_name","description":"Name a mapped address, including data or a code label, in local annotations. An empty name restores the automatic name. Executable bytes remain unchanged.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Mapped address in hex"},"name":{"type":"string","maxLength":256}},"required":["address","name"],"additionalProperties":false}},
        {"name":"lens_rename_function","description":"Rename a function in Lens's local per-binary annotations. Names are limited to 256 Unicode characters and 1024 UTF-8 bytes. This saves project notes and does not modify executable bytes.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Function start address in hex, with or without 0x prefix"},"name":{"type":"string","minLength":1,"maxLength":256}},"required":["address","name"],"additionalProperties":false}},
        {"name":"lens_set_comment","description":"Set or clear an analyst comment at a mapped address in Lens's local per-binary annotations. An empty comment clears it. Comments are limited to 4096 Unicode characters and 16384 UTF-8 bytes. This saves project notes and does not modify executable bytes.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Mapped address in hex, with or without 0x prefix"},"comment":{"type":"string","maxLength":4096}},"required":["address","comment"],"additionalProperties":false}}
    ]);
    if let Some(definitions) = definitions.as_array_mut() {
        {
            definitions.push(json!({"name":"lens_control_debugger","description":"Pause, resume or single-step an existing local debugger session. Read lens_get_debugger_state first and supply its backend and PID. Native stepping supports up to 1000 instructions. LLDB steps one instruction. Execution state changes asynchronously.","inputSchema":{"type":"object","properties":{"backend":{"type":"string","enum":["native","lldb"]},"pid":{"type":"integer","minimum":1,"maximum":2147483647},"operation":{"type":"string","enum":["pause","resume","step"]},"count":{"type":"integer","minimum":1,"maximum":1000}},"required":["backend","pid","operation"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_get_debugger_state","description":"Read existing debugger sessions in the connected window, including stopped registers and up to 20 recent events. Does not launch or control a target.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_get_window_screenshot","description":"Capture the current Lens window as a PNG image. Opens the window for the loaded binary if necessary.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_workspace_search","description":"Inspect or run the live Search panel and navigate to a displayed result. Run takes query, mode and scope. Select requires the result index, expected_query and expected_address from the latest results. Results support offset and limit.","inputSchema":{"type":"object","properties":{"operation":{"type":"string","enum":["get","run","select"]},"query":{"type":"string","maxLength":4096},"mode":{"type":"string","enum":["listing","strings","names","bytes","value"]},"scope":{"type":"string","enum":["program","current_function"]},"index":{"type":"integer","minimum":0},"expected_query":{"type":"string"},"expected_address":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":200}},"required":["operation"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_compare_programs","description":"Start a comparison with a local program or read the current comparison. Poll get until complete or error. Results are paginated.","inputSchema":{"type":"object","properties":{"operation":{"type":"string","enum":["get","start"]},"path":{"type":"string"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":200}},"required":["operation"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_dialog","description":"Inspect or interact with the live window's Lens dialogs. Get the current kind and text first. Set edits the draft, submit saves or navigates, and cancel discards it. Mutations require the matching kind. Palette results use the palette tools. File dialogs accept a file or folder path. Set overwrite to true on submit to replace an existing file.","inputSchema":{"type":"object","properties":{"operation":{"type":"string","enum":["get","set","submit","cancel"]},"kind":{"type":"string","enum":["open_file","save_file","add_project_file","import_file","raw_file","diff_file","jump","rename","comment","rename_variable","type_variable","find","palette","xrefs","message","release_notes"]},"text":{"type":"string","maxLength":4096},"overwrite":{"type":"boolean"}},"required":["operation"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_search_command_palette","description":"Open the live command palette with a query and return the same command and function results shown in the window.","inputSchema":{"type":"object","properties":{"query":{"type":"string","maxLength":256}},"required":["query"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_activate_command_palette_item","description":"Activate a result from the live command palette. Supply the query, index and exact label returned by lens_search_command_palette. Commands may open dialogs or change the workspace.","inputSchema":{"type":"object","properties":{"query":{"type":"string","maxLength":256},"index":{"type":"integer","minimum":0},"label":{"type":"string"}},"required":["query","index","label"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_listing_context","description":"List or activate the listing context menu actions at a mapped address in the live window. Omit address to use the cursor. List first for exact item names. Activation selects the address and runs the action.","inputSchema":{"type":"object","properties":{"operation":{"type":"string","enum":["list","activate"]},"address":{"type":"string"},"item":{"type":"string"}},"required":["operation"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_open_menu","description":"Open a workspace menu or submenu in the connected Lens window. Read workspace.menu and workspace.submenu in app state to confirm visibility. Submenus include File / Export, Navigate / Annotate, Define or Sidebar, Analysis / Plugins, and Assistant / Ask about this function.","inputSchema":{"type":"object","properties":{"menu":{"type":"string","enum":crate::panels::WORKSPACE_MENUS},"submenu":{"type":"string","enum":["Export","Annotate","Define","Sidebar","Plugins","Ask about this function"]}},"required":["menu"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_close_menu","description":"Dismiss the open workspace menu and its submenu without running an action. Read app state to confirm dismissal.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_get_menu_items","description":"List workspace menu actions and their availability in the live window. Submenu names are included in item paths.","inputSchema":{"type":"object","properties":{"menu":{"type":"string","enum":crate::panels::WORKSPACE_MENUS}},"required":["menu"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_focus_menu_item","description":"Open the menu and focus an enabled item without activating it. Use the exact item path from lens_get_menu_items. Confirm workspace.focused_item in app state.","inputSchema":{"type":"object","properties":{"menu":{"type":"string","enum":crate::panels::WORKSPACE_MENUS},"item":{"type":"string"}},"required":["menu","item"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_activate_menu_item","description":"Activate a named workspace menu item in the live window. Use lens_get_menu_items for exact names and availability. Actions may open dialogs or run the selected command.","inputSchema":{"type":"object","properties":{"menu":{"type":"string","enum":crate::panels::WORKSPACE_MENUS},"item":{"type":"string"}},"required":["menu","item"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_type_editor","description":"Interact with the live Types panel. Open the panel, then get the C declaration draft. Set replaces it and add validates and saves the type. Set and add require expected_text. Select a saved type by type_name, then apply it at a mapped address.","inputSchema":{"type":"object","properties":{"operation":{"type":"string","enum":["get","set","add","select","apply"]},"text":{"type":"string","maxLength":65536},"expected_text":{"type":"string","maxLength":65536},"type_name":{"type":"string","maxLength":256},"address":{"type":"string"}},"required":["operation"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_prototype_editor","description":"Interact with the live Function prototypes editor. Open the prototypes panel, then get its draft. Set replaces the draft and apply validates and saves it. Both changes require the exact current expected_text to protect concurrent edits.","inputSchema":{"type":"object","properties":{"operation":{"type":"string","enum":["get","set","apply"]},"text":{"type":"string","maxLength":65536},"expected_text":{"type":"string","maxLength":65536}},"required":["operation"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_close_panel","description":"Close a Lens workspace panel. Editors require allow_unapplied=true because closing can lose an unapplied draft. Read app state to check visible panels.","inputSchema":{"type":"object","properties":{"panel":{"type":"string","enum":["types","prototypes","lists","debugger","search","commands","settings","hex","compare","patches","script","xrefs","log","assistant"]},"allow_unapplied":{"type":"boolean"}},"required":["panel"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_open_panel","description":"Open a Lens workspace panel in the connected window. Cross references use the current cursor address. Opening a tool does not run scripts or modify the binary.","inputSchema":{"type":"object","properties":{"panel":{"type":"string","enum":["types","prototypes","lists","debugger","search","commands","settings","hex","compare","patches","script","xrefs","log","assistant"]}},"required":["panel"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_get_app_state","description":"What the person is looking at in the Lens window: cursor address, current function and view.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_get_control_flow","description":"Read analyzed basic blocks and outgoing edges for a function. Results are ordered by address and paginated. Indirect edges may be incomplete.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address within a function"},"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":200}},"required":["address"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_control_flow","description":"Read the current analyzed basic block, its successors and predecessors in the live window. Follow an analyzed successor in graph view using the block address from the latest get response.","inputSchema":{"type":"object","properties":{"operation":{"type":"string","enum":["get","follow"]},"expected_block":{"type":"string"},"target":{"type":"string"}},"required":["operation"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_get_current_context","description":"Read the connected window's current selection and optionally its function pseudocode, first 32 disassembled instructions, and cursor bytes and references. Cursor details include up to eight instructions when an analyzed instruction contains the cursor, and also work in data.","inputSchema":{"type":"object","properties":{"pseudocode":{"type":"boolean","default":true},"disassembly":{"type":"boolean","default":false},"cursor_details":{"type":"boolean","default":false}},"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_step_listing","description":"Move the live listing cursor by a signed number of contiguous analyzed instructions. This is static navigation and does not execute the program. The cursor must be on an instruction boundary. Optionally supply expected_cursor to reject stale navigation.","inputSchema":{"type":"object","properties":{"count":{"type":"integer","minimum":-256,"maximum":256},"expected_cursor":{"type":"string"}},"required":["count"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_get_pseudocode_rows","description":"Read numbered C pseudocode rows for the current function in the live window. Navigate into a function first.","inputSchema":{"type":"object","properties":{"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":200}},"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_select_pseudocode_row","description":"Select a zero-based C pseudocode row in the function at the current window cursor. Navigate into the function first. Optionally provide the function address and row text from the last read to reject stale selections. Read app state for the selection.","inputSchema":{"type":"object","properties":{"row":{"type":"integer","minimum":0},"expected_function":{"type":"string"},"expected_text":{"type":"string","maxLength":4096}},"required":["row"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_goto_pseudocode_instruction","description":"Navigate the live window to the analyzed instruction associated with a C pseudocode row. Read rows first and provide the function_address and row text to reject stale navigation. Rows without an instruction cannot be opened.","inputSchema":{"type":"object","properties":{"row":{"type":"integer","minimum":0},"expected_function":{"type":"string"},"expected_text":{"type":"string","maxLength":4096}},"required":["row","expected_function","expected_text"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_goto","description":"Move the person's Lens window to an address or symbol name, optionally switching view.","inputSchema":{"type":"object","properties":{"address":{"type":"string","description":"Hex address or symbol name"},"view":{"type":"string","enum":["listing","graph","pseudo","hex","calls","map","overview"]}},"required":["address"],"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_set_workspace","description":"Set the connected window's sidebar, theme, outline or messages visibility. Set debug_variables to expand or collapse the debug variables section. Set debug_variable_index to expand a variable in the current function, ordered by source name. Read app state to verify the resulting workspace.","inputSchema":{"type":"object","properties":{"side":{"type":"string","enum":["functions","strings","imports","exports","sections","names","bookmarks"]},"theme":{"type":"string","enum":["dark","light"]},"outline":{"type":"boolean"},"messages":{"type":"boolean"},"debug_variables":{"type":"boolean"},"debug_variable_index":{"type":"integer","minimum":0}},"minProperties":1,"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_focus_window","description":"Bring the connected Lens window to the foreground.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}}));
            definitions.push(json!({"name":"lens_navigate_history","description":"Move backward or forward through the connected window's navigation history. The current state reports available directions.","inputSchema":{"type":"object","properties":{"direction":{"type":"string","enum":["back","forward"]}},"required":["direction"],"additionalProperties":false}}));
        }
        for definition in definitions {
            let write_annotation = matches!(definition.get("name").and_then(Value::as_str), Some("lens_define_data" | "lens_define_function" | "lens_rename_function" | "lens_set_address_name" | "lens_rename_variable" | "lens_set_comment" | "lens_add_type" | "lens_save_record_layout" | "lens_apply_parameter_type" | "lens_apply_type" | "lens_set_variable_type" | "lens_set_function_prototype"));
            definition["annotations"] = json!({
                "readOnlyHint":!write_annotation && !matches!(definition.get("name").and_then(Value::as_str), Some("lens_step_listing" | "lens_compare_programs" | "lens_control_flow" | "lens_focus_menu_item" | "lens_close_menu" | "lens_workspace_search" | "lens_listing_context" | "lens_control_debugger" | "lens_type_editor" | "lens_prototype_editor" | "lens_dialog" | "lens_search_command_palette" | "lens_activate_command_palette_item" | "lens_select_pseudocode_row" | "lens_goto_pseudocode_instruction" | "lens_goto" | "lens_open_menu" | "lens_activate_menu_item" | "lens_open_panel" | "lens_close_panel" | "lens_open_binary" | "lens_focus_window" | "lens_navigate_history" | "lens_set_workspace")),
                "destructiveHint":matches!(definition.get("name").and_then(Value::as_str), Some("lens_control_flow" | "lens_close_menu" | "lens_workspace_search" | "lens_listing_context" | "lens_type_editor" | "lens_prototype_editor" | "lens_dialog" | "lens_close_panel" | "lens_activate_command_palette_item" | "lens_activate_menu_item")),
                "idempotentHint":!matches!(definition.get("name").and_then(Value::as_str), Some("lens_step_listing" | "lens_control_flow" | "lens_focus_menu_item" | "lens_close_menu" | "lens_workspace_search" | "lens_listing_context" | "lens_control_debugger" | "lens_type_editor" | "lens_prototype_editor" | "lens_activate_command_palette_item" | "lens_activate_menu_item" | "lens_open_binary" | "lens_navigate_history" | "lens_goto_pseudocode_instruction")),
                "openWorldHint":false
            });
        }
    }
    definitions
}

const MODERN_PROTOCOL: &str = "2026-07-28";
const LATEST_HANDSHAKE_PROTOCOL: &str = "2025-11-25";
const SERVER_INSTRUCTIONS: &str = "Use lens_list_windows to discover existing Lens windows. Use lens_open_binary to select a local file and open or reuse its window automatically. Window controls require a connected window. Read tools do not alter the binary. lens_rename_function, lens_rename_variable, lens_set_comment, lens_add_type, lens_apply_type, lens_set_variable_type, and lens_set_function_prototype update only Lens's local per-binary annotations, never executable bytes. Addresses are hexadecimal. Pseudocode is heuristic; verify conclusions against disassembly.";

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

fn dispatch(session: &mut Option<Session>, msg: Value, headless: bool) -> Option<Value> {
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
        "tools/list" => response(id, json!({"tools":tools(true),"ttlMs":3_600_000,"cacheScope":"public"}), modern),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = params.get("arguments").unwrap_or(&Value::Null);
            let result = if name == "lens_list_windows" {
                Ok(json!({"windows":crate::chat::Bridge::list_windows()}).to_string())
            } else if let Some(active) = session.as_mut() {
                active.call(name, arguments)
            } else if name == "lens_open_binary" {
                (|| {
                    let path = arguments.get("path").and_then(Value::as_str).ok_or("path is required")?;
                    let slice = arguments.get("slice").and_then(Value::as_str).map(str::to_string);
                    let previous = std::mem::replace(&mut *loader::SLICE_PREF.lock().unwrap(), slice.clone());
                    let opened = Session::new(path).and_then(|mut next| {
                        next.headless = headless;
                        if !headless { next.open_window(slice)?; }
                        Ok(next)
                    });
                    match opened {
                        Ok(next) => {
                            let result = json!({"file":next.bin.path,"window_requested":!headless}).to_string();
                            *session = Some(next);
                            Ok(result)
                        }
                        Err(error) => {
                            *loader::SLICE_PREF.lock().unwrap() = previous;
                            Err(error)
                        }
                    }
                })()
            } else { Err("Open a binary with lens_open_binary first".into()) };
            match result {
                Ok(data) if name == "lens_get_window_screenshot" => {
                    response(id, json!({"content":[{"type":"image","mimeType":"image/png","data":data}],"isError":false}), modern)
                }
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
    let option = |name: &str| args.iter().position(|arg| arg == name).and_then(|i| args.get(i + 1)).cloned();
    *loader::SLICE_PREF.lock().unwrap() = option("--slice");
    let headless = args.iter().any(|arg| arg == "--headless");
    let mut session = if let Some(path) = args.first().filter(|arg| !arg.starts_with("--")) {
        let mut active = Session::new(path)?;
        active.headless = headless;
        active.bridge = option("--bridge").map(PathBuf::from);
        if active.bridge.is_none() && !headless {
            if let Err(error) = active.open_window(option("--slice")) {
                eprintln!("Lens window could not be opened: {error}");
            }
        }
        Some(active)
    } else { None };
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
        if let Some(result) = dispatch(&mut session, value, headless) {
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
    fn startup_wait_allows_progress_with_an_absolute_limit() {
        use std::time::Duration;
        assert!(!startup_expired(Duration::from_secs(180), Duration::from_secs(5)));
        assert!(!startup_expired(Duration::from_secs(119), Duration::from_secs(119)));
        assert!(startup_expired(Duration::from_secs(121), Duration::from_secs(120)));
        assert!(startup_expired(Duration::from_secs(900), Duration::from_secs(1)));
    }

    #[test]
    fn oversized_bridge_command_is_rejected_before_writing() {
        let bridge = crate::chat::Bridge::new("test").unwrap();
        let path = bridge.dir.join("commands.jsonl");
        let command = json!({"text":"x".repeat(crate::chat::MAX_BRIDGE_COMMAND_BYTES)});
        assert!(append_bridge_command(&path, &command).is_err());
        assert!(!path.exists());
        append_bridge_command(&path, &json!({"op":"state"})).unwrap();
        assert!(path.exists());
    }

    #[test]
    fn concurrent_bridge_commands_remain_complete_json_lines() {
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("lens-append-test-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("commands.jsonl");
        std::thread::scope(|scope| {
            for client in 0..8 {
                let path = &path;
                scope.spawn(move || {
                    for sequence in 0..100 {
                        append_bridge_command(path, &json!({"client":client,"sequence":sequence,
                            "text":"a".repeat(512)})).unwrap();
                    }
                });
            }
        });
        let contents = std::fs::read_to_string(&path).unwrap();
        let mut seen = std::collections::HashSet::new();
        for line in contents.lines() {
            let value: Value = serde_json::from_str(line).unwrap();
            assert_eq!(value["text"].as_str().unwrap().len(), 512);
            assert!(seen.insert((value["client"].as_u64().unwrap(), value["sequence"].as_u64().unwrap())));
        }
        assert_eq!(seen.len(), 800);
        std::fs::remove_dir_all(dir).unwrap();
    }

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
