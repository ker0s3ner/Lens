//! The assistant side panel: the conversation, Markdown and chart rendering, and
//! the small file bridge that lets `lens mcp` steer the running window.

use crate::app::{Action, LensApp, Side, State, View};
use eframe::egui::{self, pos2, vec2, Color32, CornerRadius, Margin, RichText, ScrollArea, Sense, Stroke, TextEdit};
use serde_json::{json, Value};
use std::path::PathBuf;

/// What Lens can do, so answers point at this app instead of generic tools.
pub const APP_GUIDE: &str = "You are the assistant built into Lens, a desktop reverse-engineering workbench. The person is using Lens right now, so answer with Lens features first and name the menu or key. Do not send them to other tools (lldb, IDA, Ghidra) when Lens does the job.
Views: Overview, Listing and Graph (Space), Pseudocode (F5), Hex (H), Call Graph, Function Map.
Keys: G go to address or name, Enter follow, Esc back, N rename, ; note, X who uses this, P make function, M bookmark, D/A/O/U define data/string/pointer/undefine, F2 breakpoint, Cmd+F search, Cmd+P command palette, Cmd+L this chat.
Dynamic (active) analysis: menu Analysis > Debugger (or toolbar Tools > Debugger). There the person can run the program under the debugger (LLDB, or the native debugger's 'Launch local child' / 'Attach to target'), Continue, Step in/over/out, inspect registers and memory, use breakpoints (F2) and watchpoints, 'Find running copy', and 'Start live sampling' of a running copy. Running a program executes it for real, so warn about untrusted samples.
Other tools: Patch bytes, Structs, Function Prototypes, Compare With Another Program, Script, signature learning and recognition.
Formatting: Markdown is rendered. When numbers are clearer as a picture, add a fenced block with language chart holding JSON such as {\"type\":\"bar\",\"title\":\"Calls per function\",\"labels\":[\"a\",\"b\"],\"values\":[3,5]} (type bar or line). Write addresses as `0x1234` so they become clickable.\n";

pub const TOOLS_GUIDE: &str = "You have the lens_* tools for the program that is open. Use them to look things up instead of guessing: lens_get_app_state says what the person is looking at, lens_goto moves their view, and the rename, comment and type tools change their notes (they can undo with Cmd+Z). Change notes only when asked.\n";

// ------------------------------------------------------------------ bridge

/// A private folder shared with the `lens mcp` child for one assistant request.
pub struct Bridge {
    pub dir: PathBuf,
    /// The binary the request was about; commands are ignored if another is open.
    pub file: String,
    read: usize,
    discarding_line: bool,
    state: String,
    owns_dir: bool,
}

pub const MAX_BRIDGE_COMMAND_BYTES: usize = 8 * 1024 * 1024;

impl Bridge {
    /// Desktop launches may retain a relative path while MCP uses an absolute
    /// path or symlink. Compare filesystem identities before opening a window.
    pub fn same_file(left: &str, right: &str) -> bool {
        left == right || std::fs::canonicalize(left).ok().zip(std::fs::canonicalize(right).ok())
            .is_some_and(|(a, b)| a == b)
    }

    /// Read live, private Lens bridges belonging to this user.
    fn live_windows() -> Vec<(Option<std::time::SystemTime>, PathBuf, Value)> {
        let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else { return vec![]; };
        let mut candidates = Vec::new();
        for entry in entries.flatten() {
            if !entry.file_name().to_string_lossy().starts_with("lens-bridge-") { continue; }
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue; };
            if !meta.is_dir() { continue; }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 { continue; }
            }
            let Some(state) = std::fs::read(entry.path().join("state.json")).ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok()) else { continue; };
            let Some(file) = state["canonical_file"].as_str().or_else(|| state["file"].as_str()) else { continue; };
            if state["connected"] != true || state["source_stamp"].as_str().is_none()
                || crate::loader::source_stamp(file).as_deref() != state["source_stamp"].as_str()
            { continue; }
            let Some(pid) = state["window_pid"].as_i64() else { continue; };
            #[cfg(unix)]
            if pid <= 0 || pid > i32::MAX as i64 || unsafe { libc::kill(pid as i32, 0) } != 0 { continue; }
            candidates.push((meta.modified().ok(), entry.path(), state));
        }
        candidates.sort_by(|a, b| b.0.cmp(&a.0));
        candidates
    }

    /// Find a live window for this binary among private local bridge folders.
    pub fn discover(file: &str, slice: &str) -> Option<PathBuf> {
        Self::live_windows().into_iter().find_map(|(_, path, state)| {
            let current = state["canonical_file"].as_str().or_else(|| state["file"].as_str())?;
            (Self::same_file(current, file) && state["slice"].as_str() == Some(slice)).then_some(path)
        })
    }

    /// Expose window metadata without exposing bridge paths or command files.
    pub fn list_windows() -> Vec<Value> {
        Self::live_windows().into_iter().map(|(_, _, state)| json!({
            "file": state["canonical_file"].as_str().or_else(|| state["file"].as_str()),
            "slice": state["slice"], "pid": state["window_pid"],
            "cursor": state["cursor"], "view": state["view"], "function": state["function"],
            "function_name": state["function_name"],
        })).collect()
    }

    pub fn new(file: &str) -> Option<Self> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos();
        let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("lens-bridge-{}-{nonce}-{sequence}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir).ok()?;
        if std::fs::write(dir.join(".lens-bridge"), b"Lens bridge v1").is_err() {
            let _ = std::fs::remove_dir(&dir);
            return None;
        }
        Some(Self { dir, file: file.to_string(), read: 0, discarding_line: false, state: String::new(), owns_dir: true })
    }

    pub fn attach(dir: PathBuf, file: String) -> Self {
        Self { dir, file, read: 0, discarding_line: false, state: String::new(), owns_dir: false }
    }

    pub fn own(dir: PathBuf, file: String) -> Self {
        let owns_dir = dir.parent() == Some(std::env::temp_dir().as_path())
            && dir.file_name().is_some_and(|name| name.to_string_lossy().starts_with("lens-bridge-"))
            && std::fs::read(dir.join(".lens-bridge")).is_ok_and(|bytes| bytes == b"Lens bridge v1")
            && std::fs::symlink_metadata(&dir).is_ok_and(|meta| meta.is_dir());
        Self { dir, file, read: 0, discarding_line: false, state: String::new(), owns_dir }
    }

    pub fn handoff(&mut self) { self.owns_dir = false; }

    fn write_state(&mut self, state: &Value) {
        let text = state.to_string();
        if text == self.state { return; }
        let tmp = self.dir.join("state.tmp");
        if std::fs::write(&tmp, &text).is_ok() && std::fs::rename(&tmp, self.dir.join("state.json")).is_ok() {
            self.state = text;
        }
    }

    /// Complete command lines written since the last call.
    fn commands(&mut self) -> Vec<Value> {
        use std::io::{Read, Seek, SeekFrom};
        let Ok(mut file) = std::fs::File::open(self.dir.join("commands.jsonl")) else { return vec![] };
        if file.seek(SeekFrom::Start(self.read as u64)).is_err() { return vec![]; }
        let mut bytes = Vec::new();
        if file.take((MAX_BRIDGE_COMMAND_BYTES + 1) as u64).read_to_end(&mut bytes).is_err() { return vec![]; }
        if self.discarding_line {
            if let Some(end) = bytes.iter().position(|b| *b == b'\n') {
                self.read += end + 1;
                self.discarding_line = false;
            } else {
                self.read += bytes.len();
            }
            return vec![];
        }
        let Some(end) = bytes.iter().rposition(|b| *b == b'\n') else {
            if bytes.len() > MAX_BRIDGE_COMMAND_BYTES {
                self.read += bytes.len();
                self.discarding_line = true;
            }
            return vec![];
        };
        self.read += end + 1;
        bytes[..end].split(|b| *b == b'\n').filter_map(|line| serde_json::from_slice(line).ok()).collect()
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        if self.owns_dir { let _ = std::fs::remove_dir_all(&self.dir); }
    }
}

#[cfg(test)]
mod bridge_tests {
    use super::*;

    #[test]
    fn concurrent_bridges_have_distinct_directories() {
        let bridges = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..32).map(|_| scope.spawn(|| Bridge::new("test").unwrap())).collect();
            workers.into_iter().map(|worker| worker.join().unwrap()).collect::<Vec<_>>()
        });
        let paths: std::collections::HashSet<_> = bridges.iter().map(|bridge| &bridge.dir).collect();
        assert_eq!(paths.len(), bridges.len());
    }

    #[test]
    fn discovery_rejects_a_replaced_binary() {
        let bridge = Bridge::new("test").unwrap();
        let binary = bridge.dir.join("sample.bin");
        std::fs::write(&binary, b"old").unwrap();
        let path = binary.to_str().unwrap();
        let stamp = crate::loader::source_stamp(path).unwrap();
        std::fs::write(bridge.dir.join("state.json"), json!({
            "connected": true, "window_pid": std::process::id(),
            "file": path, "slice": "", "source_stamp": stamp
        }).to_string()).unwrap();
        assert_eq!(Bridge::discover(path, ""), Some(bridge.dir.clone()));
        std::fs::write(&binary, b"replacement").unwrap();
        assert!(Bridge::discover(path, "").is_none());
    }

    #[test]
    fn large_commands_and_oversized_lines_do_not_stall_the_bridge() {
        let mut bridge = Bridge::new("test").unwrap();
        let path = bridge.dir.join("commands.jsonl");
        let large = json!({"op":"test","text":"x".repeat(2 * 1024 * 1024)});
        let mut line = serde_json::to_vec(&large).unwrap();
        line.push(b'\n');
        std::fs::write(&path, &line).unwrap();
        assert_eq!(bridge.commands(), vec![large]);

        use std::io::Write;
        let mut file = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&vec![b'x'; MAX_BRIDGE_COMMAND_BYTES + 20]).unwrap();
        file.write_all(b"\n{\"op\":\"next\"}\n").unwrap();
        assert!(bridge.commands().is_empty());
        assert!(bridge.commands().is_empty());
        assert_eq!(bridge.commands(), vec![json!({"op":"next"})]);
    }

    #[test]
    fn incomplete_command_waits_for_its_newline() {
        let mut bridge = Bridge::new("test").unwrap();
        let path = bridge.dir.join("commands.jsonl");
        std::fs::write(&path, b"{\"op\":").unwrap();
        assert!(bridge.commands().is_empty());
        use std::io::Write;
        std::fs::OpenOptions::new().append(true).open(path).unwrap().write_all(b"\"next\"}\n").unwrap();
        assert_eq!(bridge.commands(), vec![json!({"op":"next"})]);
    }
}

impl LensApp {
    fn bridge_compare(&mut self, command: &Value) -> Result<Value, String> {
        match command["operation"].as_str().unwrap_or("get") {
            "start" => {
                if self.loaded().is_none() { return Err("Open a program first.".into()); }
                if self.modal.is_some() { return Err("Close the current dialog first.".into()); }
                if self.diff.busy.is_some() { return Err("A comparison is already running.".into()); }
                let path = command["path"].as_str().ok_or("path is required")?;
                let path = std::path::PathBuf::from(path).canonicalize().map_err(|e| format!("Invalid comparison path: {e}"))?;
                if !path.is_file() { return Err("Comparison path must be a file.".into()); }
                self.start_diff(path);
            }
            "get" => (),
            _ => return Err("Unknown comparison operation.".into()),
        }
        let diff = &self.diff;
        let offset = command["offset"].as_u64().unwrap_or(0) as usize;
        let limit = command["limit"].as_u64().unwrap_or(100).clamp(1, 200) as usize;
        let rows: Vec<_> = diff.out.as_ref().map(|out| out.rows.iter().skip(offset).take(limit)
            .map(|r| json!({"kind":r.kind.label(),"name":r.name,"address":r.a.map(|a| format!("0x{a:X}")),
                "other_address":r.b.map(|a| format!("0x{a:X}")),"size":r.size_a,"other_size":r.size_b,"note":r.note}))
            .collect()).unwrap_or_default();
        Ok(json!({"accepted":true,"open":diff.open,"path":diff.path.as_ref().map(|p| p.to_string_lossy()),
            "state":if diff.busy.is_some() { "running" } else if !diff.err.is_empty() { "error" }
                else if diff.out.is_some() { "complete" } else { "idle" },
            "error":diff.err,"total":diff.out.as_ref().map_or(0, |out| out.rows.len()),"offset":offset,"rows":rows}))
    }

    fn bridge_close_panel(&mut self, command: &Value) -> Result<Value, String> {
        let panel = command["panel"].as_str().ok_or("panel is required")?;
        if matches!(panel, "types" | "prototypes" | "patches" | "script" | "hex")
            && command["allow_unapplied"].as_bool() != Some(true)
        {
            return Err("Closing an editor requires allow_unapplied=true. Apply or preserve its draft first.".into());
        }
        let open = match panel {
            "types" => &mut self.tools2.types.open,
            "prototypes" => &mut self.protos.open,
            "lists" => &mut self.lists.open,
            "debugger" => &mut self.tools2.dbg.open,
            "search" => &mut self.tools.search.open,
            "settings" => &mut self.tools.settings_open,
            "hex" => &mut self.tools.hex.open,
            "compare" => &mut self.diff.open,
            "patches" => &mut self.tools2.patch.open,
            "script" => &mut self.tools2.script.open,
            "assistant" => &mut self.ai.open,
            "log" => &mut self.show_log,
            "commands" => {
                if matches!(self.modal, Some(crate::app::Modal::Palette { .. })) { self.modal = None; }
                return Ok(json!({"accepted":true,"panel":panel}));
            }
            "xrefs" => {
                if matches!(self.modal, Some(crate::app::Modal::Xrefs { .. })) { self.modal = None; }
                return Ok(json!({"accepted":true,"panel":panel}));
            }
            _ => return Err("unknown panel".into()),
        };
        *open = false;
        Ok(json!({"accepted":true,"panel":panel}))
    }

    fn bridge_debugger_state(&self) -> Value {
        use crate::debugger::RunState;
        let mut sessions = Vec::new();
        if let Some(dbg) = &self.dbg {
            let state = match dbg.state {
                RunState::Starting => "starting", RunState::Stopped => "stopped",
                RunState::Running => "running", RunState::Exited => "exited",
            };
            let controls = if dbg.target_pid.is_some() && dbg.queue_idle() {
                match dbg.state {
                    RunState::Running => vec!["pause"],
                    RunState::Stopped => vec!["resume", "step"],
                    _ => Vec::new(),
                }
            } else { Vec::new() };
            sessions.push(json!({"backend":"lldb", "state":state, "pid":dbg.target_pid.as_deref().and_then(|pid| pid.parse::<u64>().ok()),
                "controls":controls,
                "pc":if dbg.state == RunState::Stopped { dbg.pc.map(|pc| format!("0x{pc:X}")) } else { None },
                "registers":if dbg.state == RunState::Stopped { dbg.regs.clone() } else { Vec::new() },
                "stack":if dbg.state == RunState::Stopped { dbg.stack.iter().take(32).collect::<Vec<_>>() } else { Vec::new() },
                "backtrace":if dbg.state == RunState::Stopped { dbg.bt.iter().take(32).collect::<Vec<_>>() } else { Vec::new() },
                "events":dbg.dynamic_events.iter().rev().take(20).map(|event| json!({
                    "category":event.category, "severity":event.severity,
                    "address":event.address.map(|address| format!("0x{address:X}")),
                    "message":event.message.chars().take(512).collect::<String>()
                })).collect::<Vec<_>>() }));
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if let Some(snapshot) = self.native_debug_snapshot() { sessions.push(snapshot); }
        json!({"accepted":true,"sessions":sessions})
    }

    fn bridge_debugger_control(&mut self, command: &Value) -> Result<Value, String> {
        let pid = command["pid"].as_u64().filter(|pid| *pid > 0 && *pid <= i32::MAX as u64)
            .ok_or("a positive process ID is required")?;
        let operation = command["operation"].as_str().ok_or("operation is required")?;
        let count = command["count"].as_u64().unwrap_or(1);
        if !(1..=1000).contains(&count) { return Err("step count must be between 1 and 1000".into()); }
        match command["backend"].as_str() {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            Some("native") => self.native_debug_control(pid as i64, operation, count as u32)?,
            Some("lldb") => {
                use crate::debugger::RunState;
                let dbg = self.dbg.as_mut().ok_or("no LLDB session")?;
                if dbg.target_pid.as_deref().and_then(|value| value.parse::<u64>().ok()) != Some(pid) {
                    return Err("debugger process changed or has no local PID".into());
                }
                if !dbg.queue_idle() { return Err("debugger is busy".into()); }
                if count != 1 { return Err("LLDB control supports one step at a time".into()); }
                match (operation, dbg.state) {
                    ("pause", RunState::Running) => dbg.interrupt(),
                    ("resume", RunState::Stopped) => dbg.resume("process continue"),
                    ("step", RunState::Stopped) => dbg.resume("thread step-inst"),
                    _ => return Err("operation is unavailable in the current debugger state".into()),
                }
            }
            _ => return Err("unsupported debugger backend".into()),
        }
        Ok(json!({"accepted":true,"pid":pid,"operation":operation,
            "note":"Execution state may change asynchronously. Read debugger state again."}))
    }

    pub fn sync_bridge(&mut self, ctx: &eframe::egui::Context) {
        // Ordinary desktop launches also publish a private bridge. Explicitly
        // attached bridges retain their caller's ownership and lifetime.
        let current = self.loaded().map(|loaded| loaded.bin.path.clone());
        let loading_file = match &self.state {
            crate::app::State::Loading { path, .. } => Some(path.as_str()),
            _ => None,
        };
        let failed_open = matches!((&self.state, &self.modal),
            (crate::app::State::Empty, Some(crate::app::Modal::Message { title, .. }))
                if title == "Couldn't open the file");
        let switched_file = self.external_bridge.as_ref().is_some_and(|bridge|
            current.as_deref().or(loading_file).is_some_and(|path| !Bridge::same_file(path, &bridge.file)));
        if switched_file {
            if let (Some(bridge), Some(path)) = (&mut self.external_bridge, current.as_deref().or(loading_file)) {
                bridge.write_state(&json!({"connected":false,"phase":"file_changed",
                    "file":bridge.file,"current_file":path,"window_pid":std::process::id()}));
            }
            // A new bridge publishes the new file once it has loaded. An
            // attached analysis server must explicitly switch its analysis.
            if let Some(bridge) = self.external_bridge.take() {
                // Keep the old directory alive so its pending acknowledgement
                // and file-change notice remain readable by the attached server.
                self.retired_bridges.push(bridge);
            }
        } else if self.external_bridge.as_ref().is_some_and(|bridge| bridge.owns_dir
            && !failed_open
            && !current.as_deref().or(loading_file).is_some_and(|path| Bridge::same_file(path, &bridge.file))) {
            self.external_bridge = None;
        }
        if self.external_bridge.is_none() {
            if let Some(file) = current.as_deref() {
                self.external_bridge = Bridge::new(file);
            }
        }
        if let Some(mut bridge) = self.external_bridge.take() {
            if bridge.dir.is_dir() {
                self.sync_one_bridge(&mut bridge, ctx);
                self.external_bridge = Some(bridge);
            }
        }
        if let Some(mut bridge) = self.ai.bridge.take() {
            self.sync_one_bridge(&mut bridge, ctx);
            self.ai.bridge = Some(bridge);
        }
    }

    fn sync_one_bridge(&mut self, bridge: &mut Bridge, ctx: &eframe::egui::Context) {
        if self.loaded().is_some_and(|l| l.bin.path == bridge.file) {
            let mut replies = Vec::new();
            for command in bridge.commands() {
                if std::env::var_os("LENS_BRIDGE_TRACE").is_some() {
                    eprintln!("bridge received {} {:?}", command["op"], command["request_id"]);
                }
                let result = if command.get("op").and_then(Value::as_str) == Some("screenshot") {
                    match command.get("capture_id").and_then(Value::as_str)
                        .filter(|id| !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_digit() || c == '-'))
                    {
                        Some(id) => {
                            self.capture_requests.push(bridge.dir.join(format!("capture-{id}.png")));
                            Ok(json!({"accepted":true}))
                        }
                        None => Err("invalid capture identifier".into()),
                    }
                } else if command.get("op").and_then(Value::as_str) == Some("type_editor") {
                    self.bridge_type_editor(&command)
                } else if command.get("op").and_then(Value::as_str) == Some("prototypes") {
                    self.bridge_prototypes(&command)
                } else if command.get("op").and_then(Value::as_str) == Some("compare") {
                    self.bridge_compare(&command)
                } else if command.get("op").and_then(Value::as_str) == Some("dialog") {
                    self.bridge_dialog(&command)
                } else if command.get("op").and_then(Value::as_str) == Some("workspace_search") {
                    self.bridge_workspace_search(&command)
                } else if command.get("op").and_then(Value::as_str) == Some("close_panel") {
                    self.bridge_close_panel(&command)
                } else if command.get("op").and_then(Value::as_str) == Some("debugger_control") {
                    self.bridge_debugger_control(&command)
                } else if command.get("op").and_then(Value::as_str) == Some("debugger_state") {
                    Ok(self.bridge_debugger_state())
                } else if command.get("op").and_then(Value::as_str) == Some("pseudocode_rows") {
                    self.bridge_pseudocode_rows(&command)
                } else if command.get("op").and_then(Value::as_str) == Some("control_flow") {
                    self.bridge_control_flow(&command)
                } else if command.get("op").and_then(Value::as_str) == Some("pseudocode_instruction") {
                    self.bridge_pseudocode_instruction(&command)
                } else if command.get("op").and_then(Value::as_str) == Some("palette_search") {
                    if let Some(crate::app::Modal::ReleaseNotes { changes }) = &self.modal {
                        self.prefs.last_seen_release = changes.version.clone();
                        crate::store::save_prefs(&self.prefs);
                        self.modal = None;
                    }
                    if self.modal.as_ref().is_some_and(|modal| !matches!(modal, crate::app::Modal::Palette { .. })) {
                        Err("close the current dialog before opening the command palette".into())
                    } else {
                        let query = command.get("query").and_then(Value::as_str).unwrap_or("");
                        let items = crate::dialogs::palette_items(self.loaded(), self.nav.view, self.nav.cursor, query, &self.prefs.keys);
                        let rows: Vec<_> = items.iter().enumerate().map(|(index, (label, hint, _, function))|
                            json!({"index":index,"label":label,"hint":hint,"kind":if *function { "function" } else { "command" }})).collect();
                        self.modal = Some(crate::app::Modal::Palette { text: query.into(), sel: 0, focus: true });
                        Ok(json!({"accepted":true,"query":query,"items":rows}))
                    }
                } else if command.get("op").and_then(Value::as_str) == Some("palette_activate") {
                    match self.modal.as_ref() {
                        Some(crate::app::Modal::Palette { text, .. }) if command.get("query").and_then(Value::as_str) == Some(text.as_str()) => {
                            let items = crate::dialogs::palette_items(self.loaded(), self.nav.view, self.nav.cursor, text, &self.prefs.keys);
                            let index = command.get("index").and_then(Value::as_u64).and_then(|i| usize::try_from(i).ok());
                            match index.and_then(|i| items.get(i)).filter(|item| command.get("label").and_then(Value::as_str) == Some(item.0.as_str())) {
                                Some((_, _, action, _)) => {
                                    self.actions.push(action.clone());
                                    self.modal = None;
                                    Ok(json!({"accepted":true}))
                                }
                                None => Err("palette result changed; search again".into()),
                            }
                        }
                        _ => Err("search the command palette first".into()),
                    }
                } else if command.get("op").and_then(Value::as_str) == Some("listing_context") {
                    let address = command.get("address").and_then(Value::as_u64).unwrap_or(self.nav.cursor);
                    if !self.loaded().is_some_and(|l| l.bin.is_mapped(address)) {
                        Err("address is not mapped in the open binary".into())
                    } else {
                        let requested = command.get("item").and_then(Value::as_str);
                        let entries: Vec<_> = crate::views::row_menu_groups(address).into_iter()
                            .flat_map(|(group, items)| items.into_iter().map(move |(name, binding, action)| (group, name, binding, action)))
                            .collect();
                        let source = self.loaded().and_then(|l| l.bin.source_line(address));
                        if let Some(item) = requested {
                            let copied = match item {
                                "Copy address" => Some(format!("{address:X}")),
                                "Copy source location" => source.map(|line| match line.column {
                                    Some(column) => format!("{}:{}:{column}", line.file, line.line),
                                    None => format!("{}:{}", line.file, line.line),
                                }),
                                _ => None,
                            };
                            if let Some(text) = copied {
                                ctx.copy_text(text.clone());
                                Ok(json!({"accepted":true,"text":text}))
                            } else {
                            match entries.into_iter().find(|(_, name, _, _)| *name == item) {
                                Some((_, _, _, action)) => {
                                    let reason = self.loaded().and_then(|l| crate::views::row_menu_reason(l, address, &action));
                                    if let Some(reason) = reason { Err(reason.into()) } else {
                                        self.actions.push(crate::app::Action::Select(address, usize::MAX));
                                        self.actions.push(action);
                                        Ok(json!({"accepted":true,"address":format!("0x{address:X}")}))
                                    }
                                }
                                None => Err("unknown listing context item".into()),
                            }
                            }
                        } else {
                            let mut items: Vec<_> = entries.into_iter().map(|(group, name, binding, action)| {
                                let reason = self.loaded().and_then(|l| crate::views::row_menu_reason(l, address, &action));
                                json!({"group":group,"name":name,"enabled":reason.is_none(),"disabled_reason":reason,
                                    "shortcut":binding.map(|id| crate::custom::spec(&self.prefs.keys, id))})
                            }).collect();
                            items.push(json!({"group":"COPY","name":"Copy address","enabled":true,"shortcut":null}));
                            if source.is_some() {
                                items.push(json!({"group":"COPY","name":"Copy source location","enabled":true,"shortcut":null}));
                            }
                            Ok(json!({"accepted":true,"address":format!("0x{address:X}"),"items":items}))
                        }
                    }
                } else if command.get("op").and_then(Value::as_str) == Some("menu_items") {
                    let menu = command.get("menu").and_then(Value::as_str).unwrap_or("");
                    if !crate::panels::WORKSPACE_MENUS.contains(&menu) {
                        Err("unknown workspace menu".into())
                    } else {
                        let items: Vec<_> = self.workspace_menu_actions(menu).into_iter().map(|(name, action, needs_file)| {
                            let reason = self.workspace_menu_reason(&action, needs_file);
                            let (shortcut, selected) = self.workspace_menu_presentation(&action);
                            json!({"name":name,"enabled":reason.is_none(),"disabled_reason":reason,
                                "shortcut":shortcut,"selected":selected})
                        }).collect();
                        Ok(json!({"accepted":true,"menu":menu,"items":items}))
                    }
                } else {
                let result = match command.get("op").and_then(Value::as_str) {
                    Some("state") => Ok(()),
                    Some("close_menu") => {
                        self.menu_item_focus_requested = None;
                        if self.active_workspace_menu.is_some() || self.menu_requested.is_some() {
                            self.menu_requested = None;
                            self.submenu_requested = None;
                            self.menu_close_requested = true;
                        }
                        Ok(())
                    }
                    Some("menu_focus") => {
                        let menu = command.get("menu").and_then(Value::as_str).unwrap_or("");
                        let item = command.get("item").and_then(Value::as_str).unwrap_or("");
                        (|| -> Result<(), String> {
                            if self.modal.is_some() { return Err("Close the current dialog before focusing a menu.".into()); }
                            let (_, action, needs_file) = self.workspace_menu_actions(menu).into_iter()
                                .find(|(name, _, _)| name == item).ok_or("unknown workspace menu item")?;
                            if let Some(reason) = self.workspace_menu_reason(&action, needs_file) { return Err(reason.into()); }
                            self.submenu_requested = item.split_once(" / ").map(|(sub, _)| (menu.to_string(), sub.to_string()));
                            self.menu_requested = Some(menu.to_string());
                            self.menu_item_focus_requested = Some((menu.to_string(), item.to_string()));
                            self.focus_requested = true;
                            Ok(())
                        })()
                    }
                    Some("menu") => {
                        match command.get("menu").and_then(Value::as_str)
                            .filter(|name| crate::panels::WORKSPACE_MENUS.contains(name))
                        {
                            Some(name) => {
                                (|| -> Result<(), String> {
                                if self.modal.is_some() {
                                    return Err("Close the current dialog before opening a menu.".into());
                                }
                                let submenu = command.get("submenu").and_then(Value::as_str);
                                if let Some(submenu) = submenu {
                                    if !matches!((name, submenu),
                                        ("File", "Export") | ("Navigate", "Annotate" | "Define" | "Sidebar")
                                        | ("Assistant", "Ask about this function") | ("Analysis", "Plugins"))
                                    { return Err("unknown workspace submenu".into()); }
                                    if self.loaded().is_none() {
                                        return Err("open a binary to access this submenu".into());
                                    }
                                }
                                self.submenu_requested = submenu.map(|sub| (name.to_string(), sub.to_string()));
                                self.menu_requested = Some(name.to_string());
                                self.focus_requested = true;
                                Ok(())
                                })()
                            }
                            None => Err("unknown workspace menu".into()),
                        }
                    }
                    Some("menu_action") => {
                        self.menu_item_focus_requested = None;
                        let menu = command.get("menu").and_then(Value::as_str).unwrap_or("");
                        let item = command.get("item").and_then(Value::as_str).unwrap_or("");
                        match self.workspace_menu_actions(menu).into_iter().find(|(name, _, _)| name == item) {
                            Some((_, action, needs_file)) => {
                                if let Some(reason) = self.workspace_menu_reason(&action, needs_file) {
                                    Err(reason.into())
                                } else {
                                    self.actions.push(action);
                                    self.menu_requested = None;
                                    self.submenu_requested = None;
                                        self.menu_close_requested = true;
                                    Ok(())
                                }
                            }
                            None => Err("unknown workspace menu item".into()),
                        }
                    }
                    Some("focus") => {
                        self.focus_requested = true;
                        Ok(())
                    }
                    Some("goto") => self.bridge_goto(&command),
                    Some("pseudocode_row") => self.bridge_pseudocode_row(&command),
                    Some("history") => match command.get("direction").and_then(Value::as_str) {
                        Some("back") if self.navigate_history(false) => Ok(()),
                        Some("forward") if self.navigate_history(true) => Ok(()),
                        Some("back" | "forward") => Err("no history in that direction".into()),
                        _ => Err("direction must be back or forward".into()),
                    },
                    Some("notes") => { self.bridge_reload_notes(); Ok(()) },
                    Some("workspace") => self.bridge_workspace(&command),
                    Some("panel") => {
                        let panel = command.get("panel").and_then(Value::as_str);
                        if panel == Some("prototypes") && (self.protos.open
                            || self.actions.iter().any(|action| matches!(action, Action::Protos))) {
                            // Reopening must preserve the editor's unsaved draft.
                            Ok(())
                        } else if panel == Some("compare") {
                            self.diff.open = true;
                            Ok(())
                        } else if matches!((panel, self.modal.as_ref()),
                            (Some("commands"), Some(crate::app::Modal::Palette { .. }))
                            | (Some("xrefs"), Some(crate::app::Modal::Xrefs { .. }))) {
                            Ok(())
                        } else if matches!(panel, Some("commands" | "xrefs")) && self.modal.is_some() {
                            Err("close the current dialog before opening another".into())
                        } else {
                        let action = match command.get("panel").and_then(Value::as_str) {
                            Some("types") => Some(Action::Structs),
                            Some("prototypes") => Some(Action::Protos),
                            Some("lists") => Some(Action::Lists),
                            Some("debugger") => Some(Action::Debugger),
                            Some("search") => Some(Action::Search),
                            Some("commands") => Some(Action::Palette),
                            Some("settings") => Some(Action::Settings),
                            Some("hex") => Some(Action::HexTool),
                            Some("patches") => Some(Action::Patches),
                            Some("script") => Some(Action::Script),
                            Some("xrefs") => Some(Action::Xrefs(self.nav.cursor)),
                            _ => None,
                        };
                        if let Some(action) = action { self.actions.push(action); Ok(()) }
                        else {
                            match command.get("panel").and_then(Value::as_str) {
                                Some("log") => { self.show_log = true; Ok(()) }
                                Some("assistant") => { self.ai.open = true; self.ai.focus = true; Ok(()) }
                                _ => Err("unknown panel".to_string()),
                            }
                        }
                        }
                    }
                    _ => Err("unknown bridge command".to_string()),
                };
                result.map(|_| json!({"accepted":true}))
                };
                if let Some(id) = command.get("request_id").and_then(Value::as_str)
                    .filter(|id| id.len() <= 64 && id.chars().all(|c| c.is_ascii_digit() || c == '-'))
                {
                    let reply = match result {
                        Ok(payload) => payload,
                        Err(error) => json!({"accepted":false,"error":error}),
                    };
                    replies.push((id.to_string(), reply));
                }
            }
            let mut panels = Vec::new();
            for (name, open) in [
                ("types", self.tools2.types.open),
                ("prototypes", self.protos.open),
                ("lists", self.lists.open),
                ("debugger", self.tools2.dbg.open),
                ("search", self.tools.search.open),
                ("settings", self.tools.settings_open),
                ("hex", self.tools.hex.open),
                ("compare", self.diff.open),
                ("patches", self.tools2.patch.open),
                ("script", self.tools2.script.open),
                ("assistant", self.ai.open),
                ("log", self.show_log),
                ("xrefs", matches!(self.modal, Some(crate::app::Modal::Xrefs { .. }))),
            ] {
                if open { panels.push(name); }
            }
            let cursor = self.nav.cursor;
            let view = format!("{:?}", self.nav.view);
            if let Some(l) = self.loaded() {
                let function = l.an.function_containing(cursor).map(|f| f.start);
                let name = function.and_then(|f| l.names.get(&f)).map(|n| n.0.clone());
                let selected_pseudocode = self.vis.pseudo_selected.and_then(|(fs, language, row, address)| {
                    if self.nav.view != View::Pseudo || function != Some(fs) || cursor != address { return None; }
                    let (cached_function, cached_language, lines) = self.vis.lang_cache.as_ref()?;
                    if *cached_function != fs || *cached_language != language { return None; }
                    let line = lines.get(row).filter(|line| line.addr == address)?;
                    Some(json!({"row":row,"text":line.text,"indent":line.indent,
                        "address":format!("0x{address:X}"),
                        "instruction":line.pc_addr.map(|pc| format!("0x{pc:X}"))}))
                });
                bridge.write_state(&json!({
                    "connected": true,
                    "window_pid": std::process::id(),
                    "slice": l.bin.slice,
                    "source_stamp": l.bin.source_stamp,
                    "file": bridge.file,
                    "canonical_file": std::fs::canonicalize(&bridge.file).ok().map(|path| path.to_string_lossy().into_owned()),
                    "cursor": format!("0x{cursor:X}"),
                    "function": function.map(|f| format!("0x{f:X}")),
                    "function_name": name,
                    "selected_pseudocode": selected_pseudocode,
                    "view": view,
                    "workspace": {
                        "menu": self.active_workspace_menu,
                        "submenu": self.active_workspace_submenu,
                        "focused_item": self.active_workspace_item,
                        "menus": crate::panels::WORKSPACE_MENUS,
                        "side": match self.nav.side {
                            Side::Functions => "functions",
                            Side::Strings => "strings",
                            Side::Imports => "imports",
                            Side::Exports => "exports",
                            Side::Segments => "sections",
                            Side::Names => "names",
                            Side::Marks => "bookmarks",
                        },
                        "theme": if self.prefs.dark { "dark" } else { "light" },
                        "outline": self.outline_visible(),
                        "debug_variables": self.outline_visible() && self.active_debug_variables
                            .is_some_and(|(start, open)| Some(start) == function && open),
                        "debug_variable_indices": if self.outline_visible() && self.active_debug_variables
                            .is_some_and(|(start, open)| Some(start) == function && open)
                            { self.active_debug_variable_indices.clone() } else { Vec::new() },
                        "messages": self.show_log,
                    },
                    "workspace_revision": l.version,
                    "history": {
                        "can_go_back": self.hist_pos > 0 && self.hist_pos < self.history.len(),
                        "can_go_forward": self.hist_pos + 1 < self.history.len(),
                    },
                    "panels": panels,
                    "command_palette": matches!(self.modal, Some(crate::app::Modal::Palette { .. })),
                }));
            }
            // Publish the new state before acknowledging navigation so an
            // agent can immediately read the selection it just requested.
            for (id, reply) in replies {
                let path = bridge.dir.join(format!("reply-{id}.json"));
                let tmp = bridge.dir.join(format!("reply-{id}.tmp"));
                if std::fs::write(&tmp, reply.to_string()).is_ok() { let _ = std::fs::rename(tmp, path); }
                if std::env::var_os("LENS_BRIDGE_TRACE").is_some() { eprintln!("bridge replied {id}"); }
            }
        } else if let crate::app::State::Loading { path, progress, .. } = &self.state {
            if Bridge::same_file(path, &bridge.file) {
                bridge.write_state(&json!({"connected":false,"phase":"loading","file":bridge.file,
                    "window_pid":std::process::id(),
                    "progress":progress.load(std::sync::atomic::Ordering::Relaxed)}));
            } else {
                bridge.write_state(&json!({"connected":false,"file":bridge.file}));
            }
        } else if let Some(crate::app::Modal::Message { title, text }) = &self.modal {
            if matches!(self.state, crate::app::State::Empty) && title == "Couldn't open the file" {
                bridge.write_state(&json!({"connected":false,"phase":"failed","file":bridge.file,
                    "window_pid":std::process::id(),"error":text}));
            } else {
                bridge.write_state(&json!({"connected":false,"file":bridge.file}));
            }
        } else {
            bridge.write_state(&json!({"connected":false,"file":bridge.file}));
        }
    }

    fn bridge_workspace_search(&mut self, command: &Value) -> Result<Value, String> {
        use crate::tools::{SearchMode, SearchScope};
        match command["operation"].as_str() {
            Some("get") => {}
            Some("run") => {
                let query = command["query"].as_str().map(str::trim)
                    .filter(|q| !q.is_empty() && q.chars().count() <= 4096)
                    .ok_or("query must contain 1–4096 characters")?;
                let mode = match command["mode"].as_str().unwrap_or("listing") {
                    "listing" => SearchMode::Listing, "strings" => SearchMode::Strings,
                    "names" => SearchMode::Names, "bytes" => SearchMode::Bytes,
                    "value" => SearchMode::Value, _ => return Err("unknown search mode".into()),
                };
                let scope = match command["scope"].as_str().unwrap_or("program") {
                    "program" => SearchScope::Program,
                    "current_function" => SearchScope::CurrentFunction,
                    _ => return Err("unknown search scope".into()),
                };
                if self.loaded().is_none() { return Err("open a binary first".into()); }
                if scope == SearchScope::CurrentFunction
                    && self.loaded().and_then(|l| l.an.function_containing(self.nav.cursor)).is_none()
                { return Err("move the cursor into a function first".into()); }
                let search = &mut self.tools.search;
                search.open = true;
                search.focus = false;
                search.mode = mode;
                search.scope = scope;
                search.text = query.to_string();
                self.run_search();
            }
            Some("select") => {
                let search = &self.tools.search;
                if !search.open || command["expected_query"].as_str() != Some(search.result_query.as_str())
                    || search.text.trim() != search.result_query
                { return Err("search changed; inspect the results again".into()); }
                let index = command["index"].as_u64().and_then(|n| usize::try_from(n).ok()).ok_or("index is required")?;
                let (address, _) = search.results.get(index).ok_or("result index is out of range")?;
                let expected = command["expected_address"].as_str().and_then(crate::dialogs::parse_addr)
                    .ok_or("expected_address is required")?;
                if *address != expected { return Err("search result changed; inspect it again".into()); }
                if self.nav.view == View::Overview { self.actions.push(Action::SetView(View::Text)); }
                self.goto(*address, true);
            }
            _ => return Err("unknown search operation".into()),
        }
        let search = &self.tools.search;
        let offset = command["offset"].as_u64().unwrap_or(0).min(search.results.len() as u64) as usize;
        let limit = command["limit"].as_u64().unwrap_or(50).clamp(1, 200) as usize;
        let results: Vec<_> = search.results.iter().enumerate().skip(offset).take(limit)
            .map(|(index, (address, text))| json!({"index":index,"address":format!("0x{address:X}"),"text":text})).collect();
        let mode = match search.mode {
            SearchMode::Listing => "listing", SearchMode::Strings => "strings", SearchMode::Names => "names",
            SearchMode::Bytes => "bytes", SearchMode::Value => "value",
        };
        let scope = match search.scope { SearchScope::Program => "program", SearchScope::CurrentFunction => "current_function" };
        Ok(json!({"accepted":true,"open":search.open,"query":search.text,"result_query":search.result_query,
            "mode":mode,"scope":scope,"note":search.note,"total":search.results.len(),"offset":offset,"results":results}))
    }

    fn bridge_workspace(&mut self, command: &Value) -> Result<(), String> {
        let mut actions = Vec::new();
        let mut debug_variables = command.get("debug_variables").map(|value|
            value.as_bool().ok_or("debug_variables must be a boolean")).transpose()?;
        let debug_index = command.get("debug_variable_index").map(|value|
            value.as_u64().and_then(|index| usize::try_from(index).ok())
                .ok_or("debug_variable_index must be a nonnegative integer")).transpose()?;
        if debug_index.is_some() {
            if debug_variables == Some(false) { return Err("cannot select a variable in a collapsed section".into()); }
            debug_variables = Some(true);
        }
        let debug_function = if debug_variables == Some(true) {
            if self.modal.is_some() {
                return Err("Close the current dialog before opening the debug variables section.".into());
            }
            if command.get("outline").and_then(Value::as_bool) == Some(false) {
                return Err("debug_variables requires the outline to be visible".into());
            }
            let loaded = self.loaded().ok_or("open a binary first")?;
            let function = loaded.an.function_containing(self.nav.cursor).ok_or("move into a function first")?;
            let count = loaded.bin.debug_variables.iter().filter(|variable| variable.function == function.start).count();
            if count == 0 {
                return Err("no supported debug variables for the current function".into());
            }
            if debug_index.is_some_and(|index| index >= count) { return Err("debug variable index is out of range".into()); }
            Some(function.start)
        } else if debug_variables == Some(false) {
            self.loaded().and_then(|l| l.an.function_containing(self.nav.cursor)).map(|f| f.start)
        } else { None };
        if let Some(side) = command.get("side") {
            let side = match side.as_str() {
                Some("functions") => Side::Functions,
                Some("strings") => Side::Strings,
                Some("imports") => Side::Imports,
                Some("exports") => Side::Exports,
                Some("sections") => Side::Segments,
                Some("names") => Side::Names,
                Some("bookmarks") => Side::Marks,
                _ => return Err("unknown workspace side".into()),
            };
            actions.push(Action::SetSide(side));
        }
        if let Some(theme) = command.get("theme") {
            let dark = match theme.as_str() {
                Some("dark") => true,
                Some("light") => false,
                _ => return Err("theme must be dark or light".into()),
            };
            actions.push(Action::SetDark(dark));
        }
        if let Some(outline) = command.get("outline") {
            let outline = outline.as_bool().ok_or("outline must be a boolean")?;
            actions.push(Action::SetInspector(outline));
        }
        if let Some(messages) = command.get("messages") {
            let messages = messages.as_bool().ok_or("messages must be a boolean")?;
            actions.push(Action::SetLog(messages));
        }
        if let (Some(function), Some(open)) = (debug_function, debug_variables) {
            if open { actions.push(Action::SetInspector(true)); }
            self.debug_variables_requested = Some((function, open));
            if let Some(index) = debug_index { self.debug_variable_requested = Some((function, index)); }
            if !open { self.debug_variable_requested = None; }
        }
        self.actions.extend(actions);
        Ok(())
    }

    fn bridge_type_editor(&mut self, command: &Value) -> Result<Value, String> {
        if !self.tools2.types.open {
            return Err("Open the Types panel first.".into());
        }
        let operation = command.get("operation").and_then(Value::as_str).unwrap_or("");
        if matches!(operation, "set" | "add") {
            let expected = command.get("expected_text").and_then(Value::as_str)
                .ok_or("expected_text is required for changes")?;
            if expected != self.tools2.types.def {
                return Err("Type draft changed. Read it again before editing.".into());
            }
        }
        let mut added = None;
        match operation {
            "get" => {}
            "set" => {
                let text = command.get("text").and_then(Value::as_str).ok_or("text is required")?;
                if text.len() > 65_536 { return Err("Type draft is too large.".into()); }
                self.tools2.types.def = text.into();
                self.tools2.types.msg.clear();
            }
            "add" => {
                let name = self.apply_type_draft()?;
                self.tools2.types.msg = format!("Added type {name}.");
                added = Some(name);
            }
            "select" => {
                let name = command.get("type_name").and_then(Value::as_str).ok_or("type_name is required")?;
                let index = self.loaded().and_then(|loaded|
                    loaded.ann.structs.iter().position(|definition| definition.name == name))
                    .ok_or("Type is not in this program's type database.")?;
                self.tools2.types.sel = index;
            }
            "apply" => {
                let name = command.get("type_name").and_then(Value::as_str).ok_or("type_name is required")?;
                let selected = self.loaded().and_then(|loaded| loaded.ann.structs.get(self.tools2.types.sel))
                    .is_some_and(|definition| definition.name == name);
                if !selected { return Err("Select this type in the Types panel first.".into()); }
                let address = command.get("address").and_then(Value::as_str).and_then(crate::dialogs::parse_addr)
                    .ok_or("address must be hexadecimal")?;
                self.apply_saved_type(address, name)?;
                self.tools2.types.apply_addr = format!("{address:X}");
                self.tools2.types.msg = format!("Applied {name} at {address:X}.");
            }
            _ => return Err("Unknown type editor operation.".into()),
        }
        let selected = self.loaded().and_then(|loaded| loaded.ann.structs.get(self.tools2.types.sel))
            .map(|definition| definition.name.clone());
        let applied_type = crate::dialogs::parse_addr(&self.tools2.types.apply_addr)
            .and_then(|address| self.loaded()?.ann.applied.iter().find(|(at, _)| *at == address)
                .map(|(_, name)| name.clone()));
        Ok(json!({"accepted":true,"text":self.tools2.types.def,"message":self.tools2.types.msg,
            "added":added,"selected":selected,"apply_address":self.tools2.types.apply_addr,"applied_type":applied_type}))
    }

    fn bridge_prototypes(&mut self, command: &Value) -> Result<Value, String> {
        if !self.protos.open {
            return Err("Open the prototypes panel first.".into());
        }
        let operation = command.get("operation").and_then(Value::as_str).unwrap_or("");
        if operation != "get" {
            let expected = command.get("expected_text").and_then(Value::as_str)
                .ok_or("expected_text is required for changes")?;
            if expected != self.protos.text {
                return Err("Prototype draft changed. Read it again before editing.".into());
            }
        }
        match operation {
            "get" => {}
            "set" => {
                let text = command.get("text").and_then(Value::as_str).ok_or("text is required")?;
                if text.len() > 65_536 { return Err("Prototype draft is too large.".into()); }
                self.protos.text = text.into();
                self.protos.msg.clear();
            }
            "apply" => {
                let count = self.apply_prototype_draft()?;
                self.protos.msg = format!("Applied {count} prototypes.");
            }
            _ => return Err("Unknown prototype editor operation.".into()),
        }
        Ok(json!({"accepted":true,"text":self.protos.text,"message":self.protos.msg}))
    }

    fn bridge_dialog(&mut self, command: &Value) -> Result<Value, String> {
        use crate::app::Modal;
        let kind = match self.modal.as_ref() {
            None => "none",
            Some(Modal::OpenFile(_)) => "open_file",
            Some(Modal::SaveFile { .. }) => "save_file",
            Some(Modal::AddProjectFile(_)) => "add_project_file",
            Some(Modal::ImportFile(_)) => "import_file",
            Some(Modal::RawFile(_)) => "raw_file",
            Some(Modal::DiffFile(_)) => "diff_file",
            Some(Modal::Jump { .. }) => "jump",
            Some(Modal::Rename { .. }) => "rename",
            Some(Modal::Comment { .. }) => "comment",
            Some(Modal::RenameVar { .. }) => "rename_variable",
            Some(Modal::TypeVar { .. }) => "type_variable",
            Some(Modal::Find { .. }) => "find",
            Some(Modal::Palette { .. }) => "palette",
            Some(Modal::Xrefs { .. }) => "xrefs",
            Some(Modal::Message { .. }) => "message",
            Some(Modal::ReleaseNotes { .. }) => "release_notes",
        };
        let operation = command.get("operation").and_then(Value::as_str).unwrap_or("get");
        if operation == "get" {
            let text = match self.modal.as_ref() {
                Some(Modal::Jump { text, .. } | Modal::Rename { text, .. } | Modal::Comment { text, .. }
                    | Modal::RenameVar { text, .. } | Modal::TypeVar { text, .. } | Modal::Find { text, .. }
                    | Modal::Palette { text, .. }) => Some(text.as_str()),
                Some(Modal::OpenFile(state) | Modal::AddProjectFile(state) | Modal::ImportFile(state) | Modal::RawFile(state) | Modal::DiffFile(state) | Modal::SaveFile { state, .. }) => Some(state.text.as_str()),
                _ => None,
            };
            let mut result = json!({"accepted":true,"kind":kind,"text":text});
            if let Some(Modal::OpenFile(state) | Modal::AddProjectFile(state) | Modal::ImportFile(state) | Modal::RawFile(state) | Modal::DiffFile(state) | Modal::SaveFile { state, .. }) = self.modal.as_ref() {
                result["directory"] = json!(state.directory.to_string_lossy());
                result["entries"] = json!(state.entries.iter().take(200).map(|(path, directory)|
                    json!({"name":path.file_name().unwrap_or_default().to_string_lossy(),"directory":directory})).collect::<Vec<_>>());
                result["entries_truncated"] = json!(state.entries.len() > 200);
            }
            return Ok(result);
        }
        if kind == "none" || command.get("kind").and_then(Value::as_str) != Some(kind) {
            return Err("dialog changed; inspect it again".into());
        }
        match operation {
            "set" => {
                let value = command.get("text").and_then(Value::as_str).ok_or("text is required")?;
                let limit = match kind { "rename" | "rename_variable" => 256, "type_variable" => 1024, _ => 4096 };
                if value.chars().count() > limit { return Err("dialog text is too long".into()); }
                match self.modal.as_mut() {
                    Some(Modal::SaveFile { state, overwrite, .. }) => { state.text = value.to_string(); state.error = None; *overwrite = false; }
                    Some(Modal::OpenFile(state) | Modal::AddProjectFile(state) | Modal::ImportFile(state) | Modal::RawFile(state) | Modal::DiffFile(state)) => { state.text = value.to_string(); state.error = None; }
                    Some(Modal::TypeVar { text, error, .. }) => { *text = value.to_string(); *error = None; }
                    Some(Modal::Jump { text, .. } | Modal::Rename { text, .. } | Modal::Comment { text, .. }
                        | Modal::RenameVar { text, .. } | Modal::Find { text, .. }
                        | Modal::Palette { text, .. }) => *text = value.to_string(),
                    _ => return Err("this dialog has no editable text".into()),
                }
            }
            "cancel" => {
                if let Some(Modal::ReleaseNotes { changes }) = &self.modal {
                    self.prefs.last_seen_release = changes.version.clone();
                    crate::store::save_prefs(&self.prefs);
                }
                self.modal = None;
            }
            "submit" => {
                let modal = self.modal.take().ok_or("no dialog is open")?;
                let result = self.submit_bridge_dialog(&modal, command.get("overwrite").and_then(Value::as_bool).unwrap_or(false));
                if let Err(error) = result {
                    self.modal = Some(modal);
                    return Err(error);
                }
            }
            _ => return Err("unknown dialog operation".into()),
        }
        Ok(json!({"accepted":true,"kind":kind}))
    }

    fn submit_bridge_dialog(&mut self, modal: &crate::app::Modal, overwrite: bool) -> Result<(), String> {
        use crate::app::Modal;
        let annotation_edit = matches!(modal, Modal::Rename { .. } | Modal::Comment { .. }
            | Modal::RenameVar { .. } | Modal::TypeVar { .. });
        let previous = if annotation_edit { self.loaded().map(|l| l.ann.clone()) } else { None };
        match modal {
            Modal::SaveFile { state, task, .. } => {
                let mut state = state.clone();
                match state.submit_save(overwrite)? {
                    Some(path) => self.actions.push(Action::SaveFile(*task, path, overwrite)),
                    None => self.modal = Some(Modal::SaveFile { state, task: *task, overwrite: false }),
                }
            }
            Modal::RawFile(state) | Modal::DiffFile(state) => {
                let mut state = state.clone();
                match state.submit()? {
                    Some(path) => self.actions.push(if matches!(modal, Modal::RawFile(_)) {
                        Action::RawFilePath(path)
                    } else { Action::DiffFilePath(path) }),
                    None => self.modal = Some(if matches!(modal, Modal::RawFile(_)) {
                        Modal::RawFile(state)
                    } else { Modal::DiffFile(state) }),
                }
            }
            Modal::ImportFile(state) => {
                let mut state = state.clone();
                match state.submit()? {
                    Some(path) => self.actions.push(Action::ImportPath(path)),
                    None => self.modal = Some(Modal::ImportFile(state)),
                }
            }
            Modal::AddProjectFile(state) => {
                let mut state = state.clone();
                match state.submit()? {
                    Some(path) => self.actions.push(Action::AddProjectPath(path)),
                    None => self.modal = Some(Modal::AddProjectFile(state)),
                }
            }
            Modal::OpenFile(state) => {
                let mut state = state.clone();
                match state.submit()? {
                    Some(path) => self.actions.push(Action::Open(path.to_string_lossy().into_owned())),
                    None => self.modal = Some(Modal::OpenFile(state)),
                }
            }
            Modal::Jump { text, .. } => {
                let loaded = self.loaded().ok_or("open a program first")?;
                let query = text.trim();
                let address = if let Some(address) = crate::dialogs::parse_addr(query).filter(|a| loaded.bin.is_mapped(*a)) {
                    address
                } else {
                    let mut matches = loaded.names.iter().filter(|(_, (name, _))| name.eq_ignore_ascii_case(query));
                    let address = matches.next().map(|(a, _)| *a).ok_or("enter a mapped address or exact name")?;
                    if matches.next().is_some() { return Err("name is ambiguous; use an address".into()); }
                    address
                };
                self.goto(address, true);
            }
            Modal::Find { text, .. } => {
                if text.trim().is_empty() { return Err("search text is empty".into()); }
                self.find_text = text.clone();
                self.actions.push(Action::FindNext);
            }
            Modal::Rename { addr, text, .. } | Modal::Comment { addr, text, .. } => {
                let State::Ready(loaded) = &mut self.state else { return Err("open a program first".into()) };
                if matches!(modal, Modal::Rename { .. }) {
                    let name: String = text.trim().chars().map(|c| if c.is_whitespace() { '_' } else { c }).collect();
                    let auto = loaded.an.names.get(addr).map(|x| &x.0);
                    if name.is_empty() || auto == Some(&name) { loaded.ann.names.remove(addr); }
                    else { loaded.ann.names.insert(*addr, name); }
                } else {
                    if text.trim().is_empty() { loaded.ann.comments.remove(addr); }
                    else { loaded.ann.comments.insert(*addr, text.trim().to_string()); }
                }
            }
            Modal::RenameVar { func, old, text, .. } => {
                let State::Ready(loaded) = &mut self.state else { return Err("open a program first".into()) };
                let name: String = text.trim().chars().map(|c| if c.is_alphanumeric() || c == '_' { c } else { '_' }).collect();
                let key = format!("{func:X}:{old}");
                if name.is_empty() || name == *old { loaded.ann.vars.remove(&key); }
                else { loaded.ann.vars.insert(key, name); }
            }
            Modal::TypeVar { func, old, text, .. } => {
                let State::Ready(loaded) = &mut self.state else { return Err("open a program first".into()) };
                let ty = text.trim().to_string();
                if !ty.is_empty() {
                    if let Some(function) = loaded.an.function_containing(*func) {
                        let result = crate::decomp::decompile_with_callee_summaries(&loaded.bin, &loaded.an, &loaded.names,
                            function, loaded.det.conv, "", &loaded.ann.structs, &loaded.ann.var_types);
                        if let Some(current) = result.variables.iter().find(|v| v.variable == *old) {
                            crate::decomp::validate_fixed_array_override(&current.ty, &ty, &loaded.ann.structs, loaded.bin.arch.bits() / 8)?;
                        }
                    }
                    let mut known = loaded.ann.structs.clone();
                    for def in &loaded.bin.debug_structs {
                        if !known.iter().any(|existing| existing.name == def.name) { known.push(def.clone()); }
                    }
                    let base = ty.trim_end_matches('*').trim().trim_start_matches("const ").trim();
                    if !(ty.contains('*') && base == "void") {
                        let declaration = crate::dwarf::named_type(&ty, "__lens_variable_type");
                        crate::types::parse_c_for_binary(&format!("typedef {declaration};"), &loaded.bin, &known)
                            .map_err(|error| format!("Invalid C type: {error}"))?;
                    }
                }
                let key = format!("{func:X}:{old}");
                if ty.is_empty() { loaded.ann.var_types.remove(&key); } else { loaded.ann.var_types.insert(key, ty); }
            }
            _ => return Err("this dialog cannot be submitted through the bridge".into()),
        }
        if let (Some(previous), State::Ready(loaded)) = (previous, &mut self.state) {
            if let Err(error) = crate::store::save_annotations_checked(&loaded.bin.path, loaded.bin.file_size, &loaded.ann) {
                loaded.ann = previous;
                return Err(error);
            }
            if matches!(modal, Modal::Comment { .. }) { loaded.graphs.clear(); }
            else { loaded.refresh(); }
        }
        Ok(())
    }

    fn bridge_goto(&mut self, command: &Value) -> Result<(), String> {
        if command.get("expected_cursor").and_then(Value::as_u64).is_some_and(|expected| expected != self.nav.cursor) {
            return Err("the window cursor has moved".into());
        }
        let address = command.get("address").and_then(Value::as_u64).ok_or("address is required")?;
        let view = match command.get("view").and_then(Value::as_str) {
            Some("listing") => View::Text,
            Some("graph") => View::Graph,
            Some("pseudo") => View::Pseudo,
            Some("hex") => View::Hex,
            Some("calls") => View::Calls,
            Some("map") => View::Map,
            Some("overview") => View::Overview,
            None => { self.goto(address, true); return Ok(()); }
            _ => return Err("unknown view".into()),
        };
        let in_function = self.loaded().is_some_and(|l| l.an.function_containing(address).is_some());
        if !in_function && matches!(view, View::Graph | View::Pseudo | View::Calls) {
            return Err("this view requires an address in a function".into());
        }
        self.goto(address, true);
        self.nav.view = view;
        Ok(())
    }

    fn bridge_control_flow(&mut self, command: &Value) -> Result<Value, String> {
        let loaded = self.loaded().ok_or("open a binary first")?;
        let cursor = self.nav.cursor;
        let function = loaded.an.function_containing(cursor).ok_or("cursor is outside a function")?;
        let block = function.blocks.iter().find(|block| block.insns.iter().any(|address| {
            *address <= cursor && loaded.an.insns.get(address)
                .is_some_and(|ins| cursor - *address < u64::from(ins.len))
        })).ok_or("cursor is outside an analyzed basic block")?;
        let start = block.start;
        let successors: Vec<_> = block.succs.iter().map(|(target, kind)| {
            let kind = match kind {
                crate::analysis::EdgeKind::Taken => "taken",
                crate::analysis::EdgeKind::NotTaken => "not_taken",
                crate::analysis::EdgeKind::Always => "always",
            };
            json!({"target":format!("0x{target:X}"),"kind":kind})
        }).collect();
        let predecessors: Vec<_> = function.blocks.iter().filter(|other|
            other.succs.iter().any(|(target, _)| *target == start))
            .map(|other| format!("0x{:X}", other.start)).collect();
        let result = json!({"accepted":true,"function":format!("0x{:X}",function.start),
            "block":format!("0x{start:X}"),"end":format!("0x{:X}",block.end),
            "instruction_count":block.insns.len(),"successors":successors,"predecessors":predecessors});
        match command.get("operation").and_then(Value::as_str) {
            Some("get") => Ok(result),
            Some("follow") => {
                let expected = command.get("expected_block").and_then(Value::as_u64)
                    .ok_or("expected_block is required")?;
                let target = command.get("target").and_then(Value::as_u64).ok_or("target is required")?;
                if expected != start { return Err("Current block changed. Read control flow again.".into()); }
                if !block.succs.iter().any(|(address, _)| *address == target)
                    || !function.blocks.iter().any(|other| other.start == target) {
                    return Err("Target is not an analyzed successor block in this function.".into());
                }
                self.bridge_goto(&json!({"address":target,"view":"graph"}))?;
                Ok(json!({"accepted":true,"block":format!("0x{target:X}")}))
            }
            _ => Err("operation must be get or follow".into()),
        }
    }

    fn bridge_pseudocode_rows(&mut self, command: &Value) -> Result<Value, String> {
        let offset = command.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
        let limit = command.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 200) as usize;
        let (function, decompiled) = self.pseudo_for().ok_or("move the cursor into a function first")?;
        let lines = crate::lang::render(&decompiled, crate::lang::Lang::C);
        let total = lines.len();
        let rows: Vec<_> = lines.iter().enumerate().skip(offset).take(limit).map(|(row, line)| {
            json!({"row":row,"text":line.text,"indent":line.indent,"address":line.addr,
                "instruction":line.pc_addr.map(|pc| format!("0x{pc:X}")),
                "selectable":line.addr != 0 && line.indent > 0})
        }).collect();
        Ok(json!({"accepted":true,"function":function,"function_address":format!("0x{function:X}"),"rows":rows,"total":total,
            "offset":offset,"limit":limit,"has_more":offset.saturating_add(limit) < total}))
    }

    fn bridge_pseudocode_row(&mut self, command: &Value) -> Result<(), String> {
        let row = command.get("row").and_then(Value::as_u64).and_then(|n| usize::try_from(n).ok())
            .ok_or("row must be a nonnegative integer")?;
        let (function, decompiled) = self.pseudo_for().ok_or("move the cursor into a function first")?;
        if let Some(expected) = command.get("expected_function") {
            let expected = expected.as_str().and_then(crate::dialogs::parse_addr)
                .ok_or("expected_function must be a hexadecimal address")?;
            if expected != function { return Err("Function changed. Read the pseudocode rows again.".into()); }
        }
        let lines = crate::lang::render(&decompiled, crate::lang::Lang::C);
        let line = lines.get(row).filter(|line| line.addr != 0 && line.indent > 0)
            .ok_or("row is outside the selectable pseudocode lines")?;
        if let Some(expected) = command.get("expected_text") {
            if expected.as_str() != Some(line.text.as_str()) {
                return Err("Pseudocode row changed. Read the rows again.".into());
            }
        }
        let address = line.addr;
        let source_line = self.loaded().map(|loaded| loaded.an.line_of(address)).unwrap_or(0);
        self.select(address, source_line);
        self.nav.view = View::Pseudo;
        self.vis.lang = Some(crate::lang::Lang::C);
        self.vis.pseudo_for = function;
        self.vis.pseudo_scroll = None;
        self.vis.pseudo_selected = Some((function, crate::lang::Lang::C.index(), row, address));
        self.vis.lang_cache = Some((function, crate::lang::Lang::C.index(), std::sync::Arc::new(lines)));
        Ok(())
    }

    fn bridge_pseudocode_instruction(&mut self, command: &Value) -> Result<Value, String> {
        let row = command.get("row").and_then(Value::as_u64).and_then(|n| usize::try_from(n).ok())
            .ok_or("row must be a nonnegative integer")?;
        let (_, decompiled) = self.pseudo_for().ok_or("move the cursor into a function first")?;
        let lines = crate::lang::render(&decompiled, crate::lang::Lang::C);
        let instruction = lines.get(row).filter(|line| line.indent > 0)
            .and_then(|line| line.pc_addr).ok_or("row has no associated instruction")?;
        if !self.loaded().is_some_and(|loaded| loaded.an.insns.contains_key(&instruction)) {
            return Err("associated instruction is not an analyzed instruction boundary".into());
        }
        // Validate the function and text before changing the current view.
        self.bridge_pseudocode_row(command)?;
        self.goto(instruction, true);
        self.nav.view = View::Text;
        Ok(json!({"accepted":true,"row":row,"instruction":format!("0x{instruction:X}")}))
    }

    /// The assistant saved names, notes or types: take them into the open program.
    fn bridge_reload_notes(&mut self) {
        let min = self.prefs.min_string_len;
        let State::Ready(l) = &mut self.state else { return };
        let saved = crate::store::load_annotations(&l.bin.path, l.bin.file_size);
        let analysis_changed = l.ann.functions != saved.functions || l.ann.data_defs != saved.data_defs;
        l.ann.functions = saved.functions;
        l.ann.data_defs = saved.data_defs;
        l.ann.names = saved.names;
        l.ann.comments = saved.comments;
        l.ann.structs = saved.structs;
        l.ann.applied = saved.applied;
        l.ann.protos = saved.protos;
        l.ann.var_types = saved.var_types;
        l.ann.vars = saved.vars;
        l.refresh();
        if analysis_changed { l.schedule_analysis(min); }
        self.logm("The assistant updated your notes. Cmd+Z undoes it.");
    }

    // ------------------------------------------------------------------ panel

    pub fn assistant_panel(&mut self, ui: &mut egui::Ui) {
        let p = self.p;
        let mut send: Option<String> = None;
        let enabled: Vec<usize> = self.prefs.integrations.iter().enumerate().filter(|(_, i)| i.enabled).map(|(i, _)| i).collect();
        if !enabled.is_empty() && !enabled.contains(&self.ai.sel) { self.ai.sel = enabled[0]; }
        let busy = self.ai.running.is_some();

        ui.horizontal(|ui| {
            ui.label(RichText::new("CHAT").small().strong().color(p.muted));
            let current = self.prefs.integrations.get(self.ai.sel).map(|i| i.name.clone()).unwrap_or_default();
            if !enabled.is_empty() {
                egui::ComboBox::from_id_salt("aisel").selected_text(current).show_ui(ui, |ui| {
                    for i in &enabled {
                        if ui.selectable_label(self.ai.sel == *i, self.prefs.integrations[*i].name.as_str()).clicked() { self.ai.sel = *i; }
                    }
                });
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("×").on_hover_text("Hide the chat (Cmd+L)").clicked() { self.ai.open = false; }
                if !self.ai.chat.is_empty() && ui.add_enabled(!busy, egui::Button::new("Clear").small()).clicked() {
                    self.ai.chat.clear();
                    self.ai.streaming_message = None;
                }
                if let Some((_, answer)) = self.ai.chat.iter().rev().find(|(role, text)| *role == 1 && !text.trim().is_empty()) {
                    if ui.add_enabled(!busy, egui::Button::new("Copy last answer").small()).clicked() {
                        ui.ctx().copy_text(answer.clone());
                        self.logm("Copied the last answer.");
                    }
                }
            });
        });
        ui.separator();
        if enabled.is_empty() {
            ui.label("No assistants are switched on. Open Settings > Assistants to add Claude Code, Codex or your own command.");
            if ui.button("Open settings").clicked() { self.tools.settings_open = true; self.sui.tab = 3; }
            return;
        }

        egui::Panel::bottom("chat_input").frame(egui::Frame::new().inner_margin(Margin::symmetric(0, 6))).show(ui, |ui| {
            let mut with = !self.ai.no_code;
            if ui.checkbox(&mut with, "Include the function under the cursor").changed() { self.ai.no_code = !with; }
            let id = egui::Id::unique("lens_chat_input");
            let enter = ui.memory(|m| m.has_focus(id)) && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
            let edit = ui.add(TextEdit::multiline(&mut self.ai.input).id(id).desired_rows(3).desired_width(f32::INFINITY).hint_text("Message… (Enter sends, Shift+Enter adds a line)"));
            if self.ai.focus { edit.request_focus(); self.ai.focus = false; }
            let button = egui::Button::new(RichText::new(if busy { "Waiting…" } else { "Send" }).strong().color(Color32::WHITE)).fill(p.accent).min_size(vec2(90.0, 28.0));
            if (ui.add_enabled(!busy, button).clicked() || enter) && !busy { send = Some(std::mem::take(&mut self.ai.input)); }
        });

        let mut goto = None;
        ScrollArea::vertical().auto_shrink(false).stick_to_bottom(true).show(ui, |ui| {
            if self.ai.chat.is_empty() {
                ui.label(RichText::new("Ask anything about this program. Claude Code and Codex can look around it, move your view and edit your notes. Both must be installed and signed in on this Mac.").color(p.faint));
            }
            let names = match &self.state { State::Ready(l) => Some(&l.name_index), _ => None };
            let lookup = |word: &str| address_of(word, names);
            for (index, (role, text)) in self.ai.chat.iter().enumerate() {
                let (who, color, fill) = match role {
                    0 => ("You", p.muted, p.panel_alt),
                    1 => ("Assistant", p.accent, p.panel),
                    _ => ("Problem", p.edge_not, p.panel),
                };
                egui::Frame::new().fill(fill).corner_radius(CornerRadius::same(8)).inner_margin(Margin::same(10)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(who).small().strong().color(color));
                    if *role == 1 {
                        ui.push_id(index, |ui| markdown(ui, &p, text, &lookup, &mut goto));
                    } else {
                        ui.add(egui::Label::new(RichText::new(text).color(if *role == 2 { p.edge_not } else { p.text })).wrap().selectable(true));
                    }
                });
                ui.add_space(6.0);
            }
            if let Some(run) = &self.ai.running {
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(14.0));
                    if let Some(t) = self.ai.started { ui.label(RichText::new(format!("thinking… {:.0}s", t.elapsed().as_secs_f32())).color(p.muted)); }
                    if run.is_stopping() {
                        ui.label(RichText::new("stopping…").color(p.muted));
                    } else if ui.small_button("Stop").clicked() {
                        run.stop();
                    }
                });
            }
        });
        if let Some(address) = goto { self.actions.push(Action::Goto(address)); }
        if let Some(q) = send { self.send_chat(q); }
    }
}

// ------------------------------------------------------------------ markdown

#[derive(Debug, PartialEq)]
enum Block {
    Heading(usize, String),
    Text(String),
    Item(usize, String, String),
    Code(String, String),
    Table(Vec<Vec<String>>),
    Rule,
}

fn cells(line: &str) -> Vec<String> {
    line.trim().trim_matches('|').split('|').map(|c| c.trim().to_string()).collect()
}

fn blocks(text: &str) -> Vec<Block> {
    let mut out = vec![];
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let t = line.trim_start();
        let indent = line.len() - t.len();
        if let Some(lang) = t.strip_prefix("```") {
            let mut code = vec![];
            for l in lines.by_ref() {
                if l.trim_start().starts_with("```") { break; }
                code.push(l.get(indent..).filter(|_| l.len() - l.trim_start().len() >= indent).unwrap_or(l));
            }
            out.push(Block::Code(lang.trim().to_string(), code.join("\n")));
            continue;
        }
        if t.is_empty() { continue; }
        let hashes = t.chars().take_while(|c| *c == '#').count();
        if (1..=6).contains(&hashes) && t[hashes..].starts_with(' ') {
            out.push(Block::Heading(hashes, t[hashes..].trim().to_string()));
        } else if t.starts_with('|') {
            let mut rows = vec![cells(t)];
            while let Some(next) = lines.peek().filter(|l| l.trim_start().starts_with('|')) {
                let row = cells(next);
                if !row.iter().all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':')) { rows.push(row); }
                lines.next();
            }
            out.push(Block::Table(rows));
        } else if matches!(t, "---" | "***" | "___") {
            out.push(Block::Rule);
        } else if let Some(rest) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")).or_else(|| t.strip_prefix("+ ")) {
            out.push(Block::Item(indent / 2, "•".into(), rest.to_string()));
        } else {
            let digits = t.chars().take_while(char::is_ascii_digit).count();
            match t[digits..].strip_prefix(". ") {
                Some(rest) if digits > 0 => out.push(Block::Item(indent / 2, format!("{}.", &t[..digits]), rest.to_string())),
                _ => out.push(Block::Text(t.to_string())),
            }
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Style { Plain, Bold, Italic, Code }

/// Split one line into styled runs. Unmatched markers stay as ordinary text.
fn spans(text: &str) -> Vec<(Style, &str)> {
    let mut out = vec![];
    let (mut start, mut i) = (0, 0);
    while i < text.len() {
        let rest = &text[i..];
        let found = [("`", Style::Code), ("**", Style::Bold), ("*", Style::Italic)].into_iter().find_map(|(mark, style)| {
            let body = rest.strip_prefix(mark)?;
            let end = body.find(mark)?;
            let inner = &body[..end];
            let tight = style == Style::Code || (!inner.starts_with(' ') && !inner.ends_with(' '));
            (end > 0 && tight).then(|| (style, inner, mark.len() * 2 + end))
        });
        match found {
            Some((style, inner, used)) => {
                if start < i { out.push((Style::Plain, &text[start..i])); }
                out.push((style, inner));
                i += used;
                start = i;
            }
            None => i += rest.chars().next().map_or(1, char::len_utf8),
        }
    }
    if start < text.len() { out.push((Style::Plain, &text[start..])); }
    out
}

fn address_of(word: &str, names: Option<&std::collections::HashMap<String, u64>>) -> Option<u64> {
    let word = word.trim();
    if let Some(hex) = word.strip_prefix("0x").or_else(|| word.strip_prefix("sub_")) {
        return u64::from_str_radix(hex, 16).ok().filter(|_| hex.len() >= 3);
    }
    names?.get(word).copied()
}

fn inline(ui: &mut egui::Ui, p: &crate::theme::Palette, text: &str, size: f32, lookup: &dyn Fn(&str) -> Option<u64>, goto: &mut Option<u64>) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for (style, part) in spans(text) {
            let rich = RichText::new(part).size(size);
            let rich = match style {
                Style::Plain => rich.color(p.text),
                Style::Bold => rich.strong(),
                Style::Italic => rich.italics().color(p.text),
                Style::Code => rich.monospace().background_color(p.panel_alt),
            };
            match (style == Style::Code).then(|| lookup(part)).flatten() {
                Some(address) => {
                    if ui.link(rich.color(p.accent)).on_hover_text("Go there").clicked() { *goto = Some(address); }
                }
                None => { ui.add(egui::Label::new(rich).wrap()); }
            }
        }
    });
}

fn markdown(ui: &mut egui::Ui, p: &crate::theme::Palette, text: &str, lookup: &dyn Fn(&str) -> Option<u64>, goto: &mut Option<u64>) {
    for (index, block) in blocks(text).into_iter().enumerate() {
        ui.push_id(index, |ui| match block {
            Block::Heading(level, t) => {
                ui.add_space(4.0);
                inline(ui, p, &format!("**{}**", t.replace("**", "")), if level <= 2 { 17.0 } else { 15.0 }, lookup, goto);
            }
            Block::Text(t) => inline(ui, p, &t, 13.5, lookup, goto),
            Block::Item(depth, marker, t) => {
                ui.horizontal_top(|ui| {
                    ui.add_space(6.0 + depth as f32 * 14.0);
                    ui.label(RichText::new(marker).color(p.muted));
                    ui.vertical(|ui| inline(ui, p, &t, 13.5, lookup, goto));
                });
            }
            Block::Code(lang, code) => match (lang == "chart").then(|| Chart::parse(&code)).flatten() {
                Some(chart) => chart.show(ui, p),
                None => code_block(ui, p, &lang, &code),
            },
            Block::Table(rows) => {
                ScrollArea::horizontal().show(ui, |ui| {
                    egui::Grid::new("table").striped(true).spacing([16.0, 4.0]).show(ui, |ui| {
                        for (r, row) in rows.iter().enumerate() {
                            for cell in row {
                                let plain = cell.replace("**", "").replace('`', "");
                                let rich = RichText::new(&plain).size(13.0);
                                match lookup(&plain) {
                                    Some(address) => if ui.link(rich.color(p.accent)).clicked() { *goto = Some(address); },
                                    None => { ui.label(if r == 0 { rich.strong() } else { rich }); }
                                }
                            }
                            ui.end_row();
                        }
                    });
                });
            }
            Block::Rule => { ui.separator(); }
        });
    }
}

fn code_block(ui: &mut egui::Ui, p: &crate::theme::Palette, lang: &str, code: &str) {
    egui::Frame::new().fill(p.panel_alt).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(6)).inner_margin(Margin::same(8)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(lang).small().color(p.muted));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Copy").clicked() { ui.ctx().copy_text(code.to_string()); }
            });
        });
        ScrollArea::horizontal().show(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(code).monospace().size(12.5).color(p.text)).extend());
        });
    });
}

// ------------------------------------------------------------------ charts

struct Chart {
    line: bool,
    title: String,
    rows: Vec<(String, f64)>,
}

impl Chart {
    fn parse(source: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(source).ok()?;
        let labels = v.get("labels")?.as_array()?;
        let values = v.get("values")?.as_array()?;
        if labels.len() != values.len() || labels.is_empty() || labels.len() > 100 { return None; }
        let rows = labels.iter().zip(values).map(|(l, n)| {
            Some((l.as_str().map(str::to_string).unwrap_or_else(|| l.to_string()), n.as_f64()?))
        }).collect::<Option<Vec<_>>>()?;
        Some(Self {
            line: v.get("type").and_then(Value::as_str) == Some("line"),
            title: v.get("title").and_then(Value::as_str).unwrap_or("").to_string(),
            rows,
        })
    }

    fn show(&self, ui: &mut egui::Ui, p: &crate::theme::Palette) {
        if !self.title.is_empty() { ui.label(RichText::new(&self.title).strong()); }
        let low = self.rows.iter().map(|r| r.1).fold(0.0, f64::min);
        let high = self.rows.iter().map(|r| r.1).fold(0.0, f64::max);
        let range = (high - low).max(f64::EPSILON);
        let width = ui.available_width();
        let font = egui::FontId::proportional(11.5);
        if self.line {
            let (rect, response) = ui.allocate_exact_size(vec2(width, 130.0), Sense::hover());
            let plot = rect.shrink(6.0);
            let step = plot.width() / (self.rows.len().max(2) - 1) as f32;
            let points: Vec<_> = self.rows.iter().enumerate().map(|(i, r)| {
                pos2(plot.left() + i as f32 * step, plot.bottom() - ((r.1 - low) / range) as f32 * plot.height())
            }).collect();
            let painter = ui.painter_at(rect);
            painter.hline(plot.x_range(), plot.bottom(), Stroke::new(1.0, p.border));
            painter.line(points.clone(), Stroke::new(2.0, p.accent));
            for point in &points { painter.circle_filled(*point, 2.5, p.accent); }
            if let Some(pointer) = response.hover_pos() {
                let i = (((pointer.x - plot.left()) / step).round().max(0.0) as usize).min(self.rows.len() - 1);
                painter.circle_stroke(points[i], 5.0, Stroke::new(1.5, p.text));
                response.on_hover_text(format!("{}: {}", self.rows[i].0, self.rows[i].1));
            }
            ui.horizontal(|ui| {
                ui.label(RichText::new(&self.rows[0].0).small().color(p.muted));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(&self.rows[self.rows.len() - 1].0).small().color(p.muted));
                });
            });
            return;
        }
        for (label, value) in &self.rows {
            let (rect, response) = ui.allocate_exact_size(vec2(width, 18.0), Sense::hover());
            let painter = ui.painter_at(rect);
            let label_width = (width * 0.34).min(160.0);
            painter.with_clip_rect(egui::Rect::from_min_size(rect.min, vec2(label_width - 6.0, rect.height())))
                .text(rect.left_center(), egui::Align2::LEFT_CENTER, label, font.clone(), p.text);
            let span = (width - label_width - 60.0).max(10.0);
            let x = |n: f64| rect.left() + label_width + ((n - low) / range) as f32 * span;
            let (from, to) = (x(value.min(0.0)), x(value.max(0.0)));
            painter.rect_filled(egui::Rect::from_min_max(pos2(from, rect.top() + 3.0), pos2(to.max(from + 1.0), rect.bottom() - 3.0)), 2.0, p.accent);
            painter.text(pos2(to + 6.0, rect.center().y), egui::Align2::LEFT_CENTER, value.to_string(), font.clone(), p.muted);
            response.on_hover_text(format!("{label}: {value}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markdown_blocks_and_spans() {
        let b = blocks("## Title\n1. **one**\n```sh\nls\n```\n| a | b |\n|---|---|\n| 1 | 2 |");
        assert_eq!(b[0], Block::Heading(2, "Title".into()));
        assert_eq!(b[1], Block::Item(0, "1.".into(), "**one**".into()));
        assert_eq!(b[2], Block::Code("sh".into(), "ls".into()));
        assert_eq!(b[3], Block::Table(vec![vec!["a".into(), "b".into()], vec!["1".into(), "2".into()]]));
        assert_eq!(spans("a `x*y` **b** 2 * 3"), vec![(Style::Plain, "a "), (Style::Code, "x*y"), (Style::Plain, " "), (Style::Bold, "b"), (Style::Plain, " 2 * 3")]);
        assert_eq!(address_of("0x1000", None), Some(0x1000));
    }

    #[test]
    fn charts_need_matching_labels_and_values() {
        assert!(Chart::parse(r#"{"labels":["a"],"values":[1]}"#).is_some());
        assert!(Chart::parse(r#"{"labels":["a"],"values":[1,2]}"#).is_none());
    }
}
