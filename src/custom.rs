//! User customisation: fonts, key bindings and external assistants (Claude Code, Codex, any command).

use eframe::egui::{self, FontData, FontFamily, Key, Modifiers};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{channel, sync_channel, Receiver, SyncSender};
use std::sync::Arc;

// ------------------------------------------------------------------ code size

static CODE_SIZE: AtomicU32 = AtomicU32::new(0x41500000); // 13.0

pub fn font_size() -> f32 {
    f32::from_bits(CODE_SIZE.load(Ordering::Relaxed))
}
pub fn set_font_size(s: f32) {
    CODE_SIZE.store(s.clamp(9.0, 28.0).to_bits(), Ordering::Relaxed);
}
/// Row height of the listing follows the code size.
pub fn row_h() -> f32 {
    (font_size() * 19.0 / 13.0).round()
}

// ------------------------------------------------------------------ fonts

/// (label, path, collection index)
const MONO: &[(&str, &str, u32)] = &[
    ("Menlo", "/System/Library/Fonts/Menlo.ttc", 0),
    ("SF Mono", "/System/Library/Fonts/SFNSMono.ttf", 0),
    ("Monaco", "/System/Library/Fonts/Monaco.ttf", 0),
    ("Courier New", "/System/Library/Fonts/Supplemental/Courier New.ttf", 0),
    ("JetBrains Mono", "~/Library/Fonts/JetBrainsMono-Regular.ttf", 0),
    ("Fira Code", "~/Library/Fonts/FiraCode-Regular.ttf", 0),
    ("Cascadia Code", "~/Library/Fonts/CascadiaCode.ttf", 0),
];
const UI: &[(&str, &str, u32)] = &[
    ("Helvetica Neue", "/System/Library/Fonts/HelveticaNeue.ttc", 0),
    ("SF Pro", "/System/Library/Fonts/SFNS.ttf", 0),
    ("Avenir", "/System/Library/Fonts/Avenir.ttc", 0),
    ("Arial", "/System/Library/Fonts/Supplemental/Arial.ttf", 0),
    ("Verdana", "/System/Library/Fonts/Supplemental/Verdana.ttf", 0),
    ("Georgia", "/System/Library/Fonts/Supplemental/Georgia.ttf", 0),
    ("Inter", "~/Library/Fonts/Inter-Regular.ttf", 0),
];

fn expand(p: &str) -> String {
    match p.strip_prefix("~/") {
        Some(r) => format!("{}/{}", std::env::var("HOME").unwrap_or_default(), r),
        None => p.to_string(),
    }
}

fn table(mono: bool) -> &'static [(&'static str, &'static str, u32)] {
    if mono { MONO } else { UI }
}

/// Fonts offered in Settings: only the ones that exist on this machine.
pub fn available(mono: bool) -> Vec<&'static str> {
    table(mono).iter().filter(|(_, p, _)| std::path::Path::new(&expand(p)).exists()).map(|(n, _, _)| *n).collect()
}

fn find(name: &str, mono: bool) -> Option<(String, u32)> {
    if let Some(path) = name.strip_prefix("file:") {
        return Some((path.to_string(), 0));
    }
    table(mono).iter().find(|(n, _, _)| *n == name).map(|(_, p, i)| (expand(p), *i))
}

fn load(name: &str, mono: bool) -> Option<FontData> {
    let (path, index) = find(name, mono)?;
    let bytes = std::fs::read(&path).ok()?;
    // egui panics later on a font it can't parse, so check it here
    ab_glyph::FontRef::try_from_slice_and_index(&bytes, index).ok()?;
    let mut d = FontData::from_owned(bytes);
    d.index = index;
    Some(d)
}

/// Checks a custom font file before it is accepted in Settings.
pub fn font_file_ok(path: &str) -> bool {
    std::fs::read(path).ok().map(|b| ab_glyph::FontRef::try_from_slice(&b).is_ok()).unwrap_or(false)
}

pub fn apply_fonts(ctx: &egui::Context, ui_font: &str, mono_font: &str) {
    let mut fd = egui::FontDefinitions::default();
    for (name, mono) in [(ui_font, false), (mono_font, true)] {
        if name.is_empty() || name == "Built-in" {
            continue;
        }
        if let Some(d) = load(name, mono) {
            let key = format!("lens-{}-{}", if mono { "mono" } else { "ui" }, name);
            fd.font_data.insert(key.clone(), Arc::new(d));
            let fam = if mono { FontFamily::Monospace } else { FontFamily::Proportional };
            fd.families.entry(fam).or_default().insert(0, key);
        }
    }
    ctx.set_fonts(fd);
}

// ------------------------------------------------------------------ key bindings

/// (id, label, default)
pub const BINDINGS: &[(&str, &str, &str)] = &[
    ("open", "Open a program", "Cmd+O"),
    ("search", "Search", "Cmd+F"),
    ("palette", "Command palette", "Cmd+P"),
    ("settings", "Settings", "Cmd+,"),
    ("assistant", "Ask the assistant", "Cmd+L"),
    ("jump", "Go to address or name", "G"),
    ("follow", "Follow the target", "Enter"),
    ("back", "Go back", "Escape"),
    ("forward", "Go forward", "Cmd+]"),
    ("graph", "Graph / listing", "Space"),
    ("pseudo", "Pseudocode", "F5"),
    ("hex", "Hex view", "H"),
    ("rename", "Rename", "N"),
    ("comment", "Add a note", ";"),
    ("xrefs", "Who uses this", "X"),
    ("make_func", "Make function", "P"),
    ("mark", "Bookmark", "M"),
    ("data", "Define data (byte, word, dword, qword)", "D"),
    ("pointer", "Define pointer", "O"),
    ("ascii", "Define string", "A"),
    ("undef", "Undefine", "U"),
    ("breakpoint", "Toggle breakpoint", "F2"),
    ("find", "Find text", "Alt+T"),
    ("find_next", "Find next", "F3"),
    ("side_funcs", "Sidebar: functions", "Shift+F3"),
    ("side_strings", "Sidebar: strings", "Shift+F12"),
    ("side_segs", "Sidebar: segments", "Shift+F7"),
];

pub fn spec(map: &HashMap<String, String>, id: &str) -> String {
    map.get(id).cloned().unwrap_or_else(|| BINDINGS.iter().find(|b| b.0 == id).map(|b| b.2.to_string()).unwrap_or_default())
}

/// Shared binding lookup for menus and the command palette.
pub fn action_binding(action: &crate::app::Action) -> Option<&'static str> {
    use crate::app::{Action, DataDef, Side, View};
    Some(match action {
        Action::OpenDialog => "open", Action::Search => "search", Action::Palette => "palette",
        Action::Settings => "settings", Action::Assistant => "assistant", Action::Jump => "jump",
        Action::Back => "back", Action::Forward => "forward", Action::Follow => "follow",
        Action::ToggleGraph => "graph", Action::SetView(View::Pseudo) => "pseudo",
        Action::SetView(View::Hex) => "hex", Action::Rename(_) => "rename", Action::Comment(_) => "comment",
        Action::Xrefs(_) => "xrefs", Action::Mark(_) => "mark", Action::MakeFunction(_) => "make_func",
        Action::DefineData(_, DataDef::Cycle) => "data", Action::DefineData(_, DataDef::Pointer) => "pointer",
        Action::DefineData(_, DataDef::Str) => "ascii", Action::DefineData(_, DataDef::Undefine) => "undef",
        Action::DefinePointerTable(_) => "table", Action::DefineArray(_) => "array",
        Action::ToggleBreakpoint(_) => "breakpoint", Action::Find => "find", Action::FindNext => "find_next",
        Action::SetSide(Side::Functions) => "side_funcs", Action::SetSide(Side::Strings) => "side_strings",
        Action::SetSide(Side::Segments) => "side_segs", _ => return None,
    })
}

/// Render the primary command modifier using the host platform's name.
pub fn display_spec(spec: &str) -> String {
    if cfg!(target_os = "macos") {
        return spec.to_string();
    }
    spec.split('+').map(|part| {
        if part.eq_ignore_ascii_case("cmd") || part.eq_ignore_ascii_case("command") {
            "Ctrl"
        } else {
            part
        }
    }).collect::<Vec<_>>().join("+")
}

pub fn parse(spec: &str) -> Option<(Modifiers, Key)> {
    let parts: Vec<&str> = spec.split('+').collect();
    // a trailing "+" key leaves an empty last part
    let (mods, key) = if spec.ends_with('+') && spec.len() > 1 {
        (&parts[..parts.len().saturating_sub(2)], "+")
    } else {
        (&parts[..parts.len() - 1], *parts.last()?)
    };
    let mut m = Modifiers::NONE;
    for p in mods {
        match p.trim().to_lowercase().as_str() {
            "cmd" | "command" => m |= Modifiers::COMMAND,
            "ctrl" | "control" => m |= Modifiers::CTRL,
            "alt" | "opt" | "option" => m |= Modifiers::ALT,
            "shift" => m |= Modifiers::SHIFT,
            _ => return None,
        }
    }
    Key::from_name(key.trim()).map(|k| (m, k))
}

pub fn hit(i: &mut egui::InputState, spec: &str) -> bool {
    match parse(spec) {
        Some((m, k)) => i.consume_key(m, k),
        None => false,
    }
}

pub fn describe(m: Modifiers, k: Key) -> String {
    let mut s = String::new();
    if m.command { s += "Cmd+"; } else if m.ctrl { s += "Ctrl+"; }
    if m.alt { s += "Alt+"; }
    if m.shift { s += "Shift+"; }
    s + k.name()
}

/// Which action already uses this binding?
pub fn conflict<'a>(map: &HashMap<String, String>, id: &str, spec_s: &str) -> Option<&'a str> {
    BINDINGS.iter().find(|b| b.0 != id && spec(map, b.0).eq_ignore_ascii_case(spec_s)).map(|b| b.1)
}

// ------------------------------------------------------------------ assistants

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct Integration {
    pub name: String,
    /// Shell command. The question and the code are sent to it on standard input.
    /// {file}, {func} and {addr} are filled in.
    pub command: String,
    /// Optional directory containing the built-in Claude Code or Codex CLI.
    /// Stored separately so paths with spaces do not have to be interpolated into shell text.
    #[serde(default)]
    pub program_path: Option<String>,
    /// true: show what the command prints in the Assistant window. false: just start it (for opening other apps).
    #[serde(default = "yes")]
    pub capture: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
}
fn yes() -> bool {
    true
}

pub fn default_integrations() -> Vec<Integration> {
    vec![
        // The CLI gets no file or shell access. `with_lens_tools` adds only the
        // Lens server for the open program when a chat message is sent.
        Integration { name: "Claude Code".into(), command: "claude -p --tools \"\" --strict-mcp-config --permission-mode dontAsk --output-format stream-json --verbose --include-partial-messages".into(), program_path: None, capture: true, enabled: true },
        Integration { name: "Codex".into(), command: "codex exec --sandbox read-only --json -".into(), program_path: None, capture: true, enabled: true },
        Integration { name: "Open in Cursor".into(), command: "open -a Cursor {file}".into(), program_path: None, capture: false, enabled: false },
    ]
}

/// Upgrade only untouched built-in command strings saved by older releases.
pub fn upgrade_default_integration_commands(integrations: &mut [Integration]) {
    for integration in integrations {
        match integration.command.as_str() {
            "claude -p" | "claude -p --tools \"\" --strict-mcp-config --permission-mode dontAsk" => integration.command = "claude -p --tools \"\" --strict-mcp-config --permission-mode dontAsk --output-format stream-json --verbose --include-partial-messages".into(),
            "codex exec -" | "codex exec --sandbox read-only -" => integration.command = "codex exec --sandbox read-only --json -".into(),
            _ => {}
        }
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn path_env(program_path: Option<&str>) -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    let cur = std::env::var("PATH").unwrap_or_default();
    let selected_dir = program_path
        .and_then(|path| std::path::Path::new(path).parent())
        .filter(|dir| dir.is_dir())
        .map(|dir| dir.to_string_lossy().into_owned());
    let mut paths = selected_dir.into_iter().collect::<Vec<_>>();
    // The native installers' folder wins, as it does in Terminal; an older
    // Homebrew or npm copy would otherwise shadow the CLI the person updates.
    paths.push(format!("{home}/.local/bin"));
    paths.extend(["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"].iter().map(|path| path.to_string()));
    paths.extend([".claude/local", ".npm-global/bin", ".cargo/bin", "bin"].iter().map(|path| format!("{home}/{path}")));
    // macOS desktop launches do not inherit Terminal's PATH. Codex is often
    // already installed inside ChatGPT.app, so add only its documented bundle
    // locations instead of requiring a symlink or a manual executable pick.
    #[cfg(target_os = "macos")]
    for app_root in [format!("{home}/Applications"), "/Applications".into()] {
        for suffix in [
            "ChatGPT.app/Contents/Resources",
            "ChatGPT.app/Contents/Resources/codex-cli/bin",
            "Codex.app/Contents/Resources",
            "Codex.app/Contents/Resources/codex-cli/bin",
        ] {
            let candidate = std::path::Path::new(&app_root).join(suffix);
            if candidate.is_dir() {
                paths.push(candidate.to_string_lossy().into_owned());
            }
        }
    }
    paths.push(cur);
    paths.join(":")
}

/// Give a Claude Code or Codex command the Lens tools for the open program.
/// Other commands are left alone (`None`).
pub fn with_lens_tools(command: &str, exe: &str, args: &[String]) -> Option<String> {
    let trimmed = command.trim();
    if trimmed.starts_with("claude ") && !trimmed.contains("--mcp-config ") {
        let config = serde_json::json!({"mcpServers":{"lens":{"command":exe,"args":args}}}).to_string();
        return Some(format!("{trimmed} --mcp-config {} --allowedTools mcp__lens", shell_quote(&config)));
    }
    if trimmed.starts_with("codex exec ") && !trimmed.contains("mcp_servers.lens") {
        // JSON strings and string arrays are also valid TOML values.
        let set = |key: &str, value: serde_json::Value| format!("-c {}", shell_quote(&format!("mcp_servers.lens.{key}={value}")));
        let flags = [set("command", exe.into()), set("args", args.into()), set("default_tools_approval_mode", "approve".into())].join(" ");
        return Some(trimmed.replacen("codex exec ", &format!("codex exec --skip-git-repo-check {flags} "), 1).replacen("--skip-git-repo-check --skip-git-repo-check", "--skip-git-repo-check", 1));
    }
    None
}

fn command_for(tpl: &str, file: &str, func: &str, addr: &str, program_path: Option<&str>) -> std::process::Command {
    let command = tpl.replace("{file}", &shell_quote(file)).replace("{func}", &shell_quote(func)).replace("{addr}", addr);
    let path = path_env(program_path);
    // Login shell startup files can replace PATH. Reapply Lens' resolved PATH
    // after startup so a user-selected CLI remains reachable reliably.
    let cmd = format!("export PATH={}; {command}", shell_quote(&path));
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/zsh".into());
    let mut c = std::process::Command::new(shell);
    c.args(["-l", "-c", &cmd]).env("PATH", path);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
    }
    c
}

fn kill_process_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    unsafe {
        let _ = libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn output_with_timeout(command: &mut std::process::Command, timeout: std::time::Duration) -> Result<std::process::Output, String> {
    let mut child = command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| error.to_string())?;
    let stdout = child.stdout.take().ok_or("could not capture command output")?;
    let stderr = child.stderr.take().ok_or("could not capture command errors")?;
    // Probe output is diagnostic only. Keep draining both pipes to avoid
    // blocking the child, while bounding memory if a CLI emits unexpected data.
    let stdout_reader = std::thread::spawn(move || read_bounded(stdout).0);
    let stderr_reader = std::thread::spawn(move || read_bounded(stderr).0);
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(40)),
            Ok(None) => {
                kill_process_group(&mut child);
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err("timed out".into());
            }
            Err(error) => {
                kill_process_group(&mut child);
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(error.to_string());
            }
        }
    };
    Ok(std::process::Output {
        status,
        stdout: stdout_reader.join().unwrap_or_default(),
        stderr: stderr_reader.join().unwrap_or_default(),
    })
}

const ASSISTANT_OUTPUT_LIMIT: usize = 1024 * 1024;

fn read_bounded<R: Read>(mut reader: R) -> (Vec<u8>, bool) {
    let mut output = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(count) => {
                let keep = count.min(ASSISTANT_OUTPUT_LIMIT.saturating_sub(output.len()));
                output.extend_from_slice(&chunk[..keep]);
                truncated |= keep < count;
            }
        }
    }
    (output, truncated)
}

#[derive(Clone, Copy)]
enum StreamMode {
    Claude,
    Codex,
}

const STREAM_TRUNCATION_NOTICE: &str = "\n\n[Response truncated at 1 MiB by Lens.]";

fn append_stream_text(target: &mut String, text: &str) -> usize {
    let remaining = ASSISTANT_OUTPUT_LIMIT.saturating_sub(target.len());
    if text.len() <= remaining {
        target.push_str(text);
        return text.len();
    }
    let mut end = remaining.min(text.len());
    while !text.is_char_boundary(end) { end -= 1; }
    target.push_str(&text[..end]);
    end
}

fn cap_stream_text(text: &str) -> (String, bool) {
    if text.len() <= ASSISTANT_OUTPUT_LIMIT { return (text.to_string(), false); }
    let limit = ASSISTANT_OUTPUT_LIMIT.saturating_sub(STREAM_TRUNCATION_NOTICE.len());
    let mut end = limit.min(text.len());
    while !text.is_char_boundary(end) { end -= 1; }
    let mut capped = text[..end].to_string();
    capped.push_str(STREAM_TRUNCATION_NOTICE);
    (capped, true)
}

fn stream_truncation_notice(text: &str) -> String {
    let limit = ASSISTANT_OUTPUT_LIMIT.saturating_sub(STREAM_TRUNCATION_NOTICE.len());
    let mut end = limit.min(text.len());
    while !text.is_char_boundary(end) { end -= 1; }
    let mut capped = text[..end].to_string();
    capped.push_str(STREAM_TRUNCATION_NOTICE);
    capped
}

fn stream_event(line: &[u8], mode: StreamMode) -> Option<AssistantUpdate> {
    let value: serde_json::Value = serde_json::from_slice(line).ok()?;
    match mode {
        StreamMode::Claude => {
            if value.get("type").and_then(serde_json::Value::as_str) == Some("stream_event") {
                let event = value.get("event")?;
                if event.get("delta")?.get("type")?.as_str()? == "text_delta" {
                    return Some(AssistantUpdate {
                        replace: false,
                        text: event.get("delta")?.get("text")?.as_str()?.to_string(),
                    });
                }
            }
            if value.get("type").and_then(serde_json::Value::as_str) == Some("result") {
                return value.get("result").and_then(serde_json::Value::as_str).map(|text| AssistantUpdate {
                    replace: true,
                    text: text.to_string(),
                });
            }
            None
        }
        StreamMode::Codex => {
            let item = value.get("item")?;
            if value.get("type").and_then(serde_json::Value::as_str) == Some("item.completed")
                && item.get("type").and_then(serde_json::Value::as_str) == Some("agent_message")
            {
                return item.get("text").and_then(serde_json::Value::as_str).map(|text| AssistantUpdate {
                    replace: true,
                    text: text.to_string(),
                });
            }
            None
        }
    }
}

fn read_assistant_stdout<R: Read>(mut reader: R, mode: Option<StreamMode>, updates: std::sync::mpsc::Sender<AssistantUpdate>) -> (Vec<u8>, bool, Option<String>) {
    let mut output = Vec::new();
    let mut truncated = false;
    let mut line = Vec::new();
    let mut streamed_text: Option<String> = None;
    let mut visible_text = String::new();
    let mut pending_delta = String::new();
    let mut stream_truncated = false;
    let mut last_update = std::time::Instant::now();
    let mut chunk = [0u8; 8192];
    loop {
        let count = match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(count) => count,
        };
        let keep = count.min(ASSISTANT_OUTPUT_LIMIT.saturating_sub(output.len()));
        output.extend_from_slice(&chunk[..keep]);
        truncated |= keep < count;
        let Some(mode) = mode else { continue };
        for &byte in &chunk[..count] {
            if line.len() < ASSISTANT_OUTPUT_LIMIT { line.push(byte); }
            if byte != b'\n' { continue; }
            if let Some(update) = stream_event(&line, mode) {
                if update.replace {
                    let (text, truncated) = cap_stream_text(&update.text);
                    visible_text = text.clone();
                    stream_truncated |= truncated;
                    streamed_text = Some(text.clone());
                    pending_delta.clear();
                    let _ = updates.send(AssistantUpdate { replace: true, text });
                } else {
                    let accepted = append_stream_text(&mut visible_text, &update.text);
                    stream_truncated |= accepted < update.text.len();
                    pending_delta.push_str(&update.text[..accepted]);
                    if pending_delta.len() >= 128 || last_update.elapsed() >= std::time::Duration::from_millis(80) {
                        let text = std::mem::take(&mut pending_delta);
                        let _ = updates.send(AssistantUpdate { replace: false, text });
                        last_update = std::time::Instant::now();
                    }
                }
            }
            line.clear();
        }
    }
    if let Some(mode) = mode {
        if !line.is_empty() {
            if let Some(update) = stream_event(&line, mode) {
                if update.replace {
                    let (text, truncated) = cap_stream_text(&update.text);
                    visible_text = text.clone();
                    stream_truncated |= truncated;
                    streamed_text = Some(text.clone());
                    pending_delta.clear();
                    let _ = updates.send(AssistantUpdate { replace: true, text });
                } else {
                    let accepted = append_stream_text(&mut visible_text, &update.text);
                    stream_truncated |= accepted < update.text.len();
                    pending_delta.push_str(&update.text[..accepted]);
                }
            }
        }
        if !pending_delta.is_empty() {
            let text = std::mem::take(&mut pending_delta);
            let _ = updates.send(AssistantUpdate { replace: false, text });
        }
        if stream_truncated {
            if !visible_text.ends_with(STREAM_TRUNCATION_NOTICE) {
                visible_text = stream_truncation_notice(&visible_text);
            }
            streamed_text = Some(visible_text.clone());
            let _ = updates.send(AssistantUpdate { replace: true, text: visible_text.clone() });
        }
        if streamed_text.is_none() && !visible_text.is_empty() {
            streamed_text = Some(visible_text);
        }
    }
    (output, truncated, streamed_text)
}

/// Runs the integration on a background thread. The result is the text it printed.
#[cfg(test)]
pub fn run(it: &Integration, stdin_text: String, file: &str, func: &str, addr: &str) -> Receiver<Result<String, String>> {
    spawn_assistant(it, stdin_text, file, func, addr, None).0
}

pub struct AssistantRun {
    pub result: Receiver<Result<String, String>>,
    pub updates: Receiver<AssistantUpdate>,
    cancel: SyncSender<()>,
    stopping: Arc<AtomicBool>,
}

pub struct AssistantUpdate {
    pub replace: bool,
    pub text: String,
}

impl AssistantRun {
    pub fn stop(&self) {
        if !self.stopping.swap(true, Ordering::Relaxed) {
            let _ = self.cancel.try_send(());
        }
    }

    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Relaxed)
    }
}

impl Drop for AssistantRun {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn run_cancellable(it: &Integration, stdin_text: String, file: &str, func: &str, addr: &str) -> AssistantRun {
    let (cancel, cancel_rx) = sync_channel(1);
    let stopping = Arc::new(AtomicBool::new(false));
    let (result, updates) = spawn_assistant(it, stdin_text, file, func, addr, Some((cancel_rx, stopping.clone())));
    AssistantRun { result, updates, cancel, stopping }
}

fn spawn_assistant(
    it: &Integration,
    stdin_text: String,
    file: &str,
    func: &str,
    addr: &str,
    cancellation: Option<(Receiver<()>, Arc<AtomicBool>)>,
) -> (Receiver<Result<String, String>>, Receiver<AssistantUpdate>) {
    let (tx, rx) = channel();
    let (update_tx, update_rx) = channel();
    let mut c = command_for(&it.command, file, func, addr, it.program_path.as_deref());
    let capture = it.capture;
    let name = it.name.clone();
    let stream_mode = if it.command.trim_start().starts_with("claude ") { Some(StreamMode::Claude) }
        else if it.command.trim_start().starts_with("codex ") { Some(StreamMode::Codex) }
        else { None };
    std::thread::spawn(move || {
        c.stdin(if capture { std::process::Stdio::piped() } else { std::process::Stdio::null() })
            .stdout(if capture { std::process::Stdio::piped() } else { std::process::Stdio::null() })
            .stderr(if capture { std::process::Stdio::piped() } else { std::process::Stdio::null() });
        let child = c.spawn();
        let r = match child {
            Err(e) => Err(format!("Couldn't start {name}: {e}")),
            Ok(mut ch) => {
                if !capture {
                    // Apps like `open` return at once; no pipes are left for them to fill.
                    match ch.wait() {
                        Ok(s) if s.success() => Ok(format!("{name} started.")),
                        Ok(s) => Err(format!("{name} exited with {s}")),
                        Err(e) => Err(e.to_string()),
                    }
                } else {
                    // Write on a separate thread while wait_with_output drains both
                    // output pipes. A CLI may start emitting before it has consumed
                    // all of a large function prompt; doing these in sequence can
                    // deadlock once either OS pipe fills.
                    let stdout_reader = ch.stdout.take().map(|stdout| {
                        let updates = update_tx.clone();
                        std::thread::spawn(move || read_assistant_stdout(stdout, stream_mode, updates))
                    });
                    let stderr_reader = ch.stderr.take().map(|stderr| std::thread::spawn(move || read_bounded(stderr)));
                    let writer = ch.stdin.take().map(|mut si| {
                        std::thread::spawn(move || si.write_all(stdin_text.as_bytes()))
                    });
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
                    let status = loop {
                        if let Some((cancel, stopping)) = &cancellation {
                            if cancel.try_recv().is_ok() {
                                stopping.store(true, Ordering::Relaxed);
                                kill_process_group(&mut ch);
                                break Err("Assistant request stopped.".to_string());
                            }
                        }
                        match ch.try_wait() {
                            Ok(Some(status)) => break Ok(status),
                            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(50)),
                            Ok(None) => {
                                kill_process_group(&mut ch);
                                break Err("Assistant request timed out after 10 minutes.".to_string());
                            }
                            Err(error) => {
                                kill_process_group(&mut ch);
                                break Err(error.to_string());
                            }
                        }
                    };
                    if let Some(writer) = writer {
                        let _ = writer.join();
                    }
                    let stdout = stdout_reader.and_then(|reader| reader.join().ok());
                    let stderr = stderr_reader.and_then(|reader| reader.join().ok());
                    match (status, stdout, stderr) {
                        (Ok(status), Some((stdout, stdout_truncated, streamed_text)), Some((stderr, _))) => {
                            let was_streamed = streamed_text.is_some();
                            let mut out = streamed_text.unwrap_or_else(|| String::from_utf8_lossy(&stdout).to_string());
                            if stdout_truncated && !was_streamed { out.push_str("\n\n[Response truncated at 1 MiB by Lens.]" ); }
                            let err = String::from_utf8_lossy(&stderr).trim().to_string();
                            if status.success() && !out.trim().is_empty() {
                                Ok(out)
                            } else if status.success() {
                                Err(format!("{name} printed nothing. {err}"))
                            } else if err.contains("command not found") || status.code() == Some(127) {
                                Err(format!("{name} isn't installed, or isn't on your PATH.\n\n{err}"))
                            } else {
                                let details = match (out.trim(), err.as_str()) {
                                    ("", "") => String::new(),
                                    ("", stderr) => stderr.to_string(),
                                    (stdout, "") => stdout.to_string(),
                                    (stdout, stderr) => format!("{stdout}\n\n{stderr}"),
                                };
                                Err(format!("{name} failed ({status}).\n\n{details}"))
                            }
                        }
                        (Err(error), _, _) => Err(error),
                        _ => Err(format!("{name} output could not be collected.")),
                    }
                }
            }
        };
        let _ = tx.send(r);
    });
    (rx, update_rx)
}

fn claude_logged_in(output: &[u8]) -> Option<bool> {
    serde_json::from_slice::<serde_json::Value>(output).ok()
        .and_then(|value| value.get("loggedIn").and_then(serde_json::Value::as_bool))
}

/// Is the first word of the command available? Used by the "Test" button.
pub fn test(it: &Integration) -> String {
    let first = it.command.split_whitespace().next().unwrap_or("");
    if first.is_empty() {
        return "The command is empty.".into();
    }
    let executable = std::path::Path::new(first).file_name().and_then(|name| name.to_str()).unwrap_or(first);
    let mut lookup = command_for(&format!("command -v {}", shell_quote(first)), "", "", "", it.program_path.as_deref());
    let path = match output_with_timeout(&mut lookup, std::time::Duration::from_secs(3)) {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Err(_) => return "The command lookup timed out. Check the configured shell and try again.".into(),
        _ => return format!("'{first}' was not found. Install it, or give the full path."),
    };
    let status = match executable {
        "claude" => {
            let mut probe = command_for(&format!("exec {} auth status --json", shell_quote(first)), "", "", "", it.program_path.as_deref());
            match output_with_timeout(&mut probe, std::time::Duration::from_secs(8)) {
                Ok(output) if output.status.success() => match claude_logged_in(&output.stdout) {
                    Some(true) => "Signed in".to_string(),
                    Some(false) => "Not signed in. Run `claude auth login`, then test again.".to_string(),
                    None => "Found, but Lens could not read the sign-in status. Run `claude auth status` in Terminal.".to_string(),
                },
                Err(error) if error == "timed out" => "Found, but the sign-in check timed out. Run `claude auth status` in Terminal.".to_string(),
                _ => "Found, but the sign-in check failed. Run `claude auth status` in Terminal.".to_string(),
            }
        }
        "codex" => {
            let mut probe = command_for(&format!("exec {} login status", shell_quote(first)), "", "", "", it.program_path.as_deref());
            match output_with_timeout(&mut probe, std::time::Duration::from_secs(8)) {
                Ok(output) if output.status.success() => "Signed in".to_string(),
                Err(error) if error == "timed out" => "Found, but the sign-in check timed out. Run `codex login status` in Terminal.".to_string(),
                _ => "Not signed in. Run `codex login`, then test again.".to_string(),
            }
        }
        _ => "Available".to_string(),
    };
    match status.as_str() {
        "Signed in" => format!("Found: {path} — signed in"),
        "Available" => format!("Found: {path}"),
        _ => format!("Found: {path} — {status}"),
    }
}

/// Send a short, explicit connection prompt through a signed-in local coding CLI.
/// This may use the user's account quota; the Settings UI exposes it separately
/// from the credential-only check above.
pub fn test_connection(it: &Integration) -> String {
    let first = it.command.split_whitespace().next().unwrap_or("");
    let executable = std::path::Path::new(first).file_name().and_then(|name| name.to_str()).unwrap_or(first);
    let template = match executable {
        "claude" => "claude -p --tools \"\" --strict-mcp-config --permission-mode dontAsk --output-format json {prompt}",
        // The probe runs in a fresh temporary directory, so Codex must be
        // allowed to start without a Git checkout. Keep its file sandbox
        // read-only even though the prompt itself does not request tools.
        "codex" => "codex exec --skip-git-repo-check --sandbox read-only --json {prompt}",
        _ => return "Live response checks are available for Claude Code and Codex.".into(),
    };
    let readiness = test(it);
    if !readiness.ends_with("— signed in") {
        return readiness;
    }
    let prompt = shell_quote("Reply with exactly: Lens AI connection works.");
    let command = template.replace("{prompt}", &prompt);
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos()).unwrap_or_default();
    let working_dir = std::env::temp_dir().join(format!("lens-ai-check-{}-{nonce}", std::process::id()));
    if let Err(error) = std::fs::create_dir(&working_dir) {
        return format!("Couldn't prepare an isolated folder for the live check: {error}");
    }
    // Keep the probe away from the user's current project so project-local
    // instructions or files cannot turn a connection check into other work.
    let command = format!("cd {} && {command}", shell_quote(&working_dir.to_string_lossy()));
    let mut probe = command_for(&command, "", "", "", it.program_path.as_deref());
    let result = output_with_timeout(&mut probe, std::time::Duration::from_secs(90));
    let _ = std::fs::remove_dir(&working_dir);
    match result {
        Ok(output) if output.status.success() && !output.stdout.iter().all(u8::is_ascii_whitespace) => {
            "Connected — the assistant returned a reply.".into()
        }
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let details = match (stdout.is_empty(), stderr.is_empty()) {
                (true, true) => String::new(),
                (true, false) => stderr,
                (false, true) => stdout,
                (false, false) => format!("{stdout}\n\n{stderr}"),
            };
            if output.status.success() {
                format!("Sign-in works, but the assistant returned no reply.\n\n{details}")
            } else {
                format!("The live assistant request failed ({}).\n\n{details}", output.status)
            }
        }
        Err(error) if error == "timed out" => "The live assistant request timed out after 90 seconds.".into(),
        Err(error) => format!("Couldn't run the live assistant request: {error}"),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{claude_logged_in, run, Integration};
    use std::time::Duration;

    #[test]
    fn assistant_output_is_drained_while_prompt_is_written() {
        let integration = Integration {
            name: "pipe regression".into(),
            command: "awk 'BEGIN { for (i = 0; i < 131072; i++) printf \"x\"; fflush() } { total += length($0) } END { print total }'".into(),
            program_path: None,
            capture: true,
            enabled: true,
        };
        let prompt = "p".repeat(256 * 1024);
        let result = run(&integration, prompt, "", "", "")
            .recv_timeout(Duration::from_secs(5))
            .expect("assistant process must not stall on full stdout and stdin pipes")
            .expect("fixture process should succeed");
        assert!(result.trim_end().ends_with("262144"), "unexpected captured output suffix: {}", &result[result.len().saturating_sub(32)..]);
    }

    #[test]
    fn claude_auth_status_requires_a_true_login_flag() {
        let logged_in = br#"{"loggedIn":true,"email":"private@example.test"}"#;
        let logged_out = br#"{"loggedIn":false,"email":"private@example.test"}"#;
        let malformed = br#"not json"#;
        assert_eq!(claude_logged_in(logged_in), Some(true));
        assert_eq!(claude_logged_in(logged_out), Some(false));
        assert_eq!(claude_logged_in(malformed), None);
    }
}
