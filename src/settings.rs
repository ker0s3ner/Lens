//! Settings window (tabs) and the Assistant window.

use crate::app::{Action, LensApp};
use crate::custom;
use eframe::egui::{self, vec2, Color32, CornerRadius, Margin, RichText, ScrollArea, Stroke, TextEdit};
use std::sync::mpsc::Receiver;

#[derive(Default)]
pub struct AiState {
    pub open: bool,
    pub sel: usize,
    pub running: Option<custom::AssistantRun>,
    /// The conversation: (0 you, 1 assistant, 2 error, text).
    pub chat: Vec<(u8, String)>,
    pub streaming_message: Option<usize>,
    pub input: String,
    pub no_code: bool,
    pub focus: bool,
    pub started: Option<std::time::Instant>,
}

#[derive(Default)]
pub struct SettingsUi {
    pub tab: usize,
    pub rebinding: Option<String>,
    pub font_path: String,
    pub font_msg: String,
    pub test_msg: Vec<(usize, String)>,
    pub test_running: Vec<(usize, Receiver<String>)>,
}

impl LensApp {
    pub fn save_prefs(&self) {
        crate::store::save_prefs(&self.prefs);
    }

    pub fn settings_window(&mut self, ctx: &egui::Context) {
        let running = std::mem::take(&mut self.sui.test_running);
        let mut pending = Vec::new();
        for (index, receiver) in running {
            match receiver.try_recv() {
                Ok(message) => {
                    self.sui.test_msg.retain(|(slot, _)| *slot != index);
                    self.sui.test_msg.push((index, message));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => pending.push((index, receiver)),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.sui.test_msg.retain(|(slot, _)| *slot != index);
                    self.sui.test_msg.push((index, "The assistant check ended without a result.".into()));
                }
            }
        }
        self.sui.test_running = pending;
        if !self.sui.test_running.is_empty() {
            ctx.request_repaint_after(std::time::Duration::from_millis(150));
        }
        let p = self.p;
        let mut open = true;
        let mut acts: Vec<Action> = vec![];
        let mut refonts = false;
        let mut dirty = false;
        let mut zoom = self.prefs.zoom;
        egui::Window::new("Settings").open(&mut open).default_width(560.0).default_height(520.0).show(ctx, |ui| {
            ui.horizontal(|ui| {
                for (i, t) in ["General", "Fonts", "Keys", "Assistants", "Updates"].iter().enumerate() {
                    if ui.selectable_label(self.sui.tab == i, RichText::new(*t).strong()).clicked() {
                        self.sui.tab = i;
                    }
                }
            });
            ui.separator();
            let head = |ui: &mut egui::Ui, t: &str| {
                ui.add_space(8.0);
                ui.label(RichText::new(t).strong().color(p.muted));
                ui.add_space(2.0);
            };
            ScrollArea::vertical().auto_shrink(false).show(ui, |ui| match self.sui.tab {
                0 => {
                    head(ui, "Appearance");
                    ui.horizontal(|ui| {
                        ui.label("Theme");
                        if ui.selectable_label(!self.prefs.dark, "Light").clicked() && self.prefs.dark { acts.push(Action::ToggleTheme); }
                        if ui.selectable_label(self.prefs.dark, "Dark").clicked() && !self.prefs.dark { acts.push(Action::ToggleTheme); }
                    });
                    ui.horizontal(|ui| {
                        ui.label("Interface size");
                        ui.add(egui::Slider::new(&mut zoom, 0.8..=1.6).custom_formatter(|v, _| format!("{:.0}%", v * 100.0)));
                        if ui.small_button("Reset").clicked() { zoom = 1.0; }
                    });
                    let mut insp = self.prefs.inspector;
                    if ui.checkbox(&mut insp, "Show the function outline panel").changed() { acts.push(Action::ToggleInspector); }
                    head(ui, "Analysis");
                    let mut ms = self.prefs.min_string_len;
                    ui.horizontal(|ui| {
                        ui.label("Shortest string to list");
                        ui.add(egui::Slider::new(&mut ms, 3..=16).suffix(" chars"));
                    });
                    if ms != self.prefs.min_string_len { self.prefs.min_string_len = ms; dirty = true; }
                    ui.label(RichText::new("Applies the next time a program is opened.").small().color(p.muted));
                    if self.loaded().is_some() && ui.button("Re-analyse the open program").clicked() { acts.push(Action::Reanalyze); }
                    head(ui, "Files");
                    ui.horizontal(|ui| {
                        if ui.button("Clear recent files").clicked() { self.prefs.recent.clear(); dirty = true; }
                        if ui.button("Open settings folder").clicked() { let _ = std::process::Command::new("open").arg(crate::store::config_dir()).spawn(); }
                    });
                }
                1 => {
                    head(ui, "Code size");
                    let mut cs = self.prefs.code_size;
                    ui.horizontal(|ui| {
                        ui.add(egui::Slider::new(&mut cs, 9.0..=24.0).step_by(1.0).suffix(" pt"));
                        if ui.small_button("Reset").clicked() { cs = 13.0; }
                    });
                    if (cs - self.prefs.code_size).abs() > 0.01 { self.prefs.code_size = cs; custom::set_font_size(cs); dirty = true; }
                    for (mono, title) in [(true, "Code font (listing, hex, pseudocode)"), (false, "Interface font")] {
                        head(ui, title);
                        let cur = if mono { self.prefs.mono_font.clone() } else { self.prefs.ui_font.clone() };
                        let shown = cur.strip_prefix("file:").map(|p| format!("File: {}", p.rsplit('/').next().unwrap_or(p))).unwrap_or(cur.clone());
                        let mut pick: Option<String> = None;
                        egui::ComboBox::from_id_salt(if mono { "monofont" } else { "uifont" }).selected_text(shown).width(260.0).show_ui(ui, |ui| {
                            if ui.selectable_label(cur == "Built-in", "Built-in").clicked() { pick = Some("Built-in".into()); }
                            for n in custom::available(mono) {
                                if ui.selectable_label(cur == n, n).clicked() { pick = Some(n.to_string()); }
                            }
                        });
                        if let Some(n) = pick {
                            if mono { self.prefs.mono_font = n; } else { self.prefs.ui_font = n; }
                            refonts = true;
                            dirty = true;
                        }
                    }
                    head(ui, "Use any font file (.ttf or .otf)");
                    ui.horizontal(|ui| {
                        ui.add(TextEdit::singleline(&mut self.sui.font_path).hint_text("/path/to/Font.ttf").desired_width(300.0));
                        for (mono, label) in [(true, "Use for code"), (false, "Use for interface")] {
                            if ui.button(label).clicked() {
                                let path = self.sui.font_path.trim().to_string();
                                if custom::font_file_ok(&path) {
                                    if mono { self.prefs.mono_font = format!("file:{path}"); } else { self.prefs.ui_font = format!("file:{path}"); }
                                    self.sui.font_msg = "Font applied.".into();
                                    refonts = true;
                                    dirty = true;
                                } else {
                                    self.sui.font_msg = "That isn't a font file Lens can read.".into();
                                }
                            }
                        }
                    });
                    if !self.sui.font_msg.is_empty() { ui.label(RichText::new(&self.sui.font_msg).small().color(p.muted)); }
                    ui.add_space(6.0);
                    ui.label(RichText::new("The code font should be monospaced, or columns will not line up.").small().color(p.muted));
                }
                2 => {
                    ui.label(RichText::new("Click Change, then press the keys you want. Cmd is the Command key on a Mac.").color(p.muted));
                    ui.add_space(6.0);
                    egui::Grid::new("binds").num_columns(3).spacing([16.0, 6.0]).show(ui, |ui| {
                        for (id, label, def) in custom::BINDINGS {
                            ui.label(*label);
                            let cur = custom::spec(&self.prefs.keys, id);
                            let recording = self.sui.rebinding.as_deref() == Some(*id);
                            if recording {
                                ui.label(RichText::new("Press keys...").color(p.accent));
                            } else {
                                let changed = cur != *def;
                                ui.label(RichText::new(&cur).monospace().color(if changed { p.accent } else { p.text }));
                            }
                            ui.horizontal(|ui| {
                                if recording {
                                    if ui.button("Cancel").clicked() { self.sui.rebinding = None; }
                                } else {
                                    if ui.button("Change").clicked() { self.sui.rebinding = Some(id.to_string()); }
                                    if cur != *def && ui.small_button("Reset").clicked() { self.prefs.keys.remove(*id); dirty = true; }
                                }
                            });
                            ui.end_row();
                        }
                    });
                    ui.add_space(8.0);
                    if ui.button("Reset all keys").clicked() { self.prefs.keys.clear(); dirty = true; }
                }
                3 => {
                    ui.label(RichText::new("Send the function you are looking at to Claude Code, Codex or any command-line tool. The question and code go to the command on standard input; its answer appears here. Claude Code and Codex use their own signed-in CLI accounts, so Lens does not need a separate AI API key. Lens starts Claude without tools or MCP connections and Codex in a read-only sandbox. Check sign-in verifies the CLI; Send test prompt makes one short live request and may use your account usage. Sign in with `claude auth login` or `codex login`. Lens also includes a local MCP server for using binary analysis tools directly from Codex or Claude Code; see the README for setup.").color(p.muted));
                    ui.add_space(6.0);
                    let mut remove: Option<usize> = None;
                    for (i, it) in self.prefs.integrations.iter_mut().enumerate() {
                        egui::Frame::new().fill(p.panel_alt).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(10)).inner_margin(Margin::same(12)).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                if ui.checkbox(&mut it.enabled, "").changed() { dirty = true; }
                                if ui.add(TextEdit::singleline(&mut it.name).desired_width(170.0)).changed() { dirty = true; }
                                if ui.button("Test").clicked() {
                                    let integration = it.clone();
                                    let (sender, receiver) = std::sync::mpsc::channel();
                                    std::thread::spawn(move || {
                                        let _ = sender.send(custom::test(&integration));
                                    });
                                    self.sui.test_msg.retain(|(k, _)| *k != i);
                                    self.sui.test_msg.push((i, "Checking…".into()));
                                    self.sui.test_running.retain(|(k, _)| *k != i);
                                    self.sui.test_running.push((i, receiver));
                                }
                                if ui.button("Remove").clicked() { remove = Some(i); }
                            });
                            ui.add_space(2.0);
                            if ui.add(TextEdit::singleline(&mut it.command).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).hint_text("command")).changed() {
                                self.sui.test_msg.retain(|(slot, _)| *slot != i);
                                self.sui.test_running.retain(|(slot, _)| *slot != i);
                                dirty = true;
                            }
                            let cli = if it.command.trim_start().starts_with("claude ") { Some(("Claude Code", "claude")) }
                                else if it.command.trim_start().starts_with("codex ") { Some(("Codex", "codex")) }
                                else { None };
                            if let Some((cli_name, executable)) = cli {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(it.program_path.as_deref().map(|path| format!("Program: {path}")).unwrap_or_else(|| format!("Program: {executable} from PATH"))).small().color(p.muted));
                                    if ui.small_button("Choose…").clicked() {
                                        if let Some(path) = rfd::FileDialog::new().set_title(format!("Choose {cli_name} CLI")).pick_file() {
                                            let matches = path.file_name().and_then(|name| name.to_str()) == Some(executable);
                                            if matches {
                                                it.program_path = Some(path.to_string_lossy().into_owned());
                                                self.sui.test_msg.retain(|(slot, _)| *slot != i);
                                                dirty = true;
                                            } else {
                                                self.sui.test_msg.retain(|(slot, _)| *slot != i);
                                                self.sui.test_msg.push((i, format!("Choose the {executable} executable.")));
                                            }
                                        }
                                    }
                                    if it.program_path.is_some() && ui.small_button("Use PATH").clicked() {
                                        it.program_path = None;
                                        self.sui.test_msg.retain(|(slot, _)| *slot != i);
                                        dirty = true;
                                    }
                                });
                                if ui.button("Send test prompt").on_hover_text("Sends one short request through this signed-in CLI. This may use your account quota.").clicked() {
                                    let integration = it.clone();
                                    let (sender, receiver) = std::sync::mpsc::channel();
                                    std::thread::spawn(move || {
                                        let _ = sender.send(custom::test_connection(&integration));
                                    });
                                    self.sui.test_msg.retain(|(slot, _)| *slot != i);
                                    self.sui.test_msg.push((i, "Sending a short test prompt…".into()));
                                    self.sui.test_running.retain(|(slot, _)| *slot != i);
                                    self.sui.test_running.push((i, receiver));
                                }
                            }
                            if ui.checkbox(&mut it.capture, "Show its answer in Lens (untick for apps that just open)").changed() { dirty = true; }
                            if let Some((_, m)) = self.sui.test_msg.iter().find(|(k, _)| *k == i) {
                                ui.label(RichText::new(m).small().color(p.muted));
                            }
                        });
                        ui.add_space(6.0);
                    }
                    if let Some(i) = remove { self.prefs.integrations.remove(i); self.sui.test_msg.clear(); self.sui.test_running.clear(); dirty = true; }
                    ui.horizontal(|ui| {
                        if ui.button("Add command").clicked() {
                            self.prefs.integrations.push(custom::Integration { name: "My tool".into(), command: "cat".into(), program_path: None, capture: true, enabled: true });
                            dirty = true;
                        }
                        if ui.button("Restore defaults").clicked() { self.prefs.integrations = custom::default_integrations(); self.sui.test_msg.clear(); self.sui.test_running.clear(); dirty = true; }
                    });
                    ui.add_space(6.0);
                    ui.label(RichText::new("{file} is the program's path, {func} the function name and {addr} its address. Example: open -a Cursor {file}").small().color(p.muted));
                }
                _ => {
                    head(ui, "Updates");
                    let mut auto = self.prefs.auto_update;
                    if ui.checkbox(&mut auto, "Check for new versions when Lens starts").changed() { acts.push(Action::ToggleAutoUpdate); }
                    ui.horizontal(|ui| {
                        ui.label(format!("Lens {}", crate::updater::CURRENT));
                        match &self.update {
                            crate::updater::Status::Available(r) => {
                                ui.label(RichText::new(format!("{} is available", r.version)).color(p.accent));
                                if ui.button("Install and restart").clicked() { acts.push(Action::InstallUpdate); }
                            }
                            crate::updater::Status::Checking(_) => { ui.add(egui::Spinner::new().size(12.0)); }
                            crate::updater::Status::UpToDate(_) => { ui.label(RichText::new("Up to date").color(p.muted)); }
                            crate::updater::Status::Failed(e, _) => { ui.label(RichText::new(e.as_str()).color(p.muted)); }
                            _ => {}
                        }
                        if ui.button("Check now").clicked() { acts.push(Action::CheckUpdate); }
                    });
                }
            });
        });
        if (zoom - self.prefs.zoom).abs() > 0.001 {
            self.prefs.zoom = zoom;
            ctx.set_zoom_factor(zoom);
            dirty = true;
        }
        if refonts {
            custom::apply_fonts(ctx, &self.prefs.ui_font, &self.prefs.mono_font);
        }
        if dirty {
            self.save_prefs();
            self.menu_refresh();
        }
        if !open { self.sui.rebinding = None; }
        self.tools.settings_open = open;
        self.actions.extend(acts);
    }

    /// Text sent to an assistant: where we are, the question and the current function as pseudocode.
    pub fn ai_context(&mut self, question: &str) -> Option<(String, String, String)> {
        let (fs, d) = self.pseudo_for()?;
        let l = self.loaded()?;
        let name = l.names.get(&fs).map(|n| n.0.clone()).unwrap_or_else(|| format!("sub_{fs:X}"));
        let code = crate::lang::render_text(&crate::lang::render(&d, crate::lang::Lang::C));
        let mut code: String = code.chars().take(60_000).collect();
        if code.len() >= 60_000 { code.push_str("\n/* truncated */"); }
        let text = format!(
            "{question}\n\nProgram: {} ({}, {}). Function {name} at 0x{fs:X}. This is pseudocode produced by a decompiler, so names and types are guesses.\n\n{code}\n",
            l.bin.file_name, l.bin.arch.name(), l.det.kind
        );
        Some((text, name, format!("{fs:X}")))
    }

    /// Menu entry "Ask X about this function": sends the saved default question.
    pub fn ask_ai(&mut self, idx: usize) {
        self.ai.sel = idx;
        self.ai.no_code = false;
        let q = self.prefs.ask_text.clone();
        self.send_chat(q);
        self.ai.open = true;
    }

    /// Sends a chat message to the chosen assistant with the earlier conversation and (optionally) the current function.
    pub fn send_chat(&mut self, q: String) {
        let q = q.trim().to_string();
        if q.is_empty() || self.ai.running.is_some() { return; }
        let Some(it) = self.prefs.integrations.get(self.ai.sel).cloned() else { return };
        let ctx = if self.ai.no_code { None } else { self.ai_context("") };
        let (func, addr) = ctx.as_ref().map(|c| (c.1.clone(), c.2.clone())).unwrap_or_default();
        let file = self.loaded().map(|l| l.bin.path.clone()).unwrap_or_default();
        let mut prompt = String::from("You are helping someone reverse engineer a program in the Lens disassembler. Answer clearly and concisely.\n\n");
        if let Some((c, ..)) = &ctx {
            prompt.push_str("Current function (decompiler output, names and types are guesses):\n");
            prompt.push_str(c.trim_start());
            prompt.push_str("\n\n");
        }
        let keep = self.ai.chat.len().saturating_sub(16);
        for (role, t) in &self.ai.chat[keep..] {
            match role { 0 => prompt.push_str(&format!("User: {t}\n\n")), 1 => prompt.push_str(&format!("Assistant: {t}\n\n")), _ => {} }
        }
        prompt.push_str(&format!("User: {q}\n\nAssistant:"));
        self.ai.chat.push((0, q));
        self.ai.chat.push((1, String::new()));
        self.ai.streaming_message = Some(self.ai.chat.len() - 1);
        self.ai.started = Some(std::time::Instant::now());
        self.ai.running = Some(custom::run_cancellable(&it, prompt, &file, &func, &addr));
        self.logm(format!("Asked {}.", it.name));
    }

    pub fn poll_ai(&mut self, ctx: &egui::Context) {
        let mut finished = None;
        if let Some(run) = &self.ai.running {
            while let Ok(update) = run.updates.try_recv() {
                if let Some((_, text)) = self.ai.streaming_message.and_then(|index| self.ai.chat.get_mut(index)) {
                    if update.replace { *text = update.text; }
                    else { text.push_str(&update.text); }
                }
            }
            match run.result.try_recv() {
                Ok(r) => finished = Some(r),
                Err(std::sync::mpsc::TryRecvError::Empty) => ctx.request_repaint_after(std::time::Duration::from_millis(150)),
                Err(_) => {
                    finished = Some(Err("The assistant process ended without returning a result.".into()));
                }
            }
        }
        if let Some(result) = finished {
            let index = self.ai.streaming_message.take();
            match result {
                Ok(text) => {
                    if let Some((_, answer)) = index.and_then(|index| self.ai.chat.get_mut(index)) {
                        *answer = text.trim().to_string();
                    }
                }
                Err(error) => {
                    if index.is_some_and(|index| self.ai.chat.get(index).is_some_and(|(role, text)| *role == 1 && text.is_empty())) {
                        self.ai.chat.remove(index.unwrap());
                    }
                    self.ai.chat.push((2, error));
                }
            }
            self.ai.running = None;
        }
    }

    pub fn assistant_window(&mut self, ctx: &egui::Context) {
        let p = self.p;
        let mut open = true;
        let mut send: Option<String> = None;
        egui::Window::new("Chat with AI").open(&mut open).default_width(620.0).default_height(560.0).show(ctx, |ui| {
            let enabled: Vec<usize> = self.prefs.integrations.iter().enumerate().filter(|(_, i)| i.enabled).map(|(i, _)| i).collect();
            if enabled.is_empty() {
                ui.label("No assistants are switched on. Open Settings > Assistants to add Claude Code, Codex or your own command.");
                if ui.button("Open settings").clicked() { self.tools.settings_open = true; self.sui.tab = 3; }
                return;
            }
            if !enabled.contains(&self.ai.sel) { self.ai.sel = enabled[0]; }
            let busy = self.ai.running.is_some();
            ui.horizontal(|ui| {
                let cur = self.prefs.integrations.get(self.ai.sel).map(|i| i.name.clone()).unwrap_or_default();
                egui::ComboBox::from_id_salt("aisel").selected_text(cur).show_ui(ui, |ui| {
                    for i in &enabled {
                        if ui.selectable_label(self.ai.sel == *i, self.prefs.integrations[*i].name.as_str()).clicked() { self.ai.sel = *i; }
                    }
                });
                let mut with = !self.ai.no_code;
                if ui.checkbox(&mut with, "Include the function under the cursor").changed() { self.ai.no_code = !with; }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !self.ai.chat.is_empty() && ui.add_enabled(!busy, egui::Button::new("Clear")).clicked() {
                        self.ai.chat.clear();
                        self.ai.streaming_message = None;
                    }
                    if let Some((_, answer)) = self.ai.chat.iter().rev().find(|(role, text)| *role == 1 && !text.trim().is_empty()) {
                        if ui.add_enabled(!busy, egui::Button::new("Copy last answer")).clicked() { ui.ctx().copy_text(answer.clone()); }
                    }
                });
            });
            ui.separator();
            let input_h = 150.0;
            let avail = (ui.available_height() - input_h).max(80.0);
            ScrollArea::vertical().max_height(avail).min_scrolled_height(avail).auto_shrink(false).stick_to_bottom(true).show(ui, |ui| {
                if self.ai.chat.is_empty() {
                    ui.label(RichText::new("Ask anything about this program. With the box ticked, the function under your cursor goes along as pseudocode. Claude Code and Codex must be installed and signed in on this Mac.").color(p.faint));
                }
                for (role, t) in &self.ai.chat {
                    let (who, col, bg) = match role {
                        0 => ("You", p.muted, p.panel_alt),
                        1 => ("Assistant", p.accent, p.panel),
                        _ => ("Problem", p.edge_not, p.panel),
                    };
                    egui::Frame::new().fill(bg).corner_radius(CornerRadius::same(8)).inner_margin(Margin::same(10)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(who).small().strong().color(col));
                        ui.add(egui::Label::new(RichText::new(t).color(if *role == 2 { p.edge_not } else { p.text })).selectable(true));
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
            ui.separator();
            let in_id = egui::Id::unique("lens_chat_input");
            let enter = ctx.memory(|m| m.has_focus(in_id)) && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
            let r = ui.add(TextEdit::multiline(&mut self.ai.input).id(in_id).desired_rows(3).desired_width(f32::INFINITY).hint_text("Message… (Enter sends, Shift+Enter adds a line)"));
            if self.ai.focus { r.request_focus(); self.ai.focus = false; }
            ui.horizontal(|ui| {
                let b = egui::Button::new(RichText::new(if busy { "Waiting…" } else { "Send" }).strong().color(Color32::WHITE)).fill(p.accent).min_size(vec2(90.0, 28.0));
                if (ui.add_enabled(!busy, b).clicked() || enter) && !busy { send = Some(std::mem::take(&mut self.ai.input)); }
            });
        });
        self.ai.open = open;
        if !open {
            if let Some(run) = &self.ai.running { run.stop(); }
        }
        if let Some(q) = send { self.send_chat(q); }
    }
}
