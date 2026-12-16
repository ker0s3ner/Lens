//! The assistant side panel: the conversation, Markdown and chart rendering, and
//! the small file bridge that lets `lens mcp` steer the running window.

use crate::app::{Action, LensApp, State, View};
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
    state: String,
}

impl Bridge {
    pub fn new(file: &str) -> Option<Self> {
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos();
        let dir = std::env::temp_dir().join(format!("lens-bridge-{}-{nonce}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir).ok()?;
        Some(Self { dir, file: file.to_string(), read: 0, state: String::new() })
    }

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
        let Ok(bytes) = std::fs::read(self.dir.join("commands.jsonl")) else { return vec![] };
        let Some(new) = bytes.get(self.read..) else { return vec![] };
        let Some(end) = new.iter().rposition(|b| *b == b'\n') else { return vec![] };
        self.read += end + 1;
        new[..end].split(|b| *b == b'\n').filter_map(|line| serde_json::from_slice(line).ok()).collect()
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl LensApp {
    pub fn sync_bridge(&mut self) {
        let Some(mut bridge) = self.ai.bridge.take() else { return };
        if self.loaded().is_some_and(|l| l.bin.path == bridge.file) {
            for command in bridge.commands() {
                match command.get("op").and_then(Value::as_str) {
                    Some("goto") => self.bridge_goto(&command),
                    Some("notes") => self.bridge_reload_notes(),
                    _ => {}
                }
            }
            let cursor = self.nav.cursor;
            let view = format!("{:?}", self.nav.view);
            if let Some(l) = self.loaded() {
                let function = l.an.function_containing(cursor).map(|f| f.start);
                let name = function.and_then(|f| l.names.get(&f)).map(|n| n.0.clone());
                bridge.write_state(&json!({
                    "cursor": format!("0x{cursor:X}"),
                    "function": function.map(|f| format!("0x{f:X}")),
                    "function_name": name,
                    "view": view,
                }));
            }
        }
        self.ai.bridge = Some(bridge);
    }

    fn bridge_goto(&mut self, command: &Value) {
        let Some(address) = command.get("address").and_then(Value::as_u64) else { return };
        self.goto(address, true);
        let view = match command.get("view").and_then(Value::as_str) {
            Some("listing") => View::Text,
            Some("graph") => View::Graph,
            Some("pseudo") => View::Pseudo,
            Some("hex") => View::Hex,
            Some("calls") => View::Calls,
            Some("map") => View::Map,
            Some("overview") => View::Overview,
            _ => return,
        };
        let in_function = self.loaded().is_some_and(|l| l.an.function_containing(address).is_some());
        if in_function || !matches!(view, View::Graph | View::Pseudo | View::Calls) {
            self.nav.view = view;
        }
    }

    /// The assistant saved names, notes or types: take them into the open program.
    fn bridge_reload_notes(&mut self) {
        let State::Ready(l) = &mut self.state else { return };
        let saved = crate::store::load_annotations(&l.bin.path, l.bin.file_size);
        l.ann.names = saved.names;
        l.ann.comments = saved.comments;
        l.ann.structs = saved.structs;
        l.ann.applied = saved.applied;
        l.refresh();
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
