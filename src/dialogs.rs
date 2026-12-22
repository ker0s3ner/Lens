//! Dialogs (go to, rename, note, cross-references, find, command list) and the --screenshot option.

use crate::analysis::{NameKind, XrefKind};
use crate::app::{Action, LensApp, Modal, Side, State, View};
use crate::code;
use crate::store;
use eframe::egui::{self, vec2, Align2, Color32, CornerRadius, FontId, Key, Margin, RichText, ScrollArea, Sense, Stroke, TextEdit};
use std::sync::atomic::Ordering;

pub fn parse_addr(s: &str) -> Option<u64> {
    let t = s.trim().trim_start_matches("0x").trim_start_matches("0X").trim_end_matches(['h', 'H']);
    if t.is_empty() || !t.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(t, 16).ok()
}

/// Shared command and function results used by the palette and the window bridge.
pub(crate) fn palette_items(l: Option<&crate::app::Loaded>, view: View, cur: u64, query: &str,
    keys: &std::collections::HashMap<String, String>) -> Vec<(String, String, Action, bool)> {
    let q = query.to_lowercase();
    let cmds: Vec<(&str, &str, Action)> = vec![
        ("Open a program", "Cmd+O", Action::OpenDialog),
        ("Search…", "Cmd+F", Action::Search),
        ("Patch bytes…", "", Action::Patches),
        ("Structs…", "", Action::Structs),
        ("Function prototypes (types for calls)…", "", Action::Protos),
        ("Undo", "Cmd+Z", Action::Undo),
        ("Redo", "Cmd+Shift+Z", Action::Redo),
        ("Lists: names, imports, exports, entry points, bookmarks…", "", Action::Lists),
        ("Compare with another program…", "", Action::Diff),
        ("Import names and notes (JSON, .idc, .py)…", "", Action::Import),
        ("Open raw binary…", "", Action::OpenRawFile),
        ("Export IDA script (.idc)…", "", Action::Export(crate::ida::ExportKind::Idc)),
        ("Export Ghidra script (.py)…", "", Action::Export(crate::ida::ExportKind::Ghidra)),
        ("Export database as JSON…", "", Action::Export(crate::ida::ExportKind::Json)),
        ("Export listing as text (.asm)…", "", Action::Export(crate::ida::ExportKind::Asm)),
        ("Export call graph (Graphviz .dot)…", "", Action::Export(crate::ida::ExportKind::Dot)),
        ("Export map file…", "", Action::Export(crate::ida::ExportKind::Map)),
        ("Debugger…", "", Action::Debugger),
        ("Toggle breakpoint at cursor", "F2", Action::ToggleBreakpoint(cur)),
        ("Script…", "", Action::Script),
        ("Learn signatures from a file…", "", Action::LearnSigs),
        ("Recognise library functions", "", Action::ApplySigs),
        ("Hex to Code translator…", "", Action::HexTool),
        ("Settings…", "Cmd+,", Action::Settings),
        ("Copy file SHA-256", "", Action::CopyHash),
        ("Show file in Finder", "", Action::Reveal),
        ("Export my names and notes…", "", Action::ExportNotes),
        ("Check for updates", "", Action::CheckUpdate),
        ("Install available update", "", Action::InstallUpdate),
        ("Toggle automatic update checks", "", Action::ToggleAutoUpdate),
        ("Go to address or name", "G", Action::Jump),
        ("Switch graph / code view", "Space", Action::SetView(if view == View::Graph { View::Text } else { View::Graph })),
        ("Show overview (what was detected)", "", Action::SetView(View::Overview)),
        ("Show pseudocode (decompile)", "F5", Action::SetView(View::Pseudo)),
        ("Show call graph", "", Action::SetView(View::Calls)),
        ("Show function map", "", Action::SetView(View::Map)),
        ("Export pseudocode of every function…", "", Action::ExportC),
        ("Show pseudocode as Python", "", Action::SetLang(crate::lang::Lang::Python)),
        ("Show pseudocode as Rust", "", Action::SetLang(crate::lang::Lang::Rust)),
        ("Show pseudocode as Go", "", Action::SetLang(crate::lang::Lang::Go)),
        ("Show pseudocode as JavaScript", "", Action::SetLang(crate::lang::Lang::JavaScript)),
        ("Show pseudocode as C", "", Action::SetLang(crate::lang::Lang::C)),
        ("Bookmark this spot", "M", Action::Mark(cur)),
        ("Show names", "", Action::SetSide(Side::Names)),
        ("Show bookmarks", "", Action::SetSide(Side::Marks)),
        ("Show hex view", "H", Action::SetView(View::Hex)),
        ("Rename at cursor", "N", Action::Rename(cur)),
        ("Add a note at cursor", ";", Action::Comment(cur)),
        ("Who uses this (cross-references)", "X", Action::Xrefs(cur)),
        ("Make a function here", "P", Action::MakeFunction(cur)),
        ("Find text", "Alt+T", Action::Find),
        ("Find next", "Ctrl+T", Action::FindNext),
        ("Show functions", "Shift+F3", Action::SetSide(Side::Functions)),
        ("Show strings", "Shift+F12", Action::SetSide(Side::Strings)),
        ("Show imports", "", Action::SetSide(Side::Imports)),
        ("Show exports", "", Action::SetSide(Side::Exports)),
        ("Show sections", "Shift+F7", Action::SetSide(Side::Segments)),
        ("Go back", "Esc", Action::Back),
        ("Go forward", "", Action::Forward),
        ("Switch light / dark", "", Action::ToggleTheme),
        ("Show or hide messages", "", Action::ToggleLog),
        ("Show or hide the outline", "", Action::ToggleInspector),
        ("Close file", "", Action::Close),
    ];
    let mut items: Vec<_> = cmds.into_iter()
        .filter(|command| q.is_empty() || command.0.to_lowercase().contains(&q))
        .map(|(label, hint, action)| {
            let binding = crate::custom::action_binding(&action);
            let hint = binding.map(|id| crate::custom::spec(keys, id)).unwrap_or_else(|| hint.to_string());
            (label.to_string(), crate::custom::display_spec(&hint), action, false)
        }).collect();
    if let Some(l) = l.filter(|_| !q.is_empty()) {
        let mut functions: Vec<_> = l.an.functions.keys()
            .filter_map(|address| l.names.get(address).map(|name| (*address, name.0.clone())))
            .filter(|(_, name)| name.to_lowercase().contains(&q)).collect();
        functions.sort_by_key(|(address, name)| (!name.to_lowercase().starts_with(&q), name.len(), *address));
        for (address, name) in functions.into_iter().take(30) {
            items.push((name, format!("{address:X}"), Action::Goto(address), true));
        }
    }
    items
}

#[cfg(test)]
mod palette_tests {
    use super::*;

    #[test]
    fn palette_uses_configured_shortcuts() {
        let keys = std::collections::HashMap::from([("pseudo".to_string(), "Ctrl+F8".to_string())]);
        let results = palette_items(None, View::Graph, 0, "Show pseudocode (decompile)", &keys);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].1, "Ctrl+F8");
    }

    #[test]
    fn sidebar_shortcuts_follow_user_bindings() {
        let keys = std::collections::HashMap::from([("side_funcs".to_string(), "Ctrl+F9".to_string())]);
        let results = palette_items(None, View::Graph, 0, "Show functions", &keys);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].1, "Ctrl+F9");
    }
}

impl LensApp {
    pub fn modals(&mut self, ctx: &egui::Context) {
        let p = self.p;
        let Some(mut m) = self.modal.take() else { return };
        let save_task = match &m { Modal::SaveFile { task, .. } => Some(*task), _ => None };
        let adding = matches!(&m, Modal::AddProjectFile(_));
        let importing = matches!(&m, Modal::ImportFile(_));
        let raw = matches!(&m, Modal::RawFile(_));
        let diff = matches!(&m, Modal::DiffFile(_));
        let mut save_overwrite = match &m { Modal::SaveFile { overwrite, .. } => *overwrite, _ => false };
        let mut keep = true;
        let mut acts: Vec<Action> = vec![];
        let mut find_text: Option<String> = None;
        let view = self.nav.view;
        let cur = self.nav.cursor;
        let modal = egui::Modal::new(egui::Id::unique("lens_modal")).frame(
            egui::Frame::new()
                .fill(p.panel)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(18)),
        );
        let mut l = match &mut self.state {
            State::Ready(l) => Some(l),
            _ => None,
        };
        let title = |ui: &mut egui::Ui, t: &str, sub: &str| {
            ui.label(RichText::new(t).size(17.0).strong());
            if !sub.is_empty() {
                ui.label(RichText::new(sub).color(p.muted));
            }
            ui.add_space(6.0);
        };
        let resp = modal.show(ctx, |ui| {
            let available_width = (ctx.content_rect().width() - 64.0).max(200.0);
            ui.set_width(520.0_f32.min(available_width));
            match &mut m {
                Modal::OpenFile(state) | Modal::AddProjectFile(state) | Modal::ImportFile(state) | Modal::RawFile(state) | Modal::DiffFile(state) | Modal::SaveFile { state, .. } => {
                    let heading = if save_task.is_some() { "Save file" } else if adding { "Add a project file" } else if importing { "Import names and notes" } else if raw { "Open raw binary or hex file" } else if diff { "Compare with another program" } else { "Open a program" };
                    title(ui, heading, "Browse folders or enter a file path.");
                    let original_text = state.text.clone();
                    let mut parent = None;
                    ui.horizontal(|ui| {
                        if ui.add_enabled(state.directory.parent().is_some(), egui::Button::new("↑ Parent")).clicked() {
                            parent = state.directory.parent().map(|path| path.to_path_buf());
                        }
                        let response = ui.add(TextEdit::singleline(&mut state.text)
                            .desired_width(f32::INFINITY).hint_text("File or folder path"));
                        if state.focus { response.request_focus(); state.focus = false; }
                        if response.changed() { state.error = None; }
                    });
                    if let Some(parent) = parent { state.navigate(parent); }
                    ui.label(RichText::new(state.directory.to_string_lossy()).color(p.muted).size(12.0));
                    let mut selected = None;
                    let mut activate = false;
                    egui::ScrollArea::vertical().id_salt("open-file-list").max_height(280.0).show_rows(
                        ui, 24.0, state.entries.len(), |ui, rows| {
                            for index in rows {
                                let (path, directory) = &state.entries[index];
                                let label = format!("{}  {}", if *directory { "▸" } else { " " },
                                    path.file_name().unwrap_or_default().to_string_lossy());
                                let response = ui.selectable_label(state.text == path.to_string_lossy(), label);
                                if response.clicked() || response.double_clicked() {
                                    selected = Some((path.clone(), *directory));
                                    activate = response.double_clicked() || (*directory && response.clicked());
                                }
                            }
                        });
                    if let Some((path, directory)) = selected {
                        if directory && activate { state.navigate(path); }
                        else { state.text = path.to_string_lossy().into_owned(); }
                    }
                    if state.text != original_text {
                        state.error = None;
                        save_overwrite = false;
                    }
                    if let Some(error) = &state.error { ui.colored_label(p.edge_not, error); }
                    if save_task.is_some() { ui.checkbox(&mut save_overwrite, "Replace existing file"); }
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() { keep = false; }
                        if ui.button(if save_task.is_some() { "Save / Go" } else { "Open / Go" }).clicked() || ui.input(|input| input.key_pressed(Key::Enter)) {
                            activate = true;
                        }
                    });
                    if activate && keep {
                        let result = if save_task.is_some() { state.submit_save(save_overwrite) } else { state.submit() };
                        match result {
                            Ok(Some(path)) => {
                                acts.push(if let Some(task) = save_task { Action::SaveFile(task, path, save_overwrite) }
                                    else if adding { Action::AddProjectPath(path) }
                                    else if importing { Action::ImportPath(path) }
                                    else if raw { Action::RawFilePath(path) }
                                    else if diff { Action::DiffFilePath(path) }
                                    else { Action::Open(path.to_string_lossy().into_owned()) });
                                keep = false;
                            }
                            Ok(None) => (),
                            Err(error) => state.error = Some(error),
                        }
                    }
                }
                Modal::Message { title: t, text } => {
                    title(ui, t, "");
                    ui.label(text.as_str());
                    ui.add_space(10.0);
                    if ui.button("OK").clicked() {
                        keep = false;
                    }
                }
                Modal::ReleaseNotes { changes } => {
                    ui.set_width(680.0_f32.min(available_width));
                    title(ui, &crate::updater::current_release_title(), "Release notes");
                    ui.label(RichText::new("Here’s what changed in this version.").color(p.muted));
                    ui.add_space(8.0);
                    let height = (ctx.content_rect().height() - 190.0).clamp(100.0, 440.0);
                    ScrollArea::vertical().max_height(height).show(ui, |ui| {
                        ui.set_width(680.0_f32.min(available_width));
                        let section = |ui: &mut egui::Ui, heading: &str, items: &[String]| {
                            ui.label(RichText::new(heading).size(15.0).strong().color(p.accent));
                            if items.is_empty() {
                                ui.label(RichText::new("No changes in this section.").color(p.muted));
                            } else {
                                for item in items {
                                    ui.horizontal_top(|ui| {
                                        ui.label(RichText::new("•").color(p.accent));
                                        ui.add(egui::Label::new(item.as_str()).wrap());
                                    });
                                }
                            }
                            ui.add_space(10.0);
                        };
                        section(ui, "New", &changes.new);
                        section(ui, "Fixed", &changes.fixed);
                        section(ui, "Removed", &changes.removed);
                    });
                    ui.add_space(8.0);
                    if ui.button("Continue to Lens").clicked() {
                        keep = false;
                    }
                }
                Modal::Jump { text, focus } => {
                    let Some(l) = l.as_deref() else {
                        keep = false;
                        return;
                    };
                    title(ui, "Go to", "Type an address (like 401000) or part of a name.");
                    let r = ui.add(TextEdit::singleline(text).desired_width(f32::INFINITY).hint_text("Address or name"));
                    if *focus {
                        r.request_focus();
                        *focus = false;
                    }
                    let q = text.trim().to_string();
                    let mut hits: Vec<(u64, String, NameKind)> = vec![];
                    if !q.is_empty() {
                        let ql = q.to_lowercase();
                        for (a, (n, k)) in l.names.iter() {
                            if *k != NameKind::Label && n.to_lowercase().contains(&ql) {
                                hits.push((*a, n.clone(), *k));
                            }
                        }
                        hits.sort_by_key(|h| (!h.1.to_lowercase().starts_with(&ql), h.1.len(), h.0));
                        hits.truncate(12);
                    }
                    let addr = parse_addr(&q).filter(|a| l.bin.is_mapped(*a));
                    if let Some(a) = addr {
                        ui.label(RichText::new(format!("Enter → address {a:X}  ({})", l.loc(a))).color(p.accent));
                    }
                    for (a, n, k) in &hits {
                        let b = egui::Button::new(RichText::new(n).monospace().color(code::name_color(*k, &p))).frame(false);
                        if ui.add(b).clicked() {
                            acts.push(Action::Goto(*a));
                            keep = false;
                        }
                    }
                    if !q.is_empty() && addr.is_none() && hits.is_empty() {
                        ui.label(RichText::new("No address or name matches.").color(p.faint));
                    }
                    if ui.input(|i| i.key_pressed(Key::Enter)) {
                        if let Some(a) = addr {
                            acts.push(Action::Goto(a));
                            keep = false;
                        } else if let Some(h) = hits.iter().find(|h| h.1.eq_ignore_ascii_case(&q)).or(hits.first()) {
                            acts.push(Action::Goto(h.0));
                            keep = false;
                        }
                    }
                }
                Modal::Rename { addr, text, focus } => {
                    let a = *addr;
                    title(ui, "Rename", &format!("Give {a:X} a name that says what it does. Leave it empty to go back to the automatic name."));
                    let r = ui.add(TextEdit::singleline(text).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
                    if *focus {
                        r.request_focus();
                        *focus = false;
                    }
                    let enter = ui.input(|i| i.key_pressed(Key::Enter));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Save").clicked() || enter {
                            if let Some(l) = l.as_deref_mut() {
                                let t: String = text.trim().chars().map(|c| if c.is_whitespace() { '_' } else { c }).collect();
                                let auto = l.an.names.get(&a).map(|x| x.0.clone());
                                if t.is_empty() || Some(&t) == auto.as_ref() {
                                    l.ann.names.remove(&a);
                                } else {
                                    l.ann.names.insert(a, t);
                                }
                                store::save_annotations(&l.bin.path, l.bin.file_size, &l.ann);
                                l.refresh();
                            }
                            keep = false;
                        }
                        if ui.button("Cancel").clicked() {
                            keep = false;
                        }
                    });
                }
                Modal::RenameVar { func, old, text, focus } => {
                    title(ui, "Rename variable", &format!("Give {old} a name in this function's pseudocode. Leave it empty to restore the automatic name."));
                    let r = ui.add(TextEdit::singleline(text).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
                    if *focus {
                        r.request_focus();
                        *focus = false;
                    }
                    let enter = ui.input(|i| i.key_pressed(Key::Enter));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Save").clicked() || enter {
                            if let Some(l) = l.as_deref_mut() {
                                let t: String = text.trim().chars().map(|c| if c.is_alphanumeric() || c == '_' { c } else { '_' }).collect();
                                let key = format!("{:X}:{}", func, old);
                                if t.is_empty() || t == *old { l.ann.vars.remove(&key); } else { l.ann.vars.insert(key, t); }
                                store::save_annotations(&l.bin.path, l.bin.file_size, &l.ann);
                                l.refresh();
                            }
                            keep = false;
                        }
                        if ui.button("Cancel").clicked() {
                            keep = false;
                        }
                    });
                }
                Modal::TypeVar { func, old, text, focus, error } => {
                    title(ui, "Set variable type", &format!("Give {old} a C type in this function's pseudocode. Leave it empty to use the inferred type."));
                    let r = ui.add(TextEdit::singleline(text).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace).hint_text("e.g. uint32_t or struct Node *"));
                    if *focus { r.request_focus(); *focus = false; }
                    if let Some(message) = error.as_ref() { ui.label(RichText::new(message).color(p.edge_not)); }
                    let enter = ui.input(|i| i.key_pressed(Key::Enter));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Save").clicked() || enter {
                            if let Some(l) = l.as_deref_mut() {
                                let ty = text.trim().to_string();
                                let key = format!("{:X}:{}", func, old);
                                let mut known = l.ann.structs.clone();
                                for def in &l.bin.debug_structs {
                                    if !known.iter().any(|existing| existing.name == def.name) { known.push(def.clone()); }
                                }
                                let validation = if ty.is_empty() { Ok(()) } else {
                                    let pointer_base = ty.trim().trim_end_matches('*').trim().trim_start_matches("const ").trim();
                                    let shape_check = if let Some(function) = l.an.function_containing(*func) {
                                        let result = crate::decomp::decompile_with_callee_summaries(&l.bin, &l.an, &l.names,
                                            function, l.det.conv, "", &l.ann.structs, &l.ann.var_types);
                                        result.variables.iter().find(|v| v.variable == *old).map_or(Ok(()), |current|
                                            crate::decomp::validate_fixed_array_override(&current.ty, &ty, &l.ann.structs, l.bin.arch.bits() / 8))
                                    } else { Ok(()) };
                                    shape_check.and_then(|_| {
                                        if ty.contains('*') && pointer_base == "void" { Ok(()) } else {
                                            let declaration = crate::dwarf::named_type(&ty, "__lens_variable_type");
                                            crate::types::parse_c_for_binary(&format!("typedef {declaration};"), &l.bin, &known).map(|_| ())
                                        }
                                    })
                                };
                                match validation {
                                    Ok(()) => {
                                        if ty.is_empty() { l.ann.var_types.remove(&key); } else { l.ann.var_types.insert(key, ty); }
                                        store::save_annotations(&l.bin.path, l.bin.file_size, &l.ann);
                                        l.refresh();
                                        *error = None;
                                        keep = false;
                                    }
                                    Err(message) => *error = Some(format!("Invalid C type: {message}")),
                                }
                            }
                        }
                        if ui.button("Cancel").clicked() { keep = false; }
                    });
                }
                Modal::Comment { addr, text, focus } => {
                    let a = *addr;
                    title(ui, "Note", &format!("A note for {a:X}, shown beside the code."));
                    let r = ui.add(TextEdit::singleline(text).desired_width(f32::INFINITY));
                    if *focus {
                        r.request_focus();
                        *focus = false;
                    }
                    let enter = ui.input(|i| i.key_pressed(Key::Enter));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Save").clicked() || enter {
                            if let Some(l) = l.as_deref_mut() {
                                if text.trim().is_empty() {
                                    l.ann.comments.remove(&a);
                                } else {
                                    l.ann.comments.insert(a, text.trim().to_string());
                                }
                                store::save_annotations(&l.bin.path, l.bin.file_size, &l.ann);
                                l.graphs.clear();
                            }
                            keep = false;
                        }
                        if ui.button("Cancel").clicked() {
                            keep = false;
                        }
                    });
                }
                Modal::Xrefs { addr } => {
                    let Some(l) = l.as_deref() else {
                        keep = false;
                        return;
                    };
                    let a = *addr;
                    let xs = l.an.xrefs_to.get(&a).cloned().unwrap_or_default();
                    title(ui, &format!("Who uses {}", l.loc(a)), &format!("{} place(s) refer to {a:X}. Click one to go there.", xs.len()));
                    if xs.is_empty() {
                        ui.label(RichText::new("Nothing in the program refers to this address directly.").color(p.faint));
                    }
                    ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                        for x in &xs {
                            ui.horizontal(|ui| {
                                let (tag, col) = match x.kind {
                                    XrefKind::Call => ("call", p.edge_taken),
                                    XrefKind::Jump => ("jump", p.edge_always),
                                    XrefKind::Switch => ("switch case", p.edge_always),
                                    XrefKind::Read => ("read", p.data_name),
                                    XrefKind::Write => ("write", p.edge_not),
                                    XrefKind::Offset => ("address taken", p.muted),
                                    XrefKind::Data => ("data pointer", p.func_name),
                                };
                                ui.label(RichText::new(format!("{tag:<7}")).monospace().color(col));
                                let b = egui::Button::new(RichText::new(format!("{:X}   {}", x.from, l.loc(x.from))).monospace()).frame(false);
                                if ui.add(b).clicked() {
                                    acts.push(Action::Goto(x.from));
                                    keep = false;
                                }
                            });
                        }
                    });
                    ui.add_space(6.0);
                    if ui.button("Close").clicked() {
                        keep = false;
                    }
                }
                Modal::Find { text, focus } => {
                    title(ui, "Find text", "Searches the listing from the cursor down. Type bytes like 48 8B ?? 05 to search the raw bytes instead. F3 finds the next one.");
                    let r = ui.add(TextEdit::singleline(text).desired_width(f32::INFINITY));
                    if *focus {
                        r.request_focus();
                        *focus = false;
                    }
                    if ui.input(|i| i.key_pressed(Key::Enter)) || ui.button("Find").clicked() {
                        find_text = Some(text.clone());
                        acts.push(Action::FindNext);
                        keep = false;
                    }
                }
                Modal::Palette { text, sel, focus } => {
                    // Handle navigation before the text editor processes key events.
                    let (down, up, page_down, page_up, enter) = ui.input_mut(|i| {
                        let none = egui::Modifiers::NONE;
                        (i.consume_key(none, Key::ArrowDown), i.consume_key(none, Key::ArrowUp),
                         i.consume_key(none, Key::PageDown), i.consume_key(none, Key::PageUp),
                         i.consume_key(none, Key::Enter))
                    });
                    let r = ui.add(TextEdit::singleline(text).desired_width(f32::INFINITY).hint_text("Type a command or a function name…"));
                    if *focus {
                        r.request_focus();
                        *focus = false;
                    }
                    if r.changed() { *sel = 0; }
                    let items: Vec<(String, String, Action, Color32)> = palette_items(l.as_deref().map(|loaded| &**loaded), view, cur, text, &self.prefs.keys)
                        .into_iter().map(|(label, hint, action, function)|
                            (label, hint, action, if function { p.func_name } else { p.text })).collect();
                    if page_down { *sel = sel.saturating_add(10).min(items.len().saturating_sub(1)); }
                    if page_up { *sel = sel.saturating_sub(10); }
                    if down {
                        *sel = (*sel + 1).min(items.len().saturating_sub(1));
                    }
                    if up {
                        *sel = sel.saturating_sub(1);
                    }
                    if *sel >= items.len() {
                        *sel = 0;
                    }
                    ui.add_space(6.0);
                    ScrollArea::vertical().max_height(380.0).show(ui, |ui| {
                        for (i, (label, hint, act, col)) in items.iter().enumerate() {
                            let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::click());
                            if !(down || up || page_down || page_up || enter)
                                && resp.hovered() && ui.input(|input| input.pointer.delta().length_sq() > 0.0) {
                                *sel = i;
                            }
                            if i == *sel || resp.hovered() {
                                ui.painter().rect_filled(rect, 6.0, if i == *sel { p.accent_soft } else { p.hover_row });
                            }
                            ui.painter().text(rect.left_center() + vec2(10.0, 0.0), Align2::LEFT_CENTER, label, FontId::proportional(14.0), *col);
                            ui.painter().text(rect.right_center() - vec2(10.0, 0.0), Align2::RIGHT_CENTER, hint, FontId::monospace(12.0), p.muted);
                            if resp.clicked() || (enter && i == *sel) {
                                acts.push(act.clone());
                                keep = false;
                            }
                            if i == *sel && (down || up || page_down || page_up || r.changed()) {
                                resp.scroll_to_me(None);
                            }
                        }
                        if items.is_empty() {
                            ui.label(RichText::new("No matches.").color(p.faint));
                        }
                    });
                    ui.label(RichText::new(format!("{} results   ↑↓ Select   Enter Open", items.len()))
                        .size(12.0).color(p.muted));
                }
            }
        });
        if resp.should_close() {
            keep = false;
        }
        if !keep {
            if let Modal::ReleaseNotes { changes } = &m {
                self.prefs.last_seen_release = changes.version.clone();
                store::save_prefs(&self.prefs);
            }
        }
        if let Modal::SaveFile { overwrite, .. } = &mut m { *overwrite = save_overwrite; }
        if keep {
            self.modal = Some(m);
        }
        if let Some(t) = find_text {
            self.find_text = t;
        }
        self.actions.extend(acts);
    }

    /// Capture the current window for a connected agent without closing it.
    pub fn capture_window(&mut self, ctx: &egui::Context) {
        for path in self.capture_requests.drain(..) {
            let repaint = ctx.clone();
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(move |img| {
                let result = (|| -> Result<(), String> {
                    let [width, height] = img.size;
                    let mut pixels = Vec::with_capacity(width * height * 4);
                    for color in &img.pixels { pixels.extend_from_slice(&color.to_srgba_unmultiplied()); }
                    let image = image::RgbaImage::from_raw(width as u32, height as u32, pixels)
                        .ok_or("invalid screenshot dimensions")?;
                    let mut encoded = std::io::Cursor::new(Vec::new());
                    image::DynamicImage::ImageRgba8(image).write_to(&mut encoded, image::ImageFormat::Png)
                        .map_err(|error| error.to_string())?;
                    let temporary = path.with_extension("tmp");
                    std::fs::write(&temporary, encoded.into_inner()).map_err(|error| error.to_string())?;
                    std::fs::rename(temporary, &path).map_err(|error| error.to_string())
                })();
                if let Err(error) = result { let _ = std::fs::write(path.with_extension("error"), error); }
                repaint.request_repaint();
            })));
        }
    }

    pub fn screenshot_tick(&mut self, ctx: &egui::Context) {
        let ready = !matches!(self.state, State::Loading { .. });
        let frame = self.frame;
        let Some(s) = &mut self.shot else { return };
        ctx.request_repaint();
        if s.done.load(Ordering::Relaxed) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if ready && s.ready_frame.is_none() {
            s.ready_frame = Some(frame);
        }
        let due = match s.ready_frame {
            Some(r) => frame >= 120.max(r + 30),
            None => frame > 3000,
        };
        if due && !s.requested {
            s.requested = true;
            let path = s.path.clone();
            let done = s.done.clone();
            let ctx2 = ctx.clone();
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(move |img| {
                let [w, h] = img.size;
                let mut buf = Vec::with_capacity(w * h * 4);
                for c in &img.pixels {
                    buf.extend_from_slice(&c.to_srgba_unmultiplied());
                }
                if let Some(parent) = std::path::Path::new(&path).parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Err(e) = image::save_buffer(&path, &buf, w as u32, h as u32, image::ColorType::Rgba8) {
                    eprintln!("Couldn't save the screenshot: {e}");
                }
                done.store(true, Ordering::Relaxed);
                ctx2.request_repaint();
            })));
        }
    }
}
