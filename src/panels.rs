//! Panels around the code: top bar, navigation band, sidebar lists, function outline,
//! status bar, messages and the welcome screen. Also the eframe::App entry.

use crate::analysis::{self, Flow, FuncKind, NameKind};
use crate::app::{Action, LensApp, Side, State, View};
use crate::code;
use crate::theme::Palette;
use crate::views::short_lib;
use eframe::egui::{
    self, pos2, vec2, Align, Color32, CornerRadius, FontId, Layout, Margin, Rect, RichText, ScrollArea, Sense, Stroke, TextEdit,
};
use std::sync::atomic::Ordering;

pub const WORKSPACE_MENUS: [&str; 7] = ["File", "Edit", "View", "Navigate", "Analysis", "Assistant", "Help"];

fn visible_menu_count(widths: &[f32], more_width: f32, available: f32) -> usize {
    if widths.iter().sum::<f32>() <= available { return widths.len(); }
    let mut remaining = available - more_width;
    widths.iter().take_while(|width| {
        if **width > remaining { return false; }
        remaining -= **width;
        true
    }).count()
}

fn workspace_section(menu: &str, item: &str) -> Option<&'static str> {
    Some(match (menu, item) {
        ("File", "Hex to Code…") => "CONVERSION",
        ("File", "Show in folder") => "FILE LOCATION",
        ("File", "Close program") => "CLOSE",
        ("View", "Outline") => "WORKSPACE PANELS",
        ("Navigate", "Commands…") => "WORKSPACE",
        ("Navigate", "Annotate") => "EDIT AT CURSOR",
        ("Navigate", "Sidebar") => "PANELS",
        ("Analysis", "Debugger…") => "DEBUGGING & PATCHES",
        ("Analysis", "Script…") => "EXTENSIONS",
        ("Analysis", "Learn signatures…") => "SIGNATURES",
        ("Analysis", "Re-analyse") => "REFRESH",
        ("Help", "All releases") => "RELEASES & FEEDBACK",
        _ => return None,
    })
}

#[cfg(test)]
mod menu_width_tests {
    use super::visible_menu_count;

    #[test]
    fn reserves_space_for_overflow_only_when_needed() {
        let widths = [50.0, 60.0, 80.0];
        assert_eq!(visible_menu_count(&widths, 55.0, 190.0), 3);
        assert_eq!(visible_menu_count(&widths, 55.0, 189.0), 2);
        assert_eq!(visible_menu_count(&widths, 55.0, 100.0), 0);
        assert_eq!(visible_menu_count(&[], 55.0, 0.0), 0);
    }
}

impl LensApp {
    fn sidebar(&mut self, ui: &mut egui::Ui) {
        let p = self.p;
        let State::Ready(l) = &mut self.state else { return };
        let nav = &mut self.nav;
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(4.0, 4.0);
            for s in Side::all() {
                if ui.add(egui::Button::selectable(nav.side == s, s.title())).clicked() {
                    nav.side = s;
                    nav.filter.clear();
                }
            }
        });
        ui.add_space(6.0);
        let hint = format!("Filter {}…", nav.side.title().to_lowercase());
        ui.add(TextEdit::singleline(&mut nav.filter).hint_text(hint).desired_width(f32::INFINITY));
        ui.add_space(4.0);
        let key = (nav.side, nav.filter.clone(), l.version);
        let rebuild = match &l.side_cache {
            Some((s, f, v, _)) => (*s, f.clone(), *v) != key,
            None => true,
        };
        if rebuild {
            let q = nav.filter.to_lowercase();
            let m = |s: &str| q.is_empty() || s.to_lowercase().contains(&q);
            let idx: Vec<usize> = match nav.side {
                Side::Functions => (0..l.func_list.len())
                    .filter(|i| {
                        let a = l.func_list[*i];
                        m(l.name(a).unwrap_or("")) || m(&format!("{a:x}"))
                    })
                    .collect(),
                Side::Strings => (0..l.an.strings.len()).filter(|i| m(&l.an.strings[*i].text)).collect(),
                Side::Imports => (0..l.bin.imports.len())
                    .filter(|i| m(&l.bin.imports[*i].name) || m(&l.bin.imports[*i].library)
                        || l.bin.imports[*i].version.as_deref().is_some_and(m))
                    .collect(),
                Side::Exports => (0..l.bin.exports.len()).filter(|i| m(&l.bin.exports[*i].name)
                    || l.bin.exports[*i].version.as_deref().is_some_and(m)
                    || l.bin.exports[*i].forwarder.as_deref().is_some_and(m)
                    || l.bin.exports[*i].ordinal.is_some_and(|ordinal| m(&format!("#{ordinal}")))).collect(),
                Side::Segments => (0..l.bin.segments.len()).filter(|i| m(&l.bin.segments[*i].name)).collect(),
                Side::Names => (0..l.name_list.len())
                    .filter(|i| {
                        let a = l.name_list[*i];
                        m(l.name(a).unwrap_or("")) || m(&format!("{a:x}"))
                    })
                    .collect(),
                Side::Marks => (0..l.ann.marks.len())
                    .filter(|i| {
                        let a = l.ann.marks[*i];
                        m(l.name(a).unwrap_or("")) || m(&format!("{a:x}")) || m(l.ann.comments.get(&a).map(|s| s.as_str()).unwrap_or(""))
                    })
                    .collect(),
            };
            l.side_cache = Some((key.0, key.1, key.2, idx));
        }
        let idx = l.side_cache.as_ref().map(|c| c.3.clone()).unwrap_or_default();
        let total = match nav.side {
            Side::Functions => l.func_list.len(),
            Side::Strings => l.an.strings.len(),
            Side::Imports => l.bin.imports.len(),
            Side::Exports => l.bin.exports.len(),
            Side::Segments => l.bin.segments.len(),
            Side::Names => l.name_list.len(),
            Side::Marks => l.ann.marks.len(),
        };
        let count = if idx.len() == total { format!("{total} items") } else { format!("{} of {total}", idx.len()) };
        ui.label(RichText::new(count).small().color(p.muted));
        ui.add_space(2.0);
        let cur_func = l.an.function_containing(nav.cursor).map(|f| f.start);
        let font = FontId::monospace(12.5);
        let small = FontId::proportional(11.5);
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut go = None;
        let row_h = 24.0;
        ScrollArea::vertical().auto_shrink(false).id_salt(("side", nav.side as u8)).show_rows(ui, row_h, idx.len(), |ui, range| {
            for r in range {
                let i = idx[r];
                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), row_h), Sense::click());
                let painter = ui.painter_at(rect);
                let (addr, main, mcol, side) = match nav.side {
                    Side::Functions => {
                        let a = l.func_list[i];
                        let f = &l.an.functions[&a];
                        let col = if f.kind == FuncKind::Import { p.import_name } else { p.func_name };
                        (a, l.name(a).unwrap_or("?").to_string(), col, format!("{a:X}"))
                    }
                    Side::Strings => {
                        let s = &l.an.strings[i];
                        (s.addr, format!("\"{}\"", code::escape_str(&s.text, 80)), p.string, format!("{:X}", s.addr))
                    }
                    Side::Imports => {
                        let im = &l.bin.imports[i];
                        (im.slot, im.name.clone(), p.import_name, match &im.version {
                            Some(version) => format!("{} · {version}", short_lib(&im.library)),
                            None => short_lib(&im.library),
                        })
                    }
                    Side::Exports => {
                        let e = &l.bin.exports[i];
                        let name = if let Some(target) = &e.forwarder {
                            format!("{} → {target}", analysis::display_symbol(&e.name))
                        } else { match (&e.version, e.default_version) {
                            (Some(version), Some(true)) => format!("{}@@{version}", analysis::display_symbol(&e.name)),
                            (Some(version), _) => format!("{}@{version}", analysis::display_symbol(&e.name)),
                            _ => analysis::display_symbol(&e.name),
                        } };
                        let name = match e.ordinal { Some(ordinal) => format!("{name}  #{ordinal}"), None => name };
                        (e.addr, name, p.func_name, format!("{:X}", e.addr))
                    }
                    Side::Names => {
                        let a = l.name_list[i];
                        let (n, k) = l.names.get(&a).cloned().unwrap_or((String::new(), NameKind::Data));
                        (a, analysis::display_symbol(&n), code::name_color(k, &p), format!("{a:X}"))
                    }
                    Side::Marks => {
                        let a = l.ann.marks[i];
                        let label = l.ann.comments.get(&a).cloned().unwrap_or_else(|| l.loc(a));
                        (a, label, p.func_name, format!("{a:X}"))
                    }
                    Side::Segments => {
                        let s = &l.bin.segments[i];
                        let fl = format!("r{}{}  {}", if s.write { "w" } else { "-" }, if s.exec { "x" } else { "-" }, human(s.size));
                        (s.start, s.name.clone(), p.segment, fl)
                    }
                };
                let active = match nav.side {
                    Side::Functions => cur_func == Some(addr),
                    _ => nav.cursor == addr,
                };
                if active {
                    painter.rect_filled(rect.shrink2(vec2(2.0, 1.0)), 5.0, p.accent_soft);
                } else if resp.hovered() {
                    painter.rect_filled(rect.shrink2(vec2(2.0, 1.0)), 5.0, p.hover_row);
                }
                let sg = painter.layout_no_wrap(side, small.clone(), p.muted);
                let sx = rect.right() - sg.size().x - 10.0;
                painter.galley(pos2(sx, rect.center().y - sg.size().y / 2.0), sg, p.muted);
                let clip = Rect::from_min_max(rect.min, pos2(sx - 8.0, rect.max.y));
                let mg = painter.layout_no_wrap(main.clone(), font.clone(), mcol);
                painter.with_clip_rect(clip).galley(pos2(rect.left() + 8.0, rect.center().y - mg.size().y / 2.0), mg, mcol);
                if resp.on_hover_text(&main).clicked() {
                    go = Some(addr);
                }
            }
        });
        if let Some(a) = go {
            // an import opens on the little stub that calls it, when there is one
            let target = if nav.side == Side::Imports {
                l.an.functions
                    .values()
                    .find(|f| f.kind == FuncKind::Import && l.an.insns.get(&f.start).map(|i| i.mem) == Some(a))
                    .map(|f| f.start)
                    .unwrap_or(a)
            } else {
                a
            };
            self.actions.push(Action::Goto(target));
        }
    }

    fn inspector(&mut self, ui: &mut egui::Ui) {
        let p = self.p;
        self.active_debug_variables = None;
        self.active_debug_variable_indices.clear();
        let State::Ready(l) = &self.state else { return };
        let cur = self.nav.cursor;
        let project = self.project.clone();
        let project_path = self.project_path.clone();
        let mut acts = vec![];
        ScrollArea::vertical().auto_shrink(false).id_salt("inspector").show(ui, |ui| {
            ui.add_space(12.0);
            if let Some(project) = &project {
                ui.label(RichText::new(format!("PROJECT · {}", project.name.to_uppercase())).small().strong().color(p.muted));
                for file in &project.files {
                    let active = project.active_file.as_deref() == Some(file.as_str())
                        || project_path.as_ref().map(|path| crate::store::resolve_project_file(path, file) == std::path::Path::new(&l.bin.path)).unwrap_or(false);
                    let label = std::path::Path::new(file).file_name().and_then(|name| name.to_str()).unwrap_or(file);
                    ui.horizontal(|ui| {
                        if ui.add(egui::Button::selectable(active, RichText::new(label).monospace()).wrap_mode(egui::TextWrapMode::Truncate)).on_hover_text(file).clicked() && !active {
                            acts.push(Action::Open(file.clone()));
                        }
                        if !active && ui.small_button("Remove").on_hover_text("Remove this binary from the project").clicked() {
                            acts.push(Action::RemoveProjectFile(file.clone()));
                        }
                    });
                }
                ui.separator();
            }
            let section = |ui: &mut egui::Ui, t: &str| {
                ui.add_space(12.0);
                ui.label(RichText::new(t.to_uppercase()).small().strong().color(p.muted));
                ui.add_space(2.0);
            };
            let link = |ui: &mut egui::Ui, text: String, col: Color32, a: u64, acts: &mut Vec<Action>| {
                let r = ui.add(egui::Label::new(RichText::new(text).monospace().color(col)).sense(Sense::click()).truncate());
                if r.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if r.clicked() {
                    acts.push(Action::Goto(a));
                }
            };
            if let Some(f) = l.an.function_containing(cur) {
                if self.debug_variable_requested.is_some_and(|(start, _)| start != f.start) {
                    self.debug_variable_requested = None;
                }
                let name = l.name(f.start).unwrap_or("?").to_string();
                ui.label(RichText::new("FUNCTION OUTLINE").small().strong().color(p.muted));
                ui.add(egui::Label::new(RichText::new(&name).size(17.0).strong().color(p.func_name)).truncate());
                ui.horizontal(|ui| {
                    if ui.small_button("Rename").on_hover_text("N").clicked() {
                        acts.push(Action::Rename(f.start));
                    }
                    if ui.small_button("Graph").on_hover_text("Space").clicked() {
                        acts.push(Action::SetView(View::Graph));
                    }
                    if ui.small_button("Callers").on_hover_text("X").clicked() {
                        acts.push(Action::Xrefs(f.start));
                    }
                });
                if let Some((_, raw)) = l.bin.symbols.iter().find(|s| s.0 == f.start) {
                    if analysis::demangle(raw).is_some() {
                        ui.label(RichText::new(raw).small().monospace().color(p.faint));
                    }
                }
                section(ui, "Facts");
                egui::Grid::new("facts").num_columns(2).spacing(vec2(12.0, 4.0)).show(ui, |ui| {
                    let row = |ui: &mut egui::Ui, k: &str, v: String| {
                        ui.label(RichText::new(k).color(p.muted));
                        ui.label(RichText::new(v).monospace());
                        ui.end_row();
                    };
                    row(ui, "Starts at", format!("{:X}", f.start));
                    row(ui, "Size", format!("{} bytes", f.size()));
                    row(ui, "Blocks", format!("{}", f.blocks.len()));
                    row(ui, "Instructions", format!("{}", f.insn_count));
                    let loops = f.blocks.iter().filter(|b| b.succs.iter().any(|(t, _)| *t <= b.start)).count();
                    if loops > 0 {
                        row(ui, "Loops back", format!("{loops}×"));
                    }
                    if f.kind == FuncKind::Import {
                        row(ui, "Kind", "import stub".into());
                    }
                    if f.noreturn {
                        row(ui, "Returns", "never".into());
                    }
                });
                let mut debug_vars: Vec<_> = l.bin.debug_variables.iter()
                    .filter(|variable| variable.function == f.start).collect();
                if !debug_vars.is_empty() {
                    debug_vars.sort_by(|a, b| (&a.name, a.parameter).cmp(&(&b.name, b.parameter)));
                    let requested = self.debug_variables_requested.take()
                        .filter(|(function, _)| *function == f.start).map(|(_, open)| open);
                    ui.add_space(10.0);
                    let response = egui::CollapsingHeader::new(format!("Debug variables · {}", debug_vars.len()))
                        .id_salt(("debug-variables", f.start)).default_open(false).open(requested).show(ui, |ui| {
                        ui.label(RichText::new("Source types and recorded storage locations")
                            .small().color(p.muted));
                        for (index, variable) in debug_vars.iter().enumerate() {
                            let available = variable.locations.iter().any(|location|
                                location.range.is_none_or(|(start, end)| start <= cur && cur < end));
                            let label = format!("{} · {} · {}{}", variable.name, variable.ty, variable.source,
                                if variable.parameter { " · parameter" } else { "" });
                            let requested = if self.debug_variable_requested == Some((f.start, index)) {
                                self.debug_variable_requested = None;
                                Some(true)
                            } else { None };
                            let response = egui::CollapsingHeader::new(label).id_salt((f.start, index))
                                .default_open(false).open(requested).show(ui, |ui| {
                                if !available {
                                    ui.label(RichText::new("No recorded location at the cursor.").small().color(p.faint));
                                }
                                for location in &variable.locations {
                                    use crate::dwarf::DebugLocalLocation as L;
                                    let storage = match location.storage {
                                        L::Register(register) => crate::dwarf::display_register_name(l.bin.arch, register)
                                            .unwrap_or_else(|| format!("DWARF register {register}")),
                                        L::EntryRegister(register) => format!("entry value of {}",
                                            crate::dwarf::display_register_name(l.bin.arch, register)
                                                .unwrap_or_else(|| format!("DWARF register {register}"))),
                                        L::EntryRegisterOffset { .. } => crate::dwarf::display_local_location(l.bin.arch, location.storage),
                                        L::Constant { .. } => crate::dwarf::display_local_location(l.bin.arch, location.storage),
                                        L::Stack(offset) => format!("stack {offset:+}"),
                                        L::CfaStack(offset) => format!("CFA {offset:+}"),
                                        L::CodeViewVirtualFrame(offset) => format!("CodeView VFRAME {offset:+}"),
                                        L::FrameStack { register, offset } => {
                                            let base = crate::dwarf::display_register_name(l.bin.arch, register)
                                                .unwrap_or_else(|| format!("reg{register}"));
                                            format!("{base} {offset:+}")
                                        }
                                        L::Composite => location.pieces.iter().map(|piece| {
                                            let base = piece.storage.map(|s| crate::dwarf::display_local_location(l.bin.arch, s))
                                                .unwrap_or_else(|| "unavailable".into());
                                            let offset = piece.bit_offset.map(|n| format!(", source bit {n}")).unwrap_or_default();
                                            format!("{base} ({}{offset} bits)", piece.size_bits)
                                        }).collect::<Vec<_>>().join(" | "),
                                    };
                                    let here = location.range.is_none_or(|(start, end)| start <= cur && cur < end);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(RichText::new(storage).monospace()
                                            .color(if here { p.accent } else { p.muted }));
                                        if let Some((start, end)) = location.range {
                                            let response = ui.small_button(format!("{start:X}–{end:X}"))
                                                .on_hover_text("Go to the start of this location range");
                                            if response.clicked() && l.an.function_containing(start).is_some_and(|g| g.start == f.start) {
                                                acts.push(Action::Goto(start));
                                            }
                                        } else {
                                            ui.label(RichText::new("No explicit range").small().color(p.faint));
                                        }
                                    });
                                }
                            });
                            if egui::collapsing_header::CollapsingState::load(ui.ctx(), response.header_response.id)
                                .is_some_and(|state| state.is_open()) {
                                self.active_debug_variable_indices.push(index);
                            }
                        }
                    });
                    let open = egui::collapsing_header::CollapsingState::load(ui.ctx(), response.header_response.id)
                        .is_some_and(|state| state.is_open());
                    self.active_debug_variables = Some((f.start, open));
                }
                let callers = l.an.xrefs_to.get(&f.start).cloned().unwrap_or_default();
                section(ui, &format!("Called from · {}", callers.len()));
                if callers.is_empty() {
                    ui.label(RichText::new("Nothing calls this directly.").color(p.faint));
                }
                for x in callers.iter().take(40) {
                    link(ui, format!("{}  · {}", l.loc(x.from), x.kind.label()), p.func_name, x.from, &mut acts);
                }
                let mut callees: Vec<u64> = vec![];
                let mut strs: Vec<u64> = vec![];
                let mut data: Vec<u64> = vec![];
                for b in &f.blocks {
                    for a in &b.insns {
                        let i = &l.an.insns[a];
                        if i.flow == Flow::Call && i.target != 0 {
                            callees.push(i.target);
                        }
                        if i.flow == Flow::IndirectCall && l.an.import_slot.contains_key(&i.mem) {
                            callees.push(i.mem);
                        }
                        for t in [i.mem, i.imm] {
                            if t == 0 {
                                continue;
                            }
                            if l.an.string_at.contains_key(&t) {
                                strs.push(t);
                            } else if !l.bin.is_exec(t) && i.flow != Flow::IndirectCall {
                                data.push(t);
                            }
                        }
                    }
                }
                for v in [&mut callees, &mut strs, &mut data] {
                    v.sort();
                    v.dedup();
                }
                section(ui, &format!("Calls · {}", callees.len()));
                if callees.is_empty() {
                    ui.label(RichText::new("Calls no other functions.").color(p.faint));
                }
                for c in callees.iter().take(60) {
                    let (n, k) = l.names.get(c).cloned().unwrap_or((format!("{c:X}"), NameKind::Function));
                    link(ui, n, code::name_color(k, &p), *c, &mut acts);
                }
                if !strs.is_empty() {
                    section(ui, &format!("Text it uses · {}", strs.len()));
                    for s in strs.iter().take(40) {
                        let t = &l.an.strings[l.an.string_at[s]].text;
                        link(ui, format!("\"{}\"", code::escape_str(t, 48)), p.string, *s, &mut acts);
                    }
                }
                if !data.is_empty() {
                    section(ui, &format!("Data it touches · {}", data.len()));
                    for d in data.iter().take(30) {
                        let n = l.name(*d).map(|s| s.to_string()).unwrap_or(format!("{d:X}"));
                        link(ui, n, p.data_name, *d, &mut acts);
                    }
                }
            } else {
                ui.label(RichText::new("NOT IN A FUNCTION").small().strong().color(p.muted));
                ui.label(RichText::new(l.name(cur).unwrap_or("Data or unexplored bytes")).size(15.0).strong());
            }
            section(ui, "At the cursor");
            egui::Grid::new("cur").num_columns(2).spacing(vec2(12.0, 4.0)).show(ui, |ui| {
                ui.label(RichText::new("Address").color(p.muted));
                ui.label(RichText::new(format!("{cur:X}")).monospace());
                ui.end_row();
                if let Some(s) = l.bin.segment_of(cur) {
                    ui.label(RichText::new("Section").color(p.muted));
                    ui.label(RichText::new(&s.name).monospace().color(p.segment));
                    ui.end_row();
                    if let Some(fo) = s.file_offset {
                        ui.label(RichText::new("File offset").color(p.muted));
                        ui.label(RichText::new(format!("{:X}", fo + (cur - s.start))).monospace());
                        ui.end_row();
                    }
                }
                let b = l.bin.read(cur, l.item_len(self.nav.cursor_line).min(12) as usize);
                if !b.is_empty() {
                    ui.label(RichText::new("Bytes").color(p.muted));
                    ui.label(RichText::new(code::hex_bytes(b)).monospace().color(p.bytes));
                    ui.end_row();
                }
            });
            let xs = l.an.xrefs_to.get(&cur).cloned().unwrap_or_default();
            if !xs.is_empty() {
                section(ui, &format!("Used by · {}", xs.len()));
                for x in xs.iter().take(30) {
                    link(ui, format!("{}  · {}", l.loc(x.from), x.kind.label()), p.xref, x.from, &mut acts);
                }
            }
            section(ui, "Your note");
            match l.ann.comments.get(&cur) {
                Some(c) => ui.label(RichText::new(c).color(p.comment)),
                None => ui.label(RichText::new("No note here yet.").color(p.faint)),
            };
            if ui.small_button("Write a note   ;").clicked() {
                acts.push(Action::Comment(cur));
            }
            ui.add_space(20.0);
        });
        self.actions.extend(acts);
    }

    fn menu_disabled_reason(&self, action: &Action, needs_file: bool) -> Option<&'static str> {
        let loaded = self.loaded();
        if needs_file && loaded.is_none() { return Some("Open a program first."); }
        if matches!(action, Action::SetView(View::Graph | View::Pseudo | View::Calls) | Action::ToggleGraph)
            && !loaded.is_some_and(|l| l.an.function_containing(self.nav.cursor).is_some())
        { return Some("Move the cursor into a function first."); }
        match action {
            Action::Undo if !self.undo.can_undo() => Some("There is no change to undo."),
            Action::Redo if !self.undo.can_redo() => Some("There is no change to redo."),
            Action::Back if self.hist_pos == 0 => Some("There is no previous location."),
            Action::Forward if self.hist_pos + 1 >= self.history.len() => Some("There is no next location."),
            _ => None,
        }
    }

    fn workspace_menu_groups(&self) -> Vec<(&'static str, Vec<(&'static str, Action, bool)>)> {
        let cursor = self.nav.cursor;
        [
            ("File", vec![
                ("Open…", Action::OpenDialog, false), ("Save project…", Action::SaveProject, true),
                ("Add file to project…", Action::AddProjectFile, true), ("Hex to Code…", Action::HexTool, false),
                ("Export", Action::ExportC, true), ("Import names and notes…", Action::Import, true), ("Show in folder", Action::Reveal, true),
                ("Copy SHA-256", Action::CopyHash, true), ("Close program", Action::Close, true),
            ]),
            ("Edit", vec![("Undo", Action::Undo, true), ("Redo", Action::Redo, true),
                ("Rename", Action::Rename(cursor), true), ("Add note", Action::Comment(cursor), true)]),
            ("View", vec![("Listing / Graph", Action::ToggleGraph, true),
                ("Pseudocode", Action::SetView(View::Pseudo), true), ("Hex", Action::SetView(View::Hex), true),
                ("Call graph", Action::SetView(View::Calls), true), ("Function map", Action::SetView(View::Map), true),
                ("Overview", Action::SetView(View::Overview), true), ("Outline", Action::ToggleInspector, true),
                ("Messages", Action::ToggleLog, false),
                (if self.prefs.dark { "Switch to light mode" } else { "Switch to dark mode" }, Action::ToggleTheme, false)]),
            ("Navigate", vec![("Go to…", Action::Jump, true), ("Back", Action::Back, true),
                ("Forward", Action::Forward, true), ("Search…", Action::Search, true),
                ("Commands…", Action::Palette, false), ("Who uses this", Action::Xrefs(cursor), true),
                ("Annotate", Action::Rename(cursor), true),
                ("Define", Action::MakeFunction(cursor), true),
                ("Sidebar", Action::SetSide(Side::Functions), true)]),
            ("Analysis", vec![("Types…", Action::Structs, true), ("Prototypes…", Action::Protos, true),
                ("Lists…", Action::Lists, true), ("Compare programs…", Action::Diff, true),
                ("Debugger…", Action::Debugger, true), ("Patch bytes…", Action::Patches, true),
                ("Toggle breakpoint", Action::ToggleBreakpoint(cursor), true), ("Script…", Action::Script, true),
                ("Plugins", Action::Script, true),
                ("Learn signatures…", Action::LearnSigs, true), ("Recognise functions", Action::ApplySigs, true),
                ("Re-analyse", Action::Reanalyze, true)]),
            ("Assistant", vec![("Assistant panel…", Action::Assistant, false),
                ("Ask about this function", Action::Assistant, true),
                ("Assistant settings…", Action::SettingsTab(3), false)]),
            ("Help", vec![("Documentation", Action::OpenUrl("https://ker0s3ner.github.io/Lens/docs.html".into()), false),
                ("What's new", Action::ReleaseNotes, false), ("Settings…", Action::Settings, false),
                ("Check for updates", Action::CheckUpdate, false),
                ("All releases", Action::OpenUrl("https://github.com/ker0s3ner/Lens/releases".into()), false),
                ("Version history", Action::OpenUrl("https://ker0s3ner.github.io/Lens/releases.html".into()), false),
                ("Roadmap", Action::OpenUrl("https://github.com/ker0s3ner/Lens/blob/main/ROADMAP.md".into()), false),
                ("Report a problem", Action::OpenUrl("https://github.com/ker0s3ner/Lens/issues".into()), false)]),
        ].into_iter().collect()
    }

    /// Shared submenu definitions keep the visible menu and agent action paths aligned.
    fn workspace_submenu(&self, menu: &str, label: &str) -> Option<(&'static str, Vec<(&'static str, Action, Option<&'static str>)>)> {
        use crate::ida::ExportKind;
        let cursor = self.nav.cursor;
        Some(match (menu, label) {
            ("Navigate", "Annotate") => ("Annotate", vec![
                ("Rename…", Action::Rename(cursor), Some("rename")),
                ("Add note…", Action::Comment(cursor), Some("comment")),
                ("Bookmark", Action::Mark(cursor), Some("mark")),
            ]),
            ("Navigate", "Define") => ("Define", vec![
                ("Function", Action::MakeFunction(cursor), Some("make_func")),
                ("Data", Action::DefineData(cursor, crate::app::DataDef::Cycle), Some("data")),
                ("Pointer", Action::DefineData(cursor, crate::app::DataDef::Pointer), Some("pointer")),
                ("Pointer table", Action::DefinePointerTable(cursor), Some("table")),
                ("Inferred array", Action::DefineArray(cursor), Some("array")),
                ("String", Action::DefineData(cursor, crate::app::DataDef::Str), Some("ascii")),
                ("Undefine", Action::DefineData(cursor, crate::app::DataDef::Undefine), Some("undef")),
            ]),
            ("Navigate", "Sidebar") => ("Sidebar", vec![
                ("Functions", Action::SetSide(Side::Functions), Some("side_funcs")),
                ("Strings", Action::SetSide(Side::Strings), Some("side_strings")),
                ("Imports", Action::SetSide(Side::Imports), Some("side_imports")),
                ("Exports", Action::SetSide(Side::Exports), Some("side_exports")),
                ("Sections", Action::SetSide(Side::Segments), Some("side_segs")),
                ("Names", Action::SetSide(Side::Names), Some("side_names")),
                ("Bookmarks", Action::SetSide(Side::Marks), Some("side_marks")),
            ]),
            ("File", "Export") => ("Export", vec![
                ("Names and notes…", Action::ExportNotes, None),
                ("Pseudocode…", Action::ExportC, None),
                ("Listing (.asm)…", Action::Export(ExportKind::Asm), None),
                ("Database (JSON)…", Action::Export(ExportKind::Json), None),
                ("Map file…", Action::Export(ExportKind::Map), None),
                ("Call graph (.dot)…", Action::Export(ExportKind::Dot), None),
                ("IDA script (.idc)…", Action::Export(ExportKind::Idc), None),
                ("Ghidra script (.py)…", Action::Export(ExportKind::Ghidra), None),
            ]),
            _ => return None,
        })
    }

    /// Resolve the same actions shown in the workspace menus for the window bridge.
    pub(crate) fn workspace_menu_actions(&self, menu: &str) -> Vec<(String, Action, bool)> {
        let mut actions = Vec::new();
        if let Some((_, group)) = self.workspace_menu_groups().into_iter().find(|(name, _)| *name == menu) {
            for (label, action, needs_file) in group {
                if (menu, label) == ("Assistant", "Ask about this function") {
                    for (index, integration) in self.prefs.integrations.iter().enumerate().filter(|(_, i)| i.enabled) {
                        actions.push((format!("{label} / {}", integration.name), Action::AskAi(index), true));
                    }
                    continue;
                }
                if (menu, label) == ("Analysis", "Plugins") {
                    for (name, _) in crate::script::list_plugins() {
                        actions.push((format!("{label} / {name}"), Action::RunPlugin(name), true));
                    }
                    continue;
                }
                if let Some((heading, entries)) = self.workspace_submenu(menu, label) {
                    for (name, action, _) in entries {
                        actions.push((format!("{heading} / {name}"), action, true));
                    }
                } else {
                    actions.push((label.to_string(), action, needs_file));
                }
            }
        }
        actions
    }

    pub(crate) fn workspace_menu_reason(&self, action: &Action, needs_file: bool) -> Option<&'static str> {
        if matches!(action, Action::AskAi(_))
            && !self.loaded().is_some_and(|l| l.an.function_containing(self.nav.cursor).is_some())
        { return Some("Move the cursor into a function first."); }
        self.menu_disabled_reason(action, needs_file)
    }

    pub(crate) fn workspace_menu_presentation(&self, action: &Action) -> (Option<String>, bool) {
        let binding = crate::custom::action_binding(action)
            .map(|id| crate::custom::spec(&self.prefs.keys, id))
            .filter(|spec| !spec.is_empty())
            .or_else(|| match action {
                Action::Undo => Some("Cmd+Z".into()),
                Action::Redo => Some("Cmd+Shift+Z".into()),
                _ => None,
            });
        let selected = match action {
            Action::SetView(view) => self.nav.view == *view,
            Action::SetSide(side) => self.nav.side == *side,
            Action::ToggleGraph => matches!(self.nav.view, View::Graph | View::Text),
            Action::ToggleInspector => self.outline_visible(),
            Action::ToggleLog => self.show_log,
            _ => false,
        };
        (binding, selected)
    }

    /// In-window menus, available alongside the native macOS menu bar.
    fn workspace_menu(&mut self, ui: &mut egui::Ui, preview: Option<&str>) {
        self.active_workspace_menu = None;
        self.active_workspace_submenu = None;
        let requested_submenu = self.submenu_requested.clone();
        let loaded = self.loaded().is_some();
        let cursor = self.nav.cursor;
        let groups = self.workspace_menu_groups();
        let menu_text = self.p.text;
        let menu_palette = self.p;
        let focus_requested = self.menu_item_focus_requested.clone();
        let mut focused_item = None;
        let mut entry = |ui: &mut egui::Ui, menu: &str, path: &str, label: &str,
                         shortcut: Option<&str>, enabled: bool, selected: bool, reason: Option<&str>| {
            let key = (menu.to_string(), path.to_string());
            let request = focus_requested.as_ref() == Some(&key);
            let (clicked, focused) = crate::theme::menu_entry_with_focus(
                ui, &menu_palette, label, shortcut, enabled, selected, reason, request);
            if focused { focused_item = Some(key); }
            clicked
        };
        let mut render_group = |ui: &mut egui::Ui, title: &str, items: Vec<(&str, Action, bool)>| {
                let nested = egui::containers::menu::is_in_menu(ui);
                let menu = ui.menu_button(egui::RichText::new(title).size(14.0).color(self.p.text), |ui| {
                    let viewport = ui.ctx().viewport_rect();
                    let height = (viewport.bottom() - ui.cursor().top() - 12.0)
                        .min(viewport.height() * 0.72).max(100.0);
                    // Popup areas initially inherit egui's 400-point height.
                    // Expand long menus before laying out their scroll area.
                    let sections = items.iter().filter(|(label, ..)| workspace_section(title, label).is_some()).count();
                    let content_height = items.len() as f32 * 36.0 + 90.0 + sections as f32 * 43.0;
                    // A popup's initial available rectangle can be shorter
                    // than even a small menu. Reserve its content height so
                    // the last row is fully visible after layout.
                    ui.set_min_height(content_height.min(height));
                    let scrollbars = if content_height > height {
                        crate::theme::menu_scroll_style(ui, &menu_palette);
                        egui::scroll_area::ScrollBarVisibility::AlwaysVisible
                    } else { egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded };
                    egui::ScrollArea::vertical().max_height(height).scroll_bar_visibility(scrollbars)
                        .auto_shrink([true, true]).show(ui, |ui| {
                    ui.set_min_width(268.0);
                    let heading = match title {
                        "File" => "PROJECT FILES",
                        "Edit" => "EDIT HISTORY & NOTES",
                        "View" => "WORKSPACE VIEWS",
                        "Navigate" => "LOCATIONS & DEFINITIONS",
                        "Analysis" => "ANALYSIS TOOLS",
                        "Assistant" => "ASSISTANT TOOLS",
                        "Help" => "LENS HELP",
                        _ => title,
                    };
                    crate::theme::menu_heading(ui, &self.p, heading);
                    ui.separator();
                    for (label, action, needs_file) in items {
                        if let Some(section) = workspace_section(title, label) {
                            ui.separator();
                            crate::theme::menu_heading(ui, &self.p, section);
                        }
                        if let Some((heading, entries)) = self.workspace_submenu(title, label) {
                            let requested = requested_submenu.as_ref().is_some_and(|(menu, sub)| menu == title && sub == heading);
                            let rows = entries.len();
                            let open = crate::theme::menu_submenu_requested(ui, &menu_palette, heading, requested, rows, |ui| {
                                for (name, action, binding) in entries {
                                    let shortcut = binding.map(|id| crate::custom::spec(&self.prefs.keys, id));
                                    let reason = self.workspace_menu_reason(&action, true);
                                    let (_, selected) = self.workspace_menu_presentation(&action);
                                    if entry(ui, title, &format!("{heading} / {name}"), name, shortcut.as_deref(),
                                        reason.is_none(), selected, reason) {
                                        self.actions.push(action); ui.close();
                                    }
                                }
                            });
                            if open { self.active_workspace_submenu = Some(heading.to_string()); }
                            continue;
                        }
                        if title == "Assistant" && label == "Ask about this function" {
                            let in_function = self.loaded().is_some_and(|l| l.an.function_containing(cursor).is_some());
                            ui.add_enabled_ui(loaded, |ui| {
                                let requested = requested_submenu.as_ref().is_some_and(|(menu, sub)| menu == title && sub == "Ask about this function");
                                let rows = self.prefs.integrations.iter().filter(|i| i.enabled).count();
                                let open = crate::theme::menu_submenu_requested(ui, &self.p, "Ask about this function", requested, rows, |ui| {
                                    let mut any = false;
                                    for (index, integration) in self.prefs.integrations.iter().enumerate().filter(|(_, i)| i.enabled) {
                                        any = true;
                                        if entry(ui, title, &format!("{label} / {}", integration.name), &integration.name, None,
                                            in_function, false, (!in_function).then_some("Move the cursor into a function first.")) {
                                            self.actions.push(Action::AskAi(index)); ui.close();
                                        }
                                    }
                                    if !any { ui.weak("No assistants enabled"); }
                                });
                                if open { self.active_workspace_submenu = Some("Ask about this function".into()); }
                            });
                            continue;
                        }
                        if title == "Analysis" && label == "Plugins" {
                            ui.add_enabled_ui(loaded, |ui| {
                                let requested = requested_submenu.as_ref().is_some_and(|(menu, sub)| menu == title && sub == "Plugins");
                                let plugins = crate::script::list_plugins();
                                let rows = plugins.len();
                                let open = crate::theme::menu_submenu_requested(ui, &self.p, "Plugins", requested, rows, |ui| {
                                    if plugins.is_empty() { ui.weak("No plugins installed"); }
                                    for (name, _) in plugins {
                                        if entry(ui, title, &format!("{label} / {name}"), &name, None, true, false, None) {
                                            self.actions.push(Action::RunPlugin(name)); ui.close();
                                        }
                                    }
                                });
                                if open { self.active_workspace_submenu = Some("Plugins".into()); }
                            });
                            continue;
                        }
                        let disabled_reason = self.workspace_menu_reason(&action, needs_file);
                        let available = disabled_reason.is_none();
                        let (binding, selected) = self.workspace_menu_presentation(&action);
                        if entry(ui, title, label, label, binding.as_deref(), available, selected, disabled_reason) {
                            self.actions.push(action);
                            ui.close();
                        }
                    }
                    });
                });
                let popup = egui::Popup::menu(&menu.response);
                if preview.is_some_and(|wanted| wanted != title) && !nested {
                    egui::Popup::close_id(ui.ctx(), popup.get_id());
                }
                if preview == Some(title) {
                    if nested {
                        // Overflow entries are submenus of More. Their
                        // visibility is controlled by the parent menu state.
                        let id = egui::containers::menu::SubMenu::id_from_widget_id(menu.response.id);
                        egui::containers::menu::MenuState::from_ui(ui, |state, _| state.open_item = Some(id));
                    } else {
                        egui::Popup::open_id(ui.ctx(), popup.get_id());
                    }
                }
                if !nested {
                    crate::theme::menu_bar_indicator(ui, &menu_palette, &menu.response, popup.is_open());
                }
                if preview.is_none_or(|wanted| wanted == title)
                    && (menu.inner.is_some() || (!nested && popup.is_open())) {
                    self.active_workspace_menu = Some(title.to_string());
                }
        };
        egui::MenuBar::new().ui(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.spacing_mut().button_padding = egui::vec2(9.0, 5.0);
            // Measure the actual labels so scaling and font changes also fit.
            let widths: Vec<f32> = groups.iter().map(|(title, _)| {
                ui.painter().layout_no_wrap(title.to_string(), egui::FontId::proportional(14.0), menu_text)
                    .size().x + 24.0
            }).collect();
            let more_width = ui.painter().layout_no_wrap("More".into(), egui::FontId::proportional(14.0), menu_text)
                .size().x + 24.0;
            let visible = visible_menu_count(&widths, more_width, ui.available_width());
            let mut overflow = Vec::new();
            for (index, (title, items)) in groups.into_iter().enumerate() {
                if index < visible { render_group(ui, title, items); }
                else { overflow.push((title, items)); }
            }
            if !overflow.is_empty() {
                let preview_in_more = overflow.iter().any(|(title, _)| preview == Some(*title));
                let more = ui.menu_button(egui::RichText::new("More").size(14.0).color(menu_text), |ui| {
                    for (title, items) in overflow { render_group(ui, title, items); }
                });
                if preview_in_more {
                    let popup = egui::Popup::menu(&more.response);
                    egui::Popup::open_id(ui.ctx(), popup.get_id());
                }
                let open = egui::Popup::menu(&more.response).is_open();
                crate::theme::menu_bar_indicator(ui, &menu_palette, &more.response, open);
            }
        });
        self.active_workspace_item = focused_item;
        if self.active_workspace_item.is_some() && self.active_workspace_item == self.menu_item_focus_requested {
            self.menu_item_focus_requested = None;
        }
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        let p = self.p;
        if ui.available_width() < 1000.0 {
            ui.horizontal(|ui| {
                logo(ui, &p, 22.0);
                ui.label(RichText::new("Lens").size(16.0).strong());
                if self.loaded().is_some() {
                    if ui.add_enabled(self.hist_pos > 0, egui::Button::new("‹")).on_hover_text("Back").clicked() {
                        self.actions.push(Action::Back);
                    }
                    if ui.add_enabled(self.hist_pos + 1 < self.history.len(), egui::Button::new("›")).on_hover_text("Forward").clicked() {
                        self.actions.push(Action::Forward);
                    }
                    if ui.button("Go to…").clicked() { self.actions.push(Action::Jump); }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Open…").clicked() { self.actions.push(Action::OpenDialog); }
                    if self.loaded().is_some() {
                        if ui.button("Commands").clicked() { self.actions.push(Action::Palette); }
                        if ui.selectable_label(self.outline_visible(), "Outline").clicked() {
                            self.actions.push(Action::ToggleInspector);
                        }
                    }
                });
            });
            return;
        }
        let key = |id: &str| crate::custom::spec(&self.prefs.keys, id);
        let jump_key = key("jump");
        let back_key = key("back");
        let assistant_key = key("assistant");
        let search_key = key("search");
        let settings_key = key("settings");
        let palette_key = key("palette");
        let open_key = key("open");
        let compact = ui.available_width() < 850.0;
        ui.horizontal(|ui| {
            ui.add_space(4.0);
            logo(ui, &p, 22.0);
            ui.label(RichText::new("Lens").size(16.0).strong());
            ui.add_space(8.0);
            let info = self.loaded().map(|l| (l.bin.file_name.clone(), l.bin.format.clone(), l.bin.arch_name.clone()));
            if let Some((name, fmt, arch)) = info {
                let display_name = if compact && name.chars().count() > 18 {
                    format!("{}…", name.chars().take(17).collect::<String>())
                } else { name };
                chip(ui, &p, &display_name, p.text, p.panel_alt).on_hover_text(format!("{fmt} · {arch}"));
                if !compact {
                    chip(ui, &p, &fmt, p.muted, p.panel);
                    chip(ui, &p, &arch, p.muted, p.panel);
                }
                ui.add_space(10.0);
                let back = self.hist_pos > 0;
                let fwd = self.hist_pos + 1 < self.history.len();
                if ui.add_enabled(back, egui::Button::new("‹  Back")).on_hover_text(format!("Back ({back_key})")).clicked() {
                    self.actions.push(Action::Back);
                }
                if ui.add_enabled(fwd, egui::Button::new("Forward  ›")).on_hover_text("Forward").clicked() {
                    self.actions.push(Action::Forward);
                }
                let search_label = if compact { "Go to…".into() } else { format!("Go to address or name…     {jump_key}") };
                let search = egui::Button::new(RichText::new(search_label).color(p.muted))
                    .min_size(vec2(if compact { 70.0 } else { 280.0 }, 26.0))
                    .fill(p.panel_alt);
                if ui.add(search).on_hover_text(&jump_key).clicked() {
                    self.actions.push(Action::Jump);
                }
            } else if let State::Loading { path, .. } = &self.state {
                ui.label(RichText::new(format!("Opening {}", short_path(path))).color(p.muted));
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(4.0);
                match &self.update {
                    crate::updater::Status::Available(r) => {
                        let b = egui::Button::new(RichText::new(format!("Update to {}", r.version)).color(egui::Color32::WHITE).strong()).fill(p.accent);
                        if ui.add(b).on_hover_text(format!("Download and install, then restart\n\n{}", r.notes.chars().take(400).collect::<String>())).clicked() {
                            self.actions.push(Action::InstallUpdate);
                        }
                    }
                    _ => {}
                }
                if ui.button(if p.dark { "Light" } else { "Dark" }).on_hover_text("Switch light / dark").clicked() {
                    self.actions.push(Action::ToggleTheme);
                }
                if ui.selectable_label(self.ai.open, "Chat").on_hover_text(format!("Show the assistant ({assistant_key})")).clicked() {
                    if self.ai.open { self.ai.open = false; } else { self.actions.push(Action::Assistant); }
                }
                ui.menu_button("Tools", |ui| {
                    crate::theme::menu_heading(ui, &p, "ANALYSIS");
                    for (label, action) in [
                        ("Search…", Action::Search),
                        ("Hex to Code…", Action::HexTool),
                        ("Structs…", Action::Structs),
                    ] {
                        let shortcut = if label == "Search…" { Some(search_key.as_str()) } else { None };
                        if crate::theme::menu_entry(ui, &p, label, shortcut, true) { self.actions.push(action); ui.close(); }
                    }
                    crate::theme::menu_submenu(ui, &p, "Debug and patch", |ui| {
                        for (label, action) in [("Debugger…", Action::Debugger), ("Patch bytes…", Action::Patches)] {
                            if crate::theme::menu_entry(ui, &p, label, None, true) { self.actions.push(action); ui.close(); }
                        }
                    });
                    ui.separator();
                    crate::theme::menu_heading(ui, &p, "EXTENSIONS");
                    if crate::theme::menu_entry(ui, &p, "Script…", None, true) { self.actions.push(Action::Script); ui.close(); }
                    let plugins = crate::script::list_plugins();
                    crate::theme::menu_submenu(ui, &p, "Plugins", |ui| {
                        if plugins.is_empty() { ui.weak("No plugins installed"); }
                        for (n, _) in plugins {
                            if crate::theme::menu_entry(ui, &p, &n, None, true) { self.actions.push(Action::RunPlugin(n)); ui.close(); }
                        }
                    });
                    crate::theme::menu_submenu(ui, &p, "Library signatures", |ui| {
                        for (label, action) in [("Learn from a file…", Action::LearnSigs), ("Recognise functions", Action::ApplySigs)] {
                            if crate::theme::menu_entry(ui, &p, label, None, true) { self.actions.push(action); ui.close(); }
                        }
                    });
                    ui.separator();
                    if crate::theme::menu_entry(ui, &p, "Settings…", Some(&settings_key), true) { self.actions.push(Action::Settings); ui.close(); }
                    if crate::theme::menu_entry(ui, &p, "Check for updates", None, true) { self.actions.push(Action::CheckUpdate); ui.close(); }
                });
                if self.loaded().is_some() {
                    if ui.selectable_label(self.outline_visible(), "Outline").on_hover_text("Show the function outline").clicked() {
                        self.actions.push(Action::ToggleInspector);
                    }
                    if ui.button("Commands").on_hover_text(&palette_key).clicked() {
                        self.actions.push(Action::Palette);
                    }
                }
                if ui.button("Open…").on_hover_text(&open_key).clicked() {
                    self.actions.push(Action::OpenDialog);
                }
            });
        });
    }

    fn nav_band(&mut self, ui: &mut egui::Ui) {
        let p = self.p;
        let State::Ready(l) = &self.state else { return };
        let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 14.0), Sense::click_and_drag());
        let painter = ui.painter_at(rect);
        let r = rect.shrink2(vec2(12.0, 2.0));
        painter.rect_filled(r, 4.0, p.nav_zero);
        let bw = r.width() / l.nav.len().max(1) as f32;
        let mut i = 0;
        while i < l.nav.len() {
            let c = l.nav[i];
            let mut j = i;
            while j < l.nav.len() && l.nav[j] == c {
                j += 1;
            }
            let col = match c {
                5 => p.nav_code,
                4 => p.nav_import,
                3 => p.nav_string,
                2 => p.nav_data,
                1 => p.nav_unexplored,
                _ => p.nav_zero,
            };
            if c != 0 {
                painter.rect_filled(
                    Rect::from_min_max(pos2(r.left() + i as f32 * bw, r.top()), pos2(r.left() + j as f32 * bw, r.bottom())),
                    0.0,
                    col,
                );
            }
            i = j;
        }
        if let Some(o) = l.addr_to_off(self.nav.cursor) {
            let x = r.left() + (o as f64 / l.total_span() as f64) as f32 * r.width();
            painter.line_segment([pos2(x, rect.top()), pos2(x, rect.bottom())], Stroke::new(3.0, p.nav_cursor));
        }
        if let Some(h) = resp.hover_pos() {
            let frac = ((h.x - r.left()) / r.width()).clamp(0.0, 1.0) as f64;
            let a = l.off_to_addr((frac * l.total_span() as f64) as u64).unwrap_or(0);
            let tip = format!("{a:X}  {}", l.loc(a));
            let clicked = resp.clicked() || resp.dragged();
            resp.on_hover_text_at_pointer(tip);
            if clicked {
                self.actions.push(Action::Goto(a));
            }
        }
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        let p = self.p;
        if self.compact_layout {
            ui.horizontal(|ui| {
                if matches!(self.state, State::Ready(_)) {
                    ui.label(RichText::new("Ready").small().color(p.edge_taken));
                    ui.separator();
                    ui.label(RichText::new(format!("{:X}", self.nav.cursor)).monospace().small());
                } else {
                    ui.label(RichText::new("Lens").small().color(p.muted));
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button(if self.show_log { "Hide messages" } else { "Messages" }).clicked() {
                        self.actions.push(Action::ToggleLog);
                    }
                });
            });
            return;
        }
        ui.horizontal(|ui| {
            ui.add_space(6.0);
            match &self.state {
                State::Ready(l) => {
                    if let Some(job) = &l.analysis_job {
                        ui.add(egui::Spinner::new().size(12.0));
                        ui.label(RichText::new(format!("Re-analysing… {} functions found ({:.0}s)", job.progress.load(Ordering::Relaxed), job.started.elapsed().as_secs_f32())).color(p.muted).small());
                        if ui.small_button("Cancel").clicked() { self.actions.push(Action::CancelAnalysis); }
                    } else {
                        { let (r, _) = ui.allocate_exact_size(vec2(8.0, 8.0), Sense::hover()); ui.painter().circle_filled(r.center(), 4.0, p.edge_taken); }
                        ui.label(RichText::new("Ready").color(p.muted).small());
                    }
                    ui.separator();
                    ui.label(RichText::new(format!("{:X}", self.nav.cursor)).monospace().small());
                    ui.label(RichText::new(l.loc(self.nav.cursor)).monospace().small().color(p.func_name));
                    ui.separator();
                    ui.label(RichText::new(&l.an.stats).small().color(p.muted));
                    ui.separator();
                    legend(ui, &p);
                }
                State::Loading { progress, started, .. } => {
                    ui.add(egui::Spinner::new().size(12.0));
                    ui.label(
                        RichText::new(format!(
                            "Analysing… {} functions found ({:.0}s)",
                            progress.load(Ordering::Relaxed),
                            started.elapsed().as_secs_f32()
                        ))
                        .small()
                        .color(p.muted),
                    );
                    if ui.small_button("Cancel").clicked() { self.actions.push(Action::CancelAnalysis); }
                }
                State::Empty => {
                    ui.label(RichText::new(format!("Lens {}", crate::updater::CURRENT)).small().color(p.muted));
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(6.0);
                if matches!(self.state, State::Ready(_)) {
                    ui.label(RichText::new(format!("v{}", crate::updater::CURRENT)).small().color(p.faint));
                }
                let t = if self.show_log { "Hide messages" } else { "Messages" };
                if ui.add(egui::Button::new(RichText::new(t).small()).frame(false)).clicked() {
                    self.actions.push(Action::ToggleLog);
                }
                if let Some(last) = self.log.last() {
                    ui.add(egui::Label::new(RichText::new(last).small().color(p.faint)).truncate());
                }
            });
        });
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        let p = self.p;
        if let State::Loading { path, progress, .. } = &self.state {
            ui.vertical_centered(|ui| {
                ui.add_space(ui.available_height() * 0.35);
                ui.add(egui::Spinner::new().size(28.0));
                ui.add_space(10.0);
                ui.label(RichText::new(format!("Reading {}", short_path(path))).size(16.0));
                ui.label(RichText::new(format!("{} functions found so far", progress.load(Ordering::Relaxed))).color(p.muted));
                if ui.button("Cancel opening").clicked() { self.actions.push(Action::CancelAnalysis); }
            });
            return;
        }
        let avail = ui.available_size();
        let card_w = 560.0f32.min(avail.x - 40.0);
        ui.add_space((avail.y * 0.08).max(16.0));
        ui.vertical_centered(|ui| {
            logo(ui, &p, 64.0);
            ui.add_space(8.0);
            ui.label(RichText::new("Lens").size(30.0).strong());
            ui.label(RichText::new("Drop in an .exe or an .app — Lens works out the rest.").size(15.0).color(p.muted));
            ui.add_space(22.0);
            let b = egui::Button::new(RichText::new("Open a program…").size(15.0).color(Color32::WHITE))
                .fill(p.accent)
                .min_size(vec2(220.0, 40.0))
                .corner_radius(CornerRadius::same(8));
            if ui.add(b).clicked() {
                self.actions.push(Action::OpenDialog);
            }
            ui.add_space(6.0);
            ui.label(RichText::new("or drop a file anywhere in this window").color(p.faint));
            ui.add_space(24.0);
            egui::Frame::new()
                .fill(p.panel)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(18))
                .show(ui, |ui| {
                    ui.set_width(card_w);
                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        ui.label(RichText::new("RECENT").small().strong().color(p.muted));
                        ui.add_space(4.0);
                        if self.prefs.recent.is_empty() {
                            ui.label(RichText::new("Nothing opened yet.").color(p.faint));
                        }
                        for r in self.prefs.recent.clone() {
                            let name = std::path::Path::new(&r).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or(r.clone());
                            ui.horizontal(|ui| {
                                if ui.add(egui::Button::new(RichText::new(name).strong()).frame(false)).clicked() {
                                    self.actions.push(Action::Open(r.clone()));
                                }
                                ui.label(RichText::new(short_path(&r)).small().color(p.faint));
                            });
                        }
                        if let Some(sample) = sample_path() {
                            ui.add_space(6.0);
                            if ui.link(format!("Try a sample: {sample}")).clicked() {
                                self.actions.push(Action::Open(sample.to_string()));
                            }
                        }
                        ui.add_space(14.0);
                        ui.label(RichText::new("WORKS WITH").small().strong().color(p.muted));
                        ui.label("Windows .exe / .dll  ·  Linux ELF  ·  macOS .app and Mach-O (incl. universal)  ·  x86, ARM64, ARM, RISC-V, MIPS and PowerPC  ·  raw hex / .bin / .hex files\nFinds the compiler, language, packer and calling convention by itself.");
                        ui.add_space(14.0);
                        ui.label(RichText::new("HANDY KEYS").small().strong().color(p.muted));
                        egui::Grid::new("keys").num_columns(4).spacing(vec2(14.0, 6.0)).show(ui, |ui| {
                            let keys = [
                                ("G", "Go to address"),
                                ("Space", "Graph / code"),
                                ("F5", "Pseudocode"),
                                ("M", "Bookmark"),
                                ("N", "Rename"),
                                ("X", "Who uses this"),
                                (";", "Add a note"),
                                ("Esc", "Go back"),
                                ("Enter", "Follow"),
                                ("Cmd/Ctrl P", "All commands"),
                            ];
                            for (i, (k, d)) in keys.iter().enumerate() {
                                kbd(ui, &p, k);
                                ui.label(RichText::new(*d).color(p.muted));
                                if i % 2 == 1 {
                                    ui.end_row();
                                }
                            }
                        });
                    });
                });
        });
    }

    /// Floating card in the bottom-right corner that shows update progress.
    pub fn update_card(&mut self, ctx: &egui::Context) {
        use crate::updater::Status;
        let p = self.p;
        let visible = match &self.update {
            Status::Idle => false,
            Status::Checking(_) | Status::Failed(..) => self.update_manual,
            Status::Available(_) => !self.update_hidden,
            _ => true,
        };
        let alpha = ctx.animate_bool_with_time(egui::Id::unique("update_card_vis"), visible, 0.25);
        if alpha <= 0.0 {
            return;
        }
        let mut fade = alpha;
        if let Status::UpToDate(t) = &self.update {
            fade = fade.min((3.5 - t.elapsed().as_secs_f32()).clamp(0.0, 0.6) / 0.6);
        }
        let ok = p.edge_taken;
        let mut acts: Vec<Action> = vec![];
        let mut hide = false;
        egui::Area::new(egui::Id::unique("update_card"))
            .anchor(egui::Align2::RIGHT_BOTTOM, vec2(-16.0, -44.0 + (1.0 - alpha) * 12.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                ui.set_opacity(fade);
                egui::Frame::new()
                    .fill(p.panel)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(14))
                    .shadow(egui::Shadow { offset: [0, 6], blur: 24, spread: 0, color: Color32::from_black_alpha(100) })
                    .show(ui, |ui| {
                        ui.set_width(300.0);
                        match &self.update {
                            Status::Checking(_) => {
                                ui.horizontal(|ui| {
                                    ui.add(egui::Spinner::new().size(16.0));
                                    ui.label(RichText::new("Checking for updates...").strong());
                                });
                            }
                            Status::UpToDate(_) => {
                                ui.horizontal(|ui| {
                                    let (r, _) = ui.allocate_exact_size(vec2(22.0, 22.0), Sense::hover());
                                    ui.painter().circle_filled(r.center(), 11.0, ok.gamma_multiply(0.25));
                                    let c = r.center();
                                    ui.painter().line_segment([c + vec2(-5.0, 0.5), c + vec2(-1.5, 4.0)], Stroke::new(2.0, ok));
                                    ui.painter().line_segment([c + vec2(-1.5, 4.0), c + vec2(5.5, -4.0)], Stroke::new(2.0, ok));
                                    ui.vertical(|ui| {
                                        ui.label(RichText::new("Lens is up to date").strong());
                                        ui.label(RichText::new(format!("Version {}", crate::updater::CURRENT)).small().color(p.muted));
                                    });
                                });
                            }
                            Status::Available(r) => {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new("UPDATE AVAILABLE").small().strong().color(p.accent));
                                });
                                ui.add_space(2.0);
                                ui.label(RichText::new(format!("Lens {}", r.version)).size(18.0).strong());
                                ui.label(RichText::new(format!("You have {}", crate::updater::CURRENT)).small().color(p.muted));
                                let notes: String = r.notes.lines().map(|l| l.trim().trim_start_matches(['#', '-', '*', ' '])).filter(|l| !l.is_empty()).take(3).collect::<Vec<_>>().join("\n");
                                if !notes.is_empty() {
                                    ui.add_space(6.0);
                                    ui.label(RichText::new(notes.chars().take(220).collect::<String>()).small().color(p.muted));
                                }
                                ui.add_space(10.0);
                                ui.horizontal(|ui| {
                                    let b = egui::Button::new(RichText::new("Download and install").color(Color32::WHITE).strong())
                                        .fill(p.accent)
                                        .min_size(vec2(170.0, 30.0))
                                        .corner_radius(CornerRadius::same(7));
                                    if ui.add(b).clicked() {
                                        acts.push(Action::InstallUpdate);
                                    }
                                    if ui.add(egui::Button::new("Later").min_size(vec2(70.0, 30.0)).corner_radius(CornerRadius::same(7))).clicked() {
                                        hide = true;
                                    }
                                });
                            }
                            Status::Downloading(r, _, prog) => {
                                let installing = prog.phase.load(std::sync::atomic::Ordering::Relaxed) == 1;
                                ui.label(RichText::new(if installing { "Installing" } else { "Downloading" }).small().strong().color(p.accent));
                                ui.label(RichText::new(format!("Lens {}", r.version)).size(18.0).strong());
                                ui.add_space(8.0);
                                if installing {
                                    ui.add(egui::ProgressBar::new(1.0).animate(true).desired_height(14.0).fill(p.accent));
                                    ui.add_space(4.0);
                                    ui.label(RichText::new("Unpacking and checking the signature...").small().color(p.muted));
                                } else if let Some(f) = prog.fraction() {
                                    ui.add(egui::ProgressBar::new(f).desired_height(14.0).fill(p.accent).text(RichText::new(format!("{:.0}%", f * 100.0)).small().color(Color32::WHITE)));
                                    ui.add_space(4.0);
                                    let d = prog.done.load(std::sync::atomic::Ordering::Relaxed);
                                    let t = prog.total.load(std::sync::atomic::Ordering::Relaxed);
                                    ui.label(RichText::new(format!("{} of {}", human(d), human(t))).small().color(p.muted));
                                } else {
                                    ui.add(egui::ProgressBar::new(0.0).animate(true).desired_height(14.0));
                                    ui.add_space(4.0);
                                    ui.label(RichText::new("Starting download...").small().color(p.muted));
                                }
                            }
                            Status::Restarting(_) => {
                                ui.horizontal(|ui| {
                                    ui.add(egui::Spinner::new().size(18.0));
                                    ui.vertical(|ui| {
                                        ui.label(RichText::new("Restarting Lens...").strong());
                                        ui.label(RichText::new("The new version opens in a moment").small().color(p.muted));
                                    });
                                });
                            }
                            Status::Failed(e, _) => {
                                ui.label(RichText::new("UPDATE").small().strong().color(p.edge_not));
                                ui.label(RichText::new(e.as_str()).color(p.text));
                                ui.add_space(6.0);
                                if ui.button("Dismiss").clicked() {
                                    hide = true;
                                }
                            }
                            Status::Idle => {}
                        }
                    });
            });
        if hide {
            match &self.update {
                Status::Available(_) => self.update_hidden = true,
                _ => self.update = Status::Idle,
            }
        }
        self.actions.extend(acts);
    }

    fn log_panel(&mut self, ui: &mut egui::Ui) {
        let p = self.p;
        ui.horizontal(|ui| {
            ui.label(RichText::new("MESSAGES").small().strong().color(p.muted));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("Clear").clicked() {
                    self.log.clear();
                }
            });
        });
        ScrollArea::vertical().auto_shrink(false).stick_to_bottom(true).show(ui, |ui| {
            for m in &self.log {
                ui.label(RichText::new(m).monospace().size(12.0));
            }
        });
    }
}

impl eframe::App for LensApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.frame += 1;
        self.compact_layout = ctx.content_rect().width() < 1000.0;
        self.char_w = ctx.fonts_mut(|f| f.glyph_width(&FontId::monospace(crate::custom::font_size()), '0'));
        self.poll();
        self.poll_update(&ctx);
        if self.menu.is_none() && self.frame >= 4 && self.shot.is_none() {
            self.menu = Some(crate::menubar::MenuBar::new());
            self.menu_refresh();
        }
        self.poll_menu();
        self.poll_ai(&ctx);
        self.capture_window(&ctx);
        if std::mem::take(&mut self.focus_requested) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        if self.external_bridge.is_some() { ctx.request_repaint_after(std::time::Duration::from_millis(150)); }
        self.poll_jobs(&ctx);
        self.poll_debugger(&ctx);
        if let Some(preview) = self.shot.as_ref().and_then(|shot| shot.menu_preview.clone()) {
            let p = self.p;
            egui::CentralPanel::default().show(ui, |ui| {
                ui.add_space(24.0);
                ui.heading("Menu component preview");
                ui.label("In-app menu styling");
            });
            let compact_preview = ctx.content_rect().width() < 900.0;
            if !compact_preview {
            egui::Area::new(egui::Id::new("preview-context"))
                .fixed_pos(egui::pos2(24.0, 110.0)).default_size(egui::vec2(
                    300.0, (ctx.content_rect().height() * 0.72 + 12.0).max(100.0)
                )).show(&ctx, |ui| {
                    let frame = egui::Frame::menu(ui.style());
                    frame.show(ui, |ui| {
                        let mut actions = Vec::new();
                        let loaded = self.loaded();
                        let address = self.nav.cursor;
                        let source = loaded.and_then(|l| l.bin.source_line(address));
                        crate::views::row_menu(ui, &p, &self.prefs.keys, loaded, address, source, &mut actions);
                    });
                });
            }
            egui::Area::new(egui::Id::new("preview-tools"))
                .fixed_pos(egui::pos2(if compact_preview { 24.0 } else { 350.0 }, 110.0))
                .default_size(egui::vec2(if compact_preview { 400.0 } else { (ctx.content_rect().width() - 380.0).min(900.0) }, 700.0)).show(&ctx, |ui| {
                    let frame = egui::Frame::menu(ui.style());
                    frame.show(ui, |ui| {
                        self.workspace_menu(ui, Some(&preview));
                    });
                });
            self.screenshot_tick(&ctx);
            return;
        }
        if matches!(self.state, State::Loading { .. }) {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
        if self.loaded().is_some_and(|l| l.analysis_job.is_some()) {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
        let dropped: Vec<String> = ctx.input(|i| {
            i.raw.dropped_files.iter().map(|f| f.path().to_string_lossy().to_string()).filter(|s| !s.is_empty()).collect()
        });
        if let Some(f) = dropped.into_iter().next() {
            self.actions.push(Action::Open(f));
        }
        let title = match &self.state {
            State::Ready(l) => format!("{} — Lens", l.bin.file_name),
            _ => "Lens".into(),
        };
        if title != self.title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            self.title = title;
        }
        self.keys(&ctx);
        let p = self.p;
        let bar = |fill: Color32| egui::Frame::new().fill(fill).inner_margin(Margin::symmetric(10, 6));
        egui::Panel::top("top").frame(bar(p.panel)).show(ui, |ui| self.top_bar(ui));
        // Keep agent-opened submenus visible across egui sizing and hover
        // passes. Clicking or pressing a key returns control to the user.
        // Window focus can itself generate pointer movement events.
        if ctx.input(|input| input.pointer.any_click()
            || input.events.iter().any(|event| matches!(event, egui::Event::Key { pressed: true, .. }))) {
            self.submenu_requested = None;
            self.menu_requested = None;
        }
        let requested_menu = self.menu_requested.clone()
            .or_else(|| self.submenu_requested.as_ref().map(|(menu, _)| menu.clone()));
        if std::mem::take(&mut self.menu_close_requested) { egui::Popup::close_all(&ctx); }
        egui::Panel::top("workspace-menu").frame(
            egui::Frame::new().fill(p.panel_alt).inner_margin(Margin::symmetric(10, 2))
        ).show(ui, |ui| self.workspace_menu(ui, requested_menu.as_deref()));
        if self.loaded().is_some() {
            egui::Panel::top("band")
                .frame(egui::Frame::new().fill(p.panel).inner_margin(Margin::symmetric(0, 3)))
                .show(ui, |ui| self.nav_band(ui));
        }
        egui::Panel::bottom("status").frame(bar(p.panel)).show(ui, |ui| self.status_bar(ui));
        if self.show_log {
            egui::Panel::bottom("log").resizable(true).default_size(140.0).frame(bar(p.panel_alt)).show(ui, |ui| self.log_panel(ui));
        }
        if self.ai.open && !self.compact_layout {
            egui::Panel::right("assistant")
                .resizable(true)
                .default_size(400.0)
                .size_range(300.0..=760.0)
                .frame(egui::Frame::new().fill(p.panel).inner_margin(Margin { left: 12, right: 10, top: 6, bottom: 0 }))
                .show(ui, |ui| self.assistant_panel(ui));
        }
        if self.loaded().is_some() {
            egui::Panel::left("side")
                .resizable(true)
                .default_size(if self.compact_layout { 210.0 } else { 290.0 })
                .size_range(if self.compact_layout { 180.0..=280.0 } else { 200.0..=520.0 })
                .frame(egui::Frame::new().fill(p.panel).inner_margin(Margin { left: 10, right: 8, top: 0, bottom: 6 }))
                .show(ui, |ui| self.sidebar(ui));
            if self.prefs.inspector && !self.compact_layout {
                egui::Panel::right("inspector")
                    .resizable(true)
                    .default_size(300.0)
                    .size_range(220.0..=520.0)
                    .frame(egui::Frame::new().fill(p.panel).inner_margin(Margin { left: 14, right: 10, top: 0, bottom: 6 }))
                    .show(ui, |ui| self.inspector(ui));
            }
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(p.panel).inner_margin(Margin::ZERO))
                .show(ui, |ui| self.center(ui));
            if self.compact_layout && self.compact_inspector {
                let mut open = true;
                egui::Window::new("Function outline").open(&mut open)
                    .default_width(260.0).show(&ctx, |ui| self.inspector(ui));
                self.compact_inspector = open;
            }
        } else {
            egui::CentralPanel::default().frame(egui::Frame::new().fill(p.bg)).show(ui, |ui| self.welcome(ui));
        }
        if self.ai.open && self.compact_layout {
            let mut open = true;
            egui::Window::new("Assistant").open(&mut open).default_width(360.0)
                .show(&ctx, |ui| self.assistant_panel(ui));
            self.ai.open = open && self.ai.open;
        }
        self.update_card(&ctx);
        self.track_undo();
        self.tool_windows(&ctx);
        self.modals(&ctx);
        self.apply_actions(&ctx);
        self.screenshot_tick(&ctx);
    }
}

pub fn short_path(s: &str) -> String {
    if let Ok(h) = std::env::var("HOME") {
        if let Some(r) = s.strip_prefix(&h) {
            return format!("~{r}");
        }
    }
    s.to_string()
}

fn human(n: u64) -> String {
    if n >= 1 << 20 {
        format!("{:.1} MB", n as f64 / 1048576.0)
    } else if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

fn sample_path() -> Option<&'static str> {
    let c: &[&str] = if cfg!(target_os = "windows") { &["C:\\Windows\\System32\\notepad.exe"] } else { &["/bin/ls", "/usr/bin/ls"] };
    c.iter().copied().find(|p| std::path::Path::new(p).exists())
}

fn chip(ui: &mut egui::Ui, p: &Palette, text: &str, fg: Color32, bg: Color32) -> egui::Response {
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg).size(12.5));
        }).response
}

fn kbd(ui: &mut egui::Ui, p: &Palette, k: &str) {
    egui::Frame::new()
        .fill(p.panel_alt)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(k).monospace().size(12.0));
        });
}

fn legend(ui: &mut egui::Ui, p: &Palette) {
    for (c, t) in [(p.nav_code, "code"), (p.nav_import, "imports"), (p.nav_string, "text"), (p.nav_data, "data"), (p.nav_unexplored, "unexplored")] {
        let (r, _) = ui.allocate_exact_size(vec2(9.0, 9.0), Sense::hover());
        ui.painter().rect_filled(r, 2.0, c);
        ui.label(RichText::new(t).small().color(p.muted));
    }
}

pub fn logo(ui: &mut egui::Ui, _p: &Palette, size: f32) {
    let (r, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    let painter = ui.painter();
    let ink = Color32::from_rgb(10, 10, 12);
    let paper = Color32::from_rgb(246, 246, 244);
    painter.rect_filled(r, CornerRadius::same((size * 0.23) as u8), ink);
    // geometry follows scripts/make_icon.py (1024 canvas, 100px margin)
    let k = size / 824.0;
    let map = |x: f32, y: f32| pos2(r.left() + (x - 100.0) * k, r.top() + (y - 100.0) * k);
    let hex = |rad: f32| -> Vec<egui::Pos2> {
        (0..6).map(|i| { let a = (-90.0 + 60.0 * i as f32).to_radians(); map(512.0 + rad * a.cos(), 512.0 + rad * a.sin()) }).collect()
    };
    let rad = 292.0;
    let pts = hex(rad - 46.0);
    painter.add(egui::Shape::convex_polygon(pts.clone(), paper, Stroke::new(80.0 * k, paper)));
    let rho = 0.36 * rad;
    for n in [0, 2, 4] {
        let a = (-90.0 + 60.0 * n as f32).to_radians();
        let d = rad * 1.12;
        let (px, py) = (512.0 + d * a.cos(), 512.0 + d * a.sin());
        let t = a + (rho / d).acos();
        let (tx, ty) = (512.0 + rho * t.cos(), 512.0 + rho * t.sin());
        let (vx, vy) = (tx - px, ty - py);
        let l = (vx * vx + vy * vy).sqrt();
        let (ex, ey) = (tx + vx / l * 18.0, ty + vy / l * 18.0);
        painter.line_segment([map(px, py), map(ex, ey)], Stroke::new(44.0 * k, ink));
        painter.circle_filled(map(ex, ey), 22.0 * k, ink);
    }
}
