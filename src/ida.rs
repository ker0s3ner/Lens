//! Things IDA has that Lens was missing: undo/redo, the Lists windows (Names, Imports, Exports,
//! Entry points, Bookmarks), binary diffing and database export (IDC, JSON, MAP, Ghidra script).

use crate::analysis::{self, display_symbol, NameKind};
use crate::app::{Action, Loaded, LensApp, State};
use crate::store::{self, Annotations};
use eframe::egui::{self, RichText, ScrollArea, TextEdit};
use std::collections::{hash_map::DefaultHasher, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;

// ------------------------------------------------------------------ undo / redo

#[derive(Default)]
pub struct UndoStack {
    key: String,
    shadow: Option<Annotations>,
    print: u64,
    undo: Vec<Annotations>,
    redo: Vec<Annotations>,
}

fn h<T: Hash>(t: &T) -> u64 {
    let mut s = DefaultHasher::new();
    t.hash(&mut s);
    s.finish()
}

/// Order-independent fingerprint of everything the person edits (not patches).
fn fingerprint(a: &Annotations) -> u64 {
    let mut x = 0u64;
    for (k, v) in &a.names { x ^= h(&(1u8, k, v)); }
    for (k, v) in &a.comments { x ^= h(&(2u8, k, v)); }
    for f in &a.functions { x ^= h(&(3u8, f)); }
    for m in &a.marks { x ^= h(&(4u8, m)); }
    for b in &a.breakpoints { x ^= h(&(5u8, b)); }
    for (addr, condition) in &a.bp_conditions { x ^= h(&(10u8, addr, condition)); }
    for (k, v) in &a.applied { x ^= h(&(6u8, k, v)); }
    x ^= h(&(7u8, a.structs.len()));
    x ^= h(&(8u8, &a.protos));
    for (k, v) in &a.vars { x ^= h(&(9u8, k, v)); }
    for (k, v) in &a.var_types { x ^= h(&(11u8, k, v)); }
    x
}

impl UndoStack {
    pub fn can_undo(&self) -> bool { !self.undo.is_empty() }
    pub fn can_redo(&self) -> bool { !self.redo.is_empty() }
}

impl LensApp {
    /// Call once per frame: notices edits and remembers the state before them.
    pub fn track_undo(&mut self) {
        let State::Ready(l) = &self.state else {
            self.undo = UndoStack::default();
            return;
        };
        let key = format!("{}:{}", l.bin.path, l.bin.file_size);
        let fp = fingerprint(&l.ann);
        let u = &mut self.undo;
        if u.key != key || u.shadow.is_none() {
            *u = UndoStack { key, shadow: Some(l.ann.clone()), print: fp, ..Default::default() };
            return;
        }
        if fp != u.print {
            if let Some(prev) = u.shadow.take() {
                u.undo.push(prev);
                if u.undo.len() > 200 { u.undo.remove(0); }
            }
            u.redo.clear();
            u.shadow = Some(l.ann.clone());
            u.print = fp;
        }
    }

    pub fn do_undo(&mut self, redo: bool) {
        let from = if redo { self.undo.redo.pop() } else { self.undo.undo.pop() };
        let Some(target) = from else {
            self.logm(if redo { "Nothing to redo." } else { "Nothing to undo." });
            return;
        };
        let State::Ready(l) = &mut self.state else { return };
        let current = l.ann.clone();
        if redo { self.undo.undo.push(current); } else { self.undo.redo.push(current); }
        let funcs_changed = l.ann.functions != target.functions;
        l.ann.names = target.names.clone();
        l.ann.comments = target.comments.clone();
        l.ann.functions = target.functions.clone();
        l.ann.marks = target.marks.clone();
        l.ann.breakpoints = target.breakpoints.clone();
        l.ann.bp_conditions = target.bp_conditions.clone();
        l.ann.applied = target.applied.clone();
        l.ann.structs = target.structs.clone();
        l.ann.protos = target.protos.clone();
        l.ann.vars = target.vars.clone();
        l.ann.var_types = target.var_types.clone();
        store::save_annotations(&l.bin.path, l.bin.file_size, &l.ann);
        l.refresh();
        self.undo.print = fingerprint(&l.ann);
        self.undo.shadow = Some(l.ann.clone());
        self.logm(if redo { "Redone." } else { "Undone." });
        if funcs_changed {
            self.reanalyze();
        }
    }
}

// ------------------------------------------------------------------ lists

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum ListTab {
    #[default]
    Functions,
    Names,
    Imports,
    Exports,
    Entries,
    Strings,
    Sections,
    Findings,
    Vtables,
    PointerTables,
    Arrays,
    Data,
    Bookmarks,
}

impl ListTab {
    const ALL: [ListTab; 13] = [ListTab::Functions, ListTab::Names, ListTab::Imports, ListTab::Exports, ListTab::Entries, ListTab::Strings, ListTab::Sections, ListTab::Findings, ListTab::Vtables, ListTab::PointerTables, ListTab::Arrays, ListTab::Data, ListTab::Bookmarks];
    pub fn label(self) -> &'static str {
        match self {
            ListTab::Functions => "Functions",
            ListTab::Names => "Names",
            ListTab::Imports => "Imports",
            ListTab::Exports => "Exports",
            ListTab::Entries => "Entry points",
            ListTab::Strings => "Strings",
            ListTab::Sections => "Sections",
            ListTab::Findings => "Crypto",
            ListTab::Vtables => "Vtables",
            ListTab::PointerTables => "Pointer tables",
            ListTab::Arrays => "Arrays",
            ListTab::Data => "Data",
            ListTab::Bookmarks => "Bookmarks",
        }
    }
}

#[derive(Default)]
pub struct ListState {
    pub open: bool,
    pub tab: ListTab,
    pub filter: String,
    /// 0 = address, 1 = name, 2 = detail (size / library / note)
    pub sort: u8,
    pub desc: bool,
    pub selected: Option<u64>,
    cache: Option<((ListTab, String, u8, bool, u64), Vec<Row>)>,
}

#[derive(Clone)]
struct Row {
    addr: u64,
    name: String,
    detail: String,
    num: u64,
}

fn rows(l: &Loaded, tab: ListTab) -> Vec<Row> {
    let name_of = |a: u64| l.names.get(&a).map(|(n, _)| display_symbol(n)).unwrap_or_else(|| format!("{a:X}"));
    match tab {
        ListTab::Functions => l
            .an
            .functions
            .values()
            .map(|f| {
                let xr = l.an.xrefs_to.get(&f.start).map(|v| v.len()).unwrap_or(0);
                let thunk = f.thunk_target.map(|t| format!(" · thunk → {t:X}")).unwrap_or_default();
                Row { addr: f.start, name: name_of(f.start), detail: format!("{} B · {} blocks · {} callers{thunk}", f.size(), f.blocks.len(), xr), num: f.size() }
            })
            .collect(),
        ListTab::Names => l
            .names
            .iter()
            .map(|(a, (n, k))| Row {
                addr: *a,
                name: display_symbol(n),
                detail: match k { NameKind::Function => "function", NameKind::Import => "import", NameKind::Label => "label", NameKind::String => "string", NameKind::Data => "data" }.into(),
                num: 0,
            })
            .collect(),
        ListTab::Imports => l.bin.imports.iter().map(|i| Row { addr: i.slot, name: display_symbol(&i.name), detail: match &i.version {
            Some(version) => format!("{} · {version}", i.library),
            None => i.library.clone(),
        }, num: 0 }).collect(),
        ListTab::Exports => l.bin.exports.iter().map(|e| Row { addr: e.addr, name: display_symbol(&e.name), detail: {
        let detail = if let Some(target) = &e.forwarder { format!("Forwarded to {target}") } else { match (&e.version, e.default_version) {
            (Some(version), Some(true)) => format!("@@{version}"),
            (Some(version), _) => format!("@{version}"),
            _ => String::new(),
        } }; let detail = e.ordinal.map_or(detail.clone(), |ordinal| {
            if detail.is_empty() { format!("#{ordinal}") } else { format!("#{ordinal} · {detail}") }
        }); detail }, num: 0 }).collect(),
        ListTab::Entries => {
            let mut v: Vec<Row> = vec![];
            if let Some(e) = l.bin.entry {
                v.push(Row { addr: e, name: name_of(e), detail: "program entry".into(), num: 0 });
            }
            if let Some((a, _)) = &l.det.main {
                v.push(Row { addr: *a, name: name_of(*a), detail: "main".into(), num: 0 });
            }
            for e in &l.bin.exports {
                if e.forwarder.is_some() { continue; }
                v.push(Row { addr: e.addr, name: display_symbol(&e.name), detail: "exported".into(), num: 0 });
            }
            v.sort_by_key(|r| r.addr);
            v.dedup_by_key(|r| r.addr);
            v
        }
        ListTab::Strings => l
            .an
            .strings
            .iter()
            .map(|s| {
                let xr = l.an.xrefs_to.get(&s.addr).map(|v| v.len()).unwrap_or(0);
                Row { addr: s.addr, name: crate::code::escape_str(&s.text, 90), detail: format!("{xr} uses"), num: xr as u64 }
            })
            .collect(),
        ListTab::Sections => l
            .bin
            .segments
            .iter()
            .map(|g| Row { addr: g.start, name: g.name.clone(), detail: format!("{} bytes · {}{}", g.size, if g.exec { "code " } else { "" }, if g.write { "writable" } else { "read-only" }), num: g.size })
            .collect(),
        ListTab::Findings => l
            .det
            .crypto
            .iter()
            .map(|(a, n, algo)| Row { addr: *a, name: n.clone(), detail: algo.clone(), num: 0 })
            .collect(),
        ListTab::Vtables => l
            .an
            .vtables
            .iter()
            .map(|(a, entries)| Row {
                addr: *a,
                name: l.an.vtable_names.get(a).cloned().unwrap_or_else(|| name_of(*a)),
                detail: format!("{} entries · {} code xrefs · {}", entries.len(), entries.iter().map(|t| l.an.xrefs_to.get(t).map(|x| x.len()).unwrap_or(0)).sum::<usize>(), l.bin.segment_of(*a).map(|segment| segment.name.as_str()).unwrap_or("unmapped")),
                num: entries.len() as u64,
            })
            .collect(),
        ListTab::PointerTables => l
            .an
            .pointer_tables
            .iter()
            .map(|(a, entries)| Row {
                addr: *a,
                name: name_of(*a),
                detail: format!("{} entries", entries.len()),
                num: entries.len() as u64,
            })
            .collect(),
        ListTab::Arrays => {
            let mut defs: Vec<(u64, u8)> = l.ann.data_defs.iter().map(|(a, d)| (*a, *d)).filter(|(_, d)| *d != crate::analysis::DEF_STRING && *d != crate::analysis::DEF_UNDEFINE && (*d & 0x80) == 0 && (*d & 0x7f) > 0).collect();
            defs.sort_by_key(|(a, _)| *a);
            let mut out = Vec::new();
            let mut i = 0;
            while i < defs.len() {
                let (start, code) = defs[i];
                let width = (code & 0x7f) as u64;
                let mut n = 1usize;
                while i + n < defs.len() && defs[i + n].1 == code && defs[i + n].0 == start + n as u64 * width { n += 1; }
                if n >= 2 {
                    out.push(Row { addr: start, name: name_of(start), detail: format!("{n} elements · {}-byte", width), num: n as u64 });
                }
                i += n;
            }
            out
        }
        ListTab::Data => {
            let mut out = Vec::new();
            for (addr, code) in &l.ann.data_defs {
                if *code == crate::analysis::DEF_UNDEFINE { continue; }
                let (kind, size) = if *code == crate::analysis::DEF_STRING {
                    ("string", 0)
                } else if *code & 0x80 != 0 {
                    ("pointer", (*code & 0x7f).max(1) as u64)
                } else {
                    ("scalar", (*code & 0x7f).max(1) as u64)
                };
                let xrefs = l.an.xrefs_to.get(addr).map(|refs| refs.len()).unwrap_or(0);
                let mut detail = if size == 0 { format!("{kind} · {xrefs} xrefs") } else { format!("{kind} · {size} bytes · {xrefs} xrefs") };
                if let Some(ty) = l.ann.applied.iter().find(|(base, _)| base == addr).map(|(_, ty)| ty) { detail.push_str(&format!(" · type {ty}")); }
                else if let Some((_, ty)) = l.bin.debug_data_types.iter().find(|(base, _)| base == addr) { detail.push_str(&format!(" · debug type {ty}")); }
                if let Some(comment) = l.ann.comments.get(addr).filter(|comment| !comment.is_empty()) { detail.push_str(&format!(" · {}", comment.replace('\n', " "))); }
                out.push(Row { addr: *addr, name: name_of(*addr), detail, num: size });
            }
            for (addr, size) in &l.an.data_size {
                if l.ann.data_defs.contains_key(addr) || *size == 0 { continue; }
                let xrefs = l.an.xrefs_to.get(addr).map(|refs| refs.len()).unwrap_or(0);
                let pointer = size & 0x80 != 0;
                let width = size & 0x7f;
                let is_pdb_typed = l.bin.debug_data_types.iter().any(|(base, _)| base == addr);
                let kind = match (is_pdb_typed, pointer) {
                    (true, true) => "debug-info typed pointer",
                    (true, false) => "debug-info typed global",
                    (false, true) => "inferred pointer",
                    (false, false) => "inferred scalar",
                };
                let mut detail = format!("{kind} · {width} bytes · {xrefs} xrefs");
                if let Some(ty) = l.ann.applied.iter().find(|(base, _)| base == addr).map(|(_, ty)| ty) { detail.push_str(&format!(" · type {ty}")); }
                else if let Some((_, ty)) = l.bin.debug_data_types.iter().find(|(base, _)| base == addr) { detail.push_str(&format!(" · debug type {ty}")); }
                if let Some(comment) = l.ann.comments.get(addr).filter(|comment| !comment.is_empty()) { detail.push_str(&format!(" · {}", comment.replace('\n', " "))); }
                out.push(Row { addr: *addr, name: name_of(*addr), detail, num: width as u64 });
            }
            for (addr, ty) in &l.bin.debug_data_types {
                if out.iter().any(|row| row.addr == *addr) { continue; }
                let xrefs = l.an.xrefs_to.get(addr).map(|refs| refs.len()).unwrap_or(0);
                out.push(Row { addr: *addr, name: name_of(*addr), detail: format!("debug-info global · {ty} · {xrefs} xrefs"), num: 0 });
            }
            out
        }
        ListTab::Bookmarks => l
            .ann
            .marks
            .iter()
            .map(|a| Row { addr: *a, name: name_of(*a), detail: l.ann.comments.get(a).cloned().unwrap_or_default(), num: 0 })
            .collect(),
    }
}

impl LensApp {
    pub fn lists_window(&mut self, ctx: &egui::Context) {
        let p = self.p;
        let mut open = true;
        let mut goto: Option<u64> = None;
        let mut open_types = false;
        let State::Ready(l) = &self.state else {
            self.lists.open = false;
            return;
        };
        let ls = &mut self.lists;
        let key = (ls.tab, ls.filter.clone(), ls.sort, ls.desc, l.version ^ (l.ann.marks.len() as u64) << 40);
        if ls.cache.as_ref().map(|c| c.0 != key).unwrap_or(true) {
            let q = ls.filter.to_lowercase();
            let mut r: Vec<Row> = rows(l, ls.tab).into_iter().filter(|r| q.is_empty() || r.name.to_lowercase().contains(&q) || r.detail.to_lowercase().contains(&q) || format!("{:x}", r.addr).contains(&q)).collect();
            match ls.sort {
                1 => r.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
                2 => if matches!(ls.tab, ListTab::Functions | ListTab::Strings | ListTab::Sections | ListTab::Vtables | ListTab::PointerTables | ListTab::Arrays | ListTab::Data) { r.sort_by_key(|x| x.num) } else { r.sort_by(|a, b| a.detail.cmp(&b.detail)) },
                _ => r.sort_by_key(|x| x.addr),
            }
            if ls.desc { r.reverse(); }
            ls.cache = Some((key, r));
        }
        let digits = l.digits;
        let detail_head = match ls.tab { ListTab::Functions | ListTab::Sections => "Size", ListTab::Strings => "Uses", ListTab::Imports => "Library", ListTab::Bookmarks => "Note", ListTab::Vtables | ListTab::PointerTables | ListTab::Arrays => "Entries", ListTab::Data => "Definition", _ => "Kind" };
        egui::Window::new("Lists").open(&mut open).default_size([640.0, 520.0]).show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                for t in ListTab::ALL {
                    if ui.selectable_label(ls.tab == t, t.label()).clicked() {
                        ls.tab = t;
                        ls.sort = 0;
                        ls.desc = false;
                    }
                }
            });
            ui.add(TextEdit::singleline(&mut ls.filter).desired_width(f32::INFINITY).hint_text("Filter by name, address or note…"));
            let n = ls.cache.as_ref().map(|c| c.1.len()).unwrap_or(0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{n} shown")).small().color(p.faint));
                ui.add_space(12.0);
                for (i, name) in [(0u8, "Address"), (1, "Name"), (2, detail_head)] {
                    let arrow = if ls.sort == i { if ls.desc { " ↓" } else { " ↑" } } else { "" };
                    if ui.small_button(format!("{name}{arrow}")).clicked() {
                        if ls.sort == i { ls.desc = !ls.desc } else { ls.sort = i; ls.desc = false }
                    }
                }
            });
            ui.separator();
            if ls.tab == ListTab::Data {
                ui.horizontal(|ui| {
                    if let Some(addr) = ls.selected {
                        ui.label(RichText::new(format!("Selected {addr:X}")).small().color(p.faint));
                        if ui.small_button("Copy address").clicked() { ui.ctx().copy_text(format!("{addr:X}")); }
                    } else {
                        ui.label(RichText::new("Select a data row to copy its address.").small().color(p.faint));
                    }
                });
            }
            let rows = ls.cache.as_ref().map(|c| &c.1[..]).unwrap_or(&[]);
            ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, 20.0, rows.len(), |ui, range| {
                for r in &rows[range] {
                    let resp = ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{:0w$X}", r.addr, w = digits)).monospace().color(p.func_name));
                        ui.label(RichText::new(&r.name).monospace());
                        ui.label(RichText::new(&r.detail).small().color(p.muted));
                    });
                    let resp = ui.interact(resp.response.rect, egui::Id::unique(("lrow", r.addr, &r.name)), egui::Sense::click());
                    if resp.clicked() { goto = Some(r.addr); ls.selected = Some(r.addr); }
                    if resp.double_clicked() && ls.tab == ListTab::Data { open_types = true; }
                    if resp.hovered() { ui.painter().rect_filled(resp.rect, 2.0, p.accent.gamma_multiply(0.08)); }
                }
            });
        });
        if let Some(a) = goto { self.actions.push(Action::Goto(a)); }
        if open_types {
            if let Some(addr) = goto {
                if let Some(l) = self.loaded() {
                    if let Some((_, type_name)) = l.ann.applied.iter().find(|(base, _)| *base == addr) {
                        if let Some(index) = l.ann.structs.iter().position(|def| def.name == *type_name) { self.tools2.types.sel = index; }
                    }
                }
                self.tools2.types.apply_addr = format!("{addr:X}");
            }
            self.actions.push(Action::Structs);
        }
        if !open { self.lists.open = false; }
    }
}

// ------------------------------------------------------------------ prototypes

#[derive(Default)]
pub struct ProtoState {
    pub open: bool,
    pub text: String,
    pub filter: String,
    pub msg: String,
}

impl LensApp {
    /// Apply the editor draft through the same validation and persistence path
    /// for the window and the live agent bridge.
    pub(crate) fn apply_prototype_draft(&mut self) -> Result<usize, String> {
        let (prototypes, errors) = crate::protos::parse(&self.protos.text);
        if !errors.is_empty() {
            return Err(errors.join("\n"));
        }
        let State::Ready(loaded) = &mut self.state else {
            return Err("Open a program first.".into());
        };
        let mut annotations = loaded.ann.clone();
        annotations.protos = self.protos.text.clone();
        store::save_annotations_checked(&loaded.bin.path, loaded.bin.file_size, &annotations)?;
        loaded.ann = annotations;
        loaded.refresh();
        Ok(prototypes.len())
    }

    pub fn protos_window(&mut self, ctx: &egui::Context) {
        let p = self.p;
        let mut open = true;
        let mut apply = false;
        let mut msg = std::mem::take(&mut self.protos.msg);
        egui::Window::new("Function prototypes").open(&mut open).default_size([620.0, 560.0]).show(ctx, |ui| {
            if self.loaded().is_none() {
                ui.label(RichText::new("Open a program first.").color(p.muted));
                return;
            }
            ui.label(RichText::new("Tell Lens what a function takes and returns, in C. Calls get the right number of arguments, functions marked noreturn end the code path, and a function's own signature uses your types and parameter names.").color(p.muted));
            ui.add_space(4.0);
            ui.add(TextEdit::multiline(&mut self.protos.text).code_editor().desired_rows(8).desired_width(f32::INFINITY).hint_text("int check_license(const char *key, int len);\nvoid fatal(const char *msg) noreturn;\nint sub_401120(void *ctx, size_t n);"));
            ui.horizontal(|ui| {
                if ui.button("Apply").clicked() { apply = true; }
                ui.label(RichText::new(format!("{} built-in prototypes", crate::protos::builtin_count())).small().color(p.faint));
            });
            if !msg.is_empty() { ui.label(RichText::new(&msg).color(p.accent)); }
            ui.separator();
            ui.add(TextEdit::singleline(&mut self.protos.filter).desired_width(f32::INFINITY).hint_text("Search the built-in library (click one to copy it into the box above)…"));
            let q = self.protos.filter.to_lowercase();
            let names: Vec<String> = crate::protos::count_builtin_names().into_iter().filter(|n| q.is_empty() || n.to_lowercase().contains(&q)).collect();
            let mut pick: Option<String> = None;
            ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, 20.0, names.len(), |ui, range| {
                for n in &names[range] {
                    if let Some(pr) = crate::protos::find(n) {
                        if ui.add(egui::Label::new(RichText::new(pr.signature()).monospace().small()).sense(egui::Sense::click())).clicked() { pick = Some(format!("{};", pr.signature())); }
                    }
                }
            });
            if let Some(t) = pick {
                if !self.protos.text.is_empty() && !self.protos.text.ends_with('\n') { self.protos.text.push('\n'); }
                self.protos.text.push_str(&t);
                self.protos.text.push('\n');
            }
        });
        if apply {
            msg = match self.apply_prototype_draft() {
                Ok(count) => format!("Applied {count} prototypes."),
                Err(error) => error,
            };
        }
        self.protos.msg = msg;
        if !open { self.protos.open = false; }
    }
}

// ------------------------------------------------------------------ binary diff

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    Same,
    Changed,
    Renamed,
    OnlyA,
    OnlyB,
}

impl DiffKind {
    pub fn label(self) -> &'static str {
        match self {
            DiffKind::Same => "identical",
            DiffKind::Changed => "changed",
            DiffKind::Renamed => "renamed",
            DiffKind::OnlyA => "only here",
            DiffKind::OnlyB => "only in other",
        }
    }
}

pub struct DiffRow {
    pub kind: DiffKind,
    pub name: String,
    pub a: Option<u64>,
    pub b: Option<u64>,
    pub size_a: u64,
    pub size_b: u64,
    pub note: String,
}

pub struct DiffOut {
    pub other: String,
    pub rows: Vec<DiffRow>,
}

#[derive(Default)]
pub struct DiffState {
    pub open: bool,
    pub filter: String,
    pub show: [bool; 5],
    pub busy: Option<(String, Arc<AtomicU32>, Receiver<Result<DiffOut, String>>)>,
    pub out: Option<DiffOut>,
    pub path: Option<std::path::PathBuf>,
    pub err: String,
}

struct Sig {
    name: String,
    addr: u64,
    size: u64,
    shape: u64,
    normalized: u64,
    insns: usize,
}

fn meaningful_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with("sub_") && !name.starts_with("loc_")
}

/// Normalize only references whose destination can be identified. Immediate
/// constants and unresolved references remain part of the fingerprint.
fn normalized_body(bin: &crate::loader::Binary, an: &analysis::Analysis, f: &analysis::Function) -> u64 {
    use iced_x86::{Decoder, DecoderOptions, OpKind};
    let mut hash = DefaultHasher::new();
    for block in &f.blocks {
        (block.start as i128 - f.start as i128).hash(&mut hash);
        for &addr in &block.insns {
            let bytes = bin.read(addr, 16);
            let reference = |target: u64| -> Option<String> {
                if target >= f.start && target < f.end {
                    Some(format!("local:{:X}", target - f.start))
                } else {
                    an.names.get(&target).map(|(name, _)| display_symbol(name))
                        .filter(|name| meaningful_name(name)).map(|name| format!("symbol:{name}"))
                }
            };
            if bin.arch == crate::loader::Arch::Arm64 {
                let raw = bin.read(addr, 4);
                if let Ok(bytes) = <[u8; 4]>::try_from(raw) {
                    let word = u32::from_le_bytes(bytes);
                    // B/BL, B.cond, CBZ/CBNZ and TBZ/TBNZ encode their
                    // PC-relative displacement in different bit fields.
                    let mask = if word & 0x7C00_0000 == 0x1400_0000 { Some(0x03FF_FFFF) }
                        else if word & 0xFF00_0010 == 0x5400_0000
                            || word & 0x7E00_0000 == 0x3400_0000 { Some(0x00FF_FFE0) }
                        else if word & 0x7E00_0000 == 0x3600_0000 { Some(0x0007_FFE0) }
                        else { None };
                    let target = an.insns.get(&addr).filter(|ins| ins.target != 0)
                        .and_then(|ins| reference(ins.target));
                    if let (Some(mask), Some(target)) = (mask, target) {
                        target.hash(&mut hash);
                        (word & !mask).hash(&mut hash);
                    } else { raw.hash(&mut hash); }
                    continue;
                }
            }
            if !bin.arch.is_x86() {
                let len = an.insns.get(&addr).map_or(0, |ins| ins.len as usize);
                bin.read(addr, len).hash(&mut hash);
                continue;
            }
            let mut decoder = Decoder::with_ip(bin.bitness(), bytes, addr, DecoderOptions::NONE);
            let ins = decoder.decode();
            if ins.is_invalid() { bytes.first().hash(&mut hash); continue; }
            let len = ins.len().min(bytes.len());
            let mut encoded = bytes[..len].to_vec();
            let offsets = decoder.get_constant_offsets(&ins);
            let branch = matches!(ins.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64);
            let reloc = if branch {
                reference(ins.near_branch_target()).map(|r| (r, offsets.immediate_offset(), offsets.immediate_size()))
            } else if ins.is_ip_rel_memory_operand() {
                reference(ins.ip_rel_memory_address()).map(|r| (r, offsets.displacement_offset(), offsets.displacement_size()))
            } else { None };
            if let Some((target, offset, width)) = reloc.filter(|(_, offset, width)|
                *width > 0 && offset.checked_add(*width).is_some_and(|end| end <= encoded.len()))
            {
                encoded[offset..offset + width].fill(0);
                target.hash(&mut hash);
            }
            encoded.hash(&mut hash);
        }
    }
    hash.finish()
}

fn signatures(bin: &crate::loader::Binary, an: &analysis::Analysis) -> Vec<Sig> {
    an.functions
        .values()
        .map(|f| {
            // hash instruction lengths + flow kinds: stable when only addresses move
            let mut hs = DefaultHasher::new();
            for b in &f.blocks {
                for a in &b.insns {
                    if let Some(i) = an.insns.get(a) {
                        i.len.hash(&mut hs);
                        format!("{:?}", i.flow).hash(&mut hs);
                    }
                }
            }
            let name = an.names.get(&f.start).map(|(n, _)| display_symbol(n)).unwrap_or_default();
            Sig { name, addr: f.start, size: f.size(), shape: hs.finish(),
                normalized: normalized_body(bin, an, f), insns: f.insn_count }
        })
        .collect()
}

fn bytes_hash(bin: &crate::loader::Binary, f: &Sig) -> u64 {
    h(&bin.read(f.addr, f.size as usize).to_vec())
}

fn diff_binaries(a: &crate::loader::Binary, aa: &analysis::Analysis, b: &crate::loader::Binary, ab: &analysis::Analysis, names_a: &HashMap<u64, (String, NameKind)>) -> Vec<DiffRow> {
    let mut sa = signatures(a, aa);
    for s in &mut sa {
        if let Some((n, _)) = names_a.get(&s.addr) { s.name = display_symbol(n); }
    }
    let sb = signatures(b, ab);
    let mut names_a_index: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut names_b_index: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, sig) in sa.iter().enumerate() {
        if meaningful_name(&sig.name) { names_a_index.entry(&sig.name).or_default().push(i); }
    }
    for (i, sig) in sb.iter().enumerate() {
        if meaningful_name(&sig.name) { names_b_index.entry(&sig.name).or_default().push(i); }
    }
    let mut used_a = vec![false; sa.len()];
    let mut used_b = vec![false; sb.len()];
    let mut pairs = Vec::new();
    for (i, sig) in sa.iter().enumerate() {
        let Some(left) = names_a_index.get(sig.name.as_str()) else { continue };
        let Some(right) = names_b_index.get(sig.name.as_str()) else { continue };
        if left.len() == 1 && right.len() == 1 {
            used_a[i] = true;
            used_b[right[0]] = true;
            pairs.push((i, right[0], false));
        }
    }
    // A structural match alone is too weak. Require a unique normalized
    // body on both sides, and enough instructions to avoid trivial stubs.
    let mut body_a: HashMap<(u64, u64), Vec<usize>> = HashMap::new();
    let mut body_b: HashMap<(u64, u64), Vec<usize>> = HashMap::new();
    for (i, sig) in sa.iter().enumerate().filter(|(i, s)| !used_a[*i] && s.insns > 3) {
        body_a.entry((sig.normalized, sig.size)).or_default().push(i);
    }
    for (i, sig) in sb.iter().enumerate().filter(|(i, s)| !used_b[*i] && s.insns > 3) {
        body_b.entry((sig.normalized, sig.size)).or_default().push(i);
    }
    for (key, left) in body_a {
        let Some(right) = body_b.get(&key) else { continue };
        if left.len() == 1 && right.len() == 1 {
            used_a[left[0]] = true;
            used_b[right[0]] = true;
            pairs.push((left[0], right[0], true));
        }
    }
    let mut out = Vec::new();
    for (i, j, by_body) in pairs {
        let s = &sa[i];
        let t = &sb[j];
        let same_bytes = bytes_hash(a, s) == bytes_hash(b, t);
        let same_body = s.normalized == t.normalized;
        let renamed = by_body && meaningful_name(&s.name) && meaningful_name(&t.name) && s.name != t.name;
        let (kind, note) = if renamed {
            (DiffKind::Renamed, format!("now {}", t.name))
        } else if same_bytes && same_body {
            (DiffKind::Same, String::new())
        } else if same_body {
            (DiffKind::Changed, "references relocated; normalized body matches".into())
        } else if s.shape == t.shape {
            (DiffKind::Changed, "same instruction shape, different operands or bytes".into())
        } else {
            (DiffKind::Changed, format!("{} → {} instructions", s.insns, t.insns))
        };
        let name = if s.name.is_empty() { format!("sub_{:X}", s.addr) } else { s.name.clone() };
        out.push(DiffRow { kind, name, a: Some(s.addr), b: Some(t.addr), size_a: s.size, size_b: t.size, note });
    }
    for (i, s) in sa.iter().enumerate().filter(|(i, _)| !used_a[*i]) {
        let _ = i;
        let name = if s.name.is_empty() { format!("sub_{:X}", s.addr) } else { s.name.clone() };
        out.push(DiffRow { kind: DiffKind::OnlyA, name, a: Some(s.addr), b: None, size_a: s.size, size_b: 0, note: String::new() });
    }
    for (_, t) in sb.iter().enumerate().filter(|(i, _)| !used_b[*i]) {
        let name = if t.name.is_empty() { format!("sub_{:X}", t.addr) } else { t.name.clone() };
        out.push(DiffRow { kind: DiffKind::OnlyB, name, a: None, b: Some(t.addr), size_a: 0, size_b: t.size, note: String::new() });
    }
    out.sort_by_key(|r| (r.kind == DiffKind::Same, r.a.or(r.b)));
    out
}

impl LensApp {
    pub fn start_diff(&mut self, path: std::path::PathBuf) {
        if self.diff.busy.is_some() {
            self.logm("A program comparison is already running.");
            return;
        }
        let State::Ready(l) = &self.state else { return };
        self.diff.out = None;
        self.diff.path = Some(path.clone());
        let (bin, names) = (l.bin.clone(), l.names.clone());
        let progress = Arc::new(AtomicU32::new(0));
        let pr = progress.clone();
        let (tx, rx) = channel();
        let p2 = path.to_string_lossy().to_string();
        let p3 = p2.clone();
        std::thread::spawn(move || {
            let aa = analysis::analyze(&bin, &analysis::Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
            let r = crate::loader::load(&p3).map(|other| {
                let ab = analysis::analyze(&other, &analysis::Settings { min_string_len: 5, extra_functions: vec![], data_defs: Default::default() }, pr);
                DiffOut { other: other.file_name.clone(), rows: diff_binaries(&bin, &aa, &other, &ab, &names) }
            });
            let _ = tx.send(r);
        });
        self.diff.busy = Some((p2, progress, rx));
        self.diff.open = true;
        self.diff.err.clear();
        self.diff.show = [false, true, true, true, true];
    }

    pub fn poll_diff(&mut self, ctx: &egui::Context) {
        if let Some((_, _, rx)) = &self.diff.busy {
            match rx.try_recv() {
                Ok(Ok(o)) => { self.diff.out = Some(o); self.diff.busy = None; }
                Ok(Err(e)) => { self.diff.err = e; self.diff.busy = None; }
                Err(std::sync::mpsc::TryRecvError::Empty) => ctx.request_repaint_after(std::time::Duration::from_millis(200)),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.diff.err = "The comparison worker stopped unexpectedly.".into();
                    self.diff.busy = None;
                }
            }
        }
    }

    pub fn diff_window(&mut self, ctx: &egui::Context) {
        let p = self.p;
        let mut open = true;
        let mut goto = None;
        let mut again = false;
        let d = &mut self.diff;
        egui::Window::new("Compare programs").open(&mut open).default_size([720.0, 520.0]).show(ctx, |ui| {
            if let Some((path, pr, _)) = &d.busy {
                ui.label(format!("Analysing {path} …"));
                ui.add(egui::ProgressBar::new((pr.load(Ordering::Relaxed) as f32 / 100.0).clamp(0.02, 1.0)).animate(true));
                return;
            }
            if !d.err.is_empty() { ui.label(RichText::new(&d.err).color(p.accent)); }
            let Some(o) = &d.out else {
                ui.label(RichText::new("Pick another version of this program to see which functions are new, gone, renamed or changed.").color(p.muted));
                if ui.button("Choose a file…").clicked() { again = true; }
                return;
            };
            let count = |k: DiffKind| o.rows.iter().filter(|r| r.kind == k).count();
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("vs {}", o.other)).strong());
                if ui.button("Compare with another file…").clicked() { again = true; }
            });
            ui.horizontal_wrapped(|ui| {
                for (i, k) in [DiffKind::Same, DiffKind::Changed, DiffKind::Renamed, DiffKind::OnlyA, DiffKind::OnlyB].iter().enumerate() {
                    ui.checkbox(&mut d.show[i], format!("{} {}", count(*k), k.label()));
                }
            });
            ui.add(TextEdit::singleline(&mut d.filter).desired_width(f32::INFINITY).hint_text("Filter by name…"));
            ui.separator();
            let q = d.filter.to_lowercase();
            let list: Vec<&DiffRow> = o.rows.iter().filter(|r| {
                let i = match r.kind { DiffKind::Same => 0, DiffKind::Changed => 1, DiffKind::Renamed => 2, DiffKind::OnlyA => 3, DiffKind::OnlyB => 4 };
                d.show[i] && (q.is_empty() || r.name.to_lowercase().contains(&q))
            }).collect();
            ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, 20.0, list.len(), |ui, range| {
                for r in &list[range] {
                    let col = match r.kind { DiffKind::Same => p.muted, DiffKind::Changed => p.accent, DiffKind::Renamed => p.func_name, DiffKind::OnlyA => p.faint, DiffKind::OnlyB => p.faint };
                    let resp = ui.horizontal(|ui| {
                        ui.label(RichText::new(r.kind.label()).small().color(col));
                        ui.label(RichText::new(&r.name).monospace());
                        ui.label(RichText::new(format!("{} → {} B  {}", r.size_a, r.size_b, r.note)).small().color(p.muted));
                    });
                    let resp = ui.interact(resp.response.rect, egui::Id::unique(("drow", r.a, r.b, &r.name)), egui::Sense::click());
                    if resp.clicked() { goto = r.a; }
                }
            });
        });
        if let Some(a) = goto { self.actions.push(Action::Goto(a)); }
        if again { self.actions.push(Action::Diff); }
        if !open { self.diff.open = false; }
    }
}

// ------------------------------------------------------------------ export

#[derive(Clone, Copy)]
pub enum ExportKind {
    Idc,
    Json,
    Map,
    Ghidra,
    Asm,
    Dot,
}

impl ExportKind {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Idc => "idc", Self::Json => "json", Self::Map => "map",
            Self::Ghidra => "py", Self::Asm => "asm", Self::Dot => "dot",
        }
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

pub fn export_text(l: &Loaded, kind: ExportKind) -> (String, &'static str) {
    let mut names: Vec<(&u64, &(String, NameKind))> = l.names.iter().collect();
    names.sort_by_key(|(a, _)| **a);
    let mut comments: Vec<(&u64, &String)> = l.ann.comments.iter().collect();
    comments.sort_by_key(|(a, _)| **a);
    match kind {
        ExportKind::Idc => {
            let mut s = String::from("// Generated by Lens. Run in IDA with File > Script file.\n#include <idc.idc>\nstatic main() {\n");
            for f in l.an.functions.keys() { s += &format!("  add_func(0x{f:X}, BADADDR);\n"); }
            for (a, (n, k)) in &names {
                if matches!(k, NameKind::Function | NameKind::Data | NameKind::Label) {
                    s += &format!("  set_name(0x{a:X}, \"{}\", SN_NOWARN);\n", esc(n));
                }
            }
            for (a, c) in &comments { s += &format!("  set_cmt(0x{a:X}, \"{}\", 0);\n", esc(c)); }
            s += "}\n";
            (s, "idc")
        }
        ExportKind::Ghidra => {
            let mut s = String::from("# Generated by Lens. Run in Ghidra's Script Manager (Python).\n# @category Lens\nfrom ghidra.program.model.symbol import SourceType\n\ndef addr(x):\n    return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(x)\n\n");
            for f in l.an.functions.keys() { s += &format!("try:\n    createFunction(addr(0x{f:X}), None)\nexcept Exception:\n    pass\n"); }
            for (a, (n, k)) in &names {
                if matches!(k, NameKind::Function | NameKind::Data | NameKind::Label) {
                    s += &format!("createLabel(addr(0x{a:X}), \"{}\", True, SourceType.USER_DEFINED)\n", esc(n));
                }
            }
            for (a, c) in &comments { s += &format!("setEOLComment(addr(0x{a:X}), \"{}\")\n", esc(c)); }
            (s, "py")
        }
        ExportKind::Asm => {
            let mut f = crate::code::CodeFormatter::new(l.names.clone());
            let mut s = format!("; Lens listing of {} ({}, {})\n", l.bin.file_name, l.bin.format, l.bin.arch_name);
            for func in l.an.functions.values() {
                let nm = l.names.get(&func.start).map(|n| display_symbol(&n.0)).unwrap_or_default();
                s += &format!("\n; ---------------------------------------------------------------\n; {nm}  ({:X}, {} bytes)\n", func.start, func.size());
                for b in &func.blocks {
                    for a in &b.insns {
                        let t = f.format(&l.bin, *a).map(|(_, t)| t.iter().map(|x| x.text.as_str()).collect::<String>()).unwrap_or_default();
                        let c = l.ann.comments.get(a).map(|c| format!("   ; {}", c.replace('\n', " "))).unwrap_or_default();
                        s += &format!("{a:016X}  {t}{c}\n");
                    }
                }
            }
            (s, "asm")
        }
        ExportKind::Dot => {
            let mut s = String::from("digraph calls {\n  rankdir=LR;\n  node [shape=box, fontname=Menlo, fontsize=10];\n");
            for func in l.an.functions.values().filter(|f| f.kind == analysis::FuncKind::Normal) {
                let nm = l.names.get(&func.start).map(|n| display_symbol(&n.0)).unwrap_or_default();
                s += &format!("  \"{:X}\" [label=\"{}\"];\n", func.start, esc(&nm));
                for c in &func.calls {
                    s += &format!("  \"{:X}\" -> \"{c:X}\";\n", func.start);
                }
            }
            s += "}\n";
            (s, "dot")
        }
        ExportKind::Map => {
            let mut s = format!("Lens map of {}\n{} · {}\n\nSections\n", l.bin.file_name, l.bin.format, l.bin.arch_name);
            for g in &l.bin.segments { s += &format!("  {:016X}  {:016X}  {}\n", g.start, g.end(), g.name); }
            s += "\nSymbols (by address)\n";
            for (a, (n, k)) in &names {
                s += &format!("  {a:016X}  {:<9} {n}\n", match k { NameKind::Function => "function", NameKind::Import => "import", NameKind::Label => "label", NameKind::String => "string", NameKind::Data => "data" });
            }
            (s, "map")
        }
        ExportKind::Json => {
            let callers_for = |target: u64| -> Vec<u64> {
                let mut callers: Vec<u64> = l.an.xrefs_to.get(&target).into_iter().flatten()
                    .filter(|x| matches!(x.kind, crate::analysis::XrefKind::Call | crate::analysis::XrefKind::Jump))
                    .filter_map(|x| l.an.function_containing(x.from).map(|f| f.start)).collect();
                callers.sort_unstable();
                callers.dedup();
                callers
            };
            let callees_for = |f: &crate::analysis::Function| -> Vec<u64> {
                let mut callees: Vec<u64> = f.calls.iter().map(|target| l.an.function_containing(*target).map(|callee| callee.start).unwrap_or(*target)).collect();
                callees.sort_unstable();
                callees.dedup();
                callees
            };
            let v = serde_json::json!({
                "schema": 2,
                "schema_id": "lens.analysis.v1",
                "file": l.bin.file_name, "format": l.bin.format, "arch": l.bin.arch_name, "entry": l.bin.entry,
                "sha256": l.det.sha256,
                "threat_signals": l.det.threat_signals.iter().map(|signal| serde_json::json!({
                    "severity": signal.severity,
                    "name": signal.name,
                    "evidence": signal.evidence,
                })).collect::<Vec<_>>(),
                "segments": l.bin.segments.iter().map(|s| serde_json::json!({"name": s.name, "start": s.start, "end": s.end()})).collect::<Vec<_>>(),
                "functions": l.an.functions.values().map(|f| serde_json::json!({
                    "start": f.start, "end": f.end, "name": l.names.get(&f.start).map(|n| n.0.clone()),
                    "blocks": f.blocks.len(), "calls": f.calls, "callees": callees_for(f), "callers": callers_for(f.start), "noreturn": f.noreturn,
                    "thunk_target": f.thunk_target })).collect::<Vec<_>>(),
                "names": l.ann.names.iter().map(|(addr, name)| serde_json::json!({"addr": addr, "name": name})).collect::<Vec<_>>(),
                "imports": l.bin.imports.iter().map(|i| serde_json::json!({"slot": i.slot, "name": i.name, "library": i.library, "version": i.version})).collect::<Vec<_>>(),
                "exports": l.bin.exports.iter().map(|e| serde_json::json!({"addr": e.addr, "name": e.name,
                    "version": e.version, "default_version": e.default_version, "forwarder": e.forwarder, "ordinal": e.ordinal})).collect::<Vec<_>>(),
                "strings": l.an.strings.iter().map(|s| serde_json::json!({"addr": s.addr, "text": s.text})).collect::<Vec<_>>(),
                "vtables": l.an.vtables.iter().map(|(addr, entries)| serde_json::json!({
                    "addr": addr,
                    "name": l.an.vtable_names.get(addr),
                    "segment": l.bin.segment_of(*addr).map(|segment| segment.name.clone()),
                    "file_offset": l.bin.segment_of(*addr).and_then(|segment| segment.file_offset.map(|offset| offset + addr.saturating_sub(segment.start))),
                    "entries": entries,
                })).collect::<Vec<_>>(),
                "pointer_tables": l.an.pointer_tables.iter().map(|(addr, entries)| serde_json::json!({"addr": addr, "entries": entries})).collect::<Vec<_>>(),
                "xrefs": l.an.xrefs_to.iter().flat_map(|(target, refs)| refs.iter().map(move |x| serde_json::json!({
                    "from": x.from, "to": target, "kind": x.kind.label()
                }))).collect::<Vec<_>>(),
                "data_definitions": l.ann.data_defs.iter().map(|(addr, code)| serde_json::json!({"addr": addr, "code": code})).collect::<Vec<_>>(),
                "applied_types": l.ann.applied.iter().map(|(addr, ty)| serde_json::json!({"addr": addr, "type": ty})).collect::<Vec<_>>(),
                "types": l.ann.structs,
                "prototypes": l.ann.protos,
                "comments": l.ann.comments, "bookmarks": l.ann.marks,
                "patches": l.ann.patches, "breakpoints": l.ann.breakpoints,
                "bp_conditions": l.ann.bp_conditions, "vars": l.ann.vars, "var_types": l.ann.var_types,
            });
            (serde_json::to_string_pretty(&v).unwrap_or_default(), "json")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn comparison_fixture(base: u64, bytes: Vec<u8>) -> (crate::loader::Binary, analysis::Analysis) {
        use crate::loader::{raw_binary, Arch, RawSpec};
        let bin = raw_binary(&RawSpec { path: "comparison".into(), name: "comparison".into(),
            arch: Arch::X64, big: false, segs: vec![(base, bytes)], entry: Some(base), format: "test".into() });
        let an = analysis::analyze(&bin, &analysis::Settings { min_string_len: 5, extra_functions: vec![],
            data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
        (bin, an)
    }

    #[test]
    fn comparison_normalizes_arm64_named_branches() {
        use crate::loader::{raw_binary, Arch, RawSpec};
        let fixture = |base, branch: u32| {
            let bytes: Vec<u8> = [branch, 0x11000400, 0xD65F03C0].into_iter()
                .flat_map(u32::to_le_bytes).collect();
            let bin = raw_binary(&RawSpec { path: "arm".into(), name: "arm".into(), arch: Arch::Arm64,
                big: false, segs: vec![(base, bytes)], entry: Some(base), format: "test".into() });
            let mut an = analysis::analyze(&bin, &analysis::Settings { min_string_len: 5, extra_functions: vec![],
                data_defs: Default::default() }, Arc::new(AtomicU32::new(0)));
            an.names.insert(base + u64::from(branch & 0x03FF_FFFF) * 4, ("helper".into(), NameKind::Function));
            (bin, an)
        };
        let (a, aa) = fixture(0x1000, 0x94000040);
        let (b, ab) = fixture(0x2000, 0x94000080);
        let fa = &aa.functions[&0x1000];
        let fb = &ab.functions[&0x2000];
        assert_eq!(normalized_body(&a, &aa, fa), normalized_body(&b, &ab, fb));
        let (c, ac) = fixture(0x3000, 0x14000080);
        assert_ne!(normalized_body(&a, &aa, fa), normalized_body(&c, &ac, &ac.functions[&0x3000]));
    }

    #[test]
    fn comparison_matches_unique_bodies_and_preserves_immediates() {
        let code = |n| vec![0xB8, n, 0, 0, 0, 0x83, 0xC0, 1, 0x31, 0xC9, 0xC3];
        let (a, mut aa) = comparison_fixture(0x1000, code(7));
        let (b, mut ab) = comparison_fixture(0x2000, code(7));
        let (c, mut ac) = comparison_fixture(0x3000, code(8));
        aa.names.insert(0x1000, ("first".into(), NameKind::Function));
        ab.names.insert(0x2000, ("second".into(), NameKind::Function));
        ac.names.insert(0x3000, ("third".into(), NameKind::Function));
        let rows = diff_binaries(&a, &aa, &b, &ab, &aa.names);
        assert!(rows.iter().any(|r| r.a == Some(0x1000) && r.b == Some(0x2000) && r.kind == DiffKind::Renamed));
        let rows = diff_binaries(&a, &aa, &c, &ac, &aa.names);
        assert!(!rows.iter().any(|r| r.a == Some(0x1000) && r.b == Some(0x3000)));
        ac.names.insert(0x3000, ("first".into(), NameKind::Function));
        let rows = diff_binaries(&a, &aa, &c, &ac, &aa.names);
        assert!(rows.iter().any(|r| r.a == Some(0x1000) && r.kind == DiffKind::Changed));
    }

    #[test]
    fn comparison_normalizes_named_relative_calls() {
        let call = |relative: i32| {
            let mut bytes = vec![0xE8];
            bytes.extend_from_slice(&relative.to_le_bytes());
            bytes.extend_from_slice(&[0x83, 0xC0, 1, 0x31, 0xC9, 0xC3]);
            bytes
        };
        let (a, mut aa) = comparison_fixture(0x1000, call(0xFB));
        let (b, mut ab) = comparison_fixture(0x2000, call(0x1FB));
        aa.names.insert(0x1100, ("helper".into(), NameKind::Function));
        ab.names.insert(0x2200, ("helper".into(), NameKind::Function));
        let fa = &aa.functions[&0x1000];
        let fb = &ab.functions[&0x2000];
        assert_eq!(normalized_body(&a, &aa, fa), normalized_body(&b, &ab, fb));
        ab.names.insert(0x2200, ("different".into(), NameKind::Function));
        assert_ne!(normalized_body(&a, &aa, fa), normalized_body(&b, &ab, fb));
    }

    #[test]
    fn fingerprint_changes_with_edits_not_order() {
        let mut a = Annotations::default();
        let f0 = fingerprint(&a);
        a.names.insert(0x10, "foo".into());
        a.names.insert(0x20, "bar".into());
        let f1 = fingerprint(&a);
        assert_ne!(f0, f1);
        let mut b = Annotations::default();
        b.names.insert(0x20, "bar".into());
        b.names.insert(0x10, "foo".into());
        assert_eq!(f1, fingerprint(&b));
        b.comments.insert(1, "x".into());
        assert_ne!(f1, fingerprint(&b));
    }

    #[test]
    fn reads_idc_and_ghidra_lines() {
        let t = "  set_name(0x401000, \"main\", SN_NOWARN);\n  set_cmt(0x401004, \"say \\\"hi\\\"\", 0);\n  add_func(0x402000, BADADDR);\ncreateLabel(addr(0x403000), \"foo\", True, SourceType.USER_DEFINED)\n";
        let (n, c, f) = parse_script(t);
        assert_eq!(n, vec![(0x401000, "main".to_string()), (0x403000, "foo".to_string())]);
        assert_eq!(c, vec![(0x401004, "say \"hi\"".to_string())]);
        assert_eq!(f, vec![0x402000]);
    }

    #[test]
    fn escapes_quotes_and_newlines_for_scripts() {
        assert_eq!(esc("a\"b\\c\n"), "a\\\"b\\\\c\\n");
    }

    #[test]
    fn restores_names_from_exported_json_collections() {
        let v = serde_json::json!({
            "functions": [{"start": 4096, "name": "main"}],
            "exports": [{"addr": 8192, "name": "exported"}],
            "imports": [{"slot": 12288, "name": "lib_call"}],
            "vtables": [{"addr": 16384, "name": "vtable_Base"}],
            "names": [{"addr": 20480, "name": "label"}]
        });
        assert_eq!(json_named_records(&v).len(), 5);
        assert!(json_named_records(&v).contains(&(12288, "lib_call".into())));
    }

    #[test]
    fn restores_names_from_analysis_name_records() {
        let v = serde_json::json!({
            "name_records": [{"address": 4096, "name": "main", "kind": "function"}],
            "symbol_records": [{"address": 8192, "name": "global", "kind": "data"}]
        });
        assert_eq!(json_named_records(&v), vec![(4096, "main".to_string()), (8192, "global".to_string())]);
    }

    #[test]
    fn restores_rtti_names_from_vtable_records() {
        let v = serde_json::json!({"vtable_records": [{"address": 12288, "name": "vtable_Widget"}]});
        assert_eq!(json_named_records(&v), vec![(12288, "vtable_Widget".to_string())]);
    }

    #[test]
    fn restores_names_from_analysis_import_export_records() {
        let v = serde_json::json!({
            "import_records": [{"slot": 12288, "name": "read"}],
            "export_records": [{"address": 16384, "name": "entry"}]
        });
        assert_eq!(json_named_records(&v), vec![(16384, "entry".to_string()), (12288, "read".to_string())]);
    }
}

// ------------------------------------------------------------------ import

fn parse_num(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else {
        s.parse().ok()
    }
}

fn quoted(s: &str) -> Option<String> {
    let a = s.find('"')? + 1;
    let mut out = String::new();
    let mut it = s[a..].chars();
    while let Some(c) = it.next() {
        match c {
            '"' => return Some(out),
            '\\' => match it.next() {
                Some('n') => out.push('\n'),
                Some(o) => out.push(o),
                None => break,
            },
            c => out.push(c),
        }
    }
    None
}

/// Reads names, comments and function starts from an IDC script (set_name / set_cmt / add_func and the older Make* forms)
/// or a Ghidra script written by Lens.
pub fn parse_script(text: &str) -> (Vec<(u64, String)>, Vec<(u64, String)>, Vec<u64>) {
    let (mut names, mut cmts, mut funcs) = (vec![], vec![], vec![]);
    for line in text.lines() {
        let t = line.trim();
        let call = |name: &str| t.split_once(&format!("{name}(")).map(|x| x.1.to_string());
        if let Some(a) = call("set_name").or_else(|| call("MakeName")).or_else(|| call("createLabel")) {
            if let (Some(ad), Some(n)) = (a.split(',').next().and_then(|x| parse_num(x.trim_start_matches("addr(").trim_end_matches(')'))), quoted(&a)) {
                names.push((ad, n));
            }
        } else if let Some(a) = call("set_cmt").or_else(|| call("MakeComm")).or_else(|| call("setEOLComment")) {
            if let (Some(ad), Some(n)) = (a.split(',').next().and_then(|x| parse_num(x.trim_start_matches("addr(").trim_end_matches(')'))), quoted(&a)) {
                cmts.push((ad, n));
            }
        } else if let Some(a) = call("add_func").or_else(|| call("MakeFunction")).or_else(|| call("createFunction")) {
            if let Some(ad) = a.split(',').next().and_then(|x| parse_num(x.trim_start_matches("addr(").trim_end_matches(')'))) {
                funcs.push(ad);
            }
        }
    }
    (names, cmts, funcs)
}

fn json_named_records(v: &serde_json::Value) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let fields = [("functions", "start"), ("function_records", "start"), ("exports", "addr"), ("export_records", "address"), ("imports", "slot"), ("import_records", "slot"), ("vtables", "addr"), ("vtable_records", "address"), ("names", "addr"), ("name_records", "address"), ("symbol_records", "address")];
    for (collection, address_field) in fields {
        let Some(items) = v.get(collection).and_then(|x| x.as_array()) else { continue };
        for item in items {
            let Some(addr) = item.get(address_field).and_then(|x| x.as_u64()) else { continue };
            let Some(name) = item.get("name").and_then(|x| x.as_str()).filter(|x| !x.is_empty()) else { continue };
            out.push((addr, name.to_string()));
        }
    }
    out
}

impl LensApp {
    pub fn import_db(&mut self, path: std::path::PathBuf) {
        if self.loaded().is_none() { return; }
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => { self.logm(format!("Couldn't read the file: {e}")); return; }
        };
        let State::Ready(l) = &mut self.state else { return };
        let patches_before = l.ann.patches.len();
        let (mut n, mut c, mut f, mut d) = (0, 0, 0, 0);
        if text.trim_start().starts_with('{') {
            let exported = serde_json::from_str::<serde_json::Value>(&text).ok().map(|v| v.get("schema").is_some() || v.get("file").is_some() || v.get("data_definitions").is_some() || v.get("array_records").is_some()).unwrap_or(false);
            let parsed = if exported {
                Err(serde_json::Error::io(std::io::Error::new(std::io::ErrorKind::InvalidData, "Lens analysis export")))
            } else {
                serde_json::from_str::<Annotations>(&text)
            };
            match parsed {
                Ok(a) => {
                    for (k, v) in a.names { l.ann.names.insert(k, v); n += 1; }
                    for (k, v) in a.comments { l.ann.comments.insert(k, v); c += 1; }
                    for k in a.marks { if !l.ann.marks.contains(&k) { l.ann.marks.push(k); } }
                    for k in a.functions { if !l.ann.functions.contains(&k) { l.ann.functions.push(k); f += 1; } }
                    for (k, v) in a.data_defs { l.ann.data_defs.insert(k, v); d += 1; }
                    for patch in a.patches { if !l.ann.patches.iter().any(|old| old.addr == patch.addr && old.old == patch.old && old.new == patch.new) { l.ann.patches.push(patch); } }
                    for def in a.structs {
                        if let Some(existing) = l.ann.structs.iter_mut().find(|old| old.name == def.name) { *existing = def; }
                        else { l.ann.structs.push(def); }
                    }
                    for (addr, ty) in a.applied {
                        if let Some(existing) = l.ann.applied.iter_mut().find(|(old, _)| *old == addr) { existing.1 = ty; }
                        else { l.ann.applied.push((addr, ty)); }
                    }
                    for addr in a.breakpoints { if !l.ann.breakpoints.contains(&addr) { l.ann.breakpoints.push(addr); } }
                    l.ann.bp_conditions.extend(a.bp_conditions);
                    if !a.protos.trim().is_empty() {
                        if !l.ann.protos.trim().is_empty() { l.ann.protos.push('\n'); }
                        l.ann.protos.push_str(&a.protos);
                        crate::protos::set_user(&l.ann.protos);
                    }
                    l.ann.vars.extend(a.vars);
                    l.ann.var_types.extend(a.var_types);
                }
                Err(e) => {
                    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
                        self.logm(format!("That isn't a Lens notes file: {e}")); return;
                    };
                    let mut recognized = false;
                    if let Some(obj) = v.get("comments").and_then(|x| x.as_object()) {
                        for (addr, text) in obj {
                            if let (Some(a), Some(s)) = (parse_num(addr), text.as_str()) { l.ann.comments.insert(a, s.to_string()); c += 1; recognized = true; }
                        }
                    }
                    if let Some(arr) = v.get("bookmarks").and_then(|x| x.as_array()) {
                        for addr in arr.iter().filter_map(|x| x.as_u64()) { if !l.ann.marks.contains(&addr) { l.ann.marks.push(addr); } recognized = true; }
                    }
                    if let Some(records) = v.get("annotation_records").and_then(|x| x.as_object()) {
                        if let Some(comments) = records.get("comments").and_then(|x| x.as_array()) {
                            for record in comments {
                                let addr = record.get("address").and_then(|x| x.as_u64());
                                let text = record.get("text").and_then(|x| x.as_str());
                                if let (Some(addr), Some(text)) = (addr, text) {
                                    l.ann.comments.insert(addr, text.to_string());
                                    c += 1;
                                }
                            }
                            recognized = true;
                        }
                        if let Some(bookmarks) = records.get("bookmarks").and_then(|x| x.as_array()) {
                            for addr in bookmarks.iter().filter_map(|x| x.as_u64()) { if !l.ann.marks.contains(&addr) { l.ann.marks.push(addr); } }
                            recognized = true;
                        }
                    }
                    if let Some(arr) = v.get("patches").and_then(|x| x.as_array()) {
                        if let Ok(patches) = serde_json::from_value::<Vec<crate::patch::Patch>>(serde_json::Value::Array(arr.clone())) {
                            for patch in patches { if !l.ann.patches.iter().any(|old| old.addr == patch.addr && old.old == patch.old && old.new == patch.new) { l.ann.patches.push(patch); } }
                            recognized = true;
                        }
                    }
                    if let Some(arr) = v.get("breakpoints").and_then(|x| x.as_array()) {
                        for addr in arr.iter().filter_map(|x| x.as_u64()) { if !l.ann.breakpoints.contains(&addr) { l.ann.breakpoints.push(addr); } recognized = true; }
                    }
                    if let Some(obj) = v.get("bp_conditions").and_then(|x| x.as_object()) {
                        for (addr, condition) in obj {
                            if let (Some(addr), Some(condition)) = (parse_num(addr), condition.as_str()) { l.ann.bp_conditions.insert(addr, condition.to_string()); recognized = true; }
                        }
                    }
                    if let Some(obj) = v.get("vars").and_then(|x| x.as_object()) {
                        for (key, value) in obj {
                            if let Some(value) = value.as_str() { l.ann.vars.insert(key.clone(), value.to_string()); recognized = true; }
                        }
                    }
                    if let Some(obj) = v.get("var_types").and_then(|x| x.as_object()) {
                        for (key, value) in obj {
                            if let Some(value) = value.as_str() { l.ann.var_types.insert(key.clone(), value.to_string()); recognized = true; }
                        }
                    }
                    if let Some(arr) = v.get("data_definitions").and_then(|x| x.as_array()) {
                        for item in arr {
                            if let (Some(addr), Some(code)) = (item.get("addr").and_then(|x| x.as_u64()), item.get("code").and_then(|x| x.as_u64())) {
                                l.ann.data_defs.insert(addr, code as u8); d += 1; recognized = true;
                            }
                        }
                    }
                    if let Some(arr) = v.get("data_records").and_then(|x| x.as_array()) {
                        let pointer_width = (l.bin.bitness() / 8) as u8;
                        for item in arr {
                            let Some(addr) = item.get("address").and_then(|x| x.as_u64()) else { continue };
                            let Some(kind) = item.get("kind").and_then(|x| x.as_str()) else { continue };
                            let code = match kind {
                                "string" => Some(crate::analysis::DEF_STRING),
                                "pointer" => Some(item.get("size").and_then(|x| x.as_u64()).filter(|size| (1..=8).contains(size)).map(|size| size as u8).unwrap_or(pointer_width) | 0x80),
                                "scalar" => item.get("size").and_then(|x| x.as_u64()).filter(|size| (1..=8).contains(size)).map(|size| size as u8),
                                _ => None,
                            };
                            if let Some(code) = code {
                                if l.bin.is_mapped(addr) && !l.an.insns.contains_key(&addr) {
                                    l.ann.data_defs.insert(addr, code);
                                    d += 1;
                                    recognized = true;
                                }
                            }
                        }
                    }
                    if let Some(arr) = v.get("string_records").and_then(|x| x.as_array()) {
                        for item in arr {
                            let Some(addr) = item.get("address").and_then(|x| x.as_u64()) else { continue };
                            if l.bin.is_mapped(addr) && !l.an.insns.contains_key(&addr) {
                                l.ann.data_defs.insert(addr, crate::analysis::DEF_STRING);
                                d += 1;
                                recognized = true;
                            }
                        }
                    }
                    if let Some(arr) = v.get("pointer_tables").or_else(|| v.get("pointer_table_records")).or_else(|| v.get("vtable_records")).and_then(|x| x.as_array()) {
                        let width = (l.bin.bitness() / 8) as u64;
                        let code = width as u8 | 0x80;
                        for item in arr {
                            let Some(addr) = item.get("addr").or_else(|| item.get("address")).and_then(|x| x.as_u64()) else { continue };
                            let Some(entries) = item.get("entries").or_else(|| item.get("targets")).and_then(|x| x.as_array()) else { continue };
                            for index in 0..entries.len() {
                                let slot = addr.saturating_add(index as u64 * width);
                                if l.bin.is_mapped(slot) {
                                    l.ann.data_defs.insert(slot, code);
                                    d += 1;
                                }
                            }
                            recognized = true;
                        }
                    }
                    if let Some(arr) = v.get("array_records").and_then(|x| x.as_array()) {
                        for item in arr {
                            let (Some(addr), Some(width), Some(count)) = (
                                item.get("address").and_then(|x| x.as_u64()),
                                item.get("element_size").and_then(|x| x.as_u64()),
                                item.get("count").and_then(|x| x.as_u64()),
                            ) else { continue };
                            if !(1..=8).contains(&width) || !(2..=1_000_000).contains(&count) { continue; }
                            let code = width as u8;
                            let mut added = 0usize;
                            for index in 0..count {
                                let slot = addr.saturating_add(index.saturating_mul(width));
                                if l.bin.is_mapped(slot) && !l.an.insns.contains_key(&slot) {
                                    l.ann.data_defs.insert(slot, code);
                                    added += 1;
                                }
                            }
                            if added > 0 { d += added; recognized = true; }
                        }
                    }
                    if let Some(arr) = v.get("applied_types").and_then(|x| x.as_array()) {
                        for item in arr {
                            if let (Some(addr), Some(ty)) = (item.get("addr").and_then(|x| x.as_u64()), item.get("type").and_then(|x| x.as_str())) {
                                if let Some(existing) = l.ann.applied.iter_mut().find(|(a, _)| *a == addr) { existing.1 = ty.to_string(); }
                                else { l.ann.applied.push((addr, ty.to_string())); }
                                recognized = true;
                            }
                        }
                    }
                    if let Some(arr) = v.get("types") {
                        if let Ok(types) = serde_json::from_value::<Vec<crate::types::StructDef>>(arr.clone()) {
                            for def in types {
                                if let Some(existing) = l.ann.structs.iter_mut().find(|x| x.name == def.name) { *existing = def; }
                                else { l.ann.structs.push(def); }
                                recognized = true;
                            }
                        }
                    }
                    if let Some(arr) = v.get("debug_type_records") {
                        if let Ok(types) = serde_json::from_value::<Vec<crate::types::StructDef>>(arr.clone()) {
                            for def in types {
                                if let Some(existing) = l.ann.structs.iter_mut().find(|x| x.name == def.name) { *existing = def; }
                                else { l.ann.structs.push(def); }
                                recognized = true;
                            }
                        }
                    }
                    if let Some(protos) = v.get("prototypes").and_then(|x| x.as_str()) {
                        l.ann.protos = protos.to_string();
                        crate::protos::set_user(&l.ann.protos);
                        recognized = true;
                    }
                    if let Some(arr) = v.get("debug_prototype_records").and_then(|x| x.as_array()) {
                        let recovered = arr.iter().filter_map(|item| item.get("text").and_then(|text| text.as_str())).collect::<Vec<_>>().join("\n");
                        if !recovered.is_empty() {
                            if !l.ann.protos.is_empty() { l.ann.protos.push('\n'); }
                            l.ann.protos.push_str(&recovered);
                            crate::protos::set_user(&l.ann.protos);
                            recognized = true;
                        }
                    }
                    for (addr, name) in json_named_records(&v) {
                        l.ann.names.insert(addr, name);
                        n += 1;
                        recognized = true;
                    }
                    if let Some(arr) = v.get("functions").or_else(|| v.get("function_records")).and_then(|x| x.as_array()) {
                        for item in arr {
                            let Some(addr) = item.get("start").and_then(|a| a.as_u64()) else { continue };
                            if !l.ann.functions.contains(&addr) { l.ann.functions.push(addr); f += 1; }
                        }
                        recognized = true;
                    }
                    if let Some(arr) = v.get("entry_records").and_then(|x| x.as_array()) {
                        for addr in arr.iter().filter_map(|item| item.as_u64()) {
                            if !l.ann.functions.contains(&addr) && l.bin.is_mapped(addr) { l.ann.functions.push(addr); f += 1; }
                        }
                        recognized = true;
                    }
                    if !recognized { self.logm(format!("That isn't a Lens notes file: {e}")); return; }
                }
            }
        } else {
            let (names, cmts, funcs) = parse_script(&text);
            for (a, s) in names { l.ann.names.insert(a, s); n += 1; }
            for (a, s) in cmts { l.ann.comments.insert(a, s); c += 1; }
            for a in funcs { if !l.ann.functions.contains(&a) && !l.an.functions.contains_key(&a) { l.ann.functions.push(a); f += 1; } }
        }
        let imported_patches = l.ann.patches.len().saturating_sub(patches_before);
        if !l.ann.patches.is_empty() {
            let mut patched = (*l.bin).clone();
            crate::patch::apply(&mut patched, &l.ann.patches);
            l.bin = std::sync::Arc::new(patched);
        }
        store::save_annotations(&l.bin.path, l.bin.file_size, &l.ann);
        l.refresh();
        self.logm(format!("Imported {n} names, {c} notes, {d} data definitions, {imported_patches} patches and {f} new functions."));
        if f > 0 || d > 0 || imported_patches > 0 { self.reanalyze(); }
    }
}
