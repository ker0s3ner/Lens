//! The native macOS menu bar (File, View, Navigate, Analysis, Assistant, Window, Help).

use crate::app::{Action, LensApp, Side, View};

#[cfg(target_os = "macos")]
mod imp {
    use muda::accelerator::{Accelerator, Code, Modifiers};
    use muda::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
    use crate::app::{Side, View};
    use std::collections::HashMap;

    pub struct MenuBar {
        _menu: Menu,
        items: HashMap<String, MenuItem>,
        selections: HashMap<String, CheckMenuItem>,
        selection_state: Option<(View, Side)>,
        enabled: HashMap<String, bool>,
        view_labels: Option<(bool, bool, bool)>,
        ai_sub: Submenu,
        ai_items: Vec<MenuItem>,
        plug_sub: Submenu,
        plug_items: Vec<MenuItem>,
    }

    fn item(id: &str, text: &str) -> MenuItem {
        let key = match id {
            "open" => Some(Code::KeyO),
            "settings" => Some(Code::Comma),
            "undo" => Some(Code::KeyZ),
            "redo" => Some(Code::KeyZ),
            "search" => Some(Code::KeyF),
            "palette" => Some(Code::KeyP),
            "assistant" => Some(Code::KeyL),
            _ => None,
        };
        let modifiers = Modifiers::SUPER | if id == "redo" { Modifiers::SHIFT } else { Modifiers::empty() };
        MenuItem::with_id(id, text, true, key.map(|key| Accelerator::new(Some(modifiers), key)))
    }

    fn add(sub: &Submenu, rows: &[(&str, &str)]) -> Vec<(String, MenuItem)> {
        let mut items = Vec::new();
        for (id, text) in rows {
            if id.is_empty() {
                let _ = sub.append(&PredefinedMenuItem::separator());
            } else {
                let entry = item(id, text);
                let _ = sub.append(&entry);
                items.push((id.to_string(), entry));
            }
        }
        items
    }

    fn add_selections(sub: &Submenu, rows: &[(&str, &str)], selections: &mut HashMap<String, CheckMenuItem>) {
        for (id, label) in rows {
            let entry = CheckMenuItem::with_id(*id, *label, true, false, None::<Accelerator>);
            let _ = sub.append(&entry);
            selections.insert(id.to_string(), entry);
        }
    }

    impl MenuBar {
        pub fn new() -> Self {
            let menu = Menu::new();
            let mut items = HashMap::new();
            let mut selections = HashMap::new();
            let app = Submenu::new("Lens", true);
            let _ = app.append(&PredefinedMenuItem::about(Some("About Lens"), None));
            let _ = app.append(&PredefinedMenuItem::separator());
            items.extend(add(&app, &[("settings", "Settings…"), ("update", "Check for Updates…"), ("", "")]));
            let _ = app.append(&PredefinedMenuItem::services(None));
            let _ = app.append(&PredefinedMenuItem::separator());
            let _ = app.append(&PredefinedMenuItem::hide(None));
            let _ = app.append(&PredefinedMenuItem::hide_others(None));
            let _ = app.append(&PredefinedMenuItem::show_all(None));
            let _ = app.append(&PredefinedMenuItem::separator());
            let _ = app.append(&PredefinedMenuItem::quit(None));
            let _ = menu.append(&app);

            let file = Submenu::new("File", true);
            items.extend(add(&file, &[
                ("open", "Open…"), ("save_project", "Save Project…"), ("add_project_file", "Add File to Project…"),
                ("", ""), ("hex_tool", "Hex to Code…"),
            ]));
            let exports = Submenu::new("Export", true);
            items.extend(add(&exports, &[
                ("export_notes", "Names and Notes…"), ("export_c", "Pseudocode…"), ("export_asm", "Listing (.asm)…"),
                ("export_json", "Database (JSON)…"), ("export_map", "Map File…"), ("export_dot", "Call Graph (.dot)…"),
                ("", ""), ("export_idc", "IDA Script (.idc)…"), ("export_ghidra", "Ghidra Script (.py)…"),
            ]));
            let _ = file.append(&exports);
            items.extend(add(&file, &[
                ("import", "Import Names and Notes…"), ("", ""), ("reveal", "Show in Finder"),
                ("hash", "Copy SHA-256"), ("close", "Close Program"),
            ]));
            let _ = menu.append(&file);

            let edit = Submenu::new("Edit", true);
            items.extend(add(&edit, &[("undo", "Undo"), ("redo", "Redo")]));
            let _ = edit.append(&PredefinedMenuItem::separator());
            let _ = edit.append(&PredefinedMenuItem::cut(None));
            let _ = edit.append(&PredefinedMenuItem::copy(None));
            let _ = edit.append(&PredefinedMenuItem::paste(None));
            let _ = edit.append(&PredefinedMenuItem::select_all(None));
            let _ = menu.append(&edit);

            let view = Submenu::new("View", true);
            add_selections(&view, &[
                ("graph", "Graph / Listing"), ("pseudo", "Pseudocode"), ("hex", "Hex"), ("calls", "Call Graph"), ("map", "Function Map"), ("overview", "Overview"),
            ], &mut selections);
            items.extend(add(&view, &[
                ("", ""),
                ("inspector", "Show / Hide Outline"), ("log", "Show / Hide Messages"), ("theme", "Switch Light / Dark"),
            ]));
            let _ = view.append(&PredefinedMenuItem::separator());
            let _ = view.append(&PredefinedMenuItem::fullscreen(None));
            let _ = menu.append(&view);

            let nav = Submenu::new("Navigate", true);
            items.extend(add(&nav, &[
                ("jump", "Go to Address or Name…"), ("back", "Back"), ("forward", "Forward"), ("", ""),
                ("search", "Search…"), ("palette", "Command Palette…"), ("xrefs", "Who Uses This"),
            ]));
            let annotate = Submenu::new("Annotate", true);
            items.extend(add(&annotate, &[("rename", "Rename"), ("comment", "Add Note"), ("mark", "Bookmark")]));
            let _ = nav.append(&annotate);
            let define = Submenu::new("Define", true);
            items.extend(add(&define, &[("make_func", "Function"), ("data", "Data"), ("pointer", "Pointer"),
                ("table", "Pointer Table"), ("array", "Inferred Array"), ("ascii", "String"), ("undef", "Undefine")]));
            let _ = nav.append(&define);
            items.extend(add(&nav, &[("", "")]));
            let sidebar = Submenu::new("Sidebar", true);
            add_selections(&sidebar, &[("side_funcs", "Functions"), ("side_strings", "Strings"),
                ("side_imports", "Imports"), ("side_exports", "Exports"), ("side_names", "Names"),
                ("side_marks", "Bookmarks"), ("side_segs", "Sections")], &mut selections);
            let _ = nav.append(&sidebar);
            let _ = menu.append(&nav);

            let tools = Submenu::new("Analysis", true);
            items.extend(add(&tools, &[
                ("lists", "Lists (Names, Imports, Exports)…"), ("protos", "Function Prototypes…"), ("diff", "Compare With Another Program…"), ("", ""), ("patches", "Patch Bytes…"), ("structs", "Structs…"), ("debugger", "Debugger…"), ("breakpoint", "Toggle Breakpoint"), ("", ""),
                ("script", "Script…"),
            ]));
            let plug_sub = Submenu::new("Plugins", true);
            let _ = tools.append(&plug_sub);
            items.extend(add(&tools, &[("", ""), ("learn_sigs", "Learn Signatures From a File…"), ("apply_sigs", "Recognise Library Functions"), ("reanalyze", "Re-analyse Program")]));
            let _ = menu.append(&tools);

            let ai = Submenu::new("Assistant", true);
            items.extend(add(&ai, &[("assistant", "Assistant Panel…")]));
            let ai_sub = Submenu::new("Ask About This Function", true);
            let _ = ai.append(&ai_sub);
            let _ = ai.append(&PredefinedMenuItem::separator());
            items.extend(add(&ai, &[("ai_settings", "Assistant Settings…")]));
            let _ = menu.append(&ai);

            let win = Submenu::new("Window", true);
            let _ = win.append(&PredefinedMenuItem::minimize(None));
            let _ = win.append(&PredefinedMenuItem::maximize(None));
            let _ = menu.append(&win);
            win.set_as_windows_menu_for_nsapp();

            let help = Submenu::new("Help", true);
            items.extend(add(&help, &[("notes", "What's New"), ("docs", "Lens Documentation"), ("releases", "All Releases on GitHub"), ("history", "Version History"), ("roadmap", "Roadmap"), ("issues", "Report a Problem")]));
            let _ = menu.append(&help);
            help.set_as_help_menu_for_nsapp();

            menu.init_for_nsapp();
            MenuBar { _menu: menu, items, selections, selection_state: None, enabled: HashMap::new(), view_labels: None, ai_sub, ai_items: vec![], plug_sub, plug_items: vec![] }
        }

        /// Rebuilds the assistant and plugin lists.
        pub fn refresh(&mut self, assistants: &[(usize, String)], plugins: &[String], keys: &HashMap<String, String>) {
            self.enabled.remove("__assistant_function_state");
            self.enabled.remove("__plugin_program_state");
            let accelerator = |id: &str| {
                let spec = crate::custom::spec(keys, id);
                // Plain keys belong to the analysis view and must remain
                // available to text fields and other window controls.
                spec.contains('+').then(|| spec.parse::<Accelerator>().ok()).flatten()
            };
            for &(id, _, _) in crate::custom::BINDINGS {
                if let Some(item) = self.items.get(id) {
                    let _ = item.set_accelerator(accelerator(id));
                }
                if let Some(item) = self.selections.get(id) {
                    let _ = item.set_accelerator(accelerator(id));
                }
            }
            for i in self.ai_items.drain(..) { let _ = self.ai_sub.remove(&i); }
            if assistants.is_empty() {
                let empty = MenuItem::with_id("none_ai", "No assistants enabled", false, None::<Accelerator>);
                let _ = self.ai_sub.append(&empty);
                self.ai_items.push(empty);
            }
            for (i, n) in assistants {
                let m = item(&format!("ai:{i}"), n);
                let _ = self.ai_sub.append(&m);
                self.ai_items.push(m);
            }
            for i in self.plug_items.drain(..) { let _ = self.plug_sub.remove(&i); }
            if plugins.is_empty() {
                let m = MenuItem::with_id("none", "No plugins installed", false, None::<Accelerator>);
                let _ = self.plug_sub.append(&m);
                self.plug_items.push(m);
            }
            for n in plugins {
                let m = item(&format!("plugin:{n}"), n);
                let _ = self.plug_sub.append(&m);
                self.plug_items.push(m);
            }
        }

        pub fn update_state(&mut self, loaded: bool, in_function: bool, back: bool, forward: bool, undo: bool, redo: bool,
            outline: bool, messages: bool, dark: bool, view: View, side: Side) {
            // Dynamic entries are rebuilt independently of the static menu items.
            if self.enabled.get("__assistant_function_state").copied() != Some(in_function) {
                for item in &self.ai_items {
                    item.set_enabled(in_function && item.id().0 != "none_ai");
                }
                self.enabled.insert("__assistant_function_state".into(), in_function);
            }
            if self.enabled.get("__plugin_program_state").copied() != Some(loaded) {
                for item in &self.plug_items { item.set_enabled(loaded && item.id().0 != "none"); }
                self.enabled.insert("__plugin_program_state".into(), loaded);
            }
            for (id, item) in &self.selections {
                let checked = match id.as_str() {
                    "graph" => matches!(view, View::Graph | View::Text),
                    "pseudo" => view == View::Pseudo,
                    "hex" => view == View::Hex,
                    "calls" => view == View::Calls,
                    "map" => view == View::Map,
                    "overview" => view == View::Overview,
                    "side_funcs" => side == Side::Functions,
                    "side_strings" => side == Side::Strings,
                    "side_imports" => side == Side::Imports,
                    "side_exports" => side == Side::Exports,
                    "side_names" => side == Side::Names,
                    "side_marks" => side == Side::Marks,
                    "side_segs" => side == Side::Segments,
                    _ => false,
                };
                if self.selection_state != Some((view, side)) { item.set_checked(checked); }
                let enabled = loaded && (!matches!(id.as_str(), "graph" | "pseudo" | "calls") || in_function);
                if self.enabled.get(id).copied() != Some(enabled) {
                    self.enabled.insert(id.clone(), enabled);
                    item.set_enabled(enabled);
                }
            }
            self.selection_state = Some((view, side));
            if self.view_labels != Some((outline, messages, dark)) {
                for (id, label) in [
                    ("inspector", if outline { "Hide Outline" } else { "Show Outline" }),
                    ("log", if messages { "Hide Messages" } else { "Show Messages" }),
                    ("theme", if dark { "Switch to Light Mode" } else { "Switch to Dark Mode" }),
                ] {
                    if let Some(item) = self.items.get(id) { item.set_text(label); }
                }
                self.view_labels = Some((outline, messages, dark));
            }
            for (id, item) in &self.items {
                let enabled = match id.as_str() {
                    "back" => back,
                    "forward" => forward,
                    "undo" => undo,
                    "redo" => redo,
                    "graph" | "pseudo" | "calls" => loaded && in_function,
                    "save_project" | "add_project_file" | "export_notes" | "export_c" | "export_asm"
                    | "export_json" | "export_map" | "export_dot" | "export_idc" | "export_ghidra"
                    | "import" | "reveal" | "hash" | "close" | "hex"
                    | "map" | "overview" | "jump" | "search" | "xrefs" | "rename" | "comment" | "mark"
                    | "make_func" | "data" | "pointer" | "table" | "array" | "ascii" | "undef" | "side_funcs" | "side_strings"
                    | "side_imports" | "side_exports" | "side_names" | "side_marks" | "side_segs"
                    | "lists" | "protos" | "diff" | "patches"
                    | "structs" | "debugger" | "breakpoint" | "script" | "learn_sigs" | "apply_sigs"
                    | "reanalyze" => loaded,
                    _ => true,
                };
                if self.enabled.get(id).copied() != Some(enabled) {
                    self.enabled.insert(id.clone(), enabled);
                    item.set_enabled(enabled);
                }
            }
        }

        pub fn poll(&self) -> Vec<String> {
            let mut v = vec![];
            while let Ok(e) = MenuEvent::receiver().try_recv() {
                v.push(e.id().0.clone());
            }
            v
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    pub struct MenuBar;
    impl MenuBar {
        pub fn new() -> Self { MenuBar }
        pub fn refresh(&mut self, _: &[(usize, String)], _: &[String], _: &std::collections::HashMap<String, String>) {}
        pub fn update_state(&mut self, _: bool, _: bool, _: bool, _: bool, _: bool, _: bool, _: bool, _: bool, _: bool, _: crate::app::View, _: crate::app::Side) {}
        pub fn poll(&self) -> Vec<String> { vec![] }
    }
}

pub use imp::MenuBar;

impl LensApp {
    pub fn menu_refresh(&mut self) {
        let plugs: Vec<String> = crate::script::list_plugins().into_iter().map(|(n, _)| n).collect();
        let enabled: Vec<(usize, String)> = self.prefs.integrations.iter().enumerate().filter(|(_, i)| i.enabled).map(|(i, it)| (i, it.name.clone())).collect();
        if let Some(m) = &mut self.menu {
            m.refresh(&enabled, &plugs, &self.prefs.keys);
        }
    }

    pub fn poll_menu(&mut self) {
        let loaded = self.loaded().is_some();
        let in_function = self.loaded().is_some_and(|l| l.an.function_containing(self.nav.cursor).is_some());
        let back = self.hist_pos > 0;
        let forward = self.hist_pos + 1 < self.history.len();
        let outline = self.outline_visible();
        if let Some(menu) = &mut self.menu {
            menu.update_state(loaded, in_function, back, forward, self.undo.can_undo(), self.undo.can_redo(),
                outline, self.show_log, self.prefs.dark, self.nav.view, self.nav.side);
        }
        let ids = match &self.menu { Some(m) => m.poll(), None => return };
        let cur = self.nav.cursor;
        for id in ids {
            let a = match id.as_str() {
                "settings" | "ai_settings" => {
                    if id == "ai_settings" { self.sui.tab = 3; }
                    Action::Settings
                }
                "update" => Action::CheckUpdate,
                "open" => Action::OpenDialog,
                "save_project" => Action::SaveProject,
                "add_project_file" => Action::AddProjectFile,
                "hex_tool" => Action::HexTool,
                "export_notes" => Action::ExportNotes,
                "export_c" => Action::ExportC,
                "reveal" => Action::Reveal,
                "hash" => Action::CopyHash,
                "close" => Action::Close,
                "graph" => Action::ToggleGraph,
                "pseudo" => Action::SetView(View::Pseudo),
                "hex" => Action::SetView(View::Hex),
                "calls" => Action::SetView(View::Calls),
                "map" => Action::SetView(View::Map),
                "overview" => Action::SetView(View::Overview),
                "inspector" => Action::ToggleInspector,
                "log" => Action::ToggleLog,
                "theme" => Action::ToggleTheme,
                "jump" => Action::Jump,
                "back" => Action::Back,
                "forward" => Action::Forward,
                "search" => Action::Search,
                "palette" => Action::Palette,
                "rename" => Action::Rename(cur),
                "comment" => Action::Comment(cur),
                "mark" => Action::Mark(cur),
                "xrefs" => Action::Xrefs(cur),
                "make_func" => Action::MakeFunction(cur),
                "data" => Action::DefineData(cur, crate::app::DataDef::Cycle),
                "pointer" => Action::DefineData(cur, crate::app::DataDef::Pointer),
                "table" => Action::DefinePointerTable(cur),
                "array" => Action::DefineArray(cur),
                "ascii" => Action::DefineData(cur, crate::app::DataDef::Str),
                "undef" => Action::DefineData(cur, crate::app::DataDef::Undefine),
                "side_funcs" => Action::SetSide(Side::Functions),
                "side_strings" => Action::SetSide(Side::Strings),
                "side_imports" => Action::SetSide(Side::Imports),
                "side_exports" => Action::SetSide(Side::Exports),
                "side_names" => Action::SetSide(Side::Names),
                "side_marks" => Action::SetSide(Side::Marks),
                "side_segs" => Action::SetSide(Side::Segments),
                "import" => Action::Import,
                "undo" => Action::Undo,
                "redo" => Action::Redo,
                "lists" => Action::Lists,
                "protos" => Action::Protos,
                "diff" => Action::Diff,
                "export_idc" => Action::Export(crate::ida::ExportKind::Idc),
                "export_ghidra" => Action::Export(crate::ida::ExportKind::Ghidra),
                "export_json" => Action::Export(crate::ida::ExportKind::Json),
                "export_asm" => Action::Export(crate::ida::ExportKind::Asm),
                "export_dot" => Action::Export(crate::ida::ExportKind::Dot),
                "export_map" => Action::Export(crate::ida::ExportKind::Map),
                "patches" => Action::Patches,
                "structs" => Action::Structs,
                "debugger" => Action::Debugger,
                "breakpoint" => Action::ToggleBreakpoint(cur),
                "script" => Action::Script,
                "learn_sigs" => Action::LearnSigs,
                "apply_sigs" => Action::ApplySigs,
                "reanalyze" => Action::Reanalyze,
                "assistant" => Action::Assistant,
                "docs" => Action::OpenUrl("https://ker0s3ner.github.io/Lens/docs.html".into()),
                "notes" => Action::ReleaseNotes,
                "releases" => Action::OpenUrl("https://github.com/ker0s3ner/Lens/releases".into()),
                "history" => Action::OpenUrl("https://ker0s3ner.github.io/Lens/releases.html".into()),
                "roadmap" => Action::OpenUrl("https://github.com/ker0s3ner/Lens/blob/main/ROADMAP.md".into()),
                "issues" => Action::OpenUrl("https://github.com/ker0s3ner/Lens/issues".into()),
                s if s.starts_with("ai:") => match s[3..].parse::<usize>() {
                    Ok(i) => Action::AskAi(i),
                    Err(_) => continue,
                },
                s if s.starts_with("plugin:") => Action::RunPlugin(s[7..].to_string()),
                _ => continue,
            };
            self.actions.push(a);
        }
    }
}
