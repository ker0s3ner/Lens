//! Colours. Code colours follow IDA's own palette (themes/default/theme.css, light and
//! os-dark-theme sections) with softer, more readable tones.

use eframe::egui::{self, Color32, CornerRadius, Stroke, Visuals};

#[derive(Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub bg: Color32,
    pub panel: Color32,
    pub panel_alt: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub faint: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub selection: Color32,
    pub hover_row: Color32,
    // code
    pub address: Color32,
    pub mnemonic: Color32,
    pub register: Color32,
    pub number: Color32,
    pub keyword: Color32,
    pub punct: Color32,
    pub func_name: Color32,
    pub label_name: Color32,
    pub data_name: Color32,
    pub import_name: Color32,
    pub string: Color32,
    pub comment: Color32,
    pub auto_comment: Color32,
    pub xref: Color32,
    pub segment: Color32,
    pub bytes: Color32,
    // graph edges (IDA: green = taken, red = not taken, blue = unconditional)
    pub edge_taken: Color32,
    pub edge_not: Color32,
    pub edge_always: Color32,
    pub block_bg: Color32,
    pub block_border: Color32,
    // navigation band
    pub nav_code: Color32,
    pub nav_import: Color32,
    pub nav_data: Color32,
    pub nav_string: Color32,
    pub nav_unexplored: Color32,
    pub nav_zero: Color32,
    pub nav_cursor: Color32,
}

fn hex(s: &str) -> Color32 {
    let v = u32::from_str_radix(s.trim_start_matches('#'), 16).unwrap_or(0);
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

/// Shared styling for the in-app menus and context menus.
pub fn menu_heading(ui: &mut egui::Ui, palette: &Palette, title: &str) {
    ui.add_space(3.0);
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(3.0, 13.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, CornerRadius::same(2), palette.accent);
        ui.label(egui::RichText::new(title).size(12.0).strong().color(palette.muted));
    });
    ui.add_space(2.0);
}

fn menu_focus(ui: &egui::Ui, palette: &Palette, response: &egui::Response) {
    if ui.memory(|memory| memory.has_focus(response.id)) && response.enabled() {
        ui.painter().rect_stroke(
            response.rect.shrink(1.0),
            CornerRadius::same(5),
            Stroke::new(1.5, palette.accent),
            egui::StrokeKind::Inside,
        );
    }
}

/// Mark the open top-level menu while keeping its text and hit area intact.
pub fn menu_bar_indicator(ui: &egui::Ui, palette: &Palette, response: &egui::Response, open: bool) {
    if open {
        let rect = response.rect;
        let inset = 6.0_f32.min(rect.width() / 4.0);
        let y = rect.bottom() - 1.0;
        ui.painter().line_segment(
            [egui::pos2(rect.left() + inset, y), egui::pos2(rect.right() - inset, y)],
            Stroke::new(2.0, palette.accent),
        );
    }
    menu_focus(ui, palette, response);
}

pub fn menu_entry(
    ui: &mut egui::Ui,
    palette: &Palette,
    label: &str,
    shortcut: Option<&str>,
    enabled: bool,
) -> bool {
    menu_entry_selected(ui, palette, label, shortcut, enabled, false)
}

pub fn menu_entry_selected(
    ui: &mut egui::Ui, palette: &Palette, label: &str, shortcut: Option<&str>,
    enabled: bool, selected: bool,
) -> bool {
    menu_entry_with_reason(ui, palette, label, shortcut, enabled, selected, None)
}

pub fn menu_entry_with_reason(
    ui: &mut egui::Ui, palette: &Palette, label: &str, shortcut: Option<&str>,
    enabled: bool, selected: bool, disabled_reason: Option<&str>,
) -> bool {
    menu_entry_with_focus(ui, palette, label, shortcut, enabled, selected, disabled_reason, false).0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MenuGlyph {
    File, Search, Edit, Bookmark, Navigate, View, Analysis, Settings, Assistant,
    Database, Code, Copy, Close, Refresh, Pointer, Table, Array, Data, Hex,
    Debugger, Breakpoint, Graph, Plugin, Terminal, Text, More,
}

fn menu_glyph(label: &str) -> MenuGlyph {
    let label = label.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|word| label.contains(word));
    let bare = label.trim_end_matches(['…', '.']).trim();
    if has(&["breakpoint"]) { MenuGlyph::Breakpoint }
    else if has(&["pointer table"]) { MenuGlyph::Table }
    else if bare == "pointer" || has(&["define pointer"]) { MenuGlyph::Pointer }
    else if has(&["array"]) { MenuGlyph::Array }
    else if bare == "data" || has(&["define data"]) { MenuGlyph::Data }
    else if has(&["show in hex"]) || bare == "hex" { MenuGlyph::Hex }
    else if has(&["debugger"]) { MenuGlyph::Debugger }
    else if has(&["call graph", "function map"]) { MenuGlyph::Graph }
    else if has(&["plugins"]) { MenuGlyph::Plugin }
    else if has(&["terminal", "console"]) { MenuGlyph::Terminal }
    else if bare == "string" { MenuGlyph::Text }
    else if has(&["close", "remove", "delete"]) { MenuGlyph::Close }
    else if has(&["copy", "clipboard"]) { MenuGlyph::Copy }
    else if has(&["database", "map file"]) { MenuGlyph::Database }
    else if has(&["re-analy", "refresh", "reload", "recognise"]) { MenuGlyph::Refresh }
    else if has(&["hex to code", "script", "code", "disassembl"]) { MenuGlyph::Code }
    else if has(&["bookmark", "mark"]) { MenuGlyph::Bookmark }
    else if has(&["search", "find", "list", "names", "strings", "imports", "exports"]) { MenuGlyph::Search }
    else if has(&["rename", "note", "comment", "undo", "redo", "edit", "patch"]) { MenuGlyph::Edit }
    else if has(&["settings", "preferences", "update", "prototypes", "structs"]) { MenuGlyph::Settings }
    else if has(&["assistant", "ask", "agent"]) { MenuGlyph::Assistant }
    else if has(&["open", "file", "export", "import", "save", "project", "reveal", "folder"]) { MenuGlyph::File }
    else if has(&["go to", "jump", "back", "forward", "navigate", "define", "sidebar"]) { MenuGlyph::Navigate }
    else if has(&["view", "graph", "listing", "outline", "pseudocode", "sections"]) { MenuGlyph::View }
    else if has(&["analysis", "debug", "function", "breakpoint", "signature", "type"]) { MenuGlyph::Analysis }
    else { MenuGlyph::More }
}

#[cfg(test)]
mod menu_glyph_tests {
    use super::{menu_glyph, MenuGlyph};

    #[test]
    fn common_actions_have_distinct_glyphs() {
        for (label, glyph) in [
            ("Pointer", MenuGlyph::Pointer),
            ("Pointer table", MenuGlyph::Table),
            ("Inferred array", MenuGlyph::Array),
            ("Data", MenuGlyph::Data),
            ("Show in hex", MenuGlyph::Hex),
            ("Debugger…", MenuGlyph::Debugger),
            ("Toggle breakpoint", MenuGlyph::Breakpoint),
            ("Call graph", MenuGlyph::Graph),
            ("Plugins", MenuGlyph::Plugin),
            ("String", MenuGlyph::Text),
            ("Open…", MenuGlyph::File),
            ("Search…", MenuGlyph::Search),
            ("Rename…", MenuGlyph::Edit),
            ("Bookmark", MenuGlyph::Bookmark),
            ("Database (JSON)…", MenuGlyph::Database),
            ("Copy SHA-256", MenuGlyph::Copy),
            ("Close program", MenuGlyph::Close),
            ("Re-analyse program", MenuGlyph::Refresh),
            ("Ask about this function", MenuGlyph::Assistant),
        ] {
            assert_eq!(menu_glyph(label), glyph, "{label}");
        }
    }
}

fn paint_menu_glyph(ui: &egui::Ui, rect: egui::Rect, label: &str, color: Color32) {
    let origin = egui::pos2(rect.left() + 8.0, rect.center().y - 7.0);
    let point = |x: f32, y: f32| origin + egui::vec2(x, y);
    let stroke = Stroke::new(1.35, color);
    let line = |points: &[(f32, f32)]| {
        for pair in points.windows(2) {
            ui.painter().line_segment([point(pair[0].0, pair[0].1), point(pair[1].0, pair[1].1)], stroke);
        }
    };
    match menu_glyph(label) {
        MenuGlyph::File => {
            line(&[(2., 4.), (6., 4.), (8., 6.), (13., 6.), (12., 12.), (2., 12.), (2., 4.)]);
            line(&[(2., 7.), (12., 7.)]);
        }
        MenuGlyph::Search => {
            ui.painter().circle_stroke(point(6., 6.), 4., stroke);
            line(&[(9., 9.), (13., 13.)]);
        }
        MenuGlyph::Edit => {
            line(&[(2., 12.), (3., 9.), (10., 2.), (13., 5.), (6., 12.), (2., 12.)]);
            line(&[(8., 4.), (11., 7.)]);
        }
        MenuGlyph::Bookmark => line(&[(3., 2.), (11., 2.), (11., 13.), (7., 10.), (3., 13.), (3., 2.)]),
        MenuGlyph::Navigate => {
            line(&[(2., 7.), (12., 7.), (8., 3.)]);
            line(&[(12., 7.), (8., 11.)]);
        }
        MenuGlyph::View => {
            line(&[(2., 3.), (12., 3.), (12., 11.), (2., 11.), (2., 3.)]);
            line(&[(6., 3.), (6., 11.)]);
        }
        MenuGlyph::Analysis => {
            line(&[(1., 9.), (4., 9.), (6., 4.), (9., 11.), (11., 6.), (13., 6.)]);
        }
        MenuGlyph::Settings => {
            for y in [3., 7., 11.] {
                line(&[(2., y), (12., y)]);
            }
            for (x, y) in [(5., 3.), (9., 7.), (6., 11.)] {
                ui.painter().circle_filled(point(x, y), 2., color);
            }
        }
        MenuGlyph::Assistant => {
            line(&[(7., 1.), (9., 5.), (13., 7.), (9., 9.), (7., 13.), (5., 9.), (1., 7.), (5., 5.), (7., 1.)]);
        }
        MenuGlyph::Database => {
            line(&[(2., 4.), (2., 11.), (4., 13.), (10., 13.), (12., 11.), (12., 4.)]);
            line(&[(2., 4.), (4., 2.), (10., 2.), (12., 4.), (10., 6.), (4., 6.), (2., 4.)]);
            line(&[(2., 8.), (4., 10.), (10., 10.), (12., 8.)]);
        }
        MenuGlyph::Code => {
            line(&[(5., 3.), (1., 7.), (5., 11.)]);
            line(&[(9., 3.), (13., 7.), (9., 11.)]);
        }
        MenuGlyph::Copy => {
            line(&[(5., 4.), (5., 2.), (12., 2.), (12., 10.), (10., 10.)]);
            line(&[(2., 5.), (9., 5.), (9., 13.), (2., 13.), (2., 5.)]);
        }
        MenuGlyph::Close => {
            line(&[(3., 3.), (11., 11.)]);
            line(&[(11., 3.), (3., 11.)]);
        }
        MenuGlyph::Refresh => {
            line(&[(12., 5.), (10., 2.), (5., 2.), (2., 5.), (2., 10.), (5., 13.), (10., 13.), (12., 10.)]);
            line(&[(9., 5.), (12., 5.), (12., 2.)]);
        }
        MenuGlyph::Pointer => {
            line(&[(2., 11.), (11., 2.), (6., 2.)]);
            line(&[(11., 2.), (11., 7.)]);
            ui.painter().circle_stroke(point(3., 11.), 2., stroke);
        }
        MenuGlyph::Table => {
            line(&[(2., 3.), (12., 3.), (12., 12.), (2., 12.), (2., 3.)]);
            line(&[(2., 6.), (12., 6.)]);
            line(&[(6., 6.), (6., 12.)]);
            line(&[(9., 6.), (9., 12.)]);
        }
        MenuGlyph::Array => {
            line(&[(4., 2.), (2., 2.), (2., 12.), (4., 12.)]);
            line(&[(10., 2.), (12., 2.), (12., 12.), (10., 12.)]);
            for x in [5., 8.] { ui.painter().circle_filled(point(x, 7.), 1., color); }
        }
        MenuGlyph::Data => {
            line(&[(3., 2.), (10., 2.), (12., 4.), (12., 12.), (3., 12.), (3., 2.)]);
            line(&[(5., 6.), (10., 6.)]);
            line(&[(5., 9.), (10., 9.)]);
        }
        MenuGlyph::Hex => {
            line(&[(3., 2.), (3., 12.)]); line(&[(8., 2.), (8., 12.)]);
            line(&[(3., 7.), (8., 7.)]); line(&[(11., 4.), (13., 4.)]);
            line(&[(11., 10.), (13., 10.)]);
        }
        MenuGlyph::Debugger => {
            ui.painter().circle_stroke(point(7., 7.), 4., stroke);
            line(&[(7., 1.), (7., 4.)]); line(&[(7., 10.), (7., 13.)]);
            line(&[(1., 7.), (4., 7.)]); line(&[(10., 7.), (13., 7.)]);
        }
        MenuGlyph::Breakpoint => {
            line(&[(5., 2.), (9., 2.), (12., 5.), (12., 9.), (9., 12.),
                   (5., 12.), (2., 9.), (2., 5.), (5., 2.)]);
            ui.painter().circle_filled(point(7., 7.), 2., color);
        }
        MenuGlyph::Graph => {
            line(&[(7., 4.), (7., 7.), (3., 10.)]); line(&[(7., 7.), (11., 10.)]);
            for (x, y) in [(7., 2.), (3., 12.), (11., 12.)] {
                ui.painter().circle_stroke(point(x, y), 1.8, stroke);
            }
        }
        MenuGlyph::Plugin => {
            line(&[(3., 5.), (5., 5.), (5., 2.), (8., 2.), (8., 5.), (12., 5.),
                   (12., 9.), (9., 9.), (9., 12.), (3., 12.), (3., 5.)]);
        }
        MenuGlyph::Terminal => {
            line(&[(2., 3.), (12., 3.), (12., 12.), (2., 12.), (2., 3.)]);
            line(&[(4., 5.), (7., 7.), (4., 9.)]); line(&[(8., 9.), (10., 9.)]);
        }
        MenuGlyph::Text => {
            line(&[(2., 3.), (12., 3.)]); line(&[(7., 3.), (7., 12.)]);
            line(&[(5., 12.), (9., 12.)]);
        }
        MenuGlyph::More => {
            for x in [3., 7., 11.] { ui.painter().circle_filled(point(x, 7.), 1.3, color); }
        }
    }
}

/// Render an entry and optionally focus it without activating its action.
pub fn menu_entry_with_focus(
    ui: &mut egui::Ui, palette: &Palette, label: &str, shortcut: Option<&str>,
    enabled: bool, selected: bool, disabled_reason: Option<&str>, focus: bool,
) -> (bool, bool) {
    ui.scope(|ui| {
        ui.set_min_width(268.0);
        // Disabled widgets already receive an opacity reduction from egui.
        // Use the normal text color before that reduction for legibility.
        if !enabled {
            ui.visuals_mut().disabled_alpha = 0.65;
        }
        let hovered = &mut ui.visuals_mut().widgets.hovered;
        hovered.bg_fill = palette.accent_soft;
        hovered.weak_bg_fill = palette.accent_soft;
        hovered.fg_stroke = Stroke::new(1.0, palette.accent);
        hovered.corner_radius = CornerRadius::same(5);
        let active = &mut ui.visuals_mut().widgets.active;
        active.bg_fill = palette.accent_soft;
        active.weak_bg_fill = palette.accent_soft;
        active.bg_stroke = Stroke::new(1.0, palette.accent);
        active.corner_radius = CornerRadius::same(5);
        ui.visuals_mut().selection.bg_fill = palette.accent_soft;
        ui.visuals_mut().selection.stroke = Stroke::new(1.0, palette.accent);
        // Keep a consistent gutter so selected views remain easy to scan.
        let mut label_job = egui::text::LayoutJob::default();
        let marker = egui::TextFormat {
            font_id: egui::FontId::monospace(13.0),
            color: palette.accent,
            ..Default::default()
        };
        label_job.append("    ", 0.0, marker);
        label_job.append(label, 0.0, egui::TextFormat {
            font_id: egui::FontId::proportional(14.0),
            color: palette.text,
            ..Default::default()
        });
        let mut button = egui::Button::new(label_job)
            .frame(true).frame_when_inactive(selected).selected(selected).min_size(egui::vec2(268.0, 30.0));
        if selected {
            button = button.frame(true).fill(palette.accent_soft)
                .stroke(Stroke::new(1.0, palette.accent)).corner_radius(5);
        }
        if let Some(shortcut) = shortcut.filter(|s| !s.is_empty()) {
            button = button.shortcut_text(egui::RichText::new(crate::custom::display_spec(shortcut)).size(12.5)
                .color(if enabled { palette.muted } else { palette.text }));
        }
        let response = ui.add_enabled(enabled, button);
        if focus && enabled {
            response.request_focus();
        }
        menu_focus(ui, palette, &response);
        if response.gained_focus() {
            response.scroll_to_me(Some(egui::Align::Center));
        }
        if selected {
            let origin = egui::pos2(response.rect.left() + 5.0, response.rect.center().y);
            let stroke = Stroke::new(1.7, palette.accent);
            ui.painter().line_segment([origin + egui::vec2(0.0, 0.0), origin + egui::vec2(3.0, 3.0)], stroke);
            ui.painter().line_segment([origin + egui::vec2(3.0, 3.0), origin + egui::vec2(9.0, -4.0)], stroke);
        } else {
            paint_menu_glyph(ui, response.rect, label, if enabled { palette.muted } else { palette.muted.gamma_multiply(0.65) });
        }
        let response = if let Some(reason) = disabled_reason {
            response.on_disabled_hover_text(reason)
        } else { response };
        (response.clicked(), ui.memory(|memory| memory.has_focus(response.id)))
    }).inner
}

pub fn menu_submenu<R>(ui: &mut egui::Ui, palette: &Palette, label: &str,
    contents: impl FnOnce(&mut egui::Ui) -> R) {
    menu_submenu_requested(ui, palette, label, false, 0, contents);
}

pub fn menu_scroll_style(ui: &mut egui::Ui, palette: &Palette) {
    let scroll = &mut ui.spacing_mut().scroll;
    scroll.floating = false;
    scroll.foreground_color = false;
    scroll.bar_width = 6.0;
    scroll.bar_inner_margin = 4.0;
    scroll.bar_outer_margin = 2.0;
    let visuals = ui.visuals_mut();
    visuals.extreme_bg_color = palette.panel_alt;
    visuals.widgets.inactive.bg_fill = palette.muted;
    visuals.widgets.inactive.corner_radius = CornerRadius::same(4);
    visuals.widgets.hovered.bg_fill = palette.accent;
    visuals.widgets.active.bg_fill = palette.accent;
}

/// Open a submenu on request and report whether it is currently visible.
pub fn menu_submenu_requested<R>(ui: &mut egui::Ui, palette: &Palette, label: &str,
    requested: bool, rows: usize, contents: impl FnOnce(&mut egui::Ui) -> R) -> bool {
    ui.scope(|ui| {
        let hovered = &mut ui.visuals_mut().widgets.hovered;
        hovered.bg_fill = palette.accent_soft;
        hovered.weak_bg_fill = palette.accent_soft;
        hovered.fg_stroke = Stroke::new(1.0, palette.accent);
        hovered.corner_radius = CornerRadius::same(5);
        let mut label_job = egui::text::LayoutJob::default();
        label_job.append("    ", 0.0, egui::TextFormat {
            font_id: egui::FontId::monospace(13.0), ..Default::default()
        });
        label_job.append(label, 0.0, egui::TextFormat {
            font_id: egui::FontId::proportional(14.0), color: palette.text, ..Default::default()
        });
        let button = egui::Button::new(label_job)
            .right_text(egui::menu::SubMenuButton::arrow_atom(Some(palette.muted)))
            .frame(true).frame_when_inactive(false).min_size(egui::vec2(268.0, 30.0));
        if requested {
            let id = egui::menu::SubMenu::id_from_widget_id(ui.next_auto_id());
            egui::menu::MenuState::mark_shown(ui.ctx(), id);
            egui::menu::MenuState::from_ui(ui, |state, _| state.open_item = Some(id));
        }
        let (response, popup) = egui::menu::SubMenuButton::from_button(button).ui(ui, |ui| {
            // Plugin and assistant lists can grow beyond the viewport.
            // Keep their final entries reachable on small windows.
            let viewport = ui.ctx().viewport_rect();
            let height = (viewport.bottom() - ui.cursor().top() - 12.0)
                .min(viewport.height() * 0.72).max(100.0);
            // Rows include the 30-point button and the menu's item spacing.
            // Reserve room for the heading, separator and popup padding too.
            let content_height = rows as f32 * 36.0 + 66.0;
            if rows > 0 { ui.set_min_height(content_height.min(height)); }
            let scrollbars = if content_height > height {
                menu_scroll_style(ui, palette);
                egui::scroll_area::ScrollBarVisibility::AlwaysVisible
            } else { egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded };
            egui::ScrollArea::vertical().max_height(height)
                .min_scrolled_height(content_height.min(height))
                .scroll_bar_visibility(scrollbars).auto_shrink([true, true])
                .show(ui, |ui| {
                    ui.set_min_width(268.0);
                    menu_heading(ui, palette, &label.to_uppercase());
                    ui.separator();
                    contents(ui)
                });
        });
        paint_menu_glyph(ui, response.rect, label, palette.muted);
        menu_focus(ui, palette, &response);
        if requested && popup.is_none() { ui.ctx().request_repaint(); }
        popup.is_some()
    }).inner
}

impl Palette {
    pub fn light() -> Self {
        Palette {
            dark: false,
            bg: hex("#F4F5F7"),
            panel: hex("#FFFFFF"),
            panel_alt: hex("#F8F9FB"),
            border: hex("#E2E5EA"),
            text: hex("#1E2330"),
            muted: hex("#6B7383"),
            faint: hex("#A3A9B5"),
            accent: hex("#3563E9"),
            accent_soft: hex("#E8EEFD"),
            selection: hex("#FFF1C9"),
            hover_row: hex("#F3F5F9"),
            address: hex("#9AA1AD"),
            mnemonic: hex("#1A2766"),
            register: hex("#2D5F8B"),
            number: hex("#13855A"),
            keyword: hex("#6E7684"),
            punct: hex("#465068"),
            func_name: hex("#2F5BEA"),
            label_name: hex("#2F5BEA"),
            data_name: hex("#3B54C4"),
            import_name: hex("#C0268C"),
            string: hex("#13855A"),
            comment: hex("#2F5BEA"),
            auto_comment: hex("#8C93A0"),
            xref: hex("#13855A"),
            segment: hex("#8A7A16"),
            bytes: hex("#5B6475"),
            edge_taken: hex("#1E9E5A"),
            edge_not: hex("#D64545"),
            edge_always: hex("#3563E9"),
            block_bg: hex("#FFFFFF"),
            block_border: hex("#C9CED8"),
            nav_code: hex("#4C7BF0"),
            nav_import: hex("#E05BB5"),
            nav_data: hex("#A0A7B4"),
            nav_string: hex("#5BB98B"),
            nav_unexplored: hex("#C9B55C"),
            nav_zero: hex("#E7E9EE"),
            nav_cursor: hex("#F5A623"),
        }
    }

    pub fn dark() -> Self {
        Palette {
            dark: true,
            bg: hex("#17181B"),
            panel: hex("#1F2024"),
            panel_alt: hex("#24262B"),
            border: hex("#33363D"),
            text: hex("#DADCE1"),
            muted: hex("#8B909A"),
            faint: hex("#5B6069"),
            accent: hex("#6E95FF"),
            accent_soft: hex("#263252"),
            selection: hex("#4A3F1E"),
            hover_row: hex("#26282E"),
            address: hex("#6A707B"),
            mnemonic: hex("#EDEDED"),
            register: hex("#7DB8B8"),
            number: hex("#E08A6A"),
            keyword: hex("#9DA1A8"),
            punct: hex("#B9BCC2"),
            func_name: hex("#F2C94C"),
            label_name: hex("#F2C94C"),
            data_name: hex("#E6E6B8"),
            import_name: hex("#F07CE8"),
            string: hex("#8FD460"),
            comment: hex("#F3B6E4"),
            auto_comment: hex("#727780"),
            xref: hex("#F0B08A"),
            segment: hex("#E8E58A"),
            bytes: hex("#9AA0AA"),
            edge_taken: hex("#4CC27E"),
            edge_not: hex("#EF6B6B"),
            edge_always: hex("#6E95FF"),
            block_bg: hex("#232529"),
            block_border: hex("#3D414A"),
            nav_code: hex("#5C86F5"),
            nav_import: hex("#E76FC6"),
            nav_data: hex("#7F8590"),
            nav_string: hex("#5BB98B"),
            nav_unexplored: hex("#A8943F"),
            nav_zero: hex("#2C2E33"),
            nav_cursor: hex("#F5A623"),
        }
    }
}

pub fn apply(ctx: &egui::Context, p: &Palette) {
    let mut v = if p.dark { Visuals::dark() } else { Visuals::light() };
    v.panel_fill = p.panel;
    v.window_fill = p.panel;
    v.extreme_bg_color = p.panel_alt;
    v.faint_bg_color = p.panel_alt;
    v.override_text_color = Some(p.text);
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_corner_radius = CornerRadius::same(10);
    v.menu_corner_radius = CornerRadius::same(8);
    v.selection.bg_fill = p.accent_soft;
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.hyperlink_color = p.accent;
    let r = CornerRadius::same(6);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.noninteractive.bg_fill = p.panel_alt;
    v.widgets.noninteractive.weak_bg_fill = p.panel_alt;
    v.widgets.noninteractive.corner_radius = r;
    v.widgets.inactive.corner_radius = r;
    v.widgets.hovered.corner_radius = r;
    v.widgets.active.corner_radius = r;
    v.widgets.open.corner_radius = r;
    v.widgets.inactive.weak_bg_fill = p.panel_alt;
    v.widgets.inactive.bg_fill = p.panel_alt;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.open.bg_fill = p.accent_soft;
    v.widgets.open.weak_bg_fill = p.accent_soft;
    v.widgets.open.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.hovered.bg_fill = p.accent_soft;
    v.widgets.hovered.weak_bg_fill = p.hover_row;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.faint);
    v.widgets.active.weak_bg_fill = p.accent_soft;
    v.popup_shadow.spread = 0;
    ctx.set_visuals(v);
    ctx.global_style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.button_padding = egui::vec2(10.0, 5.0);
        s.spacing.interact_size.y = 26.0;
    });
}
