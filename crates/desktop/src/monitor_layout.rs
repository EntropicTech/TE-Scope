use crate::{
    monitor_cards::{
        CATEGORIES, Card, CardMove, DragSurface, card_drop, drag_grip, scroll_during_drag,
    },
    preferences::write_json,
    telemetry_profiles::{OptionalMetrics, Profile},
    theme,
};
use eframe::egui;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};

const MAX_LAYOUT_BYTES: u64 = 128 * 1024;
const NAME_LIMIT: usize = 48;
const SCHEMA: u32 = 2;

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arrangement {
    #[default]
    Stacked,
    Grid,
}

#[derive(Clone, Serialize, Deserialize)]
struct Template {
    id: u32,
    name: String,
    arrangement: Arrangement,
    #[serde(deserialize_with = "read_cards")]
    cards: Vec<Card>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Library {
    schema: u32,
    active: Option<u32>,
    templates: Vec<Template>,
}

fn starter(id: u32) -> Option<(String, Vec<Card>)> {
    let profile = match id {
        1 => Profile::Default,
        2 => Profile::Gaming,
        3 => Profile::Undervolt,
        4 => return Some(("GPU Underclock".into(), Card::UNDERCLOCK.into())),
        _ => return None,
    };
    Some((profile.label().into(), Card::for_profile(profile).into()))
}

impl Default for Library {
    fn default() -> Self {
        Self {
            schema: SCHEMA,
            active: None,
            templates: (1..=4)
                .filter_map(|id| {
                    let (name, cards) = starter(id)?;
                    Some(Template {
                        id,
                        name,
                        arrangement: Arrangement::Stacked,
                        cards,
                    })
                })
                .collect(),
        }
    }
}

impl Library {
    fn read(path: &Path) -> io::Result<Self> {
        let mut bytes = Vec::new();
        File::open(path)?
            .take(MAX_LAYOUT_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_LAYOUT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "The template file is too large.",
            ));
        }
        Self::decode(&bytes)
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let value: serde_json::Value = serde_json::from_slice(bytes)?;
        if let Some(schema) = value.get("schema") {
            if !matches!(schema.as_u64(), Some(1) | Some(2)) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "The template file uses an unsupported version.",
                ));
            }
            let mut stored: Self = serde_json::from_value(value)?;
            let mut ids = std::collections::HashSet::new();
            stored
                .templates
                .retain(|item| item.id > 0 && valid_name(&item.name) && ids.insert(item.id));
            if stored.templates.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "The template file contains no valid templates.",
                ));
            }
            if stored.schema == 1 {
                stored.upgrade_cpu_starters();
            }
            return Ok(stored);
        }
        #[derive(Deserialize)]
        struct Legacy {
            default: Option<Vec<serde_json::Value>>,
            gaming: Option<Vec<serde_json::Value>>,
            undervolt: Option<Vec<serde_json::Value>>,
        }
        let legacy: Legacy = serde_json::from_value(value)?;
        let mut library = Self::default();
        for (template, raw) in
            library
                .templates
                .iter_mut()
                .zip([legacy.default, legacy.gaming, legacy.undervolt])
        {
            if let Some(raw) = raw {
                let cards = unique_cards(&raw);
                if raw.is_empty() || !cards.is_empty() {
                    template.cards = cards;
                }
            }
        }
        library.upgrade_cpu_starters();
        Ok(library)
    }

    fn upgrade_cpu_starters(&mut self) {
        use Card::*;
        for template in &mut self.templates {
            let profile = match (template.id, template.cards.as_slice()) {
                (1, [Cpu, Ram, Gpu, Disk, Network]) => Profile::Default,
                (2, [Graphics, BusyCpu, Vram, Disk, Ram, Network]) => Profile::Gaming,
                _ => continue,
            };
            template.cards = Card::for_profile(profile).into();
        }
        self.schema = SCHEMA;
    }

    fn save(&self, path: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        if bytes.len() as u64 > MAX_LAYOUT_BYTES {
            return Err(io::Error::other(
                "The saved templates exceed the local storage limit.",
            ));
        }
        fs::create_dir_all(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        write_json(path, &bytes)
    }

    fn next_id(&self) -> u32 {
        let ids: std::collections::HashSet<_> = self.templates.iter().map(|item| item.id).collect();
        (5..)
            .find(|id| !ids.contains(id))
            .expect("bounded library has a free template ID")
    }
}

fn unique_cards(raw: &[serde_json::Value]) -> Vec<Card> {
    let mut cards = Vec::new();
    for value in raw {
        if let Ok(card) = Card::deserialize(value)
            && !cards.contains(&card)
        {
            cards.push(card);
        }
    }
    cards
}

fn read_cards<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<Card>, D::Error> {
    Ok(unique_cards(&Vec::deserialize(deserializer)?))
}

fn valid_name(name: &str) -> bool {
    let name = name.trim();
    !name.is_empty() && name.chars().count() <= NAME_LIMIT && !name.chars().any(char::is_control)
}

pub struct MonitorLayouts {
    path: Option<PathBuf>,
    library: Library,
    active: u32,
    draft: Option<Draft>,
    load_message: Option<String>,
    save_message: Option<String>,
}

struct Draft {
    template: Template,
    library_tab: bool,
    search: String,
    confirm_delete: bool,
}

impl Draft {
    fn new(template: Template) -> Self {
        let library_tab = template.cards.is_empty();
        Self {
            template,
            library_tab,
            search: String::new(),
            confirm_delete: false,
        }
    }
}

enum EditAction {
    Save,
    Cancel,
    Delete,
    Duplicate,
}

impl MonitorLayouts {
    pub fn load(profile: Profile) -> Self {
        let path = optimizer_windows::user_state_directory()
            .ok()
            .map(|directory| directory.join("telemetry-monitor-layout.json"));
        let (library, load_message) = match path.as_deref().map(Library::read) {
            Some(Ok(library)) => (library, None),
            Some(Err(error)) if error.kind() != io::ErrorKind::NotFound => (
                Library::default(),
                Some(format!(
                    "Saved templates could not be loaded. Showing starters. {error}"
                )),
            ),
            _ => (Library::default(), None),
        };
        let active = library
            .active
            .or_else(|| Some(profile.index() + 1))
            .filter(|id| library.templates.iter().any(|item| item.id == *id))
            .unwrap_or(library.templates[0].id);
        Self {
            path,
            library,
            active,
            draft: None,
            load_message,
            save_message: None,
        }
    }

    fn current(&self) -> &Template {
        self.library
            .templates
            .iter()
            .find(|item| item.id == self.active)
            .expect("active template exists")
    }

    pub fn cards(&self) -> &[Card] {
        &self.current().cards
    }

    pub fn stacked(&self) -> bool {
        self.current().arrangement == Arrangement::Stacked
    }

    pub fn metrics(&self) -> OptionalMetrics {
        let cards = self.cards();
        OptionalMetrics {
            vram: cards.contains(&Card::Vram),
            radeon: cards.iter().any(|card| matches!(card, Card::Sensor(_))),
            game: cards.iter().any(|card| card.game()),
        }
    }

    pub fn editing(&self) -> bool {
        self.draft.is_some()
    }

    pub fn header(&mut self, ui: &mut egui::Ui, focus_mode: &mut bool) -> bool {
        let active = self.active;
        let mut selected = active;
        let mut arrangement = self.current().arrangement;
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("monitor templates")
                .selected_text(&self.current().name)
                .width(148.0)
                .truncate()
                .show_ui(ui, |ui| selected = self.template_choices(ui))
                .response
                .on_hover_text("Choose a saved telemetry template");
            if ui.button("Edit cards…").clicked() {
                self.draft = Some(Draft::new(self.current().clone()));
                self.save_message = None;
            }
            if ui.button("New template…").clicked() {
                self.draft = Some(Draft::new(Template {
                    id: 0,
                    name: String::new(),
                    arrangement: Arrangement::Stacked,
                    cards: Vec::new(),
                }));
                self.save_message = None;
            }
        });
        ui.horizontal_wrapped(|ui| {
            arrangement_picker(ui, &mut arrangement);
            let fullscreen = ui.input(|input| input.viewport().fullscreen.unwrap_or(false));
            let label = if fullscreen {
                "Exit full screen"
            } else {
                "Full screen"
            };
            if ui.button(label).clicked()
                || (fullscreen
                    && !self.editing()
                    && ui.input_mut(|input| {
                        input.consume_key(egui::Modifiers::NONE, egui::Key::Escape)
                    }))
            {
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::Fullscreen(!fullscreen));
            }
            if ui
                .button("Focus mode")
                .on_hover_text(
                    "Hide the controls and title bar. Right-click the cards for templates and pinning. Drag the top margin to move or an edge to resize. Press Esc to exit.",
                )
                .clicked()
            {
                *focus_mode = true;
                ui.ctx().request_repaint();
            }
        });
        let changed = if selected != active {
            self.select_template(selected)
        } else if arrangement != self.current().arrangement {
            let mut next = self.library.clone();
            if let Some(template) = next.templates.iter_mut().find(|item| item.id == active) {
                template.arrangement = arrangement;
            }
            self.commit(next, active)
        } else {
            false
        };
        if !self.editing()
            && let Some(message) = self.save_message.as_ref().or(self.load_message.as_ref())
        {
            ui.colored_label(theme::palette(ui.ctx()).warning, message);
        }
        changed || self.editing()
    }

    pub fn pick_focus_template(&mut self, ui: &mut egui::Ui) -> bool {
        ui.strong("Templates");
        let selected = egui::ScrollArea::vertical()
            .max_height(152.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                self.template_choices(ui)
            })
            .inner;
        let changed = self.select_template(selected);
        if let Some(message) = &self.save_message {
            ui.colored_label(theme::palette(ui.ctx()).warning, message);
        }
        changed
    }

    fn template_choices(&self, ui: &mut egui::Ui) -> u32 {
        let mut selected = self.active;
        for item in &self.library.templates {
            ui.selectable_value(&mut selected, item.id, &item.name);
        }
        selected
    }

    fn select_template(&mut self, selected: u32) -> bool {
        selected != self.active && self.commit(self.library.clone(), selected)
    }

    pub fn reorder(&mut self, movement: CardMove) {
        let mut next = self.library.clone();
        if let Some(template) = next
            .templates
            .iter_mut()
            .find(|item| item.id == self.active)
            && movement.apply(&mut template.cards)
        {
            self.commit(next, self.active);
        }
    }

    fn commit(&mut self, mut next: Library, active: u32) -> bool {
        next.active = Some(active);
        let result = self
            .path
            .as_deref()
            .ok_or(io::Error::other("Local AppData is unavailable."))
            .and_then(|path| next.save(path));
        if let Err(error) = result {
            self.save_message = Some(format!("Could not save templates. {error}"));
            return false;
        }
        self.library = next;
        self.active = active;
        self.load_message = None;
        self.save_message = None;
        true
    }

    pub fn show_editor(&mut self, ctx: &egui::Context) {
        let Some(draft) = &mut self.draft else {
            return;
        };
        let may_delete = self.library.templates.len() > 1;
        let modal = egui::Modal::new(egui::Id::new("edit telemetry template")).show(ctx, |ui| {
            ui.set_width((ctx.screen_rect().width() - 44.0).clamp(260.0, 560.0));
            ui.heading(if draft.template.id == 0 {
                "New template"
            } else {
                "Edit template"
            });
            ui.horizontal(|ui| {
                let name = ui.label("Name");
                ui.add(
                    egui::TextEdit::singleline(&mut draft.template.name)
                        .char_limit(NAME_LIMIT)
                        .desired_width(186.0),
                )
                .labelled_by(name.id);
            });
            if let Some(message) = &self.save_message {
                ui.colored_label(theme::palette(ui.ctx()).warning, message);
            }
            ui.horizontal(|ui| {
                ui.selectable_value(&mut draft.library_tab, false, "Selected cards");
                ui.selectable_value(&mut draft.library_tab, true, "Card library");
            });
            if draft.library_tab {
                ui.add(
                    egui::TextEdit::singleline(&mut draft.search)
                        .hint_text("Search cards")
                        .char_limit(96)
                        .desired_width(f32::INFINITY),
                );
            } else {
                ui.horizontal(|ui| arrangement_picker(ui, &mut draft.template.arrangement));
            }
            egui::ScrollArea::vertical()
                .id_salt(("template cards", draft.library_tab))
                .auto_shrink([false, !draft.library_tab])
                .max_height(
                    (ctx.screen_rect().height() - if draft.confirm_delete { 230.0 } else { 193.0 })
                        .clamp(70.0, 390.0),
                )
                .show(ui, |ui| {
                    if draft.library_tab {
                        show_catalog(ui, draft);
                    } else {
                        show_selected(ui, &mut draft.template.cards);
                        scroll_during_drag(ui, DragSurface::Editor);
                    }
                });
            ui.separator();
            if draft.confirm_delete {
                ui.label("Remove this saved template?");
                return ui
                    .horizontal_wrapped(|ui| {
                        if ui.button("Remove template").clicked() {
                            return Some(EditAction::Delete);
                        }
                        if ui.button("Keep template").clicked() {
                            draft.confirm_delete = false;
                        }
                        None
                    })
                    .inner;
            }
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        valid_name(&draft.template.name),
                        theme::primary(ui, "Save template"),
                    )
                    .clicked()
                {
                    return Some(EditAction::Save);
                }
                if ui.button("Cancel").clicked() {
                    return Some(EditAction::Cancel);
                }
                if draft.template.id > 0 {
                    if ui.button("Duplicate…").clicked() {
                        return Some(EditAction::Duplicate);
                    }
                    if ui
                        .add_enabled(may_delete, egui::Button::new("Delete…"))
                        .clicked()
                    {
                        draft.confirm_delete = true;
                    }
                    if let Some((_, cards)) = starter(draft.template.id)
                        && ui.button("Restore starter").clicked()
                    {
                        draft.template.cards = cards;
                        draft.template.arrangement = Arrangement::Stacked;
                    }
                }
                None
            })
            .inner
        });
        match modal.inner {
            Some(EditAction::Save) => {
                let mut next = self.library.clone();
                let mut template = draft.template.clone();
                template.name = template.name.trim().to_owned();
                if let Some(existing) = next
                    .templates
                    .iter_mut()
                    .find(|item| item.id == template.id)
                {
                    let active = template.id;
                    *existing = template;
                    if self.commit(next, active) {
                        self.draft = None;
                    }
                } else {
                    template.id = next.next_id();
                    let active = template.id;
                    next.templates.push(template);
                    if self.commit(next, active) {
                        self.draft = None;
                    }
                }
            }
            Some(EditAction::Duplicate) => {
                draft.template.id = 0;
                draft.template.name = format!(
                    "Copy of {}",
                    draft
                        .template
                        .name
                        .chars()
                        .take(NAME_LIMIT - 8)
                        .collect::<String>()
                );
            }
            Some(EditAction::Delete) => {
                let mut next = self.library.clone();
                next.templates.retain(|item| item.id != draft.template.id);
                if let Some(active) = next.templates.first().map(|item| item.id)
                    && self.commit(next, active)
                {
                    self.draft = None;
                }
            }
            Some(EditAction::Cancel) => self.draft = None,
            None if modal.should_close() => self.draft = None,
            None => {}
        }
    }
}

fn arrangement_picker(ui: &mut egui::Ui, arrangement: &mut Arrangement) {
    ui.selectable_value(arrangement, Arrangement::Stacked, "Stacked")
        .on_hover_text("One slim card per row");
    ui.selectable_value(arrangement, Arrangement::Grid, "Grid")
        .on_hover_text("Two cards per row");
}

fn show_selected(ui: &mut egui::Ui, cards: &mut Vec<Card>) {
    if cards.is_empty() {
        theme::muted(ui, "Add a card in the card library.");
        return;
    }
    let mut movement = None;
    let mut remove = None;
    for (index, &card) in cards.iter().enumerate() {
        let row = ui.push_id(card, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                drag_grip(ui, card, DragSurface::Editor);
                if move_button(ui, card, "Up", index > 0) {
                    movement = Some(CardMove {
                        card,
                        target: cards[index - 1],
                        after: false,
                    });
                }
                if move_button(ui, card, "Down", index + 1 < cards.len()) {
                    movement = Some(CardMove {
                        card,
                        target: cards[index + 1],
                        after: true,
                    });
                }
                if ui
                    .small_button("Remove")
                    .on_hover_text(format!("Remove {}", card.title()))
                    .clicked()
                {
                    remove = Some(index);
                }
                ui.add(egui::Label::new(card.title()).wrap());
            });
        });
        if let Some(dropped) = card_drop(ui, row.response.rect, card, DragSurface::Editor, false) {
            movement = Some(dropped);
        }
    }
    if let Some(index) = remove {
        cards.remove(index);
    } else if let Some(movement) = movement {
        movement.apply(cards);
    }
}

fn move_button(ui: &mut egui::Ui, card: Card, direction: &str, enabled: bool) -> bool {
    let label = format!("Move {} {}", card.title(), direction.to_ascii_lowercase());
    let response = ui
        .add_enabled(enabled, egui::Button::new(direction).small())
        .on_hover_text(&label);
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, &label));
    response.clicked()
}

fn show_catalog(ui: &mut egui::Ui, draft: &mut Draft) {
    let query = draft.search.trim().to_lowercase();
    let mut found = false;
    for category in CATEGORIES {
        let matches = |card: Card| {
            query.is_empty()
                || [
                    category.title,
                    card.title(),
                    card.description(),
                    card.provider(),
                ]
                .iter()
                .any(|label| label.to_lowercase().contains(&query))
        };
        let cards = category.cards.iter().copied().filter(|&card| matches(card));
        if cards.clone().next().is_none() {
            continue;
        }
        found = true;
        ui.heading(category.title);
        for card in cards {
            ui.push_id(card, |ui| {
                let mut enabled = draft.template.cards.contains(&card);
                if ui.checkbox(&mut enabled, card.title()).changed() {
                    if enabled {
                        draft.template.cards.push(card);
                    } else {
                        draft.template.cards.retain(|&item| item != card);
                    }
                }
                ui.indent("card source", |ui| {
                    theme::muted(ui, format!("{} · {}", card.provider(), card.unit().trim()));
                    theme::muted(ui, card.description());
                });
            });
        }
    }
    if !found {
        theme::muted(ui, "No cards match your search.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_orders_migrate_and_new_templates_round_trip_independently() {
        let mut library = Library::decode(
            br#"{"gaming":["vram","graphics","graphics","future"],"undervolt":[]}"#,
        )
        .unwrap();
        assert_eq!(library.templates[1].cards, [Card::Vram, Card::Graphics]);
        assert!(library.templates[2].cards.is_empty());
        let id = library.next_id();
        library.templates.push(Template {
            id,
            name: "Side monitor".into(),
            arrangement: Arrangement::Grid,
            cards: vec![Card::NetworkReceive, Card::Vram],
        });
        library.active = Some(id);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("templates.json");
        library.save(&path).unwrap();
        let saved = Library::read(&path).unwrap();
        assert_eq!(saved.active, Some(id));
        assert_eq!(saved.templates[1].cards, [Card::Vram, Card::Graphics]);
        assert!(saved.templates[2].cards.is_empty());
        assert!(saved.templates[4].arrangement == Arrangement::Grid);
        assert_eq!(saved.templates[4].cards, [Card::NetworkReceive, Card::Vram]);
        assert!(Library::decode(br#"{"schema":3}"#).is_err());
    }

    #[test]
    fn old_stock_templates_gain_the_core_card_and_custom_lists_keep_their_order() {
        let old = br#"{"schema":1,"active":5,"templates":[
            {"id":1,"name":"Default","arrangement":"stacked","cards":["cpu","ram","gpu","disk","network"]},
            {"id":2,"name":"Gaming","arrangement":"grid","cards":["graphics","busy_cpu","vram","disk","ram","network"]},
            {"id":5,"name":"Custom","arrangement":"grid","cards":["busy_cpu","ram"]}]}"#;
        let library = Library::decode(old).unwrap();
        assert_eq!(
            library.templates[0].cards,
            Card::for_profile(Profile::Default)
        );
        assert_eq!(
            library.templates[1].cards,
            Card::for_profile(Profile::Gaming)
        );
        assert!(library.templates[1].arrangement == Arrangement::Grid);
        assert_eq!(library.templates[2].cards, [Card::BusyCpu, Card::Ram]);
        assert_eq!(library.active, Some(5));
        let saved = Library::decode(&serde_json::to_vec(&library).unwrap()).unwrap();
        assert_eq!(saved.templates[1].cards, library.templates[1].cards);
    }

    #[test]
    fn drop_inserts_before_or_after_without_swapping_other_cards() {
        let mut cards = [Card::Cpu, Card::Ram, Card::Gpu, Card::Disk];
        assert!(
            CardMove {
                card: Card::Cpu,
                target: Card::Gpu,
                after: true
            }
            .apply(&mut cards)
        );
        assert_eq!(cards, [Card::Ram, Card::Gpu, Card::Cpu, Card::Disk]);
        assert!(
            CardMove {
                card: Card::Disk,
                target: Card::Ram,
                after: false
            }
            .apply(&mut cards)
        );
        assert_eq!(cards, [Card::Disk, Card::Ram, Card::Gpu, Card::Cpu]);
        assert!(
            !CardMove {
                card: Card::Gpu,
                target: Card::Ram,
                after: true
            }
            .apply(&mut cards)
        );
    }
}
