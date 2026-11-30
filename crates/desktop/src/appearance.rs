use crate::{
    preferences::write_json,
    theme::{self, Base, Palette, Template},
};
use eframe::egui;
use optimizer_windows::tray;
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, OnceCell},
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    rc::Rc,
};

const MAX_TEMPLATE_BYTES: u64 = 8 * 1024;
const MAX_PREFERENCE_BYTES: u64 = 64 * 1024;
const MAX_CUSTOM_PROFILES: usize = 16;

#[derive(Default)]
pub struct ChangeNotification {
    pending: Cell<bool>,
    health_request: Cell<Option<tray::HealthRequest>>,
    context: OnceCell<egui::Context>,
}

impl ChangeNotification {
    pub fn hook(self: &Rc<Self>) -> eframe::EventLoopBuilderHook {
        let notification = Rc::clone(self);
        Box::new(move |builder| {
            tray::listen_for_shell_events(builder, move |event| match event {
                tray::ShellEvent::AppearanceChanged => notification.notify(),
                tray::ShellEvent::Health(request) => {
                    notification.health_request.set(Some(request));
                    if let Some(ctx) = notification.context.get() {
                        ctx.request_repaint();
                    }
                }
            });
        })
    }

    pub fn take_health_request(&self) -> Option<tray::HealthRequest> {
        self.health_request.take()
    }

    fn notify(&self) {
        if !self.pending.replace(true)
            && let Some(ctx) = self.context.get()
        {
            ctx.request_repaint();
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Selection {
    System,
    Light,
    #[default]
    Dark,
    Preset(String),
    Custom(String),
}

impl Selection {
    fn label(&self) -> &str {
        match self {
            Self::System => "System",
            Self::Light => "Light",
            Self::Dark => "Dark",
            Self::Preset(name) | Self::Custom(name) => name,
        }
    }
}

#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Preferences {
    selection: Selection,
    profiles: Vec<Template>,
}

impl Preferences {
    fn resolve(&self) -> io::Result<Option<(Base, Palette)>> {
        let profile = match &self.selection {
            Selection::System => return Ok(None),
            Selection::Light => return Ok(Some((Base::Light, theme::base_palette(Base::Light)))),
            Selection::Dark => return Ok(Some((Base::Dark, theme::base_palette(Base::Dark)))),
            Selection::Preset(name) => theme::PROFILES.iter().find(|profile| &profile.name == name),
            Selection::Custom(name) => self.profiles.iter().find(|profile| &profile.name == name),
        }
        .ok_or_else(|| invalid("The selected color profile is missing."))?;
        Ok(Some((profile.base, profile.resolve().map_err(invalid)?)))
    }

    fn read(path: &Path) -> io::Result<Self> {
        let bytes = match read_limited(path, MAX_PREFERENCE_BYTES) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            result => result?,
        };
        let preferences: Self = serde_json::from_slice(&bytes).map_err(invalid)?;
        if preferences.profiles.len() > MAX_CUSTOM_PROFILES {
            return Err(invalid("Too many custom color profiles."));
        }
        for (i, profile) in preferences.profiles.iter().enumerate() {
            profile.resolve().map_err(invalid)?;
            if preferences.profiles[..i]
                .iter()
                .any(|other| other.name.eq_ignore_ascii_case(&profile.name))
            {
                return Err(invalid("Custom profile names must be unique."));
            }
        }
        preferences.resolve()?;
        Ok(preferences)
    }

    fn import(&mut self, path: &Path) -> io::Result<()> {
        let bytes = read_limited(path, MAX_TEMPLATE_BYTES)?;
        let template: Template = serde_json::from_slice(&bytes).map_err(invalid)?;
        template.resolve().map_err(invalid)?;
        let name = template.name.clone();
        if let Some(existing) = self
            .profiles
            .iter_mut()
            .find(|existing| existing.name.eq_ignore_ascii_case(&name))
        {
            *existing = template;
        } else {
            if self.profiles.len() == MAX_CUSTOM_PROFILES {
                return Err(invalid("Remove a custom profile before importing another."));
            }
            self.profiles.push(template);
        }
        self.selection = Selection::Custom(name);
        Ok(())
    }
}

pub struct Appearance {
    path: io::Result<PathBuf>,
    preferences: Preferences,
    focused: bool,
    notification: Rc<ChangeNotification>,
    message: Option<Result<&'static str, String>>,
}

impl Appearance {
    pub fn new(ctx: &egui::Context, notification: Rc<ChangeNotification>) -> Self {
        let _ = notification.context.set(ctx.clone());
        let mut appearance = Self {
            path: optimizer_windows::user_state_directory()
                .map(|root| root.join("appearance.json")),
            preferences: Preferences::default(),
            focused: ctx.input(|input| input.focused),
            notification,
            message: None,
        };
        match appearance.read_preferences() {
            Ok(preferences) => appearance.preferences = preferences,
            Err(error) => {
                appearance.message = Some(Err(format!("Could not load appearance. {error}")))
            }
        }
        theme::install(
            ctx,
            appearance
                .preferences
                .resolve()
                .expect("validated appearance"),
        );
        appearance
    }

    fn read_preferences(&self) -> io::Result<Preferences> {
        Preferences::read(
            self.path
                .as_deref()
                .map_err(|error| io::Error::other(error.to_string()))?,
        )
    }

    pub fn refresh(&mut self, ctx: &egui::Context) {
        let focused = ctx.input(|input| input.focused);
        let regained_focus = focused && !self.focused;
        self.focused = focused;
        if self.notification.pending.replace(false) || regained_focus {
            match self.read_preferences() {
                Ok(preferences) if preferences != self.preferences => {
                    theme::install(ctx, preferences.resolve().expect("validated appearance"));
                    self.preferences = preferences;
                    self.message = None;
                }
                Err(error) => {
                    self.message = Some(Err(format!("Could not reload appearance. {error}")))
                }
                _ => {}
            }
        }
    }

    fn commit(&mut self, ctx: &egui::Context, next: Preferences) -> io::Result<()> {
        let selected = next.resolve()?;
        let path = self
            .path
            .as_ref()
            .map_err(|error| io::Error::other(error.to_string()))?;
        fs::create_dir_all(path.parent().expect("appearance directory"))?;
        write_json(path, &serde_json::to_vec_pretty(&next).map_err(invalid)?)?;
        self.preferences = next;
        theme::install(ctx, selected);
        tray::notify_appearance_changed();
        Ok(())
    }

    pub fn show(&mut self, ui: &mut egui::Ui) {
        theme::title(ui, "Appearance");
        theme::card(ui, |ui| {
            let mut selection = self.preferences.selection.clone();
            ui.horizontal_wrapped(|ui| {
                ui.label("Color profile");
                egui::ComboBox::from_id_salt("color profile")
                    .selected_text(selection.label())
                    .show_ui(ui, |ui| {
                        for mode in [Selection::System, Selection::Light, Selection::Dark] {
                            let label = mode.label();
                            ui.selectable_value(&mut selection, mode.clone(), label);
                        }
                        for preset in theme::PROFILES.iter() {
                            ui.selectable_value(
                                &mut selection,
                                Selection::Preset(preset.name.clone()),
                                &preset.name,
                            );
                        }
                        if !self.preferences.profiles.is_empty() {
                            ui.separator();
                            for profile in &self.preferences.profiles {
                                ui.selectable_value(
                                    &mut selection,
                                    Selection::Custom(profile.name.clone()),
                                    format!("{} (custom)", profile.name),
                                );
                            }
                        }
                    });
            });
            if selection != self.preferences.selection {
                let next = Preferences {
                    selection,
                    profiles: self.preferences.profiles.clone(),
                };
                self.message = self
                    .commit(ui.ctx(), next)
                    .err()
                    .map(|error| Err(format!("Could not save appearance. {error}")));
            }
            if self.preferences.selection == Selection::System {
                let base = if theme::active_base(ui.ctx()) == Base::Dark {
                    "Dark"
                } else {
                    "Light"
                };
                theme::muted(ui, format!("Following Windows · {base}"));
            }
            ui.horizontal_wrapped(|ui| {
                if ui.button("Save template…").clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .add_filter("JSON theme", &["json"])
                        .set_file_name("optimizer-theme.json")
                        .save_file()
                {
                    let name: String = self
                        .preferences
                        .selection
                        .label()
                        .chars()
                        .take(43)
                        .collect();
                    let result = theme::template_json(
                        format!("{name} copy"),
                        theme::active_base(ui.ctx()),
                        theme::palette(ui.ctx()),
                    )
                    .map_err(invalid)
                    .and_then(|json| write_json(&path, &json));
                    self.message = Some(
                        result
                            .map(|()| "Template saved.")
                            .map_err(|error| format!("Could not save template. {error}")),
                    );
                }
                if ui.button("Import JSON…").clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .add_filter("JSON theme", &["json"])
                        .pick_file()
                {
                    let mut next = self.preferences.clone();
                    let result = next
                        .import(&path)
                        .and_then(|()| self.commit(ui.ctx(), next));
                    self.message = Some(
                        result
                            .map(|()| "Profile imported and applied.")
                            .map_err(|error| format!("Could not import theme. {error}")),
                    );
                }
                if let Selection::Custom(name) = &self.preferences.selection
                    && ui.button("Remove custom profile").clicked()
                {
                    let mut next = self.preferences.clone();
                    next.profiles.retain(|profile| &profile.name != name);
                    next.selection = Selection::default();
                    self.message = Some(
                        self.commit(ui.ctx(), next)
                            .map(|()| "Custom profile removed.")
                            .map_err(|error| format!("Could not remove profile. {error}")),
                    );
                }
            });
            theme::muted(
                ui,
                "Save a JSON template, edit its #RRGGBB colors, then import it.",
            );
            match &self.message {
                Some(Ok(message)) => {
                    ui.label(*message);
                }
                Some(Err(message)) => {
                    ui.colored_label(theme::palette(ui.ctx()).issue, message);
                }
                None => {}
            }
        });
    }
}

fn read_limited(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        Err(invalid("This theme file is too large."))
    } else {
        Ok(bytes)
    }
}

fn invalid(message: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appearance_notification_reloads_while_unfocused() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("appearance.json");
        let ctx = egui::Context::default();
        let notification = Rc::new(ChangeNotification::default());
        let mut appearance = Appearance {
            path: Ok(path.clone()),
            preferences: Preferences::default(),
            focused: false,
            notification: Rc::clone(&notification),
            message: None,
        };
        theme::install(&ctx, appearance.preferences.resolve().unwrap());
        let saved = Preferences {
            selection: Selection::Light,
            profiles: vec![],
        };
        write_json(&path, &serde_json::to_vec(&saved).unwrap()).unwrap();

        let unfocused = egui::RawInput {
            focused: false,
            ..Default::default()
        };
        let _ = ctx.run(unfocused.clone(), |ctx| appearance.refresh(ctx));
        assert_eq!(theme::active_base(&ctx), Base::Dark);

        notification.notify();
        let _ = ctx.run(unfocused, |ctx| appearance.refresh(ctx));
        assert_eq!(theme::active_base(&ctx), Base::Light);
        assert!(!notification.pending.get());
    }

    #[test]
    fn imported_profiles_persist_and_reimporting_a_name_replaces_it() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("appearance.json");
        let template = folder.path().join("theme.json");
        let profile =
            r##"{"version":1,"name":"Dusk","base":"dark","colors":{"accent":"#F0B686"}}"##;
        write_json(&template, profile.as_bytes()).unwrap();
        let mut preferences = Preferences::read(&path).unwrap();
        assert_eq!(preferences.selection, Selection::Dark);
        preferences.import(&template).unwrap();
        write_json(&path, &serde_json::to_vec(&preferences).unwrap()).unwrap();
        let mut reloaded = Preferences::read(&path).unwrap();
        assert_eq!(reloaded.selection, Selection::Custom("Dusk".into()));
        assert_eq!(reloaded.resolve().unwrap(), preferences.resolve().unwrap());

        write_json(&template, profile.replace("F0B686", "CCAFFF").as_bytes()).unwrap();
        reloaded.import(&template).unwrap();
        assert_eq!(reloaded.profiles.len(), 1);
        assert_ne!(reloaded.resolve().unwrap(), preferences.resolve().unwrap());
    }
}
