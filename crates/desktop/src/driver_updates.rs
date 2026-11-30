use crate::{
    jobs,
    theme::{self, Tone},
};
use eframe::egui;
use optimizer_core::DeviceStatus;
use optimizer_windows::driver_updates::{self, Check, Offer};
use std::{io, sync::mpsc::Receiver};
use time::OffsetDateTime;

#[derive(Default)]
pub struct DriverUpdates {
    pending: Option<Receiver<io::Result<Check>>>,
    result: Option<io::Result<Check>>,
}

impl DriverUpdates {
    pub fn poll(&mut self) {
        if let Some(result) = jobs::poll(&mut self.pending) {
            self.result = Some(result);
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui) {
        ui.strong("Windows Update offers");
        if ui
            .add_enabled(
                self.pending.is_none(),
                theme::primary(ui, "Check for driver updates"),
            )
            .clicked()
        {
            self.result = None;
            match jobs::start(
                ui.ctx(),
                "read-windows-driver-offers",
                driver_updates::check,
            ) {
                Ok(job) => self.pending = Some(job),
                Err(error) => self.result = Some(Err(error)),
            }
        }
        if self.pending.is_some() {
            theme::status(ui, "Checking Windows Update…", Tone::Accent);
        }
        match &self.result {
            Some(Ok(result)) => show_result(ui, result),
            Some(Err(error)) => {
                theme::status(ui, "Couldn’t check for driver updates", Tone::Issue);
                ui.collapsing("Error details", |ui| {
                    theme::muted(ui, error.to_string());
                });
            }
            None if self.pending.is_none() => {
                theme::muted(
                    ui,
                    "See available offers without downloading or installing drivers.",
                );
            }
            None => {}
        }
    }
}

fn show_result(ui: &mut egui::Ui, result: &Check) {
    let (summary, tone) = if result.no_offers() {
        ("No driver updates offered".into(), Tone::Success)
    } else if !result.search_complete && result.count == 0 {
        (
            "Couldn’t complete the driver update check".into(),
            Tone::Warning,
        )
    } else if !result.search_complete {
        (
            format!("Partial results · {} offers reported", result.count),
            Tone::Warning,
        )
    } else if result.count == 1 {
        ("1 driver offer found".into(), Tone::Accent)
    } else {
        (
            format!("{} driver offers found", result.count),
            Tone::Accent,
        )
    };
    ui.horizontal_wrapped(|ui| {
        theme::status(ui, summary, tone);
        theme::muted(ui, checked_at(result.completed_at));
    });
    if result.warnings != 0 {
        theme::muted(
            ui,
            format!(
                "Windows Update reported {} search warnings.",
                result.warnings
            ),
        );
    }
    if result.offers.len() < result.count as usize {
        theme::muted(
            ui,
            format!(
                "Showing details for {} of {} offers.",
                result.offers.len(),
                result.count
            ),
        );
    }
    if result.matching_partial {
        theme::muted(ui, "The present-device lookup was incomplete.");
    }
    for (index, offer) in result.offers.iter().enumerate() {
        ui.push_id(index, |ui| show_offer(ui, offer));
    }
}

fn checked_at(time: OffsetDateTime) -> String {
    let time = time.to_offset(time::UtcOffset::UTC);
    format!(
        "Checked {} at {:02}:{:02} UTC",
        time.date(),
        time.hour(),
        time.minute()
    )
}

fn show_offer(ui: &mut egui::Ui, offer: &Offer) {
    let installed = offer.device.as_ref();
    let name = installed
        .and_then(|device| device.name.as_deref())
        .or(offer.model.as_deref())
        .unwrap_or(&offer.title);
    let installed_version = installed.and_then(|device| device.version.as_deref());
    let offered_version = offer_version(&offer.title);
    theme::card_with_margin(ui, 12, |ui| {
        ui.label(egui::RichText::new(name).size(17.0).strong());
        let installed_reading = |ui: &mut egui::Ui| {
            show_version(ui, "Installed version", installed_version, false);
        };
        let offered_reading = |ui: &mut egui::Ui| {
            show_version(ui, "Offered version", offered_version, true);
        };
        if ui.available_width() >= 380.0 {
            ui.columns_const(|[installed, offered]| {
                installed_reading(installed);
                offered_reading(offered);
            });
        } else {
            installed_reading(ui);
            offered_reading(ui);
        }
        let problem = installed
            .map(|device| device.status)
            .filter(|status| matches!(status, DeviceStatus::Problem { .. }));
        let same_version = installed_version.is_some() && installed_version == offered_version;
        if same_version || problem.is_some() {
            ui.horizontal_wrapped(|ui| {
                if same_version {
                    theme::status(ui, "Same version number", Tone::Neutral);
                }
                if let Some(status) = problem {
                    theme::status(ui, status.label(), Tone::Warning);
                }
            });
        }
        if installed.is_none() {
            theme::muted(
                ui,
                if offer.ambiguous {
                    "This offer matches more than one present device."
                } else {
                    "This offer couldn’t be matched to an installed device."
                },
            );
        }
        ui.collapsing("Offer details", |ui| {
            theme::muted(ui, "Windows Update title");
            ui.label(&offer.title);
            if let Some(provider) = &offer.provider {
                theme::muted(ui, format!("Offered by {provider}"));
            }
            if let Some(model) = offer.model.as_deref().filter(|model| *model != name) {
                theme::muted(ui, format!("Windows Update model · {model}"));
            }
            if let Some(device) = installed {
                theme::muted(
                    ui,
                    format!("Installed package · {}", device.package_label()),
                );
                theme::muted(ui, device.status.label());
            }
        });
    });
}

fn show_version(ui: &mut egui::Ui, label: &str, version: Option<&str>, from_offer: bool) {
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        let palette = theme::palette(ui.ctx());
        let text = egui::RichText::new(label).small().color(palette.muted);
        let label = ui.label(text);
        if from_offer {
            label.on_hover_text("Version shown in the Windows Update title");
        }
        let color = if version.is_none() {
            palette.muted
        } else if from_offer {
            palette.accent
        } else {
            palette.text
        };
        ui.label(
            egui::RichText::new(version.unwrap_or("Unavailable"))
                .strong()
                .size(17.0)
                .color(color),
        );
    });
}

fn offer_version(title: &str) -> Option<&str> {
    // Windows Update does not supply a version in this offer record. Recognize
    // the dotted version convention in titles conservatively and keep the raw title.
    let (prefix, suffix) = title.strip_suffix(')')?.rsplit_once(" (")?;
    let mut components = suffix.split('.');
    (!prefix.is_empty()
        && (2..=4).contains(&components.clone().count())
        && components.all(|part| {
            !part.is_empty() && part.len() <= 5 && part.bytes().all(|byte| byte.is_ascii_digit())
        }))
    .then_some(suffix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::{
        Context, RawInput,
        epaint::{Shape, TextShape},
    };

    fn render(result: io::Result<Check>, width: f32) -> Vec<TextShape> {
        let mut view = DriverUpdates {
            result: Some(result),
            ..Default::default()
        };
        let input = RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(width, 500.0),
            )),
            ..Default::default()
        };
        let frame = Context::default().run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| view.show(ui));
        });
        frame
            .shapes
            .into_iter()
            .filter_map(|shape| {
                if let Shape::Text(text) = shape.shape {
                    Some(text)
                } else {
                    None
                }
            })
            .collect()
    }

    fn labels(result: io::Result<Check>) -> Vec<String> {
        render(result, 600.0)
            .into_iter()
            .map(|shape| shape.galley.job.text.clone())
            .collect()
    }

    #[test]
    fn driver_update_panel_keeps_failure_distinct_from_a_successful_empty_search() {
        let empty = labels(Ok(Check {
            completed_at: OffsetDateTime::UNIX_EPOCH,
            count: 0,
            warnings: 0,
            search_complete: true,
            matching_partial: false,
            offers: Vec::new(),
        }));
        assert!(
            empty
                .iter()
                .any(|label| label == "No driver updates offered")
        );
        let failed = labels(Err(io::Error::other("Fixture search error")));
        assert!(
            failed
                .iter()
                .any(|label| label == "Couldn’t check for driver updates")
        );
        assert!(
            failed
                .iter()
                .all(|label| label != "No driver updates offered")
        );
    }

    #[test]
    fn offer_versions_use_only_dotted_numeric_suffixes() {
        assert_eq!(
            offer_version(
                "Microsoft Corporation AudioProcessingObject Driver Update (1.0.4.55794)"
            ),
            Some("1.0.4.55794")
        );
        for title in [
            "Audio Driver",
            "Audio Driver (2026)",
            "Audio Driver (KB1.2)",
            "Audio Driver (1..2)",
            "Audio Driver (1.2) preview",
        ] {
            assert_eq!(offer_version(title), None, "{title}");
        }
    }

    #[test]
    fn offer_comparison_stacks_when_narrow_and_labels_equal_versions() {
        use optimizer_core::{DriverClass, DriverDevice};

        for width in [320.0, 600.0] {
            let shapes = render(
                Ok(Check {
                    completed_at: OffsetDateTime::UNIX_EPOCH,
                    count: 1,
                    warnings: 0,
                    search_complete: true,
                    matching_partial: false,
                    offers: vec![Offer {
                        title: "Audio component driver (1.0.4.7057)".into(),
                        model: Some("Audio component".into()),
                        provider: None,
                        device: Some(DriverDevice {
                            class: DriverClass::Other,
                            name: Some("Test audio component".into()),
                            provider: None,
                            version: Some("1.0.4.7057".into()),
                            package_date: None,
                            age_days: None,
                            status: DeviceStatus::NoProblemReported,
                            problem_device_hash: None,
                        }),
                        ambiguous: false,
                    }],
                }),
                width,
            );
            let text = |label| {
                shapes
                    .iter()
                    .find(|shape| shape.galley.job.text == label)
                    .unwrap()
            };
            let installed = text("Installed version").pos;
            let offered = text("Offered version").pos;
            text("Test audio component");
            text("Same version number");
            if width == 320.0 {
                assert_eq!(offered.x, installed.x);
                assert!(offered.y > installed.y);
            } else {
                assert!(offered.x > installed.x);
                assert_eq!(offered.y, installed.y);
            }
        }
    }
}
