use crate::{
    appearance::{Appearance, ChangeNotification},
    monitor_cards::{DragSurface, scroll_during_drag},
    monitor_layout::MonitorLayouts,
    preferences::write_json,
    telemetry::LiveTelemetry,
    telemetry_profiles::Profile,
    theme,
};
use eframe::egui;
use optimizer_windows::{monitor_frame, tray};
use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf, rc::Rc};

const DEFAULT_SIZE: egui::Vec2 = egui::vec2(560.0, 660.0);
const MINIMUM_SIZE: egui::Vec2 = egui::vec2(360.0, 350.0);

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Placement {
    bounds: [i32; 4],
    outer_size: [f32; 2],
    #[serde(flatten)]
    preferences: WindowPreferences,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct WindowPreferences {
    focus_mode: bool,
    always_on_top: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SavedPlacement {
    Current(Placement),
    ClientSize {
        bounds: [i32; 4],
        inner_size: [f32; 2],
    },
    Legacy([i32; 4]),
}

enum RestorePlacement {
    Move {
        bounds: [i32; 4],
        size: Option<RestoreSize>,
    },
    Resize(Option<RestoreSize>),
}

#[derive(Clone, Copy)]
enum RestoreSize {
    Outer([f32; 2]),
    Inner([f32; 2]),
}

impl RestoreSize {
    fn inner_size(self, frame_insets: egui::Vec2) -> Option<egui::Vec2> {
        let (size, insets) = match self {
            Self::Outer(size) => (size, frame_insets),
            Self::Inner(size) => (size, egui::Vec2::ZERO),
        };
        size.iter()
            .all(|value| (1.0..=10_000.0).contains(value))
            .then(|| (egui::Vec2::from(size) - insets).max(MINIMUM_SIZE))
    }
}

impl SavedPlacement {
    fn restore(self) -> (RestorePlacement, WindowPreferences) {
        let (bounds, size, preferences) = match self {
            Self::Current(saved) => (
                saved.bounds,
                Some(RestoreSize::Outer(saved.outer_size)),
                saved.preferences,
            ),
            Self::ClientSize { bounds, inner_size } => (
                bounds,
                Some(RestoreSize::Inner(inner_size)),
                WindowPreferences::default(),
            ),
            Self::Legacy(bounds) => (bounds, None, WindowPreferences::default()),
        };
        (RestorePlacement::Move { bounds, size }, preferences)
    }
}

fn placement_path() -> Option<PathBuf> {
    Some(
        optimizer_windows::user_state_directory()
            .ok()?
            .join("telemetry-monitor-position.json"),
    )
}

pub fn run(profile: Profile, managed: bool) -> eframe::Result {
    let appearance_notification = Rc::new(ChangeNotification::default());
    let path = placement_path();
    let (restore, saved_window) = path
        .as_ref()
        .and_then(|path| fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice::<SavedPlacement>(&bytes).ok())
        .map(SavedPlacement::restore)
        .map_or_else(Default::default, |(restore, preferences)| {
            (Some(restore), preferences)
        });
    let initial_size = match &restore {
        Some(RestorePlacement::Move {
            size: Some(size), ..
        }) => size.inner_size(egui::Vec2::ZERO).unwrap_or(DEFAULT_SIZE),
        _ => DEFAULT_SIZE,
    };
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size(initial_size)
        .with_min_inner_size(MINIMUM_SIZE)
        .with_decorations(!saved_window.focus_mode);
    if saved_window.always_on_top {
        viewport = viewport.with_always_on_top();
    }
    let options = eframe::NativeOptions {
        event_loop_builder: Some(appearance_notification.hook()),
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        tray::MONITOR_TITLE,
        options,
        Box::new(move |creation| {
            let appearance = Appearance::new(&creation.egui_ctx, appearance_notification);
            let focus_mode =
                saved_window.focus_mode && monitor_frame::set_borderless_hit_testing(true);
            if saved_window.focus_mode && !focus_mode {
                creation
                    .egui_ctx
                    .send_viewport_cmd(egui::ViewportCommand::Decorations(true));
            }
            if managed {
                tray::dashboard_ready();
            }
            Ok(Box::new(Monitor {
                appearance,
                telemetry: LiveTelemetry::with_always_on_top(saved_window.always_on_top),
                layouts: MonitorLayouts::load(profile),
                focus_mode,
                focus_menu: None,
                minimum_size_scale: None,
                path,
                restore,
                geometry: None,
                placement: None,
            }))
        }),
    )
}

struct Monitor {
    appearance: Appearance,
    telemetry: LiveTelemetry,
    layouts: MonitorLayouts,
    focus_mode: bool,
    focus_menu: Option<egui::Pos2>,
    minimum_size_scale: Option<f32>,
    path: Option<PathBuf>,
    restore: Option<RestorePlacement>,
    geometry: Option<egui::Rect>,
    placement: Option<Placement>,
}

impl eframe::App for Monitor {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.appearance.refresh(ctx);
        let scale = ctx.pixels_per_point();
        if self.minimum_size_scale != Some(scale) {
            // egui-winit converts the initial logical minimum to physical pixels.
            // Refresh that minimum when the pop-out lands on a display with another scale.
            self.minimum_size_scale = Some(scale);
            ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(MINIMUM_SIZE));
        }
        let visible = !crate::window_minimized(ctx);
        let (outer, inner, maximized, fullscreen) = ctx.input(|input| {
            let viewport = input.viewport();
            (
                viewport.outer_rect,
                viewport.inner_rect,
                viewport.maximized.unwrap_or(false),
                viewport.fullscreen.unwrap_or(false),
            )
        });
        match self.restore.take() {
            Some(RestorePlacement::Move { bounds, size }) => {
                tray::restore_monitor_placement(bounds);
                self.restore = Some(RestorePlacement::Resize(size));
                ctx.request_repaint();
            }
            Some(RestorePlacement::Resize(size)) => {
                // Moving to a different display can change DPI. Use that display's
                // scale for the logical size on the next frame.
                let current = inner.map_or(DEFAULT_SIZE, |rect| rect.size());
                let frame_insets = outer.map_or(egui::Vec2::ZERO, |rect| {
                    (rect.size() - current).max(egui::Vec2::ZERO)
                });
                let target = size
                    .and_then(|size| size.inner_size(frame_insets))
                    .unwrap_or_else(|| current.max(MINIMUM_SIZE));
                if (target - current).abs().max_elem() > 0.5 {
                    ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(target));
                    ctx.request_repaint();
                }
            }
            None => {
                if visible
                    && !maximized
                    && !fullscreen
                    && self.geometry != outer
                    && let Some(outer_rect) = outer
                    && let Some(bounds) = tray::monitor_placement()
                {
                    self.geometry = outer;
                    self.placement = Some(Placement {
                        bounds,
                        outer_size: outer_rect.size().into(),
                        preferences: self.window_preferences(),
                    });
                }
            }
        }
        let before = self.layouts.metrics();
        self.telemetry.set_monitor_metrics(before);
        self.telemetry.update(ctx, visible, false, false, None);
        let was_in_focus_mode = self.focus_mode;
        if visible
            && self.focus_mode
            && self.focus_menu.is_none()
            && !self.telemetry.inspecting()
            && ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            self.focus_mode = false;
        }
        let mut panel = theme::panel(theme::palette(ctx).canvas, 12);
        if self.focus_mode && !fullscreen {
            panel.inner_margin.top = monitor_frame::TOP_MARGIN;
        }
        egui::CentralPanel::default().frame(panel).show(ctx, |ui| {
            if visible && !self.focus_mode && self.layouts.header(ui, &mut self.focus_mode) {
                self.telemetry.clear_selection();
                if self.layouts.metrics() != before {
                    ctx.request_repaint();
                }
            }
            egui::ScrollArea::vertical().show(ui, |ui| {
                self.telemetry
                    .show(ui, visible, Some(&mut self.layouts), self.focus_mode);
                if !self.focus_mode {
                    scroll_during_drag(ui, DragSurface::Monitor);
                }
            });
        });
        if visible && self.focus_mode && !self.telemetry.inspecting() {
            if !self.show_focus_menu(ctx) && focus_exit_clicked(ctx, fullscreen) {
                self.focus_mode = false;
            }
        } else {
            self.focus_menu = None;
        }
        if self.focus_mode != was_in_focus_mode {
            if !self.focus_mode {
                monitor_frame::set_borderless_hit_testing(false);
                ctx.send_viewport_cmd(egui::ViewportCommand::Decorations(true));
            } else if fullscreen || monitor_frame::set_borderless_hit_testing(true) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Decorations(false));
            }
            ctx.request_repaint();
        }
        self.telemetry.show_inspection(ctx);
        self.layouts.show_editor(ctx);
        if before != self.layouts.metrics() {
            ctx.request_repaint();
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let (Some(path), Some(placement)) = (&self.path, self.placement)
            && let Some(parent) = path.parent()
            && fs::create_dir_all(parent).is_ok()
            && let Ok(bytes) = serde_json::to_vec(&Placement {
                preferences: self.window_preferences(),
                ..placement
            })
        {
            let _ = write_json(path, &bytes);
        }
    }
}

impl Monitor {
    fn show_focus_menu(&mut self, ctx: &egui::Context) -> bool {
        if !ctx.input(|input| input.focused) {
            self.focus_menu = None;
            return false;
        }
        // Read the secondary click across the client area, including plots that
        // already handle their own clicks for sample inspection.
        if self.focus_menu.is_none() {
            self.focus_menu = ctx.input(|input| {
                input
                    .pointer
                    .button_clicked(egui::PointerButton::Secondary)
                    .then(|| input.pointer.interact_pos())
                    .flatten()
                    .filter(|point| input.screen_rect.contains(*point))
            });
        }
        let Some(position) = self.focus_menu else {
            return false;
        };
        let id = egui::Id::new("monitor focus menu");
        let area = egui::Area::new(id)
            .kind(egui::UiKind::Menu)
            .order(egui::Order::Foreground)
            .fixed_pos(position)
            .default_width(200.0);
        // The transparent backdrop dismisses the menu without clicking a chart.
        let menu = egui::Modal::new(id)
            .area(area)
            .backdrop_color(egui::Color32::TRANSPARENT)
            .frame(egui::Frame::menu(&ctx.style()))
            .show(ctx, |ui| {
                ui.set_width(200.0);
                let changed = self.layouts.pick_focus_template(ui);
                if changed {
                    self.telemetry.clear_selection();
                }
                ui.separator();
                self.telemetry.show_pin_control(ui) || changed
            });
        if menu.inner || menu.should_close() || menu.backdrop_response.secondary_clicked() {
            self.focus_menu = None;
            ctx.request_repaint();
        }
        true
    }

    fn window_preferences(&self) -> WindowPreferences {
        WindowPreferences {
            focus_mode: self.focus_mode,
            always_on_top: self.telemetry.always_on_top(),
        }
    }
}

fn focus_exit_clicked(ctx: &egui::Context, fullscreen: bool) -> bool {
    let corner = ctx.screen_rect().right_top();
    let top = if fullscreen {
        12.0
    } else {
        f32::from(monitor_frame::TOP_MARGIN)
    };
    let reveal = egui::Rect::from_min_max(
        corner - egui::vec2(148.0, 0.0),
        corner + egui::vec2(0.0, top + 30.0),
    );
    if !ctx.input(|input| {
        input
            .pointer
            .hover_pos()
            .is_some_and(|point| reveal.contains(point))
    }) {
        return false;
    }
    egui::Area::new(egui::Id::new("exit monitor focus mode"))
        .anchor(egui::Align2::RIGHT_TOP, egui::vec2(-12.0, top))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            ui.button("Exit focus mode").on_hover_text("Esc").clicked()
        })
        .inner
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_monitor_sizes_support_legacy_bounds_and_client_sizes() {
        let bare = serde_json::from_str::<SavedPlacement>("[0,0,365,312]")
            .unwrap()
            .restore();
        assert!(matches!(
            bare,
            (
                RestorePlacement::Move {
                    bounds: [0, 0, 365, 312],
                    size: None
                },
                WindowPreferences {
                    focus_mode: false,
                    always_on_top: false
                }
            )
        ));
        let client = serde_json::from_str::<SavedPlacement>(
            r#"{"bounds":[10,20,570,680],"inner_size":[420,500]}"#,
        )
        .unwrap()
        .restore();
        let (
            RestorePlacement::Move {
                size: Some(size), ..
            },
            WindowPreferences {
                focus_mode: false,
                always_on_top: false,
            },
        ) = client
        else {
            panic!("expected a decorated window with a saved client size");
        };
        assert_eq!(
            size.inner_size(egui::vec2(16.0, 39.0)),
            Some(egui::vec2(420.0, 500.0))
        );
        assert_eq!(
            RestoreSize::Outer([375.0, 380.0]).inner_size(egui::vec2(16.0, 39.0)),
            Some(MINIMUM_SIZE)
        );
        assert_eq!(
            RestoreSize::Inner([f32::NAN, 350.0]).inner_size(egui::Vec2::ZERO),
            None
        );
    }

    #[test]
    fn saved_window_preferences_round_trip_with_the_same_outer_geometry() {
        for (focus_mode, always_on_top) in
            [(true, true), (false, true), (true, false), (false, false)]
        {
            let preferences = WindowPreferences {
                focus_mode,
                always_on_top,
            };
            let saved = Placement {
                bounds: [-550, 50, -143, 671],
                outer_size: [407.0, 621.0],
                preferences,
            };
            let encoded = serde_json::to_vec(&saved).unwrap();
            let (restored, restored_preferences) =
                serde_json::from_slice::<SavedPlacement>(&encoded)
                    .unwrap()
                    .restore();
            let RestorePlacement::Move {
                bounds,
                size: Some(size),
            } = restored
            else {
                panic!("expected a saved position and size");
            };
            assert_eq!(bounds, saved.bounds);
            assert_eq!(restored_preferences, preferences);
            let insets = if focus_mode {
                egui::Vec2::ZERO
            } else {
                egui::vec2(16.0, 39.0)
            };
            assert_eq!(
                size.inner_size(insets)
                    .map(|client_size| client_size + insets),
                Some(egui::vec2(407.0, 621.0))
            );
        }
        let (_, older) = serde_json::from_str::<SavedPlacement>(
            r#"{"bounds":[-550,50,-143,671],"outer_size":[407,621],"focus_mode":true}"#,
        )
        .unwrap()
        .restore();
        assert_eq!(
            older,
            WindowPreferences {
                focus_mode: true,
                always_on_top: false
            }
        );
    }
}
