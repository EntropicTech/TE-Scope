use crate::{
    SIDEBAR_MIN_WIDTH,
    cleanup::page_controls,
    jobs,
    theme::{self, Tone},
};
use eframe::egui;
use optimizer_windows::{
    firewall_status,
    network_endpoints::{
        self, EndpointReadError, EndpointSnapshot, EndpointSource, NetworkEndpoint, ProcessOwner,
        TcpState,
    },
};
use std::{
    collections::BTreeMap,
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, mpsc::Receiver},
    time::{Duration, Instant},
};
use time::OffsetDateTime;

mod history;
mod policy;

const CONNECTION_REFRESH: Duration = Duration::from_secs(3);
const APPS_PER_PAGE: usize = 12;
const CONNECTIONS_PER_PAGE: usize = 12;
const TWO_PANE_WIDTH: f32 = 740.0;

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum AppKey {
    Executable(PathBuf),
    Process { pid: u32, created: Option<u64> },
}

impl AppKey {
    fn executable(&self) -> Option<&Path> {
        match self {
            Self::Executable(path) => Some(path),
            Self::Process { .. } => None,
        }
    }

    fn unverified(&self) -> bool {
        matches!(self, Self::Process { created: None, .. })
    }
}

#[derive(Clone)]
struct AppLabel {
    key: AppKey,
    name: String,
    display_name: String,
    identity_message: Option<&'static str>,
}

impl AppLabel {
    fn display_name(&self) -> &str {
        &self.display_name
    }

    fn from_owner(pid: u32, owner: Option<&ProcessOwner>) -> Self {
        let fallback_name = || {
            if pid == 0 {
                "Owner unavailable".into()
            } else {
                format!("Process {pid}")
            }
        };
        let (created, name, message) = match owner {
            Some(ProcessOwner::Known {
                identity,
                name,
                executable,
            }) => {
                if let Ok(path) = executable
                    && path.is_absolute()
                {
                    let name = path
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .or_else(|| name.clone())
                        .unwrap_or_else(fallback_name);
                    return Self {
                        key: AppKey::Executable(path.clone()),
                        display_name: friendly_name(&name),
                        name,
                        identity_message: None,
                    };
                }
                let message = if executable.as_ref().is_err_and(|&code| code == 5) {
                    "Windows denied access to the executable path."
                } else {
                    "The executable path is unavailable."
                };
                (
                    Some(identity.created),
                    name.clone().unwrap_or_else(fallback_name),
                    message,
                )
            }
            Some(ProcessOwner::AccessDenied) => (
                None,
                fallback_name(),
                "Windows denied access to the process.",
            ),
            Some(ProcessOwner::Gone) => (
                None,
                fallback_name(),
                "The process exited before Windows could identify it.",
            ),
            Some(ProcessOwner::ChangedDuringSnapshot) => (
                None,
                fallback_name(),
                "The process changed during this snapshot.",
            ),
            Some(ProcessOwner::Unavailable(_)) => (
                None,
                fallback_name(),
                "Windows could not identify this process.",
            ),
            Some(ProcessOwner::NotReported) => (
                None,
                fallback_name(),
                "Windows did not report a process owner.",
            ),
            Some(ProcessOwner::LimitReached) => (
                None,
                fallback_name(),
                "This owner was outside the inspection budget for this snapshot.",
            ),
            None if pid == 0 => (
                None,
                fallback_name(),
                "Windows did not report a process owner.",
            ),
            None => (
                None,
                fallback_name(),
                "This process identity was unavailable in the snapshot.",
            ),
        };
        Self {
            key: AppKey::Process { pid, created },
            display_name: friendly_name(&name),
            name,
            identity_message: Some(message),
        }
    }
}

fn friendly_name(name: &str) -> String {
    let stem = name
        .get(name.len().saturating_sub(4)..)
        .filter(|extension| extension.eq_ignore_ascii_case(".exe"))
        .and_then(|_| name.get(..name.len() - 4))
        .filter(|stem| !stem.is_empty())
        .unwrap_or(name);
    let mut display = stem.to_owned();
    if let Some(initial) = display.get_mut(..1) {
        initial.make_ascii_uppercase();
    }
    display
}

struct AppConnections {
    label: AppLabel,
    endpoints: Vec<NetworkEndpoint>,
    counts: [usize; 4],
    summary: String,
    listener_scopes: [usize; LISTENER_SCOPES.len()],
}

impl AppConnections {
    fn count(&self, filter: ViewFilter) -> usize {
        filter
            .index()
            .map_or(self.endpoints.len(), |index| self.counts[index])
    }

    fn endpoints(&self, filter: ViewFilter) -> &[NetworkEndpoint] {
        let Some(index) = filter.index() else {
            return &self.endpoints;
        };
        let start: usize = self.counts[..index].iter().sum();
        &self.endpoints[start..start + self.counts[index]]
    }
}

struct Connections {
    at: OffsetDateTime,
    sources: [(EndpointSource, Result<usize, EndpointReadError>); 4],
    apps: Vec<Arc<AppConnections>>,
}

impl Connections {
    fn from_windows(snapshot: EndpointSnapshot) -> Self {
        let mut apps = Vec::<AppConnections>::new();
        let mut indices = BTreeMap::<AppKey, usize>::new();
        let mut owners = BTreeMap::<u32, usize>::new();
        let sources = snapshot.sources.map(|source| {
            let rows = source.rows.map(|rows| {
                let count = rows.len();
                for row in rows {
                    let index = *owners.entry(row.pid).or_insert_with(|| {
                        let owner = snapshot
                            .owners
                            .get(&row.pid)
                            .or_else(|| (row.pid != 0).then_some(&ProcessOwner::LimitReached));
                        let label = AppLabel::from_owner(row.pid, owner);
                        *indices.entry(label.key.clone()).or_insert_with(|| {
                            let index = apps.len();
                            apps.push(AppConnections {
                                label,
                                endpoints: Vec::new(),
                                counts: [0; 4],
                                summary: String::new(),
                                listener_scopes: [0; LISTENER_SCOPES.len()],
                            });
                            index
                        })
                    });
                    let app = &mut apps[index];
                    app.counts[endpoint_kind(&row)] += 1;
                    if row.state == Some(TcpState::Listen) {
                        app.listener_scopes[listener_scope(row.local.ip())] += 1;
                    }
                    app.endpoints.push(row);
                }
                count
            });
            (source.kind, rows)
        });
        apps.sort_by_cached_key(|app| {
            (app.label.display_name.to_lowercase(), app.label.key.clone())
        });
        for app in &mut apps {
            app.summary = counts_summary(app);
            app.endpoints
                .sort_unstable_by_key(|row| (endpoint_kind(row), row.remote, row.local, row.pid));
        }
        let apps = apps.into_iter().map(Arc::new).collect();
        Self {
            at: snapshot.captured_at.into(),
            sources,
            apps,
        }
    }

    fn partial(&self) -> bool {
        self.sources.iter().any(|(_, rows)| rows.is_err())
    }

    fn unavailable(&self) -> bool {
        self.sources.iter().all(|(_, rows)| rows.is_err())
    }
}

fn endpoint_kind(row: &NetworkEndpoint) -> usize {
    match row.state {
        Some(TcpState::Established) => 0,
        Some(TcpState::Listen) => 1,
        None => 2,
        Some(_) => 3,
    }
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum ViewFilter {
    #[default]
    Connected,
    All,
    Listening,
    Udp,
}

impl ViewFilter {
    fn index(self) -> Option<usize> {
        match self {
            Self::All => None,
            Self::Connected => Some(0),
            Self::Listening => Some(1),
            Self::Udp => Some(2),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Connected => "Connected",
            Self::All => "All endpoints",
            Self::Listening => "Listening",
            Self::Udp => "UDP bindings",
        }
    }
}

struct PolicyRead {
    executable: Option<PathBuf>,
    captured_at: OffsetDateTime,
    result: io::Result<policy::PolicySnapshot>,
}

#[derive(Default)]
struct SearchResults {
    request: Option<(String, ViewFilter)>,
    dirty: bool,
    indices: Vec<usize>,
    order: BTreeMap<AppKey, usize>,
}

impl SearchResults {
    fn matching(&mut self, connections: &Connections, query: &str, filter: ViewFilter) -> &[usize] {
        let unchanged = self
            .request
            .as_ref()
            .is_some_and(|(term, view)| term == query && *view == filter);
        if unchanged && !self.dirty {
            return &self.indices;
        }
        let normalized = query.trim().to_lowercase();
        self.indices.clear();
        self.indices.extend(
            connections
                .apps
                .iter()
                .enumerate()
                .filter_map(|(index, app)| {
                    (app.count(filter) != 0 && matches_query(app, &normalized, filter))
                        .then_some(index)
                }),
        );
        if unchanged {
            self.indices.sort_by_key(|&index| {
                self.order
                    .get(&connections.apps[index].label.key)
                    .copied()
                    .unwrap_or(usize::MAX)
            });
        }
        self.order.clear();
        self.order.extend(
            self.indices
                .iter()
                .enumerate()
                .map(|(position, &index)| (connections.apps[index].label.key.clone(), position)),
        );
        self.request = Some((query.into(), filter));
        self.dirty = false;
        &self.indices
    }
}

#[derive(Default)]
struct AppList {
    query: String,
    filter: ViewFilter,
    search: SearchResults,
    page: usize,
}

struct SelectedApp {
    label: AppLabel,
    frozen: Option<(OffsetDateTime, Arc<AppConnections>)>,
    filter: ViewFilter,
    endpoint_page: usize,
    rule_page: usize,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum NetworkTab {
    #[default]
    Apps,
    RecentlyObserved,
}

#[derive(Default)]
struct Refresh {
    visible: bool,
    generation: u64,
    due: Option<Instant>,
}

impl Refresh {
    fn set_visible(&mut self, visible: bool, now: Instant) -> bool {
        if self.visible == visible {
            return false;
        }
        self.visible = visible;
        self.generation = self.generation.wrapping_add(1);
        self.due = visible.then_some(now);
        true
    }

    fn ready(&self, now: Instant) -> bool {
        self.due.is_some_and(|due| now >= due)
    }

    fn accepts(&self, generation: u64) -> bool {
        self.visible && generation == self.generation
    }
}

#[derive(Default)]
pub struct NetworkView {
    refresh: Refresh,
    connections_job: Option<Receiver<io::Result<Connections>>>,
    connections_generation: u64,
    connections: Option<io::Result<Connections>>,
    policy_job: Option<Receiver<io::Result<PolicyRead>>>,
    policy_request: Option<(u64, u64)>,
    policy_revision: u64,
    policy: Option<PolicyRead>,
    refresh_policy: bool,
    tab: NetworkTab,
    apps: AppList,
    selected: Option<SelectedApp>,
    history: history::History,
}

impl NetworkView {
    fn selected_path(&self) -> Option<&Path> {
        self.selected
            .as_ref()
            .and_then(|selection| selection.label.key.executable())
    }

    pub fn update(&mut self, ctx: &egui::Context, visible: bool) {
        let now = Instant::now();
        if self.refresh.set_visible(visible, now) {
            self.connections = None;
            self.policy = None;
            self.refresh_policy = visible;
            self.apps.search = SearchResults::default();
            if !visible {
                self.history.interrupt(history::GapReason::Hidden);
            }
            if self
                .selected
                .as_ref()
                .is_some_and(|selection| selection.frozen.is_some())
            {
                self.selected = None;
            }
        }
        if let Some(result) = jobs::poll(&mut self.connections_job)
            && self.refresh.accepts(self.connections_generation)
        {
            match &result {
                Ok(connections) => self.history.observe(connections, now),
                Err(_) => self.history.interrupt(history::GapReason::Unavailable),
            }
            self.connections = Some(result);
            self.apps.search.dirty = true;
        }
        if let Some(result) = jobs::poll(&mut self.policy_job)
            && let Some((generation, revision)) = self.policy_request.take()
            && self.refresh.accepts(generation)
            && revision == self.policy_revision
        {
            self.policy = Some(result.unwrap_or_else(|error| PolicyRead {
                executable: self.selected_path().map(Path::to_owned),
                captured_at: OffsetDateTime::now_utc(),
                result: Err(error),
            }));
        }
        if !visible {
            return;
        }
        if self.connections_job.is_none() && self.refresh.ready(now) {
            self.refresh.due = Some(now + CONNECTION_REFRESH);
            match jobs::start(ctx, "read-network-endpoints", || {
                Ok(Connections::from_windows(network_endpoints::collect()))
            }) {
                Ok(job) => {
                    self.connections_generation = self.refresh.generation;
                    self.connections_job = Some(job);
                }
                Err(error) => {
                    self.history.interrupt(history::GapReason::Unavailable);
                    self.connections = Some(Err(error));
                }
            }
        }
        if self.policy_job.is_none() && std::mem::take(&mut self.refresh_policy) {
            let executable = self.selected_path().map(Path::to_owned);
            let target = executable.clone();
            match jobs::start(ctx, "read-firewall-policy", move || {
                let result =
                    firewall_status::read(target.as_deref()).map(policy::PolicySnapshot::new);
                Ok(PolicyRead {
                    executable: target,
                    captured_at: OffsetDateTime::now_utc(),
                    result,
                })
            }) {
                Ok(job) => {
                    self.policy_request = Some((self.refresh.generation, self.policy_revision));
                    self.policy_job = Some(job);
                }
                Err(error) => {
                    self.policy = Some(PolicyRead {
                        executable,
                        captured_at: OffsetDateTime::now_utc(),
                        result: Err(error),
                    })
                }
            }
        }
        if self.connections_job.is_none()
            && let Some(due) = self.refresh.due
        {
            ctx.request_repaint_after(due.saturating_duration_since(now));
        }
    }

    fn request_policy(&mut self) {
        self.policy_revision = self.policy_revision.wrapping_add(1);
        self.refresh_policy = true;
    }

    fn select(&mut self, ui: &mut egui::Ui, app: Option<(OffsetDateTime, Arc<AppConnections>)>) {
        if let Some((_, app)) = &app
            && self.selected.as_ref().is_some_and(|selection| {
                selection.frozen.is_none() && selection.label.key == app.label.key
            })
        {
            return;
        }
        let before = self.selected_path().map(Path::to_owned);
        self.selected = app.map(|(at, app)| SelectedApp {
            label: app.label.clone(),
            frozen: app.label.key.unverified().then_some((at, app)),
            filter: self.apps.filter,
            endpoint_page: 0,
            rule_page: 0,
        });
        if before.as_deref() != self.selected_path() {
            self.request_policy();
        }
        ui.ctx().request_repaint();
    }
}

impl NetworkView {
    pub fn show(&mut self, ui: &mut egui::Ui) {
        let top = egui::Rect::from_min_size(ui.cursor().min, egui::vec2(0.0, 1.0));
        let previous_tab = self.tab;
        theme::title(ui, "Network Activity & Firewall");
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.tab, NetworkTab::Apps, "Applications");
            ui.selectable_value(
                &mut self.tab,
                NetworkTab::RecentlyObserved,
                "Recently observed",
            );
            if ui
                .add_enabled(self.refresh.visible, egui::Button::new("Refresh"))
                .clicked()
            {
                self.refresh.due = Some(Instant::now());
                self.request_policy();
                ui.ctx().request_repaint();
            }
        });
        if previous_tab != self.tab {
            ui.scroll_to_rect(top, Some(egui::Align::TOP));
        }
        if !self.refresh.visible {
            return;
        }
        if self.tab == NetworkTab::RecentlyObserved {
            self.history.show(ui);
            return;
        }
        theme::card(ui, |ui| policy::show_posture(ui, self.policy.as_ref()));
        if self.policy.is_some() && self.policy_job.is_some() {
            theme::muted(ui, "Refreshing firewall settings…");
        }
        let Some(result) = &self.connections else {
            theme::muted(ui, "Reading Windows network endpoints…");
            return;
        };
        let connections = match result {
            Ok(connections) => connections,
            Err(error) => {
                theme::status(ui, "Couldn’t refresh network endpoints", Tone::Issue);
                ui.collapsing("Windows error", |ui| theme::muted(ui, error.to_string()));
                return;
            }
        };
        show_coverage(ui, connections);

        let mut picked = None;
        let mut clear = false;
        let wide = ui.ctx().screen_rect().width() >= SIDEBAR_MIN_WIDTH
            && ui.available_width() >= TWO_PANE_WIDTH;
        if wide {
            ui.columns_const(|[left, right]| {
                let selected_key = self.selected.as_ref().map(|selection| &selection.label.key);
                picked = self.apps.show(left, connections, selected_key);
                if let Some(selection) = &mut self.selected {
                    clear = right.button("Clear selection").clicked();
                    show_app_detail(right, connections, selection, self.policy.as_ref());
                } else {
                    theme::card(right, |ui| {
                        theme::section(ui, "App details");
                        theme::muted(ui, "Select an app to see its endpoints and firewall rules.");
                    });
                }
            });
        } else if let Some(selection) = &mut self.selected {
            clear = ui.button("Back to applications").clicked();
            show_app_detail(ui, connections, selection, self.policy.as_ref());
        } else {
            picked = self.apps.show(ui, connections, None);
        }
        if let Some(app) = picked {
            if !wide {
                ui.scroll_to_rect(top, Some(egui::Align::TOP));
            }
            self.select(ui, Some((connections.at, app)));
        } else if clear {
            if !wide {
                ui.scroll_to_rect(top, Some(egui::Align::TOP));
            }
            self.select(ui, None);
        }
    }
}

fn show_app_detail(
    ui: &mut egui::Ui,
    connections: &Connections,
    selection: &mut SelectedApp,
    policy_read: Option<&PolicyRead>,
) {
    let app = selection.frozen.as_ref().map(|(_, app)| app).or_else(|| {
        connections
            .apps
            .iter()
            .find(|app| app.label.key == selection.label.key)
    });
    let label = app.map_or(&selection.label, |app| &app.label);
    theme::card(ui, |ui| {
        theme::section(ui, label.display_name());
        if let Some(app) = app {
            ui.horizontal_wrapped(|ui| show_counts(ui, app));
        } else {
            theme::muted(
                ui,
                if connections.partial() {
                    "No endpoints for this app in the available tables."
                } else {
                    "This app has no endpoints in the latest snapshot."
                },
            );
        }
        if let Some(message) = label.identity_message {
            theme::muted(ui, message);
        }
        if let Some((observed, _)) = &selection.frozen {
            theme::muted(
                ui,
                format!("Unidentified owner snapshot · {}", stamp(*observed)),
            );
        }
        if let Some(path) = label.key.executable() {
            ui.collapsing("Executable path", |ui| {
                ui.add(egui::Label::new(path.to_string_lossy()).selectable(true));
            });
        }
    });
    ui.push_id(&selection.label.key, |ui| {
        theme::card(ui, |ui| {
            policy::show_app_policy(
                ui,
                label.key.executable(),
                policy_read,
                &mut selection.rule_page,
            );
        });
        if let Some(app) = app {
            theme::card(ui, |ui| {
                theme::section(ui, "Network endpoints");
                show_listener_scopes(ui, app);
                if choose_filter(ui, &mut selection.filter) {
                    selection.endpoint_page = 0;
                }
                let count = app.count(selection.filter);
                if count == 0 {
                    theme::muted(ui, "No endpoints match this view.");
                } else {
                    egui::CollapsingHeader::new(format!("Endpoint details ({count})"))
                        .id_salt("endpoint-details")
                        .show(ui, |ui| {
                            show_endpoints(ui, app, selection.filter, &mut selection.endpoint_page);
                        });
                }
            });
        }
    });
}

fn stamp(at: OffsetDateTime) -> String {
    format!(
        "{} {:02}:{:02}:{:02} UTC",
        at.date(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

fn show_coverage(ui: &mut egui::Ui, connections: &Connections) {
    ui.horizontal_wrapped(|ui| {
        if connections.unavailable() {
            theme::status(ui, "Endpoint tables unavailable", Tone::Issue);
        } else if connections.partial() {
            theme::status(ui, "Partial endpoint coverage", Tone::Warning);
        }
        theme::muted(ui, format!("Endpoints observed {}", stamp(connections.at)));
    });
    if connections.partial() {
        ui.collapsing("Endpoint sources", |ui| {
            for (kind, rows) in &connections.sources {
                match rows {
                    Ok(count) => theme::muted(ui, format!("{kind} · {count} endpoints")),
                    Err(error) => theme::muted(ui, format!("{kind} · {error}")),
                }
            }
        });
    }
}

impl AppList {
    fn show(
        &mut self,
        ui: &mut egui::Ui,
        connections: &Connections,
        selected: Option<&AppKey>,
    ) -> Option<Arc<AppConnections>> {
        theme::card(ui, |ui| {
            theme::section(ui, "Applications");
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.query)
                        .char_limit(128)
                        .hint_text("Search app name, PID, or address")
                        .desired_width(ui.available_width().min(360.0)),
                )
                .changed()
            {
                self.page = 0;
            }
            if choose_filter(ui, &mut self.filter) {
                self.page = 0;
            }
            let matching = self.search.matching(connections, &self.query, self.filter);
            let count = matching.len();
            if count == 0 {
                theme::muted(
                    ui,
                    if connections.unavailable() {
                        "Windows could not return any endpoint tables."
                    } else if connections.partial() {
                        "No matches in the available endpoint tables."
                    } else {
                        "No apps match this view."
                    },
                );
                return None;
            }
            let noun = if count == 1 { "group" } else { "groups" };
            theme::muted(ui, format!("{count} app or process {noun}"));
            page_controls(ui, &mut self.page, count, APPS_PER_PAGE);
            let mut picked = None;
            for &index in matching
                .iter()
                .skip(self.page * APPS_PER_PAGE)
                .take(APPS_PER_PAGE)
            {
                let app = &connections.apps[index];
                let label = &app.label;
                ui.separator();
                ui.push_id(&label.key, |ui| {
                    if ui
                        .selectable_label(
                            selected == Some(&label.key),
                            egui::RichText::new(label.display_name()).strong(),
                        )
                        .on_hover_text(&label.name)
                        .clicked()
                    {
                        picked = Some(Arc::clone(app));
                    }
                    let muted = theme::palette(ui.ctx()).muted;
                    ui.add(
                        egui::Label::new(egui::RichText::new(&app.summary).color(muted)).truncate(),
                    )
                    .on_hover_text(&app.summary);
                });
            }
            picked
        })
    }
}

fn choose_filter(ui: &mut egui::Ui, filter: &mut ViewFilter) -> bool {
    let initial = *filter;
    ui.horizontal_wrapped(|ui| {
        for choice in [
            ViewFilter::Connected,
            ViewFilter::Listening,
            ViewFilter::Udp,
            ViewFilter::All,
        ] {
            ui.selectable_value(filter, choice, choice.label());
        }
    });
    initial != *filter
}

fn matches_query(app: &AppConnections, query: &str, filter: ViewFilter) -> bool {
    query.is_empty()
        || app.label.name.to_lowercase().contains(query)
        || app.endpoints(filter).iter().any(|row| {
            row.pid.to_string() == query
                || row.local.to_string().contains(query)
                || row
                    .remote
                    .is_some_and(|remote| remote.to_string().contains(query))
        })
}

fn counts_summary(app: &AppConnections) -> String {
    app.counts
        .iter()
        .enumerate()
        .filter(|(_, count)| **count != 0)
        .map(|(index, &count)| format!("{count} {}", endpoint_label(index, count)))
        .collect::<Vec<_>>()
        .join(" · ")
}

fn show_counts(ui: &mut egui::Ui, app: &AppConnections) {
    for (index, &count) in app
        .counts
        .iter()
        .enumerate()
        .filter(|(_, count)| **count != 0)
    {
        let label = format!("{count} {}", endpoint_label(index, count));
        if index == 0 {
            theme::status(ui, label, Tone::Accent);
        } else {
            theme::muted(ui, label);
        }
    }
}

fn endpoint_label(index: usize, count: usize) -> &'static str {
    match (index, count) {
        (0, _) => "connected",
        (1, 1) => "listener",
        (1, _) => "listeners",
        (2, 1) => "UDP binding",
        (2, _) => "UDP bindings",
        (_, 1) => "other TCP endpoint",
        (_, _) => "other TCP endpoints",
    }
}

fn listener_scope(address: IpAddr) -> usize {
    let address = address.to_canonical();
    if address.is_loopback() {
        0
    } else if address.is_unspecified() {
        if address.is_ipv4() { 1 } else { 2 }
    } else {
        3
    }
}

const LISTENER_SCOPES: [&str; 4] = [
    "This PC only",
    "All IPv4 interfaces",
    "All IPv6 interfaces",
    "Specific local address",
];

fn show_listener_scopes(ui: &mut egui::Ui, app: &AppConnections) {
    if app.count(ViewFilter::Listening) == 0 {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        ui.strong("Listeners");
        for (scope, count) in LISTENER_SCOPES
            .into_iter()
            .zip(app.listener_scopes)
            .filter(|(_, count)| *count > 0)
        {
            theme::status(ui, format!("{scope} · {count}"), Tone::Neutral);
        }
    });
    theme::muted(
        ui,
        "Listening scope describes the local binding. Firewall and network policy also affect reachability.",
    );
}

fn show_endpoints(ui: &mut egui::Ui, app: &AppConnections, filter: ViewFilter, page: &mut usize) {
    let endpoints = app.endpoints(filter);
    page_controls(ui, page, endpoints.len(), CONNECTIONS_PER_PAGE);
    for row in endpoints
        .iter()
        .skip(*page * CONNECTIONS_PER_PAGE)
        .take(CONNECTIONS_PER_PAGE)
    {
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            match (row.state, row.remote) {
                (Some(TcpState::Listen), _) => {
                    ui.strong(row.local.to_string());
                    theme::muted(
                        ui,
                        format!(
                            "TCP listener · {}",
                            LISTENER_SCOPES[listener_scope(row.local.ip())]
                        ),
                    );
                }
                (Some(state), Some(remote)) => {
                    ui.strong(remote.to_string());
                    theme::muted(ui, format!("TCP · {state}"));
                }
                (Some(state), None) => {
                    ui.strong(row.local.to_string());
                    theme::muted(ui, format!("TCP · {state}"));
                }
                (None, _) => {
                    ui.strong(row.local.to_string());
                    theme::muted(ui, "UDP local binding");
                }
            }
            if row.pid != 0 {
                theme::muted(ui, format!("PID {}", row.pid));
            }
        });
        if row.remote.is_some() {
            theme::muted(ui, format!("Local endpoint {}", row.local));
        }
    }
    if app.count(ViewFilter::Udp) > 0 && matches!(filter, ViewFilter::All | ViewFilter::Udp) {
        theme::muted(
            ui,
            "UDP rows show the local binding. A remote destination is unavailable from this table.",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use optimizer_windows::network_endpoints::{EndpointSourceSnapshot, ProcessIdentity};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};

    #[test]
    fn listener_scope_distinguishes_loopback_wildcards_and_specific_addresses() {
        for (address, expected) in [
            ("127.0.0.1", "This PC only"),
            ("::1", "This PC only"),
            ("::ffff:127.0.0.1", "This PC only"),
            ("0.0.0.0", "All IPv4 interfaces"),
            ("::", "All IPv6 interfaces"),
            ("192.0.2.1", "Specific local address"),
        ] {
            assert_eq!(
                LISTENER_SCOPES[listener_scope(address.parse().unwrap())],
                expected
            );
        }
    }

    #[test]
    fn wide_layout_keeps_the_list_and_narrow_layout_offers_back_navigation() {
        let sources = [
            EndpointSource::TcpV4,
            EndpointSource::TcpV6,
            EndpointSource::UdpV4,
            EndpointSource::UdpV6,
        ]
        .map(|kind| (kind, Ok(0)));
        let mut view = NetworkView {
            refresh: Refresh {
                visible: true,
                ..Refresh::default()
            },
            connections: Some(Ok(Connections {
                at: OffsetDateTime::UNIX_EPOCH,
                sources,
                apps: Vec::new(),
            })),
            selected: Some(SelectedApp {
                label: AppLabel::from_owner(99, Some(&ProcessOwner::AccessDenied)),
                frozen: None,
                filter: ViewFilter::Connected,
                endpoint_page: 0,
                rule_page: 0,
            }),
            ..NetworkView::default()
        };
        for (width, expected, hidden) in [
            (1100.0, "Clear selection", "Back to applications"),
            (880.0, "Back to applications", "Clear selection"),
        ] {
            let ctx = egui::Context::default();
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 760.0),
                )),
                ..egui::RawInput::default()
            };
            let output = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| view.show(ui));
            });
            let labels: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|paint| match &paint.shape {
                    egui::Shape::Text(text) => Some(text.galley.text()),
                    _ => None,
                })
                .collect();
            assert!(labels.contains(&expected));
            assert!(!labels.contains(&hidden));
            assert!(labels.contains(&"App firewall rules"));
            assert_eq!(
                labels.contains(&"Search app name, PID, or address"),
                width >= SIDEBAR_MIN_WIDTH
            );
        }
    }

    #[test]
    fn refreshed_app_list_keeps_existing_rows_ahead_of_new_matches() {
        let snapshot = |names: &[&str]| {
            let owners = names
                .iter()
                .enumerate()
                .map(|(index, name)| {
                    let pid = index as u32 + 1;
                    (
                        pid,
                        ProcessOwner::Known {
                            identity: ProcessIdentity { pid, created: 1 },
                            name: None,
                            executable: Ok(PathBuf::from(format!(r"C:\Tools\{name}.exe"))),
                        },
                    )
                })
                .collect();
            let sources = [
                EndpointSource::TcpV4,
                EndpointSource::TcpV6,
                EndpointSource::UdpV4,
                EndpointSource::UdpV6,
            ]
            .map(|kind| {
                let mut rows = Vec::new();
                if kind == EndpointSource::TcpV4 {
                    rows.extend((1..=names.len() as u32).map(|pid| NetworkEndpoint {
                        local: "127.0.0.1:50000".parse().unwrap(),
                        remote: Some("127.0.0.1:50001".parse().unwrap()),
                        state: Some(TcpState::Established),
                        pid,
                    }));
                }
                EndpointSourceSnapshot {
                    kind,
                    rows: Ok(rows),
                }
            });
            Connections::from_windows(EndpointSnapshot {
                captured_at: std::time::SystemTime::UNIX_EPOCH,
                owners,
                sources,
            })
        };
        let mut results = SearchResults::default();
        let before = snapshot(&["bravo", "charlie"]);
        assert_eq!(
            results.matching(&before, "", ViewFilter::Connected),
            &[0, 1]
        );
        let after = snapshot(&["charlie", "alpha", "bravo"]);
        results.dirty = true;
        assert_eq!(
            results.matching(&after, "", ViewFilter::Connected),
            &[1, 2, 0]
        );
        assert_eq!(
            results.matching(&after, "alpha.exe", ViewFilter::Connected),
            &[0]
        );
        assert!(
            results
                .matching(&after, "", ViewFilter::Listening)
                .is_empty()
        );
    }

    #[test]
    fn refresh_stops_when_hidden_and_rejects_old_results_on_return() {
        let mut refresh = Refresh::default();
        let now = Instant::now();
        assert!(!refresh.ready(now));
        assert!(refresh.set_visible(true, now));
        assert!(refresh.ready(now));
        let first = refresh.generation;
        refresh.due = Some(now + CONNECTION_REFRESH);
        assert!(!refresh.set_visible(true, now));
        assert!(refresh.accepts(first));
        assert!(!refresh.ready(now));
        assert!(refresh.set_visible(false, now));
        assert!(!refresh.accepts(first));
        assert!(!refresh.ready(now + CONNECTION_REFRESH));
        assert!(refresh.set_visible(true, now));
        assert!(!refresh.accepts(first));
        assert!(refresh.ready(now));
        assert!(refresh.accepts(refresh.generation));
    }

    #[test]
    #[ignore = "Opens transient IPv4 and IPv6 endpoints on Windows loopback"]
    fn native_network_activity_loopback() {
        let sockets = [
            IpAddr::from(Ipv4Addr::LOCALHOST),
            IpAddr::from(Ipv6Addr::LOCALHOST),
        ]
        .map(|address| {
            let listener = TcpListener::bind((address, 0)).expect("bind TCP listener");
            let client = TcpStream::connect(listener.local_addr().unwrap()).expect("connect");
            let (server, _) = listener.accept().expect("accept loopback connection");
            let udp = UdpSocket::bind((address, 0)).expect("bind UDP endpoint");
            (listener, client, server, udp)
        });
        let connections = Connections::from_windows(network_endpoints::collect());
        assert!(!connections.partial(), "{:?}", connections.sources);
        let pid = std::process::id();
        let executable = std::env::current_exe().unwrap();
        let app = connections
            .apps
            .iter()
            .find(|app| {
                app.label.key.executable().is_some_and(|path| {
                    path.to_string_lossy()
                        .eq_ignore_ascii_case(&executable.to_string_lossy())
                })
            })
            .expect("test executable resolved and grouped");
        for (listener, client, server, udp) in sockets {
            let contains = |local, remote, state| {
                app.endpoints.iter().any(|row| {
                    row.pid == pid
                        && row.local == local
                        && row.remote == remote
                        && row.state == state
                })
            };
            assert!(contains(
                listener.local_addr().unwrap(),
                None,
                Some(TcpState::Listen)
            ));
            assert!(contains(
                client.local_addr().unwrap(),
                Some(server.local_addr().unwrap()),
                Some(TcpState::Established)
            ));
            assert!(contains(
                server.local_addr().unwrap(),
                Some(client.local_addr().unwrap()),
                Some(TcpState::Established)
            ));
            assert!(contains(udp.local_addr().unwrap(), None, None));
        }
        eprintln!(
            "Windows tables contained both loopback listeners, both UDP bindings, and both sides of both established TCP connections under the current executable."
        );
    }
}
