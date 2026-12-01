use crate::backend::{Backend, Proxy};
use crate::conversion::{self, Action, Draft, Snapshot};
use crate::{
    opnsense::{Dynamic, NETWORKS, Session},
    workspace::{Workspace, card},
};
use eframe::egui::{self, RichText, Ui};
use egui_extras::{Column, TableBuilder};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver, TryRecvError},
};

enum Reply {
    Connected(
        Backend,
        Result<Snapshot, String>,
        Result<Vec<Dynamic>, String>,
        Option<String>,
    ),
    Inspect(Draft, Snapshot),
    ChangedSinceReview(Snapshot, String),
    Refreshed {
        message: String,
        published: bool,
        snapshot: Result<Snapshot, String>,
        dynamic: Result<Vec<Dynamic>, String>,
    },
    Analysis(Box<crate::backend::ServerAnalysis>),
    AnalysisFallback(String),
    Notice(String),
    Static(Snapshot),
    Dynamic(Vec<Dynamic>),
    Untrusted {
        origin: reqwest::Url,
        der: Vec<u8>,
        password: String,
        cookie: String,
    },
}

#[derive(Default)]
pub struct Appliance {
    active_address: String,
    active_user: String,
    pub open_settings: bool,
    pub session_changed: bool,
    address: String,
    user: String,
    password: String,
    cookie: String,
    remember: bool,
    range: (String, String, u64),
    used: u64,
    capacity: u64,
    history: Option<Vec<(String, String)>>,
    delegated: bool,
    proxy_secret: String,
    api_account: [String; 3],
    keep_entered_port: bool,
    lease_failures: u32,
    lease_delay: std::time::Duration,
    lease_success: Option<std::time::Instant>,
    certificate: Option<PathBuf>,
    untrusted: Option<(reqwest::Url, Vec<u8>)>,
    session: Option<Backend>,
    pending: Option<Receiver<Result<Reply, String>>>,
    message: String,
    dynamic: Vec<Dynamic>,
    filter: usize,
    draft: Option<Draft>,
    snapshot: Option<Snapshot>,
    activity: Vec<String>,
    batch_cancel: Option<Arc<AtomicBool>>,
    batch_log: String,
    progress: Option<Receiver<String>>,
    analytics: Option<Box<crate::backend::ServerAnalysis>>,
    window: usize,
    dashboard_due: Option<std::time::Instant>,
    dashboard_failures: u32,
    last_update: Option<std::time::Instant>,
    auto_refresh: bool,
}
impl Appliance {
    fn schedule_leases(&mut self, success: bool) {
        use std::time::{Duration, Instant};
        self.last_update = Some(Instant::now());
        let seconds = if success {
            self.lease_success = self.last_update;
            self.lease_failures = 0;
            120
        } else {
            let delay = (10u64 << self.lease_failures.min(5)).min(180);
            self.lease_failures = self.lease_failures.saturating_add(1);
            delay
        };
        let jitter = u64::from(uuid::Uuid::new_v4().as_bytes()[0]) * 300 / 255;
        self.lease_delay = Duration::from_millis(seconds * (850 + jitter));
    }
    fn update_range(&mut self) {
        use std::{collections::HashSet, net::Ipv4Addr};
        self.capacity = 0;
        let (Ok(start), Ok(end)) = (
            self.range.0.trim().parse::<Ipv4Addr>(),
            self.range.1.trim().parse::<Ipv4Addr>(),
        ) else {
            return;
        };
        let Some(s) = &self.snapshot else {
            return;
        };
        if end < start {
            return;
        }
        self.capacity = u64::from(u32::from(end)) - u64::from(u32::from(start)) + 1;
        self.used = s.managed[0]
            .iter()
            .map(|l| l.ip)
            .chain(
                self.dynamic
                    .iter()
                    .filter(|l| l.iface == NETWORKS[0])
                    .filter_map(|l| l.ip.parse().ok()),
            )
            .filter(|ip| (start..=end).contains(ip))
            .collect::<HashSet<_>>()
            .len() as u64;
        if self.used > self.range.2 {
            self.range.2 = self.used;
            if let Err(e) = self.save_range() {
                self.message = e;
            }
        }
    }
    fn save_range(&self) -> Result<(), String> {
        crate::profile::write(
            "range.json",
            &serde_json::json!({"greenIpRangeStart":self.range.0,"greenIpRangeEnd":self.range.1,"greenIpRangePeakUsed":self.range.2}),
        )
    }
    pub fn range_ui(&mut self, ui: &mut Ui) {
        ui.heading("Grünes Netz address usage");
        if self.capacity > 0 {
            ui.label(format!(
                "{} / {} addresses in use · peak {}",
                self.used, self.capacity, self.range.2
            ));
        }
        ui.collapsing("Address range", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("From");
                ui.text_edit_singleline(&mut self.range.0);
                ui.label("To");
                ui.text_edit_singleline(&mut self.range.1);
                if ui.button("Save range").clicked() {
                    self.range.2 = 0;
                    self.update_range();
                    self.message = if self.capacity == 0 {
                        "Check the IPv4 range and load leases.".into()
                    } else {
                        self.save_range().err().unwrap_or_default()
                    };
                }
            });
        });
    }
    pub fn history_ui(&mut self, ui: &mut Ui) {
        ui.heading("Run history");
        if ui.button("Reload history").clicked() {
            self.history = None;
        }
        let rows = self.history.get_or_insert_with(crate::profile::history);
        if rows.is_empty() {
            ui.label("No recorded runs.");
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (i, (date, text)) in rows.iter().enumerate() {
                egui::CollapsingHeader::new(date).id_salt(i).show(ui, |ui| {
                    if ui.button("Export run log…").clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .set_file_name("run-log.txt")
                            .save_file()
                        && let Err(error) = std::fs::write(path, format!("{date}\n{text}\n"))
                    {
                        self.message = format!("Could not export log: {error}");
                    }
                    ui.label(text);
                });
            }
        });
    }
    pub fn connection_status(&self) -> &str {
        &self.message
    }
    pub fn tick(&mut self, ctx: &egui::Context, reviewing: bool, analysis: bool) {
        if !(self.auto_refresh || analysis)
            || reviewing
            || self.pending.is_some()
            || self.draft.is_some()
        {
            return;
        }
        let Some(s) = self.session.clone() else {
            return;
        };
        let interval = self.lease_delay;
        let elapsed = self.last_update.map(|t| t.elapsed()).unwrap_or_default();
        if elapsed >= interval {
            self.last_update = Some(std::time::Instant::now());
            self.run(ctx.clone(), "Refreshing live leases…", move || {
                Ok(Self::refresh_after(
                    &s,
                    "Refreshed live leases.".into(),
                    false,
                ))
            });
        } else {
            ctx.request_repaint_after(interval - elapsed);
        }
    }
    pub fn analytics_ui(&mut self, ui: &mut Ui, firewall: &crate::firewall::Firewall) {
        crate::analysis::show(ui, self.snapshot.as_ref(), &self.dynamic, firewall);
        self.range_ui(ui);
        let Some(Backend::Delegated(p)) = self.session.clone() else {
            return;
        };
        ui.separator();
        ui.heading("Server analysis");
        let mut now = false;
        ui.horizontal(|ui| {
            for (i, label) in ["1 hour", "6 hours", "24 hours", "7 days", "30 days"]
                .iter()
                .enumerate()
            {
                if ui.selectable_value(&mut self.window, i, *label).changed() {
                    self.analytics = None;
                    self.dashboard_due = None;
                }
            }
            now = ui
                .add_enabled(
                    self.pending.is_none(),
                    egui::Button::new("Refresh dashboard"),
                )
                .clicked();
        });
        if self.pending.is_none()
            && (now
                || self
                    .dashboard_due
                    .is_none_or(|t| t <= std::time::Instant::now()))
        {
            let hours = [1, 6, 24, 168, 720][self.window];
            self.run(ui.ctx().clone(), "Loading server analysis…", move || {
                Ok(match p.analysis(hours) {
                    Ok(result) => Reply::Analysis(Box::new(result)),
                    Err(e) => Reply::AnalysisFallback(e),
                })
            });
        }
        if let Some(t) = self.dashboard_due
            && t > std::time::Instant::now()
        {
            ui.ctx()
                .request_repaint_after(t.saturating_duration_since(std::time::Instant::now()));
        }
        ui.label(&self.message);
        if let Some(analysis) = &self.analytics {
            let dashboard = &analysis.dashboard;
            let health = &analysis.health;
            for (heading, data, fields) in [
                (
                    "Server trend buckets",
                    &analysis.trends,
                    ["bucketStart", "sourceType", "bucketGrain", "eventCount"],
                ),
                (
                    "Recent server events",
                    &analysis.events,
                    [
                        "occurredAt",
                        "sourceType",
                        "sourceEntityId",
                        "confidenceState",
                    ],
                ),
            ] {
                ui.collapsing(heading, |ui| {
                    if let Some(items) = data["items"].as_array() {
                        if items.is_empty() {
                            ui.label("No records in this time window.");
                        }
                        egui::ScrollArea::vertical()
                            .id_salt(heading)
                            .max_height(180.0)
                            .show(ui, |ui| {
                                for item in items {
                                    let cells = fields.map(|field| match &item[field] {
                                        serde_json::Value::String(value) => value.clone(),
                                        other => other.to_string(),
                                    });
                                    ui.label(cells.join(" · "));
                                }
                            });
                    }
                });
            }
            let w = &dashboard["window"];
            ui.label(format!(
                "{} events · {} — {}",
                w["eventCount"],
                w["startAt"].as_str().unwrap_or(""),
                w["endAt"].as_str().unwrap_or("")
            ));
            if let Some(sources) = health["data"]["sources"].as_array() {
                ui.horizontal_wrapped(|ui| {
                    for s in sources {
                        ui.label(format!(
                            "{} · {}",
                            s["sourceKey"].as_str().unwrap_or(""),
                            s["state"].as_str().unwrap_or("")
                        ));
                    }
                });
            }
            if let Some(figures) = dashboard["dashboards"].as_object() {
                for figure in figures.values() {
                    ui.collapsing(
                        figure["layout"]["title"].as_str().unwrap_or("Series"),
                        |ui| {
                            if let Some(traces) = figure["data"].as_array() {
                                for t in traces {
                                    if let (Some(x), Some(y)) =
                                        (t["x"].as_array(), t["y"].as_array())
                                    {
                                        let max =
                                            y.iter().filter_map(|v| v.as_f64()).fold(1.0, f64::max);
                                        egui::ScrollArea::vertical()
                                            .id_salt(figure["layout"]["title"].as_str())
                                            .max_height(150.0)
                                            .show(ui, |ui| {
                                                for (label, v) in x.iter().zip(y) {
                                                    ui.horizontal(|ui| {
                                                        ui.label(label.as_str().unwrap_or(""));
                                                        ui.add(
                                                            egui::ProgressBar::new(
                                                                (v.as_f64().unwrap_or(0.0) / max)
                                                                    as f32,
                                                            )
                                                            .text(v.to_string()),
                                                        );
                                                    });
                                                }
                                            });
                                    }
                                }
                            }
                        },
                    );
                }
            }
        }
    }
    pub fn session(&self) -> Option<&Backend> {
        self.session.as_ref()
    }
    fn connected(session: Backend) -> Reply {
        let leases = session.reservation_snapshot();
        let dynamic = session.dynamic_leases();
        let api_status = if let Backend::Direct(s) = &session {
            match s.api_account() {
                Ok(None) => Some(
                    s.discover_api_account()
                        .unwrap_or_else(|e| format!("API discovery: {e}")),
                ),
                Err(e) => Some(format!("API credential store: {e}")),
                Ok(Some(_)) => None,
            }
        } else {
            None
        };
        Reply::Connected(session, leases, dynamic, api_status)
    }
    pub fn restore(&mut self, ctx: egui::Context) {
        self.range = crate::profile::green_range();
        if let Some((address, user)) = crate::profile::saved_server() {
            self.address = address.clone();
            self.user = user.clone();
            self.delegated = true;
            self.remember = true;
            self.run(ctx, "Restoring delegated session…", move || {
                Proxy::restore(&address, &user)
                    .map(Backend::Delegated)
                    .map(Self::connected)
            });
        } else if let Some(saved) = crate::profile::Saved::load() {
            self.address = saved.address.clone();
            self.user = saved.username.clone();
            self.certificate = saved.certificate.clone();
            self.run(ctx, "Loading live OPNsense data…", move || {
                let password = saved.password()?;
                Session::login(
                    &saved.address,
                    &saved.username,
                    &password,
                    saved.certificate.as_deref(),
                )
                .map(Backend::Direct)
                .map(Self::connected)
            });
        } else {
            self.open_settings = true;
        }
    }
    pub fn batch_destination(&self) -> Option<&str> {
        self.session
            .as_ref()
            .filter(|s| s.writable() && self.pending.is_none() && self.draft.is_none())
            .map(|_| self.active_address.as_str())
    }
    pub fn record_preview(&mut self, report: String) {
        self.batch_log = report;
        if let Err(e) = crate::profile::record_history(&self.batch_log) {
            self.batch_log
                .push_str(&format!("\nHistory save failed: {e}"));
        }
        self.history = None;
    }
    pub fn start_batch(&mut self, ctx: egui::Context, batch: crate::bulk::Batch) {
        if self.batch_destination().is_none() {
            return;
        }
        let session = self.session.clone().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        self.batch_cancel = Some(cancel.clone());
        self.batch_log.clear();
        let (sender, receiver) = mpsc::channel();
        self.progress = Some(receiver);
        let repaint = ctx.clone();
        self.run(ctx, "Applying selected static changes…", move || {
            let before = session.reservation_snapshot()?;
            let mut report = Vec::new();
            batch.execute_with_progress(
                &before.managed[batch.network],
                &cancel,
                |change| session.apply(change, false),
                |line| {
                    let _ = sender.send(line.clone());
                    report.push(line);
                    repaint.request_repaint();
                },
            );
            Ok(Self::refresh_after(
                &session,
                format!("{} · {}", NETWORKS[batch.network], report.join("\n")),
                true,
            ))
        });
    }
    pub fn batch_status(&self, ui: &mut Ui) {
        if let Some(cancel) = &self.batch_cancel {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Applying batch and refreshing leases…");
                if ui
                    .add_enabled(
                        !cancel.load(Ordering::Acquire),
                        egui::Button::new("Cancel remaining"),
                    )
                    .clicked()
                {
                    cancel.store(true, Ordering::Release);
                }
            });
        }
        if !self.batch_log.is_empty() {
            egui::CollapsingHeader::new(if self.batch_cancel.is_some() {
                "Live batch results"
            } else {
                "Last batch results"
            })
            .default_open(true)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(160.0)
                    .show(ui, |ui| {
                        ui.label(&self.batch_log);
                    });
            });
        }
    }
    fn run(
        &mut self,
        ctx: egui::Context,
        label: &str,
        job: impl FnOnce() -> Result<Reply, String> + Send + 'static,
    ) {
        let (tx, rx) = mpsc::channel();
        self.pending = Some(rx);
        self.message = label.into();
        std::thread::spawn(move || {
            let _ = tx.send(job());
            ctx.request_repaint();
        });
    }
    pub fn poll(&mut self, workspace: &mut Workspace) {
        if let Some(progress) = &self.progress {
            for line in progress.try_iter() {
                self.batch_log.push_str(&line);
                self.batch_log.push('\n');
            }
        }
        let Some(rx) = &self.pending else {
            return;
        };
        let reply = match rx.try_recv() {
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("Connection task stopped.".to_owned()),
            Ok(reply) => reply,
        };
        self.pending = None;
        self.message = match reply {
            Err(e) => e,
            Ok(Reply::Analysis(data)) => {
                self.dashboard_failures = 0;
                self.dashboard_due =
                    Some(std::time::Instant::now() + std::time::Duration::from_secs(60));
                self.analytics = Some(data);
                "Loaded server analysis.".into()
            }
            Ok(Reply::AnalysisFallback(error)) => {
                self.analytics = None;
                let seconds = (12u64 << self.dashboard_failures.min(4)).min(120);
                self.dashboard_failures = self.dashboard_failures.saturating_add(1);
                self.dashboard_due =
                    Some(std::time::Instant::now() + std::time::Duration::from_secs(seconds));
                format!(
                    "Showing local lease and firewall analysis. Server dashboard unavailable: {error}. Retry in {seconds}s."
                )
            }
            Ok(Reply::Notice(msg)) => msg,
            Ok(Reply::Untrusted {
                origin,
                der,
                password,
                cookie,
            }) => {
                self.password = password;
                self.cookie = cookie;
                let msg = crate::opnsense::LoginError::Untrusted(origin.clone(), der.clone())
                    .to_string();
                self.untrusted = Some((origin, der));
                msg
            }
            Ok(Reply::Inspect(draft, snapshot)) => {
                self.draft = Some(draft);
                self.snapshot = Some(snapshot);
                String::new()
            }
            Ok(Reply::ChangedSinceReview(snapshot, message)) => {
                self.snapshot = Some(snapshot);
                message
            }
            Ok(Reply::Refreshed {
                mut message,
                published,
                snapshot,
                dynamic,
            }) => {
                self.schedule_leases(snapshot.is_ok() && dynamic.is_ok());
                self.draft = None;
                if published {
                    self.activity.push(message.clone());
                    self.history = None;
                    if let Err(e) = crate::profile::record_history(&message) {
                        message.push_str(&format!(" · History save failed: {e}"));
                    }
                }
                match snapshot {
                    Ok(s) => {
                        workspace.set_appliance_snapshot(s.managed.clone(), &self.active_address);
                        self.snapshot = Some(s);
                    }
                    Err(e) => {
                        self.snapshot = None;
                        message.push_str(&format!(" Static refresh failed: {e}"));
                    }
                }
                match dynamic {
                    Ok(rows) => self.dynamic = rows,
                    Err(e) => message.push_str(&format!(" Dynamic refresh failed: {e}")),
                }
                message
            }
            Ok(Reply::Connected(session, static_rows, dynamic, api_status)) => {
                self.active_address = self.address.clone();
                self.active_user = self.user.clone();
                self.session_changed = true;
                self.dashboard_due = None;
                self.dashboard_failures = 0;
                self.dynamic.clear();
                self.snapshot = None;
                self.analytics = None;
                self.draft = None;
                workspace.clear_live_snapshot();
                self.session = Some(session);
                self.lease_success = None;
                self.lease_failures = 0;
                self.api_account = Default::default();
                self.schedule_leases(static_rows.is_ok() && dynamic.is_ok());
                let mut summary = vec!["Connected to OPNsense".to_owned()];
                match static_rows {
                    Ok(s) => {
                        summary.push(format!(
                            "{} / {} static",
                            s.managed[0].len(),
                            s.managed[1].len()
                        ));
                        workspace.set_appliance_snapshot(s.managed.clone(), &self.active_address);
                        self.snapshot = Some(s);
                    }
                    Err(e) => summary.push(format!("Static leases: {e}")),
                }
                match dynamic {
                    Ok(rows) => {
                        summary.push(format!("{} dynamic", rows.len()));
                        self.dynamic = rows;
                    }
                    Err(e) => summary.push(format!("Dynamic leases: {e}")),
                }
                summary.extend(api_status);
                summary.join(" · ")
            }
            Ok(Reply::Static(snapshot)) => {
                let rows = snapshot.managed.clone();
                self.snapshot = Some(snapshot);
                let msg = format!(
                    "Loaded {} Grünes Netz and {} BYOD reservations into Lease management.",
                    rows[0].len(),
                    rows[1].len()
                );
                workspace.set_appliance_snapshot(rows, &self.active_address);
                msg
            }
            Ok(Reply::Dynamic(rows)) => {
                let msg = format!("Loaded {} dynamic leases.", rows.len());
                self.dynamic = rows;
                msg
            }
        };
        self.update_range();
        if self.batch_cancel.take().is_some() {
            self.progress = None;
            self.batch_log = self.message.clone();
        }
    }
    fn refresh_after(session: &Backend, message: String, published: bool) -> Reply {
        Reply::Refreshed {
            message,
            published,
            snapshot: session.reservation_snapshot(),
            dynamic: session.dynamic_leases(),
        }
    }

    fn move_dialog(&mut self, ui: &mut Ui) {
        let (Some(draft), Some(snapshot)) = (&mut self.draft, &self.snapshot) else {
            return;
        };
        let mut selected = None;
        let mut cancel = false;
        let width = (ui.ctx().content_rect().width() - 64.0).clamp(240.0, 560.0);
        egui::Window::new("Move dynamic lease to static")
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .default_width(width)
            .show(ui.ctx(), |ui| {
                ui.set_width(width);
                ui.spacing_mut().item_spacing.y = 8.0;
                ui.add_enabled_ui(self.pending.is_none(), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(NETWORKS[draft.network]);
                        ui.monospace(&draft.mac);
                    });
                    ui.separator();
                    let hostname = ui.label("Hostname");
                    ui.add_sized(
                        [width, 32.0],
                        egui::TextEdit::singleline(&mut draft.name)
                            .desired_width(width)
                            .font(egui::FontId::proportional(16.0)),
                    )
                    .labelled_by(hostname.id);
                    let ip = ui.label("IPv4 address");
                    ui.add_sized(
                        [width, 32.0],
                        egui::TextEdit::singleline(&mut draft.ip)
                            .desired_width(width)
                            .font(egui::FontId::monospace(16.0)),
                    )
                    .labelled_by(ip.id);
                    ui.add_space(4.0);
                    let report = conversion::review(draft, snapshot);
                    let mut suggestion_name = None;
                    let mut suggestion_ip = None;
                    for (conflict, label) in [
                        (report.ip, "IP taken"),
                        (report.name, "Name taken"),
                        (report.mac, "MAC taken"),
                        (report.exists, "Already reserved"),
                    ] {
                        if let Some(row) = conflict {
                            ui.label(format!("{label}: {} · {} · {}", row.label(), row.ip, row.mac));
                        }
                    }
                    if let Some(ip) = report.free_ip
                        && ui.button(format!("Use suggested IP {ip}")).clicked()
                    {
                        suggestion_ip = Some(ip.to_string());
                    }
                    if let Some(name) = report.free_name.as_ref()
                        && ui.button(format!("Use suggested name {name}")).clicked()
                    {
                        suggestion_name = Some(name.clone());
                    }
                    if let Some(old) = report.target()
                        && snapshot.managed[draft.network].contains(old)
                    {
                        ui.separator();
                        ui.strong(format!("Update existing reservation · {}", old.label()));
                        ui.label(format!("{}   {}", old.ip, old.mac));
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut draft.update_ip, "Update IP");
                            ui.checkbox(&mut draft.update_mac, "Update MAC");
                        });
                        let action = Action::Update(old.clone());
                        let plan = conversion::prepare(draft, &action, snapshot);
                        if let Ok(change) = &plan {
                            ui.label(&change.description);
                        } else if let Err(e) = &plan {
                            ui.label(e);
                        }
                        if ui
                            .add_enabled(plan.is_ok(), egui::Button::new("Update static entry"))
                            .clicked()
                        {
                            selected = Some(action);
                        }
                    }
                    let valid = draft.lease();
                    if let Err(e) = &valid {
                        ui.label(e);
                    }
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                valid.is_ok() && report.target().is_none(),
                                egui::Button::new("Move to static"),
                            )
                            .clicked()
                        {
                            selected = Some(Action::Add);
                        }
                        cancel = ui.button("Cancel").clicked();
                    });
                    if let Some(name) = suggestion_name {
                        draft.name = name;
                    }
                    if let Some(ip) = suggestion_ip {
                        draft.ip = ip;
                    }
                    if !self.message.is_empty() {
                        ui.label(&self.message);
                    }
                })
            });
        let Some(session) = self.session.clone() else {
            return;
        };
        if let Some(action) = selected {
            let draft = draft.clone();
            self.run(
                ui.ctx().clone(),
                "Checking reservations before applying…",
                move || {
                    let fresh = session.reservation_snapshot()?;
                    let change = match conversion::prepare(&draft, &action, &fresh) {
                        Ok(change) => change,
                        Err(e) => return Ok(Reply::ChangedSinceReview(fresh, e)),
                    };
                    match session.apply(&change, true) {
                        Ok(()) => Ok(Self::refresh_after(&session, change.description, true)),
                        Err(e) => Ok(Self::refresh_after(&session, e.to_string(), false)),
                    }
                },
            );
        } else if cancel {
            self.draft = None;
            self.run(ui.ctx().clone(), "Refreshing leases…", move || {
                Ok(Self::refresh_after(
                    &session,
                    "Move cancelled.".into(),
                    false,
                ))
            });
        }
    }
    pub fn settings(&mut self, ui: &mut Ui, update: &mut crate::update::Update) {
        ui.heading(RichText::new("Settings").size(30.0));
        ui.add_space(8.0);
        egui::ScrollArea::vertical().show(ui,|ui|{
            if self.session.is_some(){ui.label(format!("Connected to {} as {}",self.active_address,self.active_user));}
            card().show(ui,|ui|{
                ui.heading("Connection");
                ui.add_enabled_ui(self.pending.is_none() && self.draft.is_none() && !update.installing(), |ui| {
                    ui.horizontal(|ui| {
                        if ui
                            .selectable_label(!self.delegated, "Direct appliance")
                            .clicked()
                            && self.delegated
                        {
                            self.delegated = false;
                            self.password.clear();
                            self.proxy_secret.clear();self.cookie.clear();
                            let saved = crate::profile::Saved::load();
                            self.address = saved
                                .as_ref()
                                .map(|s| s.address.clone())
                                .unwrap_or_default();
                            self.certificate = saved.as_ref().and_then(|s| s.certificate.clone());
                            self.user = saved.map(|s| s.username).unwrap_or_default();
                        }
                        if ui
                            .selectable_label(self.delegated, "Delegated server")
                            .clicked()
                            && !self.delegated
                        {
                            self.delegated = true;self.cookie.clear();self.certificate=None;
                            self.password.clear();
                            self.address.clear();
                            self.user.clear();
                            if let Some((url, user)) = crate::profile::server() {
                                self.address = url;
                                self.user = user;
                            }
                        }
                    });
                    egui::Grid::new("opnsense-login")
                        .spacing([14.0, 10.0])
                        .show(ui, |ui| {
                            ui.label(if self.delegated {
                                "Server URL"
                            } else {
                                "Appliance URL"
                            });
                            ui.add(
                                egui::TextEdit::singleline(&mut self.address)
                                    .desired_width(350.0).hint_text(if self.delegated {"https://server:port"} else {"https://firewall:81"}),
                            );
                            ui.end_row();
                            ui.label("Username");
                            ui.add(egui::TextEdit::singleline(&mut self.user).desired_width(350.0));
                            ui.end_row();
                            ui.label("Password");
                            ui.add(egui::TextEdit::singleline(&mut self.password).password(true).desired_width(350.0));
                            ui.end_row();
                            if self.delegated {
                                ui.label("Proxy shared secret");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.proxy_secret)
                                        .password(true).desired_width(350.0),
                                );
                                ui.end_row();
                                return;
                            }
                            ui.label("Session cookie (optional)");ui.add(egui::TextEdit::singleline(&mut self.cookie).password(true).desired_width(350.0));ui.end_row();                            ui.label("Certificate trust");
                            ui.horizontal(|ui| {
                                let title = self
                                    .certificate
                                    .as_ref()
                                    .and_then(|p| p.file_name())
                                    .map(|s| s.to_string_lossy().to_string())
                                    .unwrap_or("System trust".into());
                                if ui
                                    .button(title)
                                    .on_hover_text("Select a trusted PEM CA, or the exact appliance certificate in DER form")
                                    .clicked()
                                    && let Some(p) = rfd::FileDialog::new()
                                        .add_filter("Certificate", &["pem", "crt", "cer", "der"])
                                        .pick_file()
                                {
                                    self.certificate = Some(p);
                                }
                                if self.certificate.is_some() && ui.button("Reset").clicked() {
                                    self.certificate = None;
                                }
                            });
                            ui.end_row();
                        });
                    if !self.delegated && let Ok(url) = reqwest::Url::parse(self.address.trim()) && url.scheme() == "https" && url.port().is_none() {
                        ui.checkbox(&mut self.keep_entered_port, "Use HTTPS port 443 (default appliance port is 81)");
                    }
                    ui.checkbox(&mut self.remember,"Remember this connection in the OS credential store");
                    let mut trusted = false;
                    if let Some((origin, der)) = &self.untrusted {
                        ui.label(format!("Untrusted certificate, SHA-256 fingerprint {}", crate::pin::fingerprint(der)));
                        if ui.button("Trust this appliance").on_hover_text("Compare the fingerprint with the appliance before trusting it").clicked() {
                            let saved = crate::profile::pin_file(origin).ok_or_else(|| "No application data directory".to_owned()).and_then(|path| {
                                std::fs::create_dir_all(path.parent().unwrap()).and_then(|()| std::fs::write(&path, der)).map_err(|e| format!("Could not save certificate: {e}"))
                            });
                            match saved {
                                Ok(()) => trusted = true,
                                Err(e) => self.message = e,
                            }
                        }
                    }
                    if trusted || ui
                        .add_enabled(
                            !self.address.trim().is_empty()
                                && ((!self.user.trim().is_empty() && !self.password.is_empty()) || (!self.delegated && !self.cookie.is_empty()))
                                && (!self.delegated || !self.proxy_secret.is_empty()),
                            egui::Button::new("Sign in"),
                        )
                        .clicked()
                    {
                        if !self.delegated && !self.keep_entered_port && let Ok(mut url) = reqwest::Url::parse(self.address.trim()) && url.scheme() == "https" && url.port().is_none() {
                            let _ = url.set_port(Some(81));
                            self.address = url.to_string().trim_end_matches('/').to_owned();
                        }
                        self.untrusted = None;
                        let address = self.address.clone();
                        let user = self.user.clone();
                        let password = std::mem::take(&mut self.password);
                        let ca = self.certificate.clone();
                        let delegated=self.delegated;let remember=self.remember && !password.is_empty();let cookie=std::mem::take(&mut self.cookie);
                        let secret = std::mem::take(&mut self.proxy_secret);
                        self.run(ui.ctx().clone(), "Signing in…", move || {
                            if delegated {
                                let mut proxy = Proxy::login(&address, &user, &password, secret)?;
                                if remember { proxy.remember(&user)?; }
                                return Ok(Self::connected(Backend::Delegated(proxy)));
                            }
                            let session = match Session::authenticate(&address,&user,&password,ca.as_deref(),&cookie) {
                                Ok(session) => session,
                                Err(crate::opnsense::LoginError::Untrusted(origin, der)) => return Ok(Reply::Untrusted { origin, der, password, cookie }),
                                Err(e) => return Err(e.to_string()),
                            };
                            if remember { crate::profile::Saved::remember(&address,&user,&password,ca)?; crate::profile::write("server.json", &serde_json::Value::Null)?; }
                            Ok(Self::connected(Backend::Direct(session)))
                        });
                    }
                });

            });
            if !self.message.is_empty(){ui.label(&self.message);}
            ui.add_space(12.0);
            ui.checkbox(&mut self.auto_refresh,"Automatically refresh leases");
            if let Some(Backend::Direct(session)) = &self.session {
                ui.collapsing("OPNsense API account", |ui| {
                    for (i,label) in ["API username", "API key", "API secret"].iter().enumerate() {
                        ui.label(*label);
                        ui.add(egui::TextEdit::singleline(&mut self.api_account[i]).password(i > 0).desired_width(350.0));
                    }
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Load saved account").clicked() {
                            match session.api_account() {
                                Ok(Some(data)) => self.api_account = data,
                                Ok(None) => self.message = "No saved API account.".into(),
                                Err(error) => self.message = error,
                            }
                        }
                        if ui.add_enabled(!self.api_account[1].is_empty() && !self.api_account[2].is_empty(), egui::Button::new("Save API account")).clicked() {
                            let [ref user,ref key,ref secret] = self.api_account;
                            self.message = session.save_api_account(user,key,secret).err().unwrap_or_else(|| "API account saved.".into());
                        }
                    });
                });
            }
            self.range_ui(ui);
            update.show(ui, self.pending.is_none() && self.draft.is_none());
        });
    }
    pub fn show(&mut self, ui: &mut Ui) {
        ui.heading(RichText::new("OPNsense").size(30.0));
        ui.add_space(8.0);
        card().show(ui, |ui| {
            if let Some(session) = self.session.clone() {
                ui.strong(&self.active_address);
                ui.checkbox(&mut self.auto_refresh, "Automatically refresh leases");
                ui.label(format!("Signed in as {}", self.active_user));
                if let Some(at) = self.lease_success {
                    let age = at.elapsed().as_secs();
                    ui.label(format!(
                        "Last complete lease refresh {age}s ago{}",
                        if age > 600 { " · stale" } else { "" }
                    ));
                }
                ui.add_enabled_ui(self.pending.is_none() && self.draft.is_none(), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Refresh static leases").clicked() {
                            let session = session.clone();
                            self.run(ui.ctx().clone(), "Loading both VLANs…", move || {
                                session.reservation_snapshot().map(Reply::Static)
                            });
                        } else if ui.button("Refresh dynamic leases").clicked() {
                            self.run(ui.ctx().clone(), "Loading dynamic leases…", move || {
                                session.dynamic_leases().map(Reply::Dynamic)
                            });
                        } else if let Backend::Direct(s) = &session
                            && ui.button("Discover API account").clicked()
                        {
                            let s = s.clone();
                            self.run(ui.ctx().clone(), "Checking API account…", move || {
                                s.discover_api_account().map(Reply::Notice)
                            });
                        } else if ui.button("Disconnect").clicked() {
                            self.session = None;
                            self.analytics = None;
                            self.last_update = None;
                            self.dynamic.clear();
                            self.snapshot = None;
                            self.activity.clear();
                            self.message = "Disconnected.".into();
                        }
                    })
                });
            } else if ui.button("Open connection settings").clicked() {
                self.open_settings = true;
            }
        });
        if let Some(snapshot) = &self.snapshot {
            ui.horizontal_wrapped(|ui| {
                for (i, label) in NETWORKS.iter().enumerate() {
                    if ui.button(format!("Export {label} CSV…")).clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .set_file_name(["export_static.csv", "export_static_wlanbyod.csv"][i])
                            .save_file()
                    {
                        let result = (|| -> Result<(), csv::Error> {
                            let mut w =
                                csv::WriterBuilder::new().delimiter(b';').from_path(path)?;
                            w.write_record(["Name", "MAC", "IP"])?;
                            for lease in &snapshot.managed[i] {
                                w.write_record([&lease.name, &lease.mac, &lease.ip.to_string()])?;
                            }
                            w.flush()?;
                            Ok(())
                        })();
                        self.message = result.map_or_else(
                            |e| e.to_string(),
                            |()| format!("Exported {label} reservations."),
                        );
                    }
                }
            });
        }
        if !self.message.is_empty() {
            ui.label(&self.message);
        }
        if !self.activity.is_empty() {
            ui.collapsing("Lease operation history", |ui| {
                for entry in self.activity.iter().rev() {
                    ui.label(entry);
                }
            });
        }
        self.move_dialog(ui);
        if self.dynamic.is_empty() {
            return;
        }
        ui.add_space(12.0);
        ui.heading("Dynamic leases");
        ui.horizontal(|ui| {
            for (i, label) in ["All interfaces", NETWORKS[0], NETWORKS[1]]
                .iter()
                .enumerate()
            {
                ui.selectable_value(&mut self.filter, i, *label);
            }
        });
        let filtered: Vec<_> = self
            .dynamic
            .iter()
            .filter(|r| self.filter == 0 || r.iface == NETWORKS[self.filter - 1])
            .collect();
        if ui.button("Export displayed dynamic leases…").clicked()
            && let Some(path) = rfd::FileDialog::new()
                .set_file_name("export_dynamic.csv")
                .save_file()
        {
            let result = (|| -> Result<(), csv::Error> {
                let mut w = csv::WriterBuilder::new().delimiter(b';').from_path(path)?;
                w.write_record([
                    "Interface",
                    "Name",
                    "MAC",
                    "IP",
                    "Start",
                    "End",
                    "Status",
                    "Online",
                    "MovableToStatic",
                ])?;
                for &r in &filtered {
                    let iface = match r.iface.as_str() {
                        "Grünes Netz" => "Gruen",
                        "BYOD" => "WLANBYOD",
                        s => s,
                    };
                    w.write_record([
                        iface,
                        &r.name,
                        &r.mac,
                        &r.ip,
                        &r.start,
                        &r.end,
                        &r.status,
                        if r.online { "1" } else { "0" },
                        if NETWORKS.contains(&r.iface.as_str()) {
                            "1"
                        } else {
                            "0"
                        },
                    ])?;
                }
                w.flush()?;
                Ok(())
            })();
            self.message =
                result.map_or_else(|e| e.to_string(), |()| "Exported dynamic leases.".into());
        }
        let mut selected = None;
        egui::ScrollArea::horizontal()
            .id_salt("dynamic-columns")
            .show(ui, |ui| {
                ui.set_min_width(1050.0);
                TableBuilder::new(ui)
                    .striped(true)
                    .column(Column::exact(86.0))
                    .column(Column::initial(100.0))
                    .column(Column::remainder().at_least(140.0).clip(true))
                    .column(Column::initial(140.0))
                    .column(Column::initial(110.0))
                    .column(Column::initial(65.0))
                    .column(Column::initial(50.0))
                    .column(Column::initial(140.0))
                    .column(Column::initial(140.0))
                    .header(26.0, |mut row| {
                        for label in [
                            "Move",
                            "Interface",
                            "Hostname",
                            "MAC",
                            "IP",
                            "Status",
                            "Online",
                            "Start",
                            "End",
                        ] {
                            row.col(|ui| {
                                ui.strong(label);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(36.0, filtered.len(), |mut row| {
                            let r = filtered[row.index()];
                            let draft = Draft::from_dynamic(r);
                            row.col(|ui| {
                                if draft.is_some() {
                                    if ui
                                        .add_enabled(
                                            self.batch_destination().is_some(),
                                            egui::Button::new("Move…"),
                                        )
                                        .clicked()
                                    {
                                        selected = draft.clone();
                                    }
                                } else {
                                    ui.label("No");
                                }
                            });
                            row.col(|ui| {
                                ui.label(&r.iface);
                            });
                            row.col(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(if r.name.is_empty() { "—" } else { &r.name });
                                    if let (Some(snapshot), Some(d)) = (&self.snapshot, &draft) {
                                        let mut badges = Vec::new();
                                        let address = r.ip.parse().ok();
                                        for l in &snapshot.managed[d.network] {
                                            let mac = l.mac.eq_ignore_ascii_case(&r.mac);
                                            let ip = address == Some(l.ip);
                                            if mac && ip {
                                                badges = vec!["Exists"];
                                                break;
                                            }
                                            for (matched, label) in [
                                                (ip, "IP taken"),
                                                (mac, "MAC taken"),
                                                (
                                                    !l.name.is_empty()
                                                        && l.name.eq_ignore_ascii_case(&r.name),
                                                    "Name taken",
                                                ),
                                            ] {
                                                if matched && !badges.contains(&label) {
                                                    badges.push(label);
                                                }
                                            }
                                        }
                                        if !badges.is_empty() {
                                            ui.small(badges.join(" · "));
                                        }
                                    }
                                });
                            });
                            for value in [
                                r.mac.as_str(),
                                &r.ip,
                                &r.status,
                                if r.online { "Yes" } else { "No" },
                                &r.start,
                                &r.end,
                            ] {
                                row.col(|ui| {
                                    ui.label(value);
                                });
                            }
                        })
                    });
            });
        if let (Some(draft), Some(session)) = (selected, self.session.clone()) {
            self.run(
                ui.ctx().clone(),
                "Checking current static reservations…",
                move || Ok(Reply::Inspect(draft, session.reservation_snapshot()?)),
            );
        }
    }
}
