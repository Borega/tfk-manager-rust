use crate::backend::{Backend, Proxy};
use crate::conversion::{self, Action, Draft, Snapshot};
use crate::{
    opnsense::{Dynamic, Session, VLANS},
    style::{self, card},
    workspace::Workspace,
};
use eframe::egui::{self, RichText, Ui};
use egui_extras::Column;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver, TryRecvError},
};
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

pub(crate) enum Reply {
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
    pub(crate) active_address: String,
    pub(crate) active_user: String,
    pub open_settings: bool,
    pub open_setup: bool,
    pub session_changed: bool,
    pub(crate) address: String,
    pub(crate) user: String,
    pub(crate) password: String,
    pub(crate) cookie: String,
    pub(crate) remember: bool,
    pub(crate) pools: crate::pool::Pools,
    pub(crate) history: Option<Vec<(String, String)>>,
    pub(crate) delegated: bool,
    pub(crate) proxy_secret: String,
    pub(crate) proxy_audience: String,
    pub(crate) api_account: [String; 3],
    lease_failures: u32,
    lease_delay: std::time::Duration,
    pub(crate) lease_success: Option<std::time::Instant>,
    pub(crate) certificate: Option<PathBuf>,
    pub(crate) untrusted: Option<(reqwest::Url, Vec<u8>)>,
    pub(crate) session: Option<Backend>,
    pub(crate) pending: Option<Receiver<Result<Reply, String>>>,
    pub(crate) message: String,
    pub(crate) dynamic: Vec<Dynamic>,
    filter: usize,
    pub(crate) draft: Option<Draft>,
    pub(crate) snapshot: Option<Snapshot>,
    activity: Vec<String>,
    batch_cancel: Option<Arc<AtomicBool>>,
    batch_log: String,
    progress: Option<Receiver<String>>,
    pub(crate) analytics: Option<Box<crate::backend::ServerAnalysis>>,
    pub(crate) window: usize,
    pub(crate) dashboard_due: Option<std::time::Instant>,
    dashboard_failures: u32,
    last_update: Option<std::time::Instant>,
    pub(crate) auto_refresh: bool,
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
            self.refresh_all(ctx.clone(), s);
        } else {
            ctx.request_repaint_after(interval - elapsed);
        }
    }
    pub fn session(&self) -> Option<&Backend> {
        self.session.as_ref()
    }
    pub(crate) fn connected(session: Backend) -> Reply {
        let leases = session.reservation_snapshot();
        let dynamic = session.dynamic_leases();
        let api_status = if let Backend::Direct(s) = &session {
            match s.api_account() {
                Ok(None) => Some(
                    s.discover_api_account()
                        .unwrap_or_else(|e| trf("API discovery: {}", &[&e])),
                ),
                Err(e) => Some(trf("API credential store: {}", &[&e])),
                Ok(Some(_)) => None,
            }
        } else {
            None
        };
        Reply::Connected(session, leases, dynamic, api_status)
    }
    pub fn restore(&mut self, ctx: egui::Context) {
        self.pools = crate::pool::Pools::load();
        if let Some((address, user, audience)) = crate::profile::saved_server() {
            self.address = address.clone();
            self.user = user.clone();
            self.proxy_audience = audience;
            self.delegated = true;
            self.remember = true;
            self.run(ctx, tr("Restoring delegated session…"), move || {
                Proxy::restore(&address, &user)
                    .map(Backend::Delegated)
                    .map(Self::connected)
            });
        } else if let Some(saved) = crate::profile::Saved::load() {
            self.address = saved.address.clone();
            self.user = saved.username.clone();
            self.certificate = saved.certificate.clone();
            self.run(ctx, tr("Loading live OPNsense data…"), move || {
                let password = saved.password()?;
                match Session::authenticate(
                    &saved.address,
                    &saved.username,
                    &password,
                    saved.certificate.as_deref(),
                    "",
                ) {
                    Ok(session) => Ok(Self::connected(Backend::Direct(session))),
                    Err(crate::opnsense::LoginError::Untrusted(origin, der)) => {
                        Ok(Reply::Untrusted {
                            origin,
                            der,
                            password,
                            cookie: String::new(),
                        })
                    }
                    Err(e) => Err(e.to_string()),
                }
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
        self.run(ctx, tr("Applying selected static changes…"), move || {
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
                format!("{} · {}", VLANS[batch.network].label, report.join("\n")),
                true,
            ))
        });
    }
    pub fn batch_status(&self, ui: &mut Ui) {
        if let Some(cancel) = &self.batch_cancel {
            ui.horizontal(|ui| {
                style::loading(ui, tr("Applying batch and refreshing leases…"));
                if ui
                    .add_enabled(
                        !cancel.load(Ordering::Acquire),
                        egui::Button::new(tr("Cancel remaining")),
                    )
                    .clicked()
                {
                    cancel.store(true, Ordering::Release);
                }
            });
        }
        if !self.batch_log.is_empty() {
            egui::CollapsingHeader::new(if self.batch_cancel.is_some() {
                tr("Live batch results")
            } else {
                tr("Last batch results")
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
    pub(crate) fn run(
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
            Err(TryRecvError::Disconnected) => Err(tr("Connection task stopped.").to_owned()),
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
                tr("Loaded server analysis.").into()
            }
            Ok(Reply::AnalysisFallback(error)) => {
                self.analytics = None;
                let seconds = (12u64 << self.dashboard_failures.min(4)).min(120);
                self.dashboard_failures = self.dashboard_failures.saturating_add(1);
                self.dashboard_due =
                    Some(std::time::Instant::now() + std::time::Duration::from_secs(seconds));
                trf(
                    "Showing local lease and firewall analysis. Server dashboard unavailable: {}. Retry in {}s.",
                    &[&error, &seconds],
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
                let msg =
                    crate::opnsense::LoginError::Untrusted(origin.clone(), der.clone()).to_string();
                self.untrusted = Some((origin, der));
                self.open_settings = true;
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
                let mut summary = vec![tr("Connected to OPNsense").to_owned()];
                match static_rows {
                    Ok(s) => {
                        let counts: Vec<_> =
                            s.managed.iter().map(|m| m.len().to_string()).collect();
                        summary.push(trf("{} static", &[&counts.join(" / ")]));
                        workspace.set_appliance_snapshot(s.managed.clone(), &self.active_address);
                        self.snapshot = Some(s);
                    }
                    Err(e) => summary.push(trf("Static leases: {}", &[&e])),
                }
                match dynamic {
                    Ok(rows) => {
                        summary.push(trf("{} dynamic", &[&rows.len()]));
                        self.dynamic = rows;
                    }
                    Err(e) => summary.push(trf("Dynamic leases: {}", &[&e])),
                }
                summary.extend(api_status);
                summary.join(" · ")
            }
            Ok(Reply::Static(snapshot)) => {
                let rows = snapshot.managed.clone();
                self.snapshot = Some(snapshot);
                let counts: Vec<_> = VLANS
                    .iter()
                    .zip(&rows)
                    .map(|(v, r)| format!("{} {}", r.len(), v.label))
                    .collect();
                let msg = trf(
                    "Loaded {} reservations (also used by Inventory sync).",
                    &[&counts.join(", ")],
                );
                workspace.set_appliance_snapshot(rows, &self.active_address);
                msg
            }
            Ok(Reply::Dynamic(rows)) => {
                let msg = trf("Loaded {} dynamic leases.", &[&rows.len()]);
                self.dynamic = rows;
                msg
            }
        };
        // Usage is only evidence after a complete static and dynamic refresh.
        match (&self.snapshot, self.lease_success) {
            (Some(s), Some(_)) => self.pools.update(&s.managed, &self.dynamic),
            _ => self.pools.clear(),
        }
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
        egui::Window::new(tr("Move dynamic lease to static"))
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .default_width(width)
            .show(ui.ctx(), |ui| {
                ui.set_width(width);
                ui.spacing_mut().item_spacing.y = 8.0;
                ui.add_enabled_ui(self.pending.is_none(), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(VLANS[draft.network].label);
                        ui.monospace(&draft.mac);
                    });
                    ui.separator();
                    let hostname = ui.label(tr("Hostname"));
                    ui.add_sized(
                        [width, 32.0],
                        egui::TextEdit::singleline(&mut draft.name)
                            .desired_width(width)
                            .font(egui::FontId::proportional(16.0)),
                    )
                    .labelled_by(hostname.id);
                    let ip = ui.label(tr("IPv4 address"));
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
                        (report.ip, tr("IP taken")),
                        (report.name, tr("Name taken")),
                        (report.mac, tr("MAC taken")),
                        (report.exists, tr("Already reserved")),
                    ] {
                        if let Some(row) = conflict {
                            ui.colored_label(
                                style::WARNING,
                                format!("{}: {} · {} · {}", tr(label), row.label(), row.ip, row.mac),
                            );
                        }
                    }
                    if let Some(ip) = report.free_ip
                        && ui.button(trf("Use suggested IP {}", &[&ip])).clicked()
                    {
                        suggestion_ip = Some(ip.to_string());
                    }
                    if let Some(name) = report.free_name.as_ref()
                        && ui.button(trf("Use suggested name {}", &[&name])).clicked()
                    {
                        suggestion_name = Some(name.clone());
                    }
                    if let Some(old) = report.target()
                        && snapshot.managed[draft.network].contains(old)
                    {
                        ui.separator();
                        ui.strong(trf("Update existing reservation · {}", &[&old.label()]));
                        ui.label(format!("{}   {}", old.ip, old.mac));
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut draft.update_ip, tr("Update IP"));
                            ui.checkbox(&mut draft.update_mac, tr("Update MAC"));
                        });
                        let action = Action::Update(old.clone());
                        let plan = conversion::prepare(draft, &action, snapshot);
                        if let Ok(change) = &plan {
                            ui.label(&change.description);
                        } else if let Err(e) = &plan {
                            ui.colored_label(style::DANGER, e);
                        }
                        if ui
                            .add_enabled(plan.is_ok(), style::primary_button(tr("Update static entry")))
                            .clicked()
                        {
                            selected = Some(action);
                        }
                    }
                    let valid = draft.lease();
                    if let Err(e) = &valid {
                        ui.colored_label(style::DANGER, e);
                    }
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                valid.is_ok() && report.target().is_none(),
                                style::primary_button(tr("Move to static")),
                            )
                            .clicked()
                        {
                            selected = Some(Action::Add);
                        }
                        cancel = ui.button(tr("Cancel")).clicked();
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
                tr("Checking reservations before applying…"),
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
            self.run(ui.ctx().clone(), tr("Refreshing leases…"), move || {
                Ok(Self::refresh_after(
                    &session,
                    tr("Move cancelled.").into(),
                    false,
                ))
            });
        }
    }
    /// Reload static and dynamic leases together, which also updates pool usage.
    pub fn refresh_all(&mut self, ctx: egui::Context, session: Backend) {
        self.run(ctx, tr("Refreshing live leases…"), move || {
            Ok(Self::refresh_after(
                &session,
                tr("Refreshed live leases.").into(),
                false,
            ))
        });
    }
    /// Reload static reservations; both lease pages call this.
    pub fn refresh_static(&mut self, ctx: egui::Context) {
        if let Some(session) = self.session.clone() {
            self.run(ctx, tr("Loading static reservations…"), move || {
                session.reservation_snapshot().map(Reply::Static)
            });
        }
    }
    /// Background work or an open move dialog blocks new lease requests.
    pub fn busy(&self) -> bool {
        self.pending.is_some() || self.draft.is_some()
    }
    pub fn disconnect(&mut self) {
        self.session = None;
        self.analytics = None;
        self.last_update = None;
        self.dynamic.clear();
        self.snapshot = None;
        self.activity.clear();
        self.pools.clear();
        self.message = tr("Disconnected.").into();
    }
    pub fn show(&mut self, ui: &mut Ui) {
        style::page_header(
            ui,
            tr("Live leases"),
            tr("What the appliance holds right now: static reservations and dynamic leases. Move a dynamic lease to a reservation or export either list."),
        );
        card(ui, |ui| {
            if let Some(session) = self.session.clone() {
                style::section(ui, &self.active_address);
                ui.label(
                    RichText::new(trf("Signed in as {}", &[&self.active_user])).color(style::MUTED),
                );
                if let Some(at) = self.lease_success {
                    let age = at.elapsed().as_secs();
                    let color = if age > 600 {
                        style::WARNING
                    } else {
                        style::MUTED
                    };
                    ui.colored_label(
                        color,
                        trf(
                            if age > 600 {
                                "Last complete lease refresh {}s ago · stale"
                            } else {
                                "Last complete lease refresh {}s ago"
                            },
                            &[&age],
                        ),
                    );
                    // Keep the seconds counter ticking without user input.
                    ui.ctx().request_repaint_after(std::time::Duration::from_secs(1));
                }
                let busy = self.busy();
                ui.add_enabled_ui(!busy, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(tr("Refresh all leases")).clicked() {
                            self.refresh_all(ui.ctx().clone(), session.clone());
                        } else if ui.button(tr("Refresh static leases")).clicked() {
                            self.refresh_static(ui.ctx().clone());
                        } else if ui.button(tr("Refresh dynamic leases")).clicked() {
                            self.run(ui.ctx().clone(), tr("Loading dynamic leases…"), move || {
                                session.dynamic_leases().map(Reply::Dynamic)
                            });
                        }
                    })
                });
            } else {
                ui.label(RichText::new(tr("Not signed in to an appliance.")).color(style::MUTED));
                if ui
                    .add(style::primary_button(tr("Open connection settings")))
                    .clicked()
                {
                    self.open_settings = true;
                }
            }
        });
        if self.session.is_some() {
            card(ui, |ui| self.pools.ui(ui));
        }
        if let Some(snapshot) = &self.snapshot {
            ui.horizontal_wrapped(|ui| {
                for (i, vlan) in VLANS.iter().enumerate() {
                    let label = vlan.label;
                    let file = if i == 0 {
                        "export_static.csv".into()
                    } else {
                        format!("export_static_{}.csv", vlan.aliases[1].to_lowercase())
                    };
                    if ui.button(trf("Export {} CSV…", &[&label])).clicked()
                        && let Some(path) = rfd::FileDialog::new().set_file_name(file).save_file()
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
                            |()| trf("Exported {} reservations.", &[&label]),
                        );
                    }
                }
            });
        }
        if !self.message.is_empty() {
            ui.label(&self.message);
        }
        if !self.activity.is_empty() {
            ui.collapsing(tr("Lease operation history"), |ui| {
                for entry in self.activity.iter().rev() {
                    ui.label(entry);
                }
            });
        }
        self.move_dialog(ui);
        if self.dynamic.is_empty() {
            return;
        }
        ui.add_space(style::SPACE_MD);
        style::section(ui, tr("Dynamic leases"));
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.filter, 0, tr("All interfaces"));
            for (i, vlan) in VLANS.iter().enumerate() {
                ui.selectable_value(&mut self.filter, i + 1, vlan.label);
            }
        });
        let filtered: Vec<_> = self
            .dynamic
            .iter()
            .filter(|r| self.filter == 0 || r.iface == VLANS[self.filter - 1].label)
            .collect();
        if ui.button(tr("Export displayed dynamic leases…")).clicked()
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
                    let vlan = VLANS.iter().find(|v| v.label == r.iface);
                    let iface = vlan.map_or(r.iface.as_str(), |v| v.aliases[1]);
                    w.write_record([
                        iface,
                        &r.name,
                        &r.mac,
                        &r.ip,
                        &r.start,
                        &r.end,
                        &r.status,
                        if r.online { "1" } else { "0" },
                        if vlan.is_some() { "1" } else { "0" },
                    ])?;
                }
                w.flush()?;
                Ok(())
            })();
            self.message =
                result.map_or_else(|e| e.to_string(), |()| tr("Exported dynamic leases.").into());
        }
        let mut selected = None;
        egui::ScrollArea::horizontal()
            .id_salt("dynamic-columns")
            .show(ui, |ui| {
                ui.set_min_width(1050.0);
                // The page scrolls as a whole; a nested table scroll would trap the wheel.
                style::table(ui)
                    .vscroll(false)
                    .column(Column::exact(86.0))
                    .column(Column::initial(100.0))
                    .column(Column::remainder().at_least(140.0).clip(true))
                    .column(Column::initial(140.0))
                    .column(Column::initial(110.0))
                    .column(Column::initial(65.0))
                    .column(Column::initial(50.0))
                    .column(Column::initial(140.0))
                    .column(Column::initial(140.0))
                    .header(style::HEADER_HEIGHT, |mut row| {
                        for label in [
                            tr("Move"),
                            tr("Interface"),
                            tr("Hostname"),
                            tr("MAC"),
                            "IP",
                            tr("Status"),
                            tr("Online"),
                            tr("Start"),
                            tr("End"),
                        ] {
                            row.col(|ui| {
                                style::header_text(ui, label);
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
                                            egui::Button::new(tr("Move…")),
                                        )
                                        .clicked()
                                    {
                                        selected = draft.clone();
                                    }
                                } else {
                                    ui.label(tr("No"));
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
                                                badges = vec![tr("Exists")];
                                                break;
                                            }
                                            for (matched, label) in [
                                                (ip, tr("IP taken")),
                                                (mac, tr("MAC taken")),
                                                (
                                                    !l.name.is_empty()
                                                        && l.name.eq_ignore_ascii_case(&r.name),
                                                    tr("Name taken"),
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
                                if r.online { tr("Yes") } else { tr("No") },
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
                tr("Checking current static reservations…"),
                move || Ok(Reply::Inspect(draft, session.reservation_snapshot()?)),
            );
        }
    }
}
