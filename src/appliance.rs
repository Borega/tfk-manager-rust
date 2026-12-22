use crate::backend::Backend;
use crate::conversion::{self, Action, Draft, Snapshot};
use crate::i18n::{tr, trf};
use crate::opnsense::{Dynamic, Session, VLANS};
use crate::remote::{self, LeasesResponse, Remote, RemoteError, Status as RemoteStatus};
use crate::style::{self, card};
use crate::workspace::Workspace;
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
    Notice(String),
    Static(Snapshot),
    Dynamic(Vec<Dynamic>),
    Untrusted {
        origin: reqwest::Url,
        der: Vec<u8>,
        password: String,
        cookie: String,
    },
    RemoteMeta(Result<remote::Meta, RemoteError>),
    RemoteMetaDisabled(remote::Meta),
    RemoteFailed(RemoteError),
    RemoteConnected {
        remote: Remote,
        snapshot: Result<Snapshot, String>,
        dynamic: Result<Vec<Dynamic>, String>,
        pools: Option<serde_json::Value>,
        status: RemoteStatus,
        notice: String,
    },
    RemoteNotice {
        result: Result<String, RemoteError>,
        refresh: Option<Result<LeasesResponse, RemoteError>>,
        status: Option<RemoteStatus>,
        fallback: Option<&'static str>,
    },
    RemoteMoveInspect {
        draft: Draft,
        snapshot: Snapshot,
        report: Box<Result<remote::MoveReview, RemoteError>>,
    },
    RemoteMoveFinished {
        result: Result<String, RemoteError>,
        refresh: Result<LeasesResponse, RemoteError>,
    },
    RemoteCompare {
        network: usize,
        result: Result<serde_json::Value, RemoteError>,
    },
    RemotePrepared {
        network: usize,
        result: Result<serde_json::Value, RemoteError>,
    },
    RemoteBatchPreview {
        label: String,
        result: Result<serde_json::Value, RemoteError>,
        refresh: Option<Result<LeasesResponse, RemoteError>>,
    },
    RemoteBatchApplyError {
        result: RemoteError,
        live: bool,
        refresh: Option<Result<LeasesResponse, RemoteError>>,
    },
    RemoteBatchFinished {
        label: String,
        outcome: remote::BatchLoopOutcome,
        refresh: Option<Result<LeasesResponse, RemoteError>>,
    },
    RemoteBatchCancelled {
        result: Result<serde_json::Value, RemoteError>,
        refresh: Result<LeasesResponse, RemoteError>,
    },
    RemotePoolsSaved(Result<serde_json::Value, RemoteError>),
    RemoteUsageCsv(Result<String, RemoteError>),
    RemoteHistory(Result<Vec<remote::HistoryEntry>, RemoteError>),
    RemoteAnalysis(Result<serde_json::Value, RemoteError>),
    RemoteRevoke {
        unpair: bool,
        result: Result<(), RemoteError>,
    },
}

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
    last_update: Option<std::time::Instant>,
    pub(crate) auto_refresh: bool,
    // Remote (IServ) form and session state.
    pub(crate) remote_mode: bool,
    pub(crate) iserv_address: String,
    pub(crate) device_name: String,
    pub(crate) remote_meta: Option<remote::Meta>,
    pub(crate) pairing_cancel: Option<Arc<AtomicBool>>,
    pub(crate) remote_status: RemoteStatus,
    pub(crate) remote_login_prompt: Option<remote::LoginPrompt>,
    pub(crate) remote_login_user: String,
    pub(crate) remote_login_password: String,
    pub(crate) remote_confirm_forget: bool,
    pub(crate) remote_confirm_revoke: bool,
    pub(crate) remote_confirm_unpair: bool,
    pub(crate) remote_batch_resume: Option<remote::BatchFlag>,
    pub(crate) remote_batch_notice: String,
    pub(crate) remote_history: Option<Vec<remote::HistoryEntry>>,
    pub(crate) remote_history_loaded: bool,
    pub(crate) remote_analysis: Option<serde_json::Value>,
    pub(crate) remote_analysis_loaded: bool,
    remote_move: Option<Result<remote::MoveReview, String>>,
    /// Open network assignment: one interface id per network, empty = not present.
    network_choice: Option<[String; VLANS.len()]>,
}
impl Default for Appliance {
    fn default() -> Self {
        Self {
            active_address: String::new(),
            active_user: String::new(),
            open_settings: false,
            open_setup: false,
            session_changed: false,
            address: String::new(),
            user: String::new(),
            password: String::new(),
            cookie: String::new(),
            remember: false,
            pools: crate::pool::Pools::default(),
            history: None,
            api_account: Default::default(),
            lease_failures: 0,
            lease_delay: std::time::Duration::from_secs(120),
            lease_success: None,
            certificate: None,
            untrusted: None,
            session: None,
            pending: None,
            message: String::new(),
            dynamic: Vec::new(),
            filter: 0,
            draft: None,
            snapshot: None,
            activity: Vec::new(),
            batch_cancel: None,
            batch_log: String::new(),
            progress: None,
            last_update: None,
            auto_refresh: true,
            remote_mode: false,
            iserv_address: String::new(),
            device_name: String::new(),
            remote_meta: None,
            pairing_cancel: None,
            remote_status: RemoteStatus::Unpaired,
            remote_login_prompt: None,
            remote_login_user: String::new(),
            remote_login_password: String::new(),
            remote_confirm_forget: false,
            remote_confirm_revoke: false,
            remote_confirm_unpair: false,
            remote_batch_resume: None,
            remote_batch_notice: String::new(),
            remote_history: None,
            remote_history_loaded: false,
            remote_analysis: None,
            remote_analysis_loaded: false,
            remote_move: None,
            network_choice: None,
        }
    }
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
    pub fn available(&self) -> [bool; VLANS.len()] {
        self.session.as_ref().map_or([true; VLANS.len()], Backend::available)
    }
    /// Notice and dialog for networks that were not recognised on the router (direct mode; with
    /// IServ the assignment is made in its web interface).
    fn network_notice(&mut self, ui: &mut Ui) {
        let Some(Backend::Direct(session)) = self.session.clone() else {
            return;
        };
        if self.snapshot.is_none() || self.pools.demo {
            return;
        }
        let networks = session.networks();
        let labels = |list: &[usize]| list.iter().map(|&i| VLANS[i].label).collect::<Vec<_>>().join(", ");
        let missing: Vec<_> = (0..VLANS.len())
            .filter(|i| networks.ifaces[*i].is_none() && !networks.ambiguous.contains(i))
            .collect();
        let notice = if !networks.confirmed {
            Some((style::WARNING, tr("The networks were not recognised on the TFK Router. Changes are blocked until the assignment is confirmed.").to_owned()))
        } else if !networks.ambiguous.is_empty() {
            Some((style::WARNING, trf("Several interfaces match: {}. Please choose the right one.", &[&labels(&networks.ambiguous)])))
        } else if !missing.is_empty() {
            Some((style::MUTED, trf("Not found on the TFK Router: {}", &[&labels(&missing)])))
        } else {
            None
        };
        if let Some((color, text)) = notice {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(color, text);
                if ui.button(tr("Assign networks…")).clicked() {
                    self.network_choice = Some(networks.ifaces.clone().map(Option::unwrap_or_default));
                }
            });
        }
        let Some(mut choice) = self.network_choice.take() else {
            return;
        };
        let (mut save, mut open) = (None, true);
        egui::Window::new(tr("Assign networks"))
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .show(ui.ctx(), |ui| {
                ui.label(tr("Which interface of the TFK Router carries which network?"));
                for (i, vlan) in VLANS.iter().enumerate() {
                    let text = |id: &str| {
                        if id.is_empty() {
                            return tr("Not present").to_owned();
                        }
                        let known = networks.interfaces.iter().find(|f| f.iface == id);
                        known.map_or_else(|| id.to_owned(), crate::networks::Interface::label)
                    };
                    egui::ComboBox::new(("network", i), vlan.label)
                        .width(320.0)
                        .selected_text(text(&choice[i]))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut choice[i], String::new(), tr("Not present"));
                            for interface in &networks.interfaces {
                                ui.selectable_value(&mut choice[i], interface.iface.clone(), interface.label());
                            }
                        });
                }
                let used: Vec<_> = choice.iter().filter(|c| !c.is_empty()).collect();
                let distinct = used.iter().collect::<std::collections::HashSet<_>>().len() == used.len();
                if !distinct {
                    ui.colored_label(style::DANGER, tr("Each interface can only carry one network."));
                }
                ui.horizontal(|ui| {
                    let ready = distinct && !used.is_empty();
                    if ui.add_enabled(ready, style::primary_button(tr("Confirm assignment"))).clicked() {
                        save = Some(Some(choice.clone().map(|c| (!c.is_empty()).then_some(c))));
                    }
                    if ui.button(tr("Detect automatically")).clicked() {
                        save = Some(None);
                    }
                });
            });
        match save {
            Some(choice) => {
                if let Err(e) = session.choose_networks(choice) {
                    self.message = e;
                } else if self.pending.is_none() {
                    self.refresh_all(ui.ctx().clone(), Backend::Direct(session));
                }
            }
            None if open => self.network_choice = Some(choice),
            None => {}
        }
    }
    pub fn connection_status(&self) -> &str {
        &self.message
    }
    pub fn tick(&mut self, ctx: &egui::Context, reviewing: bool, analysis: bool) {
        self.sync_remote_shared();
        self.pools.missing = self.available().map(|a| !a);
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
    fn bootstrap_remote(remote: Remote) -> Reply {
        match remote.session() {
            Err(e) => Reply::RemoteFailed(e),
            Ok(_) => {
                let op = remote.opnsense();
                if !op.connected
                    && let Err(e) = remote.connect(false)
                {
                    if e.needs_login() || remote.login_prompt().is_some() {
                        return Reply::RemoteConnected {
                            remote,
                            snapshot: Err(String::new()),
                            dynamic: Err(String::new()),
                            pools: None,
                            status: RemoteStatus::OpnsenseLoginRequired,
                            notice: String::new(),
                        };
                    }
                    return Reply::RemoteConnected {
                        remote: remote.clone(),
                        snapshot: Err(String::new()),
                        dynamic: Err(String::new()),
                        pools: None,
                        status: remote::status_for_error(&e),
                        notice: e.user_message(),
                    };
                }
                match remote.leases_refresh() {
                    Ok(resp) => Reply::RemoteConnected {
                        remote,
                        snapshot: Ok(resp.snapshot),
                        dynamic: Ok(resp.dynamic),
                        pools: Some(resp.pools),
                        status: RemoteStatus::Ready,
                        notice: String::new(),
                    },
                    Err(e) if e.needs_login() => Reply::RemoteConnected {
                        remote,
                        snapshot: Err(String::new()),
                        dynamic: Err(String::new()),
                        pools: None,
                        status: RemoteStatus::OpnsenseLoginRequired,
                        notice: String::new(),
                    },
                    Err(e) => Reply::RemoteConnected {
                        remote: remote.clone(),
                        snapshot: Err(String::new()),
                        dynamic: Err(String::new()),
                        pools: None,
                        status: remote::status_for_error(&e),
                        notice: e.user_message(),
                    },
                }
            }
        }
    }
    pub fn restore(&mut self, ctx: egui::Context) {
        self.pools = crate::pool::Pools::load();
        self.pools.remote = false;
        if let Some(profile) = remote::Profile::load() {
            self.iserv_address = profile.iserv_url.clone();
            if self.device_name.trim().is_empty() {
                self.device_name = profile.device_name.clone();
            }
            self.remote_mode = true;
            match Remote::open(profile) {
                Ok(Some(remote)) => {
                    self.remote_status = RemoteStatus::Bootstrapping;
                    self.run(ctx, tr("Connecting to IServ…"), move || {
                        Ok(Self::bootstrap_remote(remote))
                    });
                }
                Ok(None) => {
                    self.remote_status = RemoteStatus::Unpaired;
                    self.open_settings = true;
                }
                Err(e) => {
                    self.remote_status = remote::status_for_error(&e);
                    self.message = e.user_message();
                    self.open_settings = true;
                }
            }
            return;
        }
        if let Some(saved) = crate::profile::Saved::load() {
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
        self.remote_batch_notice.clear();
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
    pub fn batch_status(&mut self, ui: &mut Ui) {
        if let Some(flag) = self.remote_batch_resume.clone()
            && self.batch_cancel.is_none()
            && self.pending.is_none()
        {
            card(ui, |ui| {
                style::section(ui, tr("Unfinished batch found"));
                ui.label(tr(
                    "A batch was interrupted. Continue it or cancel it so the abort is recorded in the history.",
                ));
                ui.horizontal(|ui| {
                    if ui.add(style::primary_button(tr("Continue batch"))).clicked() {
                        self.resume_remote_batch(ui.ctx().clone(), flag.label.clone());
                    }
                    if ui.add(style::danger_button(tr("Cancel remaining"))).clicked() {
                        self.cancel_remote_batch(ui.ctx().clone());
                    }
                });
            });
        }
        if let Some(cancel) = &self.batch_cancel {
            ui.horizontal(|ui| {
                if self.session.as_ref().is_some_and(Backend::is_remote) {
                    style::loading(ui, tr("Running batch in chunks…"));
                } else {
                    style::loading(ui, tr("Applying batch and refreshing leases…"));
                }
                let button = ui.add_enabled(
                    !cancel.load(Ordering::Acquire),
                    egui::Button::new(tr("Cancel remaining")),
                );
                let button = if self.session.as_ref().is_some_and(Backend::is_remote) {
                    button.on_hover_text(tr(
                        "Cancel remaining operations? The in-flight write will not be cancelled.",
                    ))
                } else {
                    button
                };
                if button.clicked() {
                    cancel.store(true, Ordering::Release);
                }
            });
        }
        if !self.remote_batch_notice.is_empty() {
            ui.label(RichText::new(&self.remote_batch_notice).color(style::WARNING));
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
    fn remote_error_text(&self, e: &RemoteError) -> String {
        if let Some(Backend::Remote(r)) = self.session.as_ref()
            && let Some(prompt) = r.login_prompt()
        {
            let message = prompt.reason.message();
            if !message.is_empty() {
                return message;
            }
        }
        if e.needs_login() {
            return tr("OPNsense sign-in required").into();
        }
        let message = e.user_message();
        if message.is_empty() {
            tr("Unexpected IServ response. Check the IServ address.").into()
        } else {
            message
        }
    }
    fn apply_remote_error_state(&mut self, e: &RemoteError) {
        self.remote_status = remote::status_for_error(e);
        if self
            .session
            .as_ref()
            .and_then(Backend::remote)
            .is_some_and(|r| r.login_prompt().is_some())
        {
            self.remote_status = RemoteStatus::OpnsenseLoginRequired;
        }
    }
    fn connected_through_message(&self) -> String {
        if let Some(Backend::Remote(r)) = self.session.as_ref() {
            trf("Connected through IServ as {}", &[&r.profile().iserv_user])
        } else {
            tr("Connected to OPNsense").into()
        }
    }
    fn sync_remote_shared(&mut self) {
        let Some(Backend::Remote(r)) = self.session.clone() else {
            self.remote_login_prompt = None;
            return;
        };
        if !r.has_tokens() {
            self.session = None;
            self.remote_status = RemoteStatus::Unpaired;
            self.remote_login_prompt = None;
            self.remote_login_password.clear();
            self.last_update = None;
            self.dynamic.clear();
            self.snapshot = None;
            self.draft = None;
            self.remote_move = None;
            self.pools.clear();
            self.pools.remote = false;
            self.remote_batch_resume = None;
            self.batch_cancel = None;
            self.progress = None;
            if self.message.is_empty() {
                self.message =
                    tr("This device's IServ sign-in is no longer valid. Please pair the device again.")
                        .into();
            }
            return;
        }
        let prompt = r.login_prompt();
        if prompt != self.remote_login_prompt {
            if let Some(p) = &prompt
                && self.remote_login_prompt.is_none()
                && let Some(user) = &p.username
            {
                self.remote_login_user = user.clone();
            }
            self.remote_login_prompt = prompt.clone();
        }
        if let Some(p) = &self.remote_login_prompt {
            self.remote_status = RemoteStatus::OpnsenseLoginRequired;
            if self.remote_login_user.is_empty()
                && let Some(user) = &p.username
            {
                self.remote_login_user = user.clone();
            }
        }
    }
    fn clear_remote_session(&mut self) {
        self.session = None;
        self.session_changed = true;
        self.last_update = None;
        self.dynamic.clear();
        self.snapshot = None;
        self.draft = None;
        self.remote_move = None;
        self.activity.clear();
        self.pools.clear();
        self.pools.remote = false;
        self.remote_login_prompt = None;
        self.remote_login_password.clear();
        self.remote_status = RemoteStatus::Unpaired;
        self.remote_batch_resume = None;
        self.batch_cancel = None;
        self.progress = None;
        self.remote_history = None;
        self.remote_history_loaded = false;
        self.remote_analysis = None;
        self.remote_analysis_loaded = false;
        let _ = remote::BatchFlag::clear();
    }
    fn store_leases(&mut self, resp: LeasesResponse) {
        self.snapshot = Some(resp.snapshot);
        self.dynamic = resp.dynamic;
        self.pools.remote = true;
        if let Err(e) = self.pools.apply_remote(&resp.pools) {
            self.pools.message = e;
        }
        self.schedule_leases(true);
    }
    fn apply_refresh_result(&mut self, result: Result<LeasesResponse, RemoteError>) -> Option<RemoteError> {
        match result {
            Ok(resp) => {
                self.store_leases(resp);
                None
            }
            Err(e) => {
                self.apply_remote_error_state(&e);
                self.schedule_leases(false);
                Some(e)
            }
        }
    }
    fn remote_batch_error_notice(&self, e: &RemoteError, live: bool) -> String {
        if let RemoteError::Operation(op) = e
            && let Some(key) = remote::server_batch_error(&op.error)
        {
            return tr(key).into();
        }
        let detail = e.user_message();
        if e.stale() {
            let head = tr(
                "The live leases have changed. The prepared batch was discarded. Please prepare the batch again.",
            );
            let changed = detail
                .strip_prefix("Lease geändert: ")
                .or_else(|| detail.strip_prefix("Lease changed: "))
                .map(|rest| {
                    trf(
                        "Lease changed: {}. Refresh leases and prepare the batch again.",
                        &[&rest],
                    )
                })
                .unwrap_or_else(|| detail.clone());
            return if changed.is_empty() {
                head.into()
            } else {
                format!("{head} {changed}")
            };
        }
        if e.needs_login() {
            let text = self.remote_error_text(e);
            return if text.is_empty() {
                tr("OPNsense sign-in required").into()
            } else {
                text
            };
        }
        if e.uncertain() || (live && matches!(e, RemoteError::Network | RemoteError::Timeout)) {
            let mut head = tr(
                "The write result is uncertain. Do not retry automatically; refresh the state and verify first.",
            )
            .to_owned();
            if e.uncertain() {
                head.push(' ');
                head.push_str(tr(
                    "The write may have been applied on the appliance. Do not retry automatically; first refresh leases and verify the result.",
                ));
            }
            return if detail.is_empty() {
                head
            } else {
                format!("{head} {detail}")
            };
        }
        self.remote_error_text(e)
    }
    pub fn poll(&mut self, workspace: &mut Workspace) {
        if let Some(progress) = &self.progress {
            for line in progress.try_iter() {
                self.batch_log.push_str(&line);
                self.batch_log.push('\n');
            }
        }
        let Some(rx) = &self.pending else {
            self.sync_remote_shared();
            return;
        };
        let reply = match rx.try_recv() {
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err(tr("Connection task stopped.").to_owned()),
            Ok(reply) => reply,
        };
        self.pending = None;
        self.pairing_cancel = None;
        match reply {
            Err(e) => self.message = e,
            Ok(Reply::Notice(msg)) => self.message = msg,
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
                self.message = msg;
            }
            Ok(Reply::Inspect(draft, snapshot)) => {
                self.draft = Some(draft);
                self.snapshot = Some(snapshot);
                self.remote_move = None;
            }
            Ok(Reply::ChangedSinceReview(snapshot, message)) => {
                self.snapshot = Some(snapshot);
                self.message = message;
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
                self.message = message;
            }
            Ok(Reply::Connected(session, static_rows, dynamic, api_status)) => {
                self.active_address = self.address.clone();
                self.active_user = self.user.clone();
                self.session_changed = true;
                self.remote_mode = false;
                self.pools.remote = false;
                self.dynamic.clear();
                self.snapshot = None;
                self.draft = None;
                self.remote_move = None;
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
                self.message = summary.join(" · ");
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
                self.message = msg;
            }
            Ok(Reply::Dynamic(rows)) => {
                let msg = trf("Loaded {} dynamic leases.", &[&rows.len()]);
                self.dynamic = rows;
                self.message = msg;
            }
            Ok(Reply::RemoteMeta(result)) => match result {
                Ok(meta) => {
                    let enabled = meta.remote_enabled;
                    let version = meta.version.clone();
                    let instance = meta.instance.clone();
                    self.remote_meta = Some(meta);
                    if enabled {
                        self.remote_status = if self.session.as_ref().is_some_and(Backend::is_remote) {
                            RemoteStatus::SessionChecking
                        } else {
                            RemoteStatus::Unpaired
                        };
                        self.message =
                            trf("TFK Manager {} found on {}.", &[&version, &instance]);
                    } else {
                        self.remote_status = RemoteStatus::RemoteDisabled;
                        self.message =
                            tr("Remote access is not enabled on this IServ.").into();
                    }
                }
                Err(e) => {
                    self.apply_remote_error_state(&e);
                    self.message = e.user_message();
                }
            },
            Ok(Reply::RemoteMetaDisabled(meta)) => {
                self.remote_meta = Some(meta);
                self.remote_status = RemoteStatus::RemoteDisabled;
                self.message = tr("Remote access is not enabled on this IServ.").into();
            }
            Ok(Reply::RemoteFailed(e)) => {
                self.apply_remote_error_state(&e);
                self.message = self.remote_error_text(&e);
            }
            Ok(Reply::RemoteConnected {
                remote,
                snapshot,
                dynamic,
                pools,
                status,
                notice,
            }) => {
                let profile = remote.profile();
                self.active_address = if profile.instance.is_empty() {
                    profile.iserv_url.clone()
                } else {
                    profile.instance.clone()
                };
                self.active_user = profile.iserv_user.clone();
                if self.iserv_address.trim().is_empty() {
                    self.iserv_address = if profile.iserv_url.is_empty() {
                        profile.instance.clone()
                    } else {
                        profile.iserv_url.clone()
                    };
                }
                if self.device_name.trim().is_empty() {
                    self.device_name = profile.device_name.clone();
                }
                self.session = Some(Backend::Remote(remote.clone()));
                self.session_changed = true;
                self.remote_mode = true;
                self.remote_status = status;
                self.dynamic.clear();
                self.snapshot = None;
                self.draft = None;
                self.remote_move = None;
                self.pools.remote = true;
                if pools.is_none() {
                    self.pools.clear();
                }
                workspace.clear_live_snapshot();
                self.lease_success = None;
                self.lease_failures = 0;
                let ok_snapshot = snapshot.is_ok();
                if let Ok(s) = snapshot {
                    self.snapshot = Some(s);
                }
                if let Ok(rows) = dynamic {
                    self.dynamic = rows;
                }
                if let Some(p) = pools
                    && let Err(e) = self.pools.apply_remote(&p)
                {
                    self.pools.message = e;
                }
                self.schedule_leases(ok_snapshot);
                let mut msg = notice;
                if status == RemoteStatus::Ready {
                    if msg.is_empty() {
                        msg = trf("Connected through IServ as {}", &[&self.active_user]);
                    }
                } else if status == RemoteStatus::OpnsenseLoginRequired {
                    if msg.is_empty()
                        && let Some(prompt) = remote.login_prompt()
                    {
                        msg = prompt.reason.message();
                    }
                    if msg.is_empty() {
                        msg = tr("OPNsense sign-in required").into();
                    }
                } else if msg.is_empty() {
                    msg = status.label();
                }
                self.message = msg;
                self.remote_batch_resume = remote::BatchFlag::load();
            }
            Ok(Reply::RemoteNotice {
                result,
                refresh,
                status,
                fallback,
            }) => {
                if let Some(status) = status {
                    self.remote_status = status;
                }
                let refresh_err = refresh.and_then(|r| self.apply_refresh_result(r));
                match result {
                    Ok(msg) => {
                        if let Some(e) = refresh_err {
                            self.message = self.remote_error_text(&e);
                        } else if !msg.is_empty() {
                            self.message = msg;
                        } else if status == Some(RemoteStatus::Ready) {
                            self.message = self.connected_through_message();
                        }
                    }
                    Err(e) => {
                        self.apply_remote_error_state(&e);
                        let text = self.remote_error_text(&e);
                        self.message = if let Some(key) = fallback {
                            if text.is_empty() {
                                tr(key).into()
                            } else {
                                format!("{} {}", tr(key), text)
                            }
                        } else {
                            text
                        };
                    }
                }
            }
            Ok(Reply::RemoteMoveInspect {
                draft,
                snapshot,
                report,
            }) => {
                self.snapshot = Some(snapshot);
                self.draft = Some(draft);
                self.remote_move = Some(match *report {
                    Ok(report) => Ok(report),
                    Err(e) => {
                        self.apply_remote_error_state(&e);
                        Err(self.remote_error_text(&e))
                    }
                });
            }
            Ok(Reply::RemoteMoveFinished { result, refresh }) => {
                self.draft = None;
                self.remote_move = None;
                let refresh_err = self.apply_refresh_result(refresh);
                match result {
                    Ok(desc) => {
                        self.message = if let Some(e) = refresh_err {
                            self.remote_error_text(&e)
                        } else if desc.is_empty() {
                            tr("Refreshed live leases.").into()
                        } else {
                            desc
                        };
                    }
                    Err(e) => {
                        self.apply_remote_error_state(&e);
                        let detail = e.user_message();
                        self.message = if e.stale() {
                            let head = tr("The data has changed. Refresh and review again.");
                            if detail.is_empty() { head.into() } else { format!("{head} {detail}") }
                        } else if e.uncertain() || matches!(e, RemoteError::Network | RemoteError::Timeout) {
                            let head = tr(
                                "The write result is uncertain. Do not retry automatically; refresh the state and verify first.",
                            );
                            if detail.is_empty() { head.into() } else { format!("{head} {detail}") }
                        } else {
                            self.remote_error_text(&e)
                        };
                    }
                }
            }
            Ok(Reply::RemoteCompare { network, result }) => {
                if let Err(e) = &result {
                    self.apply_remote_error_state(e);
                }
                workspace.apply_remote_compare(network, result);
            }
            Ok(Reply::RemotePrepared { network, result }) => {
                if let Err(e) = &result {
                    self.apply_remote_error_state(e);
                }
                workspace.apply_remote_prepared(network, result);
            }
            Ok(Reply::RemoteBatchPreview {
                label,
                result,
                refresh,
            }) => {
                let refresh_err = refresh.and_then(|r| self.apply_refresh_result(r));
                match result {
                    Ok(v) => {
                        let lines: Vec<String> = v["lines"]
                            .as_array()
                            .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
                            .unwrap_or_default();
                        let total = v["total"].as_u64().unwrap_or(lines.len() as u64);
                        self.batch_log = lines.join("\n");
                        self.remote_batch_notice =
                            trf("{} · {} planned changes", &[&label, &total]);
                        self.message = self.remote_batch_notice.clone();
                    }
                    Err(e) => {
                        self.apply_remote_error_state(&e);
                        if e.stale() || e.uncertain() {
                            workspace.discard_remote_review();
                            let _ = remote::BatchFlag::clear();
                            self.remote_batch_resume = None;
                        }
                        let mut notice = self.remote_batch_error_notice(&e, false);
                        if let Some(re) = refresh_err {
                            let extra = self.remote_error_text(&re);
                            if !extra.is_empty() {
                                notice.push(' ');
                                notice.push_str(&extra);
                            }
                        }
                        self.batch_log.clear();
                        self.batch_notice_and_message(notice);
                    }
                }
            }
            Ok(Reply::RemoteBatchApplyError {
                result,
                live,
                refresh,
            }) => {
                let refresh_err = refresh.and_then(|r| self.apply_refresh_result(r));
                self.apply_remote_error_state(&result);
                if result.stale() {
                    workspace.discard_remote_review();
                }
                let mut notice = self.remote_batch_error_notice(&result, live);
                if let Some(re) = refresh_err {
                    let extra = self.remote_error_text(&re);
                    if !extra.is_empty() && !notice.contains(&extra) {
                        notice.push(' ');
                        notice.push_str(&extra);
                    }
                }
                self.batch_log.clear();
                self.batch_notice_and_message(notice);
                let _ = remote::BatchFlag::clear();
                self.remote_batch_resume = None;
            }
            Ok(Reply::RemoteBatchFinished {
                label,
                outcome,
                refresh,
            }) => {
                self.batch_cancel = None;
                self.progress = None;
                self.batch_log = outcome.lines.join("\n");
                let refresh_err = refresh.and_then(|r| self.apply_refresh_result(r));
                let mut notice = if outcome.cancelled {
                    if outcome.no_active {
                        tr("No active batch.").into()
                    } else {
                        outcome.error.clone().unwrap_or_default()
                    }
                } else if outcome.no_active {
                    tr("No active batch.").into()
                } else if outcome.halted {
                    let reason = outcome.reason.as_deref().unwrap_or("");
                    let headline = match reason {
                        "uncertain" => tr("Batch halted: the result of a write on the appliance is uncertain. Refresh leases and verify the result."),
                        "needs_login" => tr("Batch halted: OPNsense sign-in required. Sign in again, then refresh leases and review the batch again."),
                        "transport" => tr("Batch halted: connection to the appliance was interrupted. Refresh leases and verify the result."),
                        "device_revoked" => tr("Batch halted: this device was revoked. Pair the device again before continuing."),
                        "remote_disabled" => tr("Batch halted: remote access is not enabled on this IServ."),
                        _ => tr("Batch halted"),
                    };
                    if reason == "needs_login" || outcome.needs_login {
                        self.remote_status = RemoteStatus::OpnsenseLoginRequired;
                        if let Some(Backend::Remote(r)) = self.session.as_ref() {
                            r.require_login(
                                outcome.username.clone(),
                                tr("The OPNsense sign-in expired during the batch. Do not retry automatically; sign in again, refresh leases and review the batch again.").into(),
                            );
                        }
                    } else if reason == "device_revoked" {
                        if let Some(Backend::Remote(r)) = self.session.as_ref() {
                            r.clear_local_tokens();
                        }
                        self.remote_status = RemoteStatus::Unpaired;
                    } else if reason == "remote_disabled" {
                        self.remote_status = RemoteStatus::RemoteDisabled;
                    }
                    let detail = outcome.error.clone().unwrap_or_default();
                    let mut text = if detail.is_empty() {
                        headline.to_owned()
                    } else {
                        format!("{headline} {detail}")
                    };
                    if reason == "uncertain" {
                        text.push(' ');
                        text.push_str(tr(
                            "The write may have been applied on the appliance. Do not retry automatically; first refresh leases and verify the result.",
                        ));
                    }
                    text
                } else if outcome.done {
                    trf(
                        "{} OK · {} rejected · {} skipped · {} unconfirmed",
                        &[
                            &outcome.counts.ok,
                            &outcome.counts.rejected,
                            &outcome.counts.skipped,
                            &outcome.counts.uncertain,
                        ],
                    )
                } else {
                    outcome.error.clone().unwrap_or_default()
                };
                if let Some(re) = refresh_err {
                    let extra = self.remote_error_text(&re);
                    if !extra.is_empty() && !notice.contains(&extra) {
                        if !notice.is_empty() {
                            notice.push(' ');
                        }
                        notice.push_str(&extra);
                    }
                }
                let _ = label;
                self.remote_batch_notice = notice.clone();
                self.message = if notice.is_empty() {
                    tr("Refreshed live leases.").into()
                } else {
                    notice
                };
                self.remote_batch_resume = remote::BatchFlag::load();
                if !(outcome.transport_error && !outcome.done) {
                    let _ = remote::BatchFlag::clear();
                    self.remote_batch_resume = None;
                }
            }
            Ok(Reply::RemoteBatchCancelled { result, refresh }) => {
                self.batch_cancel = None;
                self.progress = None;
                let refresh_err = self.apply_refresh_result(refresh);
                match result {
                    Ok(v) => {
                        let lines: Vec<String> = v["lines"]
                            .as_array()
                            .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
                            .unwrap_or_default();
                        self.batch_log = lines.join("\n");
                        self.remote_batch_notice.clear();
                        self.message = if lines.is_empty() {
                            tr("Refreshed live leases.").into()
                        } else {
                            lines.join(" ")
                        };
                    }
                    Err(e) => {
                        self.apply_remote_error_state(&e);
                        let notice = if remote::error_is_no_active(&e)
                            || matches!(&e, RemoteError::Operation(op) if remote::server_batch_error(&op.error) == Some("No active batch."))
                        {
                            tr("No active batch.").into()
                        } else {
                            self.remote_error_text(&e)
                        };
                        self.batch_log.clear();
                        self.batch_notice_and_message(notice);
                    }
                }
                if let Some(re) = refresh_err {
                    let extra = self.remote_error_text(&re);
                    if !extra.is_empty() && !self.message.contains(&extra) {
                        self.message = format!("{} {}", self.message, extra);
                    }
                }
                let _ = remote::BatchFlag::clear();
                self.remote_batch_resume = None;
            }
            Ok(Reply::RemotePoolsSaved(result)) => match result {
                Ok(pools) => {
                    self.pools.remote = true;
                    match self.pools.apply_remote(&pools) {
                        Ok(()) => {
                            self.pools.message =
                                tr("Ranges saved. Refresh leases to update usage.").into();
                            self.message = self.pools.message.clone();
                        }
                        Err(e) => self.pools.message = e,
                    }
                }
                Err(e) => {
                    self.apply_remote_error_state(&e);
                    self.pools.message = self.remote_error_text(&e);
                }
            },
            Ok(Reply::RemoteUsageCsv(result)) => match result {
                Ok(csv) => {
                    if csv.is_empty() {
                        self.pools.message = tr("No usage recorded yet.").into();
                    } else if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("usage-history.csv")
                        .save_file()
                    {
                        let mut bytes = csv.into_bytes();
                        if !bytes.starts_with("\u{FEFF}".as_bytes()) {
                            let mut with_bom = "\u{FEFF}".bytes().collect::<Vec<_>>();
                            with_bom.extend(bytes);
                            bytes = with_bom;
                        }
                        self.pools.message = match std::fs::write(path, bytes) {
                            Ok(()) => tr("Exported usage history.").into(),
                            Err(e) => e.to_string(),
                        };
                    }
                }
                Err(e) => {
                    self.apply_remote_error_state(&e);
                    let message = e.user_message();
                    self.pools.message = if message.contains("Keine Auslastung")
                        || message.contains("keine Auslastung")
                        || message.contains("No usage")
                    {
                        tr("No usage recorded yet.").into()
                    } else {
                        self.remote_error_text(&e)
                    };
                }
            },
            Ok(Reply::RemoteHistory(result)) => {
                self.remote_history_loaded = true;
                match result {
                    Ok(entries) => self.remote_history = Some(entries),
                    Err(e) => {
                        self.apply_remote_error_state(&e);
                        self.message = self.remote_error_text(&e);
                        self.remote_history = Some(Vec::new());
                    }
                }
            }
            Ok(Reply::RemoteAnalysis(result)) => {
                self.remote_analysis_loaded = true;
                match result {
                    Ok(v) => self.remote_analysis = Some(v),
                    Err(e) => {
                        self.apply_remote_error_state(&e);
                        self.message = self.remote_error_text(&e);
                        self.remote_analysis = None;
                    }
                }
            }
            Ok(Reply::RemoteRevoke { unpair, result }) => {
                self.clear_remote_session();
                workspace.clear_live_snapshot();
                self.message = match result {
                    Ok(()) => {
                        if unpair {
                            tr("Device unpaired.").into()
                        } else {
                            tr("Device revoked.").into()
                        }
                    }
                    Err(e) => {
                        let detail = e.user_message();
                        if unpair {
                            trf("Could not unpair device: {}", &[&detail])
                        } else {
                            trf("Could not revoke device: {}", &[&detail])
                        }
                    }
                };
            }
        }
        if self.batch_cancel.take().is_some() {
            self.progress = None;
            if !self.session.as_ref().is_some_and(Backend::is_remote) {
                self.batch_log = self.message.clone();
            }
        }
        self.sync_remote_shared();
    }
    fn batch_notice_and_message(&mut self, notice: String) {
        self.remote_batch_notice = notice.clone();
        self.message = notice;
    }
    fn refresh_after(session: &Backend, message: String, published: bool) -> Reply {
        Reply::Refreshed {
            message,
            published,
            snapshot: session.reservation_snapshot(),
            dynamic: session.dynamic_leases(),
        }
    }

    // --- remote (IServ) actions ---------------------------------------------

    pub fn remote_check(&mut self, ctx: egui::Context) {
        if let Some(Backend::Remote(remote)) = self.session.clone() {
            self.remote_status = RemoteStatus::SessionChecking;
            self.run(ctx, tr("Checking IServ session…"), move || {
                Ok(Self::bootstrap_remote(remote))
            });
            return;
        }
        let address = self.iserv_address.clone();
        self.run(ctx, tr("Checking IServ package…"), move || {
            Ok(Reply::RemoteMeta(remote::probe_meta(&address)))
        });
    }
    pub fn remote_pair(&mut self, ctx: egui::Context) {
        if self.pending.is_some() {
            return;
        }
        let address = self.iserv_address.clone();
        let device = self.device_name.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        self.pairing_cancel = Some(cancel.clone());
        self.remote_status = RemoteStatus::Pairing;
        self.run(ctx, tr("Pairing…"), move || {
            let meta = match remote::probe_meta(&address) {
                Ok(meta) => meta,
                Err(e) => return Ok(Reply::RemoteFailed(e)),
            };
            if !meta.remote_enabled {
                return Ok(Reply::RemoteMetaDisabled(meta));
            }
            let pairing = match remote::Pairing::begin(&meta, &device) {
                Ok(p) => p,
                Err(e) => return Ok(Reply::RemoteFailed(e)),
            };
            if let Err(e) = pairing.open_browser() {
                return Ok(Reply::RemoteFailed(e));
            }
            let code = match pairing.wait_callback(remote::pair_timeout(), &cancel) {
                Ok(code) => code,
                Err(e) => return Ok(Reply::RemoteFailed(e)),
            };
            let env = match remote::exchange_token(&meta.api_base, &code, &pairing.verifier) {
                Ok(env) => env,
                Err(e) => return Ok(Reply::RemoteFailed(e)),
            };
            let profile = remote::Profile::from_envelope(&address, &meta, &env);
            if let Err(e) = profile.save() {
                return Ok(Reply::RemoteFailed(RemoteError::Store(e)));
            }
            let tokens = env.tokens();
            if let Err(e) = remote::save_tokens(&profile.instance, &tokens) {
                let _ = remote::Profile::remove();
                return Ok(Reply::RemoteFailed(RemoteError::Store(e)));
            }
            let handle = Remote::production(profile, tokens);
            Ok(Self::bootstrap_remote(handle))
        });
    }
    pub fn remote_cancel_pairing(&mut self) {
        if let Some(flag) = &self.pairing_cancel {
            flag.store(true, Ordering::Release);
        }
    }
    pub fn remote_connect_saved(&mut self, ctx: egui::Context) {
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        self.remote_login_password.clear();
        self.run(ctx, tr("Connecting to OPNsense…"), move || {
            match remote.connect(true) {
                Ok(_) => {
                    let refresh = remote.leases_refresh();
                    Ok(Reply::RemoteNotice {
                        result: Ok(String::new()),
                        refresh: Some(refresh),
                        status: Some(RemoteStatus::Ready),
                        fallback: None,
                    })
                }
                Err(e) => Ok(Reply::RemoteNotice {
                    result: Err(e),
                    refresh: None,
                    status: None,
                    fallback: None,
                }),
            }
        });
    }
    fn remote_login_attempt(&mut self, ctx: egui::Context) {
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        let username = self.remote_login_user.trim().to_owned();
        let password = std::mem::take(&mut self.remote_login_password);
        if username.is_empty() || password.is_empty() {
            self.message = tr("Enter username and password.").into();
            return;
        }
        self.remote_login_user = username.clone();
        self.run(ctx, tr("Signing in…"), move || match remote.login(&username, &password) {
            Ok(_) => {
                let refresh = remote.leases_refresh();
                Ok(Reply::RemoteNotice {
                    result: Ok(String::new()),
                    refresh: Some(refresh),
                    status: Some(RemoteStatus::Ready),
                    fallback: None,
                })
            }
            Err(e) => Ok(Reply::RemoteNotice {
                result: Err(e),
                refresh: None,
                status: None,
                fallback: None,
            }),
        });
    }
    pub fn remote_disconnect(&mut self, ctx: egui::Context) {
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        self.run(ctx, tr("Working…"), move || match remote.disconnect() {
            Ok(_) => Ok(Reply::RemoteNotice {
                result: Ok(tr("Disconnected. Saved credentials were kept.").into()),
                refresh: None,
                status: Some(RemoteStatus::OpnsenseLoginRequired),
                fallback: None,
            }),
            Err(e) => Ok(Reply::RemoteNotice {
                result: Err(e),
                refresh: None,
                status: None,
                fallback: None,
            }),
        });
    }
    pub fn remote_forget(&mut self, ctx: egui::Context) {
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        self.run(ctx, tr("Working…"), move || match remote.forget() {
            Ok(_) => Ok(Reply::RemoteNotice {
                result: Ok(tr("Credentials deleted.").into()),
                refresh: None,
                status: Some(RemoteStatus::OpnsenseLoginRequired),
                fallback: None,
            }),
            Err(e) => Ok(Reply::RemoteNotice {
                result: Err(e),
                refresh: None,
                status: None,
                fallback: Some("Could not delete credentials."),
            }),
        });
    }
    pub fn remote_revoke(&mut self, ctx: egui::Context, unpair: bool) {
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        self.run(ctx, tr("Working…"), move || {
            let result = remote.revoke();
            remote.clear_local_tokens();
            let _ = remote::Profile::remove();
            Ok(Reply::RemoteRevoke { unpair, result })
        });
    }
    pub fn remote_pool_action(&mut self, ctx: egui::Context, action: crate::pool::PoolAction) {
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        match action {
            crate::pool::PoolAction::Save => {
                let ranges = self.pools.ranges().clone();
                self.run(ctx, tr("Working…"), move || {
                    Ok(Reply::RemotePoolsSaved(remote.pools_save(&ranges)))
                });
            }
            crate::pool::PoolAction::ExportUsage => {
                self.run(ctx, tr("Working…"), move || {
                    Ok(Reply::RemoteUsageCsv(remote.pools_usage_csv()))
                });
            }
        }
    }
    pub fn remote_compare(
        &mut self,
        ctx: egui::Context,
        network: usize,
        input: crate::workspace::RemoteInput,
    ) {
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        let body = input.body(network);
        self.run(ctx, tr("Loading…"), move || {
            Ok(Reply::RemoteCompare {
                network,
                result: remote.inventory_compare(&body),
            })
        });
    }
    pub fn remote_prepare(
        &mut self,
        ctx: egui::Context,
        network: usize,
        input: crate::workspace::RemoteInput,
    ) {
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        let body = input.body(network);
        self.run(ctx, tr("Checking current static reservations…"), move || {
            Ok(Reply::RemotePrepared {
                network,
                result: remote.batch_prepare(&body),
            })
        });
    }
    pub fn remote_batch_preview(&mut self, ctx: egui::Context, label: String, selected: Vec<i64>) {
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        self.batch_log.clear();
        self.remote_batch_notice.clear();
        self.run(ctx, tr("Loading…"), move || {
            let result = remote.batch_apply(&selected, true);
            let refresh = match &result {
                Err(e) if e.stale() || e.uncertain() => Some(remote.leases_refresh()),
                _ => None,
            };
            Ok(Reply::RemoteBatchPreview { label, result, refresh })
        });
    }
    pub fn remote_batch_apply(&mut self, ctx: egui::Context, label: String, selected: Vec<i64>) {
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.batch_cancel = Some(cancel.clone());
        self.batch_log.clear();
        self.remote_batch_notice.clear();
        let (sender, receiver) = mpsc::channel();
        self.progress = Some(receiver);
        let repaint = ctx.clone();
        self.run(ctx, tr("Applying batch and refreshing leases…"), move || {
            // Dry run is always recorded before queuing the live batch.
            if let Err(e) = remote.batch_apply(&selected, true) {
                let refresh = match &e {
                    e if e.stale() || e.uncertain() => Some(remote.leases_refresh()),
                    _ => None,
                };
                return Ok(Reply::RemoteBatchApplyError { result: e, live: false, refresh });
            }
            match remote.batch_apply(&selected, false) {
                Err(e) => {
                    let refresh = Some(remote.leases_refresh());
                    Ok(Reply::RemoteBatchApplyError { result: e, live: true, refresh })
                }
                Ok(v) => {
                    let total = v["total"].as_u64().unwrap_or(0);
                    let flag = remote::BatchFlag {
                        label: label.clone(),
                        total,
                        started_at: chrono::Local::now().to_rfc3339(),
                    };
                    let _ = flag.save();
                    let outcome = remote::run_batch_loop(
                        &cancel,
                        || {
                            remote.batch_run(
                                remote::BATCH_DEFAULT_STEPS,
                                remote::BATCH_DEFAULT_BUDGET_MS,
                            )
                        },
                        || remote.batch_cancel(),
                        |line| {
                            let _ = sender.send(line.to_owned());
                            repaint.request_repaint();
                        },
                    );
                    if !(outcome.transport_error && !outcome.done) {
                        let _ = remote::BatchFlag::clear();
                    }
                    let refresh = Some(remote.leases_refresh());
                    Ok(Reply::RemoteBatchFinished { label, outcome, refresh })
                }
            }
        });
    }
    pub fn resume_remote_batch(&mut self, ctx: egui::Context, label: String) {
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.batch_cancel = Some(cancel.clone());
        self.batch_log.clear();
        self.remote_batch_notice.clear();
        let (sender, receiver) = mpsc::channel();
        self.progress = Some(receiver);
        let repaint = ctx.clone();
        self.run(ctx, tr("Applying batch and refreshing leases…"), move || {
            let outcome = remote::run_batch_loop(
                &cancel,
                || {
                    remote.batch_run(
                        remote::BATCH_DEFAULT_STEPS,
                        remote::BATCH_DEFAULT_BUDGET_MS,
                    )
                },
                || remote.batch_cancel(),
                |line| {
                    let _ = sender.send(line.to_owned());
                    repaint.request_repaint();
                },
            );
            if !(outcome.transport_error && !outcome.done) {
                let _ = remote::BatchFlag::clear();
            }
            let refresh = Some(remote.leases_refresh());
            Ok(Reply::RemoteBatchFinished { label, outcome, refresh })
        });
    }
    pub fn cancel_remote_batch(&mut self, ctx: egui::Context) {
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        self.run(ctx, tr("Working…"), move || {
            let result = remote.batch_cancel();
            let refresh = remote.leases_refresh();
            Ok(Reply::RemoteBatchCancelled { result, refresh })
        });
    }
    pub fn load_remote_history(&mut self, ctx: egui::Context) {
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        self.remote_history_loaded = true;
        self.run(ctx, tr("Loading…"), move || {
            Ok(Reply::RemoteHistory(remote.history_list()))
        });
    }
    pub fn load_remote_analysis(
        &mut self,
        ctx: egui::Context,
        events: Vec<serde_json::Value>,
    ) {
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        let Some(snapshot) = &self.snapshot else {
            return;
        };
        let managed: Vec<Vec<serde_json::Value>> = snapshot
            .managed
            .iter()
            .map(|rows| {
                rows.iter()
                    .map(|l| serde_json::json!({"name": l.name, "ip": l.ip.to_string(), "mac": l.mac}))
                    .collect()
            })
            .collect();
        let other: Vec<serde_json::Value> = snapshot
            .other
            .iter()
            .map(|l| serde_json::json!({"name": l.name, "ip": l.ip.to_string(), "mac": l.mac}))
            .collect();
        let dynamic: Vec<serde_json::Value> = self
            .dynamic
            .iter()
            .map(|d| {
                serde_json::json!({
                    "iface": d.iface, "ip": d.ip, "mac": d.mac, "name": d.name,
                    "start": d.start, "end": d.end, "status": d.status, "online": d.online
                })
            })
            .collect();
        let body = serde_json::json!({
            "snapshot": {"managed": managed, "other": other},
            "dynamic": dynamic,
            "events": events,
        });
        self.remote_analysis_loaded = true;
        self.run(ctx, tr("Loading…"), move || {
            Ok(Reply::RemoteAnalysis(remote.activity_analyze(&body)))
        });
    }
    pub fn remote_modal(&mut self, ctx: &egui::Context) {
        self.sync_remote_shared();
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        let Some(prompt) = self.remote_login_prompt.clone() else {
            return;
        };
        let config = remote.config();
        egui::Window::new(tr("OPNsense sign-in"))
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.set_max_width(460.0);
                ui.label(tr("Sign in with the account used for the OPNsense web interface."));
                if let Some(url) = config.as_ref().map(|c| c.opnsense_url.as_str()).filter(|s| !s.is_empty()) {
                    ui.label(RichText::new(url).monospace().color(style::MUTED));
                }
                let message = prompt.reason.message();
                if !message.is_empty() {
                    style::error_banner(ui, &message);
                } else if !prompt.detail.is_empty() {
                    ui.label(RichText::new(&prompt.detail).color(style::WARNING));
                }
                style::form_grid("remote-opnsense-login").show(ui, |ui| {
                    ui.label(tr("Username"));
                    style::field(ui, egui::TextEdit::singleline(&mut self.remote_login_user));
                    ui.end_row();
                    ui.label(tr("Password"));
                    style::field(
                        ui,
                        egui::TextEdit::singleline(&mut self.remote_login_password).password(true),
                    );
                    ui.end_row();
                });
                ui.label(
                    RichText::new(tr("The credentials are stored encrypted for this IServ account and used for automatic sign-in to OPNsense."))
                        .small()
                        .color(style::MUTED),
                );
                ui.label(
                    RichText::new(tr("The password is only sent to IServ and is not stored on this device."))
                        .small()
                        .color(style::MUTED),
                );
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(self.pending.is_none(), style::primary_button(tr("Sign in")))
                        .clicked()
                    {
                        self.remote_login_attempt(ctx.clone());
                    }
                    if prompt.saved
                        && ui
                            .add_enabled(
                                self.pending.is_none(),
                                egui::Button::new(tr("Connect with saved credentials")),
                            )
                            .clicked()
                    {
                        self.remote_connect_saved(ctx.clone());
                    }
                    if ui.button(tr("Cancel")).clicked() {
                        remote.dismiss_login();
                        self.remote_login_prompt = None;
                        self.remote_login_password.clear();
                    }
                });
                if self.pending.is_some() {
                    style::loading(ui, &self.message);
                }
            });
    }
    pub(crate) fn remote_login_action(&mut self, ctx: egui::Context) {
        self.remote_login_attempt(ctx);
    }

    // --- lease refresh and move dialog --------------------------------------

    /// Reload static and dynamic leases together, which also updates pool usage.
    pub fn refresh_all(&mut self, ctx: egui::Context, session: Backend) {
        match session {
            Backend::Direct(_) => {
                self.run(ctx, tr("Refreshing live leases…"), move || {
                    Ok(Self::refresh_after(
                        &session,
                        tr("Refreshed live leases.").into(),
                        false,
                    ))
                });
            }
            Backend::Remote(remote) => {
                self.run(ctx, tr("Refreshing live leases…"), move || {
                    let refresh = remote.leases_refresh();
                    Ok(Reply::RemoteNotice {
                        result: Ok(tr("Refreshed live leases.").into()),
                        refresh: Some(refresh),
                        status: Some(RemoteStatus::Ready),
                        fallback: None,
                    })
                });
            }
        }
    }
    /// Reload static reservations; both lease pages call this.
    pub fn refresh_static(&mut self, ctx: egui::Context) {
        if let Some(session) = self.session.clone() {
            match session {
                Backend::Direct(_) => {
                    self.run(ctx, tr("Loading static reservations…"), move || {
                        session.reservation_snapshot().map(Reply::Static)
                    });
                }
                Backend::Remote(remote) => {
                    self.run(ctx, tr("Loading static reservations…"), move || {
                        let refresh = remote.leases_refresh();
                        Ok(Reply::RemoteNotice {
                            result: Ok(tr("Refreshed live leases.").into()),
                            refresh: Some(refresh),
                            status: Some(RemoteStatus::Ready),
                            fallback: None,
                        })
                    });
                }
            }
        }
    }
    /// Background work or an open move dialog blocks new lease requests.
    pub fn busy(&self) -> bool {
        self.pending.is_some() || self.draft.is_some()
    }
    pub fn disconnect(&mut self) {
        self.session = None;
        self.last_update = None;
        self.dynamic.clear();
        self.snapshot = None;
        self.activity.clear();
        self.pools.clear();
        self.message = tr("Disconnected.").into();
    }
    fn move_dialog(&mut self, ui: &mut Ui) {
        if self.draft.is_none() || self.snapshot.is_none() {
            return;
        }
        let remote = self.session.as_ref().is_some_and(Backend::is_remote);
        if remote {
            self.move_dialog_remote(ui);
            return;
        }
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
    fn move_dialog_remote(&mut self, ui: &mut Ui) {
        let remote = self.session.clone();
        let Some(Backend::Remote(remote)) = remote else {
            return;
        };
        let Some(draft) = &mut self.draft else {
            return;
        };
        let mut selected: Option<&'static str> = None;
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
                    let mut suggestion_name = None;
                    let mut suggestion_ip = None;
                    match &self.remote_move {
                        Some(Ok(report)) => {
                            for (conflict, label) in [
                                (report.ip.as_ref(), "IP taken"),
                                (report.name.as_ref(), "Name taken"),
                                (report.mac.as_ref(), "MAC taken"),
                                (report.exists.as_ref(), "Already reserved"),
                            ] {
                                if let Some(row) = conflict {
                                    ui.colored_label(
                                        style::WARNING,
                                        format!(
                                            "{}: {} · {} · {}",
                                            tr(label),
                                            row.label(),
                                            row.ip,
                                            row.mac
                                        ),
                                    );
                                }
                            }
                            if let Some(free) = &report.free_ip
                                && ui
                                    .button(trf("Use suggested IP {}", &[free]))
                                    .clicked()
                            {
                                suggestion_ip = Some(free.clone());
                            }
                            if let Some(name) = &report.free_name
                                && ui
                                    .button(trf("Use suggested name {}", &[name]))
                                    .clicked()
                            {
                                suggestion_name = Some(name.clone());
                            }
                            if !report.lease_error.is_empty() {
                                ui.colored_label(style::DANGER, &report.lease_error);
                            }
                            if report.target_on_network
                                && let Some(old) = &report.target
                            {
                                ui.separator();
                                ui.strong(trf(
                                    "Update existing reservation · {}",
                                    &[&old.label()],
                                ));
                                ui.label(format!("{}   {}", old.ip, old.mac));
                                ui.horizontal(|ui| {
                                    ui.checkbox(&mut draft.update_ip, tr("Update IP"));
                                    ui.checkbox(&mut draft.update_mac, tr("Update MAC"));
                                });
                                if report.update.ok {
                                    ui.label(&report.update.description);
                                } else if !report.update.error.is_empty() {
                                    ui.colored_label(style::DANGER, &report.update.error);
                                }
                                if ui
                                    .add_enabled(
                                        report.update.ok && draft.lease().is_ok(),
                                        style::primary_button(tr("Update static entry")),
                                    )
                                    .clicked()
                                {
                                    selected = Some("update");
                                }
                            }
                            let valid = draft.lease();
                            if let Err(e) = &valid {
                                ui.colored_label(style::DANGER, e);
                            }
                            ui.horizontal(|ui| {
                                if ui
                                    .add_enabled(
                                        report.add.ok
                                            && report.lease_valid
                                            && report.target.is_none()
                                            && valid.is_ok(),
                                        style::primary_button(tr("Move to static")),
                                    )
                                    .clicked()
                                {
                                    selected = Some("add");
                                }
                                cancel = ui.button(tr("Cancel")).clicked();
                            });
                        }
                        Some(Err(e)) => {
                            style::error_banner(ui, e);
                            ui.horizontal(|ui| {
                                cancel = ui.button(tr("Cancel")).clicked();
                            });
                        }
                        None => {
                            style::loading(ui, tr("Loading…"));
                        }
                    }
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
        if let Some(action) = selected {
            let draft = draft.clone();
            self.run(
                ui.ctx().clone(),
                tr("Checking reservations before applying…"),
                move || {
                    let result = remote.move_apply(&draft, action);
                    let refresh = remote.leases_refresh();
                    Ok(Reply::RemoteMoveFinished { result, refresh })
                },
            );
        } else if cancel {
            self.draft = None;
            self.remote_move = None;
            self.run(ui.ctx().clone(), tr("Refreshing leases…"), move || {
                let refresh = remote.leases_refresh();
                Ok(Reply::RemoteNotice {
                    result: Ok(tr("Move cancelled.").into()),
                    refresh: Some(refresh),
                    status: None,
                    fallback: None,
                })
            });
        }
    }
    pub fn show(&mut self, ui: &mut Ui) {
        style::page_header(
            ui,
            tr("Live leases"),
            tr("What the appliance holds right now: static reservations and dynamic leases. Move a dynamic lease to a reservation or export either list."),
        );
        let remote = self.session.as_ref().is_some_and(Backend::is_remote);
        card(ui, |ui| {
            if let Some(session) = self.session.clone() {
                style::section(ui, &self.active_address);
                if remote {
                    ui.label(
                        RichText::new(trf(
                            "Connected through IServ as {}",
                            &[&self.active_user],
                        ))
                        .color(style::MUTED),
                    );
                    if let Some(Backend::Remote(r)) = &self.session
                        && !r.opnsense().connected
                    {
                        ui.label(RichText::new(tr("Not signed in to OPNsense.")).color(style::MUTED));
                    }
                } else {
                    ui.label(
                        RichText::new(trf("Signed in as {}", &[&self.active_user]))
                            .color(style::MUTED),
                    );
                }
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
                            if let Backend::Remote(remote) = session.clone() {
                                self.run(
                                    ui.ctx().clone(),
                                    tr("Loading dynamic leases…"),
                                    move || {
                                        let refresh = remote.leases_refresh();
                                        Ok(Reply::RemoteNotice {
                                            result: Ok(tr("Refreshed live leases.").into()),
                                            refresh: Some(refresh),
                                            status: Some(RemoteStatus::Ready),
                                            fallback: None,
                                        })
                                    },
                                );
                            } else {
                                self.run(ui.ctx().clone(), tr("Loading dynamic leases…"), move || {
                                    session.dynamic_leases().map(Reply::Dynamic)
                                });
                            }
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
            let mut action = None;
            card(ui, |ui| action = self.pools.ui(ui));
            if let Some(action) = action {
                self.remote_pool_action(ui.ctx().clone(), action);
            }
        }
        self.network_notice(ui);
        let available = self.available();
        if let Some(snapshot) = &self.snapshot {
            ui.horizontal_wrapped(|ui| {
                for (i, vlan) in VLANS.iter().enumerate().filter(|&(i, _)| available[i]) {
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
            for (i, vlan) in VLANS.iter().enumerate().filter(|&(i, _)| available[i]) {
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
            if let Backend::Remote(remote) = session {
                self.run(
                    ui.ctx().clone(),
                    tr("Checking current static reservations…"),
                    move || {
                        let refresh = match remote.leases_refresh() {
                            Ok(resp) => resp,
                            Err(e) => return Ok(Reply::RemoteFailed(e)),
                        };
                        let report = remote.move_review(&draft);
                        Ok(Reply::RemoteMoveInspect {
                            draft,
                            snapshot: refresh.snapshot,
                            report: Box::new(report),
                        })
                    },
                );
            } else {
                self.run(
                    ui.ctx().clone(),
                    tr("Checking current static reservations…"),
                    move || Ok(Reply::Inspect(draft, session.reservation_snapshot()?)),
                );
            }
        }
    }
}
