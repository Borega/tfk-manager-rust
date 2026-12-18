use crate::backend::Backend;
use crate::opnsense::Session;
use crate::remote::{Remote, RemoteError};
use crate::style;
use eframe::egui;
use egui_extras::Column;
use serde_json::Value;
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot};
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

const LIMIT: usize = 500;
const REMOTE_DELAY: Duration = Duration::from_millis(500);
const FIELDS: [&str; 9] = [
    "__timestamp__",
    "action",
    "dir",
    "interface",
    "protoname",
    "src",
    "dst",
    "label",
    "counter",
];
fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}
pub(crate) struct Event {
    cells: [String; 9],
    search: String,
    endpoints: [String; 2],
}
impl Event {
    pub(crate) fn parse(line: &[u8]) -> Option<Self> {
        let v: Value = serde_json::from_slice(line.strip_prefix(b"data:")?).ok()?;
        Self::from_value(&v)
    }
    fn from_value(v: &Value) -> Option<Self> {
        if !v.is_object() || v.get("action").is_none() {
            return None;
        }
        let mut cells = FIELDS.map(|k| text(&v[k]));
        for (i, key) in [(5, "srcport"), (6, "dstport")] {
            let port = text(&v[key]);
            if !port.is_empty() {
                cells[i].push(':');
                cells[i].push_str(&port);
            }
        }
        let search = cells.join(" ").to_lowercase();
        Some(Self {
            cells,
            search,
            endpoints: [text(&v["src"]), text(&v["dst"])],
        })
    }
    /// Remote polling events already carry nine `cells` and the bare `endpoints` IP pair.
    fn from_poll(v: &Value) -> Option<Self> {
        let cells_arr = v["cells"].as_array()?;
        if v["action"].as_str().is_none() && cells_arr.len() < 2 {
            return None;
        }
        let mut cells = std::array::from_fn(|i| cells_arr.get(i).map(text).unwrap_or_default());
        if cells[1].is_empty() {
            cells[1] = text(&v["action"]);
        }
        if cells[1].is_empty() {
            return None;
        }
        let endpoints = match v["endpoints"].as_array() {
            Some(ep) => [
                ep.first().map(text).unwrap_or_default(),
                ep.get(1).map(text).unwrap_or_default(),
            ],
            None => [text(&v["src"]), text(&v["dst"])],
        };
        let search = cells.join(" ").to_lowercase();
        Some(Self { cells, search, endpoints })
    }
}
enum Message {
    Connected,
    Row(Box<Event>),
    Stopped(String),
    RemoteRetry { delay_secs: u64, error: Option<String> },
    RemoteStopped(String),
}
async fn read(session: &Session, tx: &mpsc::Sender<Message>) -> Result<(), String> {
    let mut response = session.stream().await?;
    tx.send(Message::Connected).await.map_err(|_| "Stopped")?;
    let mut line = Vec::new();
    while let Some(bytes) = response
        .chunk()
        .await
        .map_err(|_| "TFK Router connection interrupted.")?
    {
        for piece in bytes.split_inclusive(|&c| c == b'\n') {
            if line.len() + piece.len() > 1024 * 1024 {
                return Err("TFK Router event exceeded the supported size.".into());
            }
            line.extend_from_slice(piece);
            if line.ends_with(b"\n") {
                if let Some(event) = Event::parse(&line) {
                    tx.send(Message::Row(Box::new(event)))
                        .await
                        .map_err(|_| "Stopped")?;
                }
                line.clear();
            }
        }
    }
    Err("TFK Router stream closed by appliance.".into())
}

/// Exponential polling backoff: 2, 4, 8, 10, 10 … seconds.
pub fn poll_backoff(failures: u32) -> u64 {
    (2u64 << failures.min(3)).min(10)
}

fn sleep_or_stop(duration: Duration, stop: &AtomicBool) -> bool {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        if stop.load(Ordering::Acquire) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    stop.load(Ordering::Acquire)
}

fn remote_loop(remote: Remote, tx: mpsc::Sender<Message>, stop: Arc<AtomicBool>) {
    let mut failures = 0u32;
    loop {
        if stop.load(Ordering::Acquire) {
            let _ = tx.blocking_send(Message::Stopped(String::new()));
            return;
        }
        match remote.firewall_poll() {
            Ok(v) => {
                let events: Vec<Event> = v["events"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Event::from_poll)
                    .collect();
                if tx.blocking_send(Message::Connected).is_err() {
                    return;
                }
                failures = 0;
                for event in events {
                    if tx.blocking_send(Message::Row(Box::new(event))).is_err() {
                        return;
                    }
                }
                if sleep_or_stop(REMOTE_DELAY, &stop) {
                    let _ = tx.blocking_send(Message::Stopped(String::new()));
                    return;
                }
            }
            Err(e) => {
                if e.needs_login() {
                    let _ =
                        tx.blocking_send(Message::RemoteStopped("session_expired".into()));
                    return;
                }
                let fatal = e.is_repair_required()
                    || matches!(
                        &e,
                        RemoteError::Http { code, .. }
                            if matches!(code.as_str(), "remote_disabled" | "forbidden")
                    );
                if fatal {
                    let _ = tx.blocking_send(Message::RemoteStopped(e.user_message()));
                    return;
                }
                let delay_secs = poll_backoff(failures);
                failures = failures.saturating_add(1);
                if tx
                    .blocking_send(Message::RemoteRetry {
                        delay_secs,
                        error: Some(e.user_message()),
                    })
                    .is_err()
                {
                    return;
                }
                if sleep_or_stop(Duration::from_secs(delay_secs), &stop) {
                    let _ = tx.blocking_send(Message::Stopped(String::new()));
                    return;
                }
            }
        }
    }
}

#[derive(Default)]
pub struct Firewall {
    rows: VecDeque<Event>,
    rx: Option<mpsc::Receiver<Message>>,
    stop_oneshot: Option<oneshot::Sender<()>>,
    stop_flag: Option<Arc<AtomicBool>>,
    remote: bool,
    remote_desired: bool,
    page_active: bool,
    status: String,
    filter: usize,
    query: String,
    last: Option<Instant>,
    total: u64,
    retry: Option<Instant>,
    remote_retry_at: Option<Instant>,
    remote_error: Option<String>,
    remote_fatal: Option<String>,
    failures: u32,
    started: Option<Instant>,
    manually_stopped: bool,
}
impl Firewall {
    pub fn events(&self) -> impl Iterator<Item = (&str, &[String; 2], &str)> {
        self.rows
            .iter()
            .map(|e| (e.cells[1].as_str(), &e.endpoints, e.cells[0].as_str()))
    }
    fn status_text(&self) -> String {
        if self.remote {
            if let Some(fatal) = &self.remote_fatal {
                return fatal.clone();
            }
            match self.status.as_str() {
                "Paused" => return tr("TFK Router polling paused.").into(),
                "Resumed" => return tr("Resuming TFK Router polling.").into(),
                "Stopped" => return tr("Stopped").into(),
                "retry" => {
                    let remaining = self
                        .remote_retry_at
                        .map(|t| t.saturating_duration_since(Instant::now()).as_secs())
                        .unwrap_or(0);
                    if remaining > 0 {
                        if let Some(error) = &self.remote_error {
                            return format!(
                                "{} · {}",
                                error,
                                trf("retry in {}s", &[&remaining])
                            );
                        }
                        return trf("No new events. Retrying in {} s.", &[&remaining]);
                    }
                    return tr("Waiting to retry").into();
                }
                _ if self.status.is_empty() => return tr("Stopped").into(),
                _ => return tr("Polling").into(),
            }
        }
        let base = tr(&self.status).to_owned();
        if let Some(at) = self.retry {
            let remaining = at.saturating_duration_since(Instant::now()).as_secs();
            if remaining > 0 {
                return format!("{base} · {}", trf("retry in {}s", &[&remaining]));
            }
        }
        base
    }
    /// Stream/poll state while active or waiting to retry.
    pub fn stream_status(&self) -> Option<String> {
        (self.rx.is_some() || self.retry.is_some() || self.remote_retry_at.is_some())
            .then(|| self.status_text())
    }
    pub fn stream_is_ok(&self) -> bool {
        if self.remote {
            self.rx.is_some()
                && self.status == "Polling"
                && self.remote_retry_at.is_none()
                && self.remote_fatal.is_none()
        } else {
            self.status == "Streaming" && self.retry.is_none()
        }
    }
    pub fn reset(&mut self) {
        if let Some(flag) = &self.stop_flag {
            flag.store(true, Ordering::Release);
        }
        *self = Self::default();
    }
    fn start(&mut self, session: Backend) {
        match session {
            Backend::Direct(session) => self.start_direct(session),
            Backend::Remote(remote) => self.start_remote(remote),
        }
    }
    fn start_direct(&mut self, session: Session) {
        let (tx, rx) = mpsc::channel(512);
        let (stop, cancelled) = oneshot::channel();
        self.remote = false;
        self.started = Some(Instant::now());
        self.retry = None;
        self.remote_retry_at = None;
        self.remote_error = None;
        self.remote_fatal = None;
        self.manually_stopped = false;
        self.rx = Some(rx);
        self.stop_oneshot = Some(stop);
        self.status = "Connecting…".into();
        std::thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    let _ = tx.blocking_send(Message::Stopped(e.to_string()));
                    return;
                }
            };
            runtime.block_on(async {
                tokio::select! {
                    _ = cancelled => {}
                    result = read(&session, &tx) => {
                        let _ = tx.send(Message::Stopped(result.err().unwrap_or_default())).await;
                    }
                }
            });
        });
    }
    fn start_remote(&mut self, remote: Remote) {
        let (tx, rx) = mpsc::channel(512);
        let stop = Arc::new(AtomicBool::new(false));
        self.remote = true;
        self.remote_desired = true;
        self.remote_retry_at = None;
        self.remote_error = None;
        self.remote_fatal = None;
        self.retry = None;
        self.failures = 0;
        self.manually_stopped = false;
        self.started = Some(Instant::now());
        self.status = "Polling".into();
        self.rx = Some(rx);
        self.stop_flag = Some(stop.clone());
        let handle = std::thread::Builder::new()
            .name("tfk-firewall-poll".into())
            .spawn(move || remote_loop(remote, tx, stop));
        if let Err(e) = handle {
            self.rx = None;
            self.stop_flag = None;
            self.remote_fatal = Some(e.to_string());
        }
    }
    fn stop(&mut self) {
        if let Some(s) = self.stop_oneshot.take() {
            let _ = s.send(());
        }
        if let Some(flag) = &self.stop_flag {
            flag.store(true, Ordering::Release);
        }
        self.stop_flag = None;
        self.rx = None;
        self.retry = None;
        self.remote_retry_at = None;
        self.remote_desired = false;
        self.manually_stopped = true;
        self.status = "Stopped".into();
    }
    pub fn poll(&mut self, ctx: &egui::Context, page_active: bool, session: Option<&Backend>) {
        if page_active != self.page_active {
            self.page_active = page_active;
            if self.remote {
                if !page_active && self.rx.is_some() {
                    if let Some(flag) = &self.stop_flag {
                        flag.store(true, Ordering::Release);
                    }
                    self.stop_flag = None;
                    self.rx = None;
                    self.remote_retry_at = None;
                    self.remote_error = None;
                    self.status = "Paused".into();
                } else if page_active
                    && self.remote_desired
                    && self.rx.is_none()
                    && !self.manually_stopped
                    && let Some(Backend::Remote(remote)) = session
                {
                    let remote = remote.clone();
                    self.start_remote(remote);
                    self.status = "Resumed".into();
                }
            }
        }
        let Some(rx) = &mut self.rx else {
            return;
        };
        let mut ended = false;
        let mut fatal_remote = None;
        let mut retry_event = None;
        for _ in 0..512 {
            match rx.try_recv() {
                Ok(Message::Connected) => {
                    if self.remote {
                        self.remote_retry_at = None;
                        self.remote_error = None;
                        self.status = "Polling".into();
                    } else {
                        self.status = "Streaming".into();
                    }
                    self.failures = 0;
                }
                Ok(Message::Row(e)) => {
                    self.failures = 0;
                    self.total += 1;
                    self.last = Some(Instant::now());
                    if self.rows.len() == LIMIT {
                        self.rows.pop_front();
                    }
                    self.rows.push_back(*e);
                }
                Ok(Message::Stopped(s)) => {
                    self.status = if s.is_empty() { "Stopped".into() } else { s };
                    ended = true;
                    break;
                }
                Ok(Message::RemoteRetry { delay_secs, error }) => {
                    retry_event = Some((delay_secs, error));
                }
                Ok(Message::RemoteStopped(detail)) => {
                    fatal_remote = Some(detail);
                    break;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    ended = true;
                    break;
                }
            }
        }
        if let Some(detail) = fatal_remote {
            self.remote_fatal = Some(if detail == "session_expired" {
                tr("TFK Router polling requires a valid OPNsense sign-in.").into()
            } else {
                detail
            });
            self.rx = None;
            self.stop_flag = None;
            self.remote_retry_at = None;
            self.remote_desired = false;
            self.status = "Stopped".into();
            ctx.request_repaint();
            return;
        }
        if let Some((delay_secs, error)) = retry_event {
            self.remote_retry_at =
                Some(Instant::now() + Duration::from_secs(delay_secs));
            self.remote_error = error;
            self.status = "retry".into();
            ctx.request_repaint_after(Duration::from_millis(250));
            return;
        }
        if self.remote {
            if let Some(at) = self.remote_retry_at {
                let remaining = at.saturating_duration_since(Instant::now());
                if !remaining.is_zero() {
                    ctx.request_repaint_after(remaining.min(Duration::from_millis(250)));
                } else {
                    ctx.request_repaint_after(Duration::from_millis(250));
                }
            } else {
                ctx.request_repaint_after(Duration::from_millis(250));
            }
            if ended {
                self.rx = None;
                self.stop_flag = None;
            }
            return;
        }
        let stale = self
            .last
            .into_iter()
            .chain(self.started)
            .max()
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(75));
        if stale {
            self.status = "TFK Router stream stale".into();
        }
        if ended || stale {
            let delay = (5u64 << self.failures.min(4)).min(60);
            self.failures = self.failures.saturating_add(1);
            self.retry = Some(Instant::now() + Duration::from_secs(delay));
            ctx.request_repaint_after(Duration::from_secs(delay));
            self.stop_oneshot = None;
            self.rx = None;
        } else {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }
    fn controls(&mut self, ui: &mut egui::Ui, session: Option<&Backend>) {
        let remote_session =
            session.is_some_and(Backend::is_remote) || (session.is_none() && self.remote);
        ui.horizontal_wrapped(|ui| {
            if self.rx.is_some() || self.retry.is_some() || self.remote_retry_at.is_some() {
                let label = if remote_session {
                    tr("Stop polling")
                } else {
                    tr("Stop stream")
                };
                if ui.button(label).clicked() {
                    self.stop();
                }
            } else if ui
                .add_enabled(
                    session.is_some(),
                    style::primary_button(if remote_session {
                        tr("Start polling")
                    } else {
                        tr("Start live stream")
                    }),
                )
                .clicked()
                && let Some(s) = session
            {
                self.start(s.clone());
            }
            if ui
                .add_enabled(!self.rows.is_empty(), egui::Button::new(tr("Clear log")))
                .clicked()
            {
                self.rows.clear();
                self.total = 0;
                self.last = None;
            }
            let status_text = if session.is_none() && !self.remote {
                tr("Sign in to OPNsense to stream events.").to_owned()
            } else {
                self.status_text()
            };
            ui.label(egui::RichText::new(status_text).color(style::MUTED));
            if let Some(last) = self.last {
                ui.weak(trf(
                    "{} events · last {}s ago",
                    &[&self.total, &last.elapsed().as_secs()],
                ));
            }
        });
        if remote_session && self.rx.is_some() {
            ui.label(
                egui::RichText::new(tr(
                    "Events are polled about every 3 seconds; events between two polls may be missed.",
                ))
                .small()
                .color(style::MUTED),
            );
        }
    }
    pub fn show(&mut self, ui: &mut egui::Ui, session: Option<&Backend>, analytics: bool) {
        if analytics {
            ui.add_space(style::SPACE_MD);
            style::section(ui, tr("TFK Router activity"));
        } else {
            style::page_header(
                ui,
                tr("TFK Router log"),
                tr("Live pass, block and redirect events from OPNsense."),
            );
        }
        let remote_session = session.is_some_and(Backend::is_remote);
        if let Some(session) = session
            && self.rx.is_none()
            && ((self.retry.is_some_and(|t| t <= Instant::now()))
                || (analytics && !self.manually_stopped && self.started.is_none()))
        {
            self.start(session.clone());
        }
        if remote_session {
            ui.label(
                egui::RichText::new(tr(
                    "In remote mode, TFK Router events are polled at short intervals instead of using a live stream.",
                ))
                .small()
                .color(style::MUTED),
            );
        }
        self.controls(ui, session);
        if analytics {
            ui.label(trf("{} recent events", &[&self.rows.len()]));
            for (name, actions) in [
                ("Passed", &["pass"][..]),
                ("Blocked", &["block", "drop"][..]),
                ("Redirected", &["rdr"][..]),
            ] {
                let count = self
                    .rows
                    .iter()
                    .filter(|e| actions.contains(&e.cells[1].as_str()))
                    .count();
                ui.label(tr(name));
                ui.add(
                    egui::ProgressBar::new(count as f32 / self.rows.len().max(1) as f32)
                        .text(count.to_string())
                        .desired_height(18.0),
                );
            }
            return;
        }
        ui.horizontal_wrapped(|ui| {
            for (i, name) in ["All", "Pass", "Block", "Redirect"].iter().enumerate() {
                ui.selectable_value(&mut self.filter, i, tr(name));
            }
            ui.add(egui::TextEdit::singleline(&mut self.query).hint_text(tr("Search TFK Router events")));
        });
        let needle = self.query.trim().to_lowercase();
        let rows: Vec<_> = self
            .rows
            .iter()
            .rev()
            .filter(|r| {
                (match self.filter {
                    1 => r.cells[1] == "pass",
                    2 => matches!(r.cells[1].as_str(), "block" | "drop"),
                    3 => r.cells[1] == "rdr",
                    _ => true,
                }) && r.search.contains(&needle)
            })
            .collect();
        if rows.is_empty() {
            style::empty_state(
                ui,
                if self.rows.is_empty() {
                    tr("No TFK Router events yet.")
                } else {
                    tr("No events match these filters.")
                },
            );
            return;
        }
        egui::ScrollArea::horizontal().show(ui, |ui| {
            ui.set_min_width(1050.0);
            let mut table = style::table(ui).resizable(true);
            for size in [150., 55., 45., 85., 60., 145., 145., 190., 50.] {
                table = table.column(Column::initial(size).clip(true));
            }
            table
                .header(style::HEADER_HEIGHT, |mut row| {
                    for title in [
                        "Time",
                        "Action",
                        "Dir",
                        "Interface",
                        "Proto",
                        "Source",
                        "Destination",
                        "Rule",
                        "Count",
                    ] {
                        row.col(|ui| {
                            style::header_text(ui, tr(title));
                        });
                    }
                })
                .body(|b| {
                    b.rows(style::ROW_HEIGHT, rows.len(), |mut row| {
                        for cell in &rows[row.index()].cells {
                            row.col(|ui| {
                                ui.label(cell).on_hover_text(cell);
                            });
                        }
                    })
                });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polling_backoff_doubles_and_caps_at_ten_seconds() {
        assert_eq!(poll_backoff(0), 2);
        assert_eq!(poll_backoff(1), 4);
        assert_eq!(poll_backoff(2), 8);
        assert_eq!(poll_backoff(3), 10);
        assert_eq!(poll_backoff(99), 10);
    }

    #[test]
    fn parses_poll_events() {
        let e = Event::from_poll(&serde_json::json!({
            "cells": ["t", "pass", "in", "lan", "tcp", "10.0.0.2:443", "8.8.8.8:443", "rule", "1"],
            "action": "pass",
            "endpoints": ["10.0.0.2", "8.8.8.8"]
        }))
        .unwrap();
        assert_eq!(e.cells[1], "pass");
        assert_eq!(e.endpoints, ["10.0.0.2", "8.8.8.8"]);
        assert!(e.search.contains("rule"));
        assert!(Event::from_poll(&serde_json::json!({"cells": []})).is_none());
    }
}
