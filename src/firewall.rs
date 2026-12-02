use crate::backend::{Backend, Proxy};
use crate::opnsense::Session;
use crate::style;
use eframe::egui;
use egui_extras::Column;
use serde_json::Value;
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot};
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

const LIMIT: usize = 500;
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
}
enum Message {
    Connected,
    Row(Box<Event>),
    Stopped(String),
}
async fn read(session: &Session, tx: &mpsc::Sender<Message>) -> Result<(), String> {
    let mut response = session.stream().await?;
    tx.send(Message::Connected).await.map_err(|_| "Stopped")?;
    let mut line = Vec::new();
    while let Some(bytes) = response
        .chunk()
        .await
        .map_err(|_| "Firewall connection interrupted.")?
    {
        for piece in bytes.split_inclusive(|&c| c == b'\n') {
            if line.len() + piece.len() > 1024 * 1024 {
                return Err("Firewall event exceeded the supported size.".into());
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
    Err("Firewall stream closed by appliance.".into())
}
async fn delegated_stream(proxy: &Proxy, tx: &mpsc::Sender<Message>) -> Result<(), String> {
    tx.send(Message::Connected).await.map_err(|_| "Stopped")?;
    loop {
        let p = proxy.clone();
        let data = tokio::task::spawn_blocking(move || {
            p.execute("getFirewallSnapshot", serde_json::json!({"limit":100}))
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
        for row in data["rows"].as_array().ok_or("Missing firewall snapshot")? {
            if let Some(event) = Event::from_value(row) {
                tx.send(Message::Row(Box::new(event)))
                    .await
                    .map_err(|_| "Stopped")?;
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
async fn read_backend(session: &Backend, tx: &mpsc::Sender<Message>) -> Result<(), String> {
    match session {
        Backend::Direct(s) => read(s, tx).await,
        Backend::Delegated(p) => delegated_stream(p, tx).await,
    }
}
#[derive(Default)]
pub struct Firewall {
    rows: VecDeque<Event>,
    rx: Option<mpsc::Receiver<Message>>,
    stop: Option<oneshot::Sender<()>>,
    status: String,
    filter: usize,
    query: String,
    last: Option<Instant>,
    total: u64,
    retry: Option<Instant>,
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
    /// Stream state while a stream runs or waits to retry.
    pub fn stream_status(&self) -> Option<&str> {
        (self.rx.is_some() || self.retry.is_some()).then_some(self.status.as_str())
    }
    pub fn reset(&mut self) {
        *self = Self::default();
    }
    fn start(&mut self, session: Backend) {
        let (tx, rx) = mpsc::channel(512);
        let (stop, cancelled) = oneshot::channel();
        self.started = Some(Instant::now());
        self.retry = None;
        self.manually_stopped = false;
        self.rx = Some(rx);
        self.stop = Some(stop);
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
            runtime.block_on(async{
                tokio::select!{_=cancelled=>{},result=read_backend(&session,&tx)=>{let _=tx.send(Message::Stopped(result.err().unwrap_or_default())).await;}}
            });
        });
    }
    pub fn poll(&mut self, ctx: &egui::Context) {
        let Some(rx) = &mut self.rx else {
            return;
        };
        let mut ended = false;
        for _ in 0..512 {
            match rx.try_recv() {
                Ok(Message::Connected) => self.status = "Streaming".into(),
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
                    self.status = s;
                    ended = true;
                    break;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    ended = true;
                    break;
                }
            }
        }
        let stale = self
            .last
            .into_iter()
            .chain(self.started)
            .max()
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(75));
        if stale {
            self.status = "Firewall stream stale".into();
        }
        if ended || stale {
            let delay = (5u64 << self.failures.min(4)).min(60);
            self.failures = self.failures.saturating_add(1);
            self.retry = Some(Instant::now() + Duration::from_secs(delay));
            self.status.push_str(&format!(" · retry in {delay}s"));
            ctx.request_repaint_after(Duration::from_secs(delay));
            self.stop = None;
            self.rx = None;
        } else {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }
    fn controls(&mut self, ui: &mut egui::Ui, session: Option<&Backend>) {
        ui.horizontal_wrapped(|ui| {
            if self.rx.is_some() || self.retry.is_some() {
                if ui.button(tr("Stop stream")).clicked() {
                    if let Some(s) = self.stop.take() {
                        let _ = s.send(());
                    }
                    self.rx = None;
                    self.retry = None;
                    self.manually_stopped = true;
                    self.status = "Stopped".into();
                }
            } else if ui
                .add_enabled(
                    session.is_some(),
                    style::primary_button(tr("Start live stream")),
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
            ui.label(
                egui::RichText::new(if session.is_none() {
                    tr("Sign in to OPNsense to stream events.")
                } else {
                    tr(&self.status)
                })
                .color(style::MUTED),
            );
            if let Some(last) = self.last {
                ui.weak(trf(
                    "{} events · last {}s ago",
                    &[&self.total, &last.elapsed().as_secs()],
                ));
            }
        });
    }
    pub fn show(&mut self, ui: &mut egui::Ui, session: Option<&Backend>, analytics: bool) {
        if analytics {
            ui.add_space(style::SPACE_MD);
            style::section(ui, tr("Firewall activity"));
        } else {
            style::page_header(
                ui,
                tr("Firewall log"),
                tr("Live pass, block and redirect events from OPNsense."),
            );
        }
        if let Some(session) = session
            && self.rx.is_none()
            && (self.retry.is_some_and(|t| t <= Instant::now())
                || (analytics && !self.manually_stopped && self.started.is_none()))
        {
            self.start(session.clone());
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
            ui.add(egui::TextEdit::singleline(&mut self.query).hint_text(tr("Search firewall events")));
        });
        let needle = self.query.trim().to_lowercase();
        let rows:Vec<_>=self.rows.iter().rev().filter(|r| match self.filter{1=>r.cells[1]=="pass",2=>matches!(r.cells[1].as_str(),"block"|"drop"),3=>r.cells[1]=="rdr",_=>true} && r.search.contains(&needle)).collect();
        if rows.is_empty() {
            style::empty_state(
                ui,
                if self.rows.is_empty() {
                    tr("No firewall events yet.")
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
