use crate::backend::Backend;
use eframe::egui::{self, RichText};
use crate::style;
use egui_extras::Column;
use serde_json::Value;
use std::sync::mpsc;
use std::time::{Duration, Instant};
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

/// Logs known readable by the GUI account first, then names other setups may have.
const LOGS: [&str; 28] = [
    "system",
    "audit",
    "configd",
    "gateways",
    "resolver",
    "dhcpd",
    "dnsmasq",
    "openvpn",
    "pkg",
    "filter",
    "firewall",
    "lighttpd",
    "portalauth",
    "ntpd",
    "routing",
    "ipsec",
    "wireguard",
    "suricata",
    "haproxy",
    "unbound",
    "kea",
    "dhcpd6",
    "radvd",
    "ppps",
    "wireless",
    "monit",
    "squid",
    "nginx",
];
const COUNTS: [usize; 4] = [50, 100, 250, 500];
const REFRESH: Duration = Duration::from_secs(10);
const SEVERITIES: [&str; 9] = [
    "any",
    "Emergency",
    "Alert",
    "Critical",
    "Error",
    "Warning",
    "Notice",
    "Informational",
    "Debug",
];

pub(crate) struct Entry {
    pub(crate) cells: [String; 4],
}
/// OPNsense escapes log lines for HTML; `&amp;` goes last so `&amp;lt;` stays `&lt;`.
pub(crate) fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#039;", "'")
        .replace("&amp;", "&")
}
pub(crate) fn valid_log(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}
/// The appliance scans the whole file for a search phrase on these logs and times out.
fn scans_all(log: &str) -> bool {
    matches!(log, "filter" | "firewall")
}
#[cfg(test)]
fn request(log: &str, page: usize, count: usize, severity: &str, search: &str) -> Value {
    // Empty phrase for whole-file logs: the shape the Python client proved live, with no scan.
    let phrase = if scans_all(log) { "" } else { search.trim() };
    serde_json::json!({"current": page.max(1), "rowCount": count.clamp(1, 500), "severity": severity, "searchPhrase": phrase})
}
fn has_next(page: usize, count: usize, total: Option<u64>, loaded: usize) -> bool {
    match total {
        Some(total) => ((page * count) as u64) < total,
        None => loaded == count,
    }
}
fn page_count(total: u64, count: usize) -> u64 {
    total.div_ceil(count.max(1) as u64).max(1)
}

#[derive(Clone, PartialEq, Debug)]
enum Access {
    Readable,
    Empty,
    Unreadable(String),
}
fn classify(reply: Result<Value, String>) -> Access {
    match reply {
        Err(e) => Access::Unreadable(e),
        Ok(v) => {
            if let Some(access) = v["access"].as_str() {
                return match access {
                    "readable" => Access::Readable,
                    "empty" => Access::Empty,
                    "unreadable" => Access::Unreadable(
                        v["reason"].as_str().unwrap_or("").to_owned(),
                    ),
                    other => Access::Unreadable(other.to_owned()),
                };
            }
            match v["rows"].as_array() {
                None => Access::Unreadable(tr("Response has no log rows.").into()),
                Some(rows) if rows.is_empty() => Access::Empty,
                Some(_) => Access::Readable,
            }
        }
    }
}

pub(crate) fn parse(v: &Value) -> Result<(Vec<Entry>, Option<u64>), String> {
    let text = |v: &Value| match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    let rows = v["rows"]
        .as_array()
        .ok_or(tr("Log not readable on this appliance."))?
        .iter()
        .map(|r| {
            if let Some(cells) = r["cells"].as_array() {
                Entry {
                    cells: std::array::from_fn(|i| {
                        cells.get(i).map(text).unwrap_or_default()
                    }),
                }
            } else {
                Entry {
                    cells: [
                        text(&r["timestamp"]),
                        text(&r["severity"]),
                        text(&r["process_name"]),
                        unescape(&text(&r["line"])).trim().into(),
                    ],
                }
            }
        })
        .collect();
    let total = v["total"]
        .as_u64()
        .or_else(|| v["total"].as_str()?.trim().parse().ok());
    Ok((rows, total))
}
fn matches(entry: &Entry, needle: &str) -> bool {
    needle.is_empty()
        || entry
            .cells
            .iter()
            .any(|c| c.to_lowercase().contains(needle))
}
fn write_csv<W: std::io::Write>(w: W, rows: &[&Entry]) -> Result<(), csv::Error> {
    let mut w = csv::WriterBuilder::new().delimiter(b';').from_writer(w);
    w.write_record(["Time", "Severity", "Process", "Message"])?;
    for r in rows {
        w.write_record(&r.cells)?;
    }
    w.flush()?;
    Ok(())
}

type Reply = Result<(Vec<Entry>, Option<u64>), String>;
pub struct SystemLog {
    log: &'static str,
    severity: usize,
    search: String,
    count: usize,
    page: usize,
    total: Option<u64>,
    rows: Vec<Entry>,
    status: String,
    pending: Option<mpsc::Receiver<Reply>>,
    access: [Option<Access>; LOGS.len()],
    probing: Option<mpsc::Receiver<(usize, Access)>>,
    probe_progress: usize,
    probed: bool,
    auto: bool,
    loaded_at: Option<Instant>,
}
impl Default for SystemLog {
    fn default() -> Self {
        Self {
            log: LOGS[0],
            severity: 0,
            search: String::new(),
            count: 100,
            page: 1,
            total: None,
            rows: Vec::new(),
            status: String::new(),
            pending: None,
            access: Default::default(),
            probing: None,
            probe_progress: 0,
            probed: false,
            auto: false,
            loaded_at: None,
        }
    }
}
impl SystemLog {
    fn load(&mut self, ctx: &egui::Context, backend: &Backend, page: usize) {
        let log = self.log;
        let severity = if self.severity == 0 {
            ""
        } else {
            SEVERITIES[self.severity]
        };
        let search = self.search.clone();
        let count = self.count;
        let (tx, rx) = mpsc::channel();
        let (backend, ctx) = (backend.clone(), ctx.clone());
        self.page = page;
        self.pending = Some(rx);
        self.status = tr("Loading…").into();
        std::thread::spawn(move || {
            let result = backend
                .syslog_read(log, page, count, severity, &search)
                .and_then(|v| parse(&v));
            let _ = tx.send(result);
            ctx.request_repaint();
        });
    }
    /// One read of a single row per log, one at a time, so the firewall is not flooded.
    fn probe(&mut self, ctx: &egui::Context, backend: &Backend) {
        let (tx, rx) = mpsc::channel();
        let (backend, ctx) = (backend.clone(), ctx.clone());
        self.probed = true;
        self.access = Default::default();
        self.probe_progress = 0;
        self.probing = Some(rx);
        std::thread::spawn(move || {
            for (i, log) in LOGS.iter().enumerate() {
                let reply = backend.syslog_probe(log);
                if tx.send((i, classify(reply))).is_err() {
                    return;
                }
                ctx.request_repaint();
            }
        });
    }
    fn poll(&mut self) {
        if let Some(rx) = &self.probing {
            loop {
                match rx.try_recv() {
                    Ok((i, access)) => {
                        self.access[i] = Some(access);
                        self.probe_progress = self.probe_progress.max(i + 1);
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(_) => {
                        self.probing = None;
                        self.probe_progress = LOGS.len();
                        break;
                    }
                }
            }
        }
        let Some(rx) = &self.pending else { return };
        let reply = match rx.try_recv() {
            Ok(r) => r,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(_) => Err(tr("Log task stopped.").into()),
        };
        self.pending = None;
        self.loaded_at = Some(Instant::now());
        match reply {
            Ok((rows, total)) => {
                self.rows = rows;
                self.total = total;
                self.status = match total {
                    Some(t) => trf(
                        "Page {} of {} · {} entries",
                        &[&self.page, &page_count(t, self.count), &t],
                    ),
                    None => trf("Page {} · {} entries", &[&self.page, &self.rows.len()]),
                };
            }
            Err(e) => self.status = e,
        }
    }
    fn log_picker(&mut self, ui: &mut egui::Ui) {
        let rank = |a: &Option<Access>| match a {
            Some(Access::Readable) => 0,
            Some(Access::Empty) => 1,
            None => 2,
            Some(Access::Unreadable(_)) => 3,
        };
        let mut order: Vec<usize> = (0..LOGS.len()).collect();
        order.sort_by_key(|&i| rank(&self.access[i]));
        egui::ComboBox::from_label(tr("Log"))
            .selected_text(self.log)
            .show_ui(ui, |ui| {
                for i in order {
                    let (label, reason) = match &self.access[i] {
                        Some(Access::Empty) => (trf("{} (empty)", &[&LOGS[i]]), None),
                        Some(Access::Unreadable(e)) => (LOGS[i].to_string(), Some(e.as_str())),
                        _ => (LOGS[i].to_string(), None),
                    };
                    let item = egui::Button::selectable(self.log == LOGS[i], label);
                    let response = ui.add_enabled(reason.is_none(), item);
                    if let Some(reason) = reason {
                        response.on_disabled_hover_text(trf("Not readable: {}", &[&tr(reason)]));
                    } else if response.clicked() {
                        self.log = LOGS[i];
                    }
                }
            });
    }
    pub fn show(&mut self, ui: &mut egui::Ui, session: Option<&Backend>) {
        style::page_header(ui, tr("System log"), tr("Read the OPNsense log files this account can access."));
        self.poll();
        let Some(backend) = session else {
            self.rows.clear();
            self.probed = false;
            style::empty_state(ui, tr("Sign in to OPNsense to read logs."));
            return;
        };
        let remote = backend.is_remote();
        if !self.probed {
            self.probe(ui.ctx(), backend);
        }
        let shown = (self.log, self.count);
        let scan_all = scans_all(self.log);
        ui.horizontal_wrapped(|ui| {
            self.log_picker(ui);
            egui::ComboBox::from_label(tr("Severity"))
                .selected_text(tr(SEVERITIES[self.severity]))
                .show_index(ui, &mut self.severity, SEVERITIES.len(), |i| tr(SEVERITIES[i]));
            ui.add(egui::TextEdit::singleline(&mut self.search).hint_text(if scan_all {
                tr("Filter loaded rows")
            } else {
                tr("Search phrase")
            }))
            .on_hover_text(if scan_all {
                tr("Searching this log on the appliance times out, so only the loaded page is filtered.")
            } else {
                tr("Searched on the appliance when the log is loaded.")
            });
            egui::ComboBox::from_label(tr("Rows"))
                .selected_text(self.count.to_string())
                .show_ui(ui, |ui| {
                    for n in COUNTS {
                        ui.selectable_value(&mut self.count, n, n.to_string());
                    }
                });
            // Paging belongs to the loaded log and page size; drop it (and any stale reply) on change.
            if shown != (self.log, self.count) {
                (self.page, self.total, self.pending) = (1, None, None);
                self.rows.clear();
                self.status.clear();
            }
            let idle = self.pending.is_none();
            if ui.add_enabled(idle, style::primary_button(tr("Load"))).clicked() {
                self.load(ui.ctx(), backend, 1);
            }
            let probing = self.probing.is_some();
            let check_label = if remote {
                tr("Check access again")
            } else {
                tr("Check access")
            };
            if ui
                .add_enabled(!probing, egui::Button::new(check_label))
                .on_hover_text(if remote {
                    tr("The access check reads one row per log, one after the other.")
                } else {
                    ""
                })
                .clicked()
            {
                self.probe(ui.ctx(), backend);
            }
            if probing {
                if remote {
                    ui.label(trf(
                        "Checking log access ({}/{})…",
                        &[&self.probe_progress, &LOGS.len()],
                    ));
                } else {
                    ui.label(tr("Checking access…"));
                }
            }
            if remote && self.probed && !probing {
                let (mut readable, mut empty, mut unreadable) = (0, 0, 0);
                for access in self.access.iter().flatten() {
                    match access {
                        Access::Readable => readable += 1,
                        Access::Empty => empty += 1,
                        Access::Unreadable(_) => unreadable += 1,
                    }
                }
                ui.label(RichText::new(trf(
                    "{} readable · {} empty · {} not readable",
                    &[&readable, &empty, &unreadable],
                ))
                .color(style::MUTED));
                if readable == 0 {
                    ui.label(RichText::new(tr("This account cannot read any log files.")).color(style::MUTED));
                }
            }
        });
        let idle = self.pending.is_none();
        ui.horizontal_wrapped(|ui| {
            let loaded = !self.rows.is_empty() || self.page > 1;
            if ui
                .add_enabled(idle && self.page > 1, egui::Button::new(tr("◀ Prev")))
                .clicked()
            {
                self.load(ui.ctx(), backend, self.page - 1);
            }
            let next = loaded && has_next(self.page, self.count, self.total, self.rows.len());
            if ui
                .add_enabled(idle && next, egui::Button::new(tr("Next ▶")))
                .clicked()
            {
                self.load(ui.ctx(), backend, self.page + 1);
            }
            ui.checkbox(&mut self.auto, tr("Auto-refresh"))
                .on_hover_text(tr("Reloads page 1 every 10 seconds while this page is open."));
            if !idle {
                ui.spinner();
            }
            ui.label(&self.status);
        });
        // Timed from the last reply, and only when idle, so slow reads never pile up.
        if self.auto && idle {
            let due = self
                .loaded_at
                .map_or(Duration::ZERO, |t| REFRESH.saturating_sub(t.elapsed()));
            if due.is_zero() {
                self.load(ui.ctx(), backend, 1);
            } else {
                ui.ctx().request_repaint_after(due);
            }
        }
        let needle = if scan_all {
            self.search.trim().to_lowercase()
        } else {
            String::new()
        };
        // The appliance already returns the newest entries first.
        let rows: Vec<&Entry> = self.rows.iter().filter(|e| matches(e, &needle)).collect();
        if scan_all && !needle.is_empty() {
            ui.label(trf(
                "{} of {} loaded rows match.",
                &[&rows.len(), &self.rows.len()],
            ));
        }
        if ui
            .add_enabled(!rows.is_empty(), egui::Button::new(tr("Export CSV…")))
            .clicked()
            && let Some(path) = rfd::FileDialog::new()
                .set_file_name(format!("{}-log.csv", self.log))
                .save_file()
        {
            self.status = match std::fs::File::create(path)
                .map_err(csv::Error::from)
                .and_then(|f| write_csv(f, &rows))
            {
                Ok(()) => trf("Exported {} rows.", &[&rows.len()]),
                Err(e) => trf("Could not export log: {}", &[&e]),
            };
        }
        if rows.is_empty() && idle {
            style::empty_state(ui, tr("No log entries loaded."));
            return;
        }
        egui::ScrollArea::horizontal().show(ui, |ui| {
            style::table(ui)
                .resizable(true)
                .column(Column::initial(165.).clip(true))
                .column(Column::initial(90.).clip(true))
                .column(Column::initial(120.).clip(true))
                .column(Column::remainder().clip(true))
                .header(style::HEADER_HEIGHT, |mut row| {
                    for title in ["Time", tr("Severity"), "Process", "Message"].map(tr) {
                        row.col(|ui| {
                            style::header_text(ui, title);
                        });
                    }
                })
                .body(|b| {
                    b.rows(24., rows.len(), |mut row| {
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
    use serde_json::json;

    #[test]
    fn unescapes_html_entities_once() {
        assert_eq!(
            unescape("a &lt;b&gt; &quot;c&quot; &#39;d&#039; &amp;lt;"),
            "a <b> \"c\" 'd' &lt;"
        );
    }
    #[test]
    fn log_names_are_plain_words() {
        assert!(LOGS.iter().all(|l| valid_log(l)));
        for name in ["", "../x", "a/b", "a b", "a-b", "ä"] {
            assert!(!valid_log(name), "{name}");
        }
    }
    #[test]
    fn parses_log_rows_and_total() {
        let (rows, total) = parse(
            &json!({"rows":[{"timestamp":"2026-12-01T10:00:00","severity":"Error",
            "process_name":"dhcpd","line":" lease for &lt;10.0.0.5&gt; "}],"total":1234}),
        )
        .unwrap();
        assert_eq!(
            rows[0].cells,
            [
                "2026-12-01T10:00:00",
                "Error",
                "dhcpd",
                "lease for <10.0.0.5>"
            ]
        );
        assert_eq!(total, Some(1234));
        assert_eq!(parse(&json!({"rows":[],"total":"77"})).unwrap().1, Some(77));
        assert_eq!(parse(&json!({"rows":[]})).unwrap().1, None);
        assert_eq!(parse(&json!({"rows":[],"total":"n/a"})).unwrap().1, None);
        assert!(parse(&json!({"status":"failed"})).is_err());
    }
    #[test]
    fn classifies_probe_results() {
        assert_eq!(
            classify(Ok(json!({"rows":[{"line":"x"}]}))),
            Access::Readable
        );
        assert_eq!(classify(Ok(json!({"rows":[],"total":0}))), Access::Empty);
        assert!(matches!(
            classify(Ok(json!({"status":"failed"}))),
            Access::Unreadable(_)
        ));
        assert_eq!(
            classify(Err("HTTP 403".into())),
            Access::Unreadable("HTTP 403".into())
        );
    }
    #[test]
    fn never_sends_search_for_whole_file_logs() {
        for log in ["filter", "firewall"] {
            let body = request(log, 1, 100, "", "blocked");
            assert_eq!(body["searchPhrase"], "", "{log}");
        }
        assert_eq!(
            request("system", 1, 100, "", " dhcp ")["searchPhrase"],
            "dhcp"
        );
    }
    #[test]
    fn paging_parameters() {
        let body = request("system", 3, 250, "Error", "");
        assert_eq!(body["current"], 3);
        assert_eq!(body["rowCount"], 250);
        assert_eq!(body["severity"], "Error");
        assert_eq!(request("system", 0, 9999, "", "")["rowCount"], 500);
        assert_eq!(request("system", 0, 9999, "", "")["current"], 1);
        assert!(has_next(1, 100, Some(101), 100));
        assert!(!has_next(2, 100, Some(200), 100));
        assert!(has_next(1, 50, None, 50));
        assert!(!has_next(1, 50, None, 49));
        assert_eq!(page_count(0, 50), 1);
        assert_eq!(page_count(101, 100), 2);
        assert_eq!(page_count(500, 250), 2);
    }
    #[test]
    fn csv_export_escapes_separators_and_quotes() {
        let e = Entry {
            cells: [
                "t".into(),
                "Error".into(),
                "a;b".into(),
                "say \"hi\"\nnext".into(),
            ],
        };
        let mut out = Vec::new();
        write_csv(&mut out, &[&e]).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Time;Severity;Process;Message\nt;Error;\"a;b\";\"say \"\"hi\"\"\nnext\"\n"
        );
    }
    #[test]
    fn client_filter_matches_any_cell() {
        let e = Entry {
            cells: [
                "t".into(),
                "Error".into(),
                "filterlog".into(),
                "Block IN".into(),
            ],
        };
        assert!(matches(&e, "block"));
        assert!(matches(&e, ""));
        assert!(!matches(&e, "pass"));
    }
}
