use crate::backend::Backend;
use crate::opnsense::Session;
use eframe::egui;
use egui_extras::{Column, TableBuilder};
use serde_json::{Value, json};
use std::sync::mpsc;

const LOGS: [&str; 7] = [
    "system", "dhcpd", "gateways", "routing", "resolver", "audit", "configd",
];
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
    cells: [String; 4],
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
pub(crate) fn parse(v: &Value) -> Result<Vec<Entry>, String> {
    let text = |v: &Value| match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    Ok(v["rows"]
        .as_array()
        .ok_or("Log not readable on this appliance.")?
        .iter()
        .map(|r| Entry {
            cells: [
                text(&r["timestamp"]),
                text(&r["severity"]),
                text(&r["process_name"]),
                unescape(&text(&r["line"])).trim().into(),
            ],
        })
        .collect())
}

type Reply = Result<Vec<Entry>, String>;
pub struct SystemLog {
    log: usize,
    severity: usize,
    search: String,
    count: usize,
    rows: Vec<Entry>,
    status: String,
    pending: Option<mpsc::Receiver<Reply>>,
}
impl Default for SystemLog {
    fn default() -> Self {
        Self {
            log: 0,
            severity: 0,
            search: String::new(),
            count: 100,
            rows: Vec::new(),
            status: String::new(),
            pending: None,
        }
    }
}
impl SystemLog {
    fn load(&mut self, ctx: &egui::Context, session: &Session) {
        let log = LOGS[self.log];
        // The appliance scans the whole filter log for a search phrase and times out.
        let search = if matches!(log, "filter" | "firewall") {
            ""
        } else {
            self.search.trim()
        };
        let severity = if self.severity == 0 {
            ""
        } else {
            SEVERITIES[self.severity]
        };
        let body = json!({"current":1,"rowCount":self.count.clamp(1, 500),"searchPhrase":search,"severity":severity});
        let (tx, rx) = mpsc::channel();
        let (session, ctx) = (session.clone(), ctx.clone());
        self.pending = Some(rx);
        self.status = "Loading…".into();
        std::thread::spawn(move || {
            let _ = tx.send(session.system_log(log, &body).and_then(|v| parse(&v)));
            ctx.request_repaint();
        });
    }
    fn poll(&mut self) {
        let Some(rx) = &self.pending else { return };
        let reply = match rx.try_recv() {
            Ok(r) => r,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(_) => Err("Log task stopped.".into()),
        };
        self.pending = None;
        match reply {
            Ok(rows) => {
                self.status = format!("{} entries", rows.len());
                self.rows = rows;
            }
            Err(e) => self.status = e,
        }
    }
    pub fn show(&mut self, ui: &mut egui::Ui, session: Option<&Backend>) {
        ui.heading("System log");
        self.poll();
        let session = match session {
            Some(Backend::Direct(s)) => s,
            Some(_) => {
                ui.label("System logs require a direct OPNsense connection.");
                return;
            }
            None => {
                self.rows.clear();
                ui.label("Sign in to OPNsense to read logs.");
                return;
            }
        };
        let idle = self.pending.is_none();
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_label("Log")
                .selected_text(LOGS[self.log])
                .show_index(ui, &mut self.log, LOGS.len(), |i| LOGS[i]);
            egui::ComboBox::from_label("Severity")
                .selected_text(SEVERITIES[self.severity])
                .show_index(ui, &mut self.severity, SEVERITIES.len(), |i| SEVERITIES[i]);
            let scan_all = matches!(LOGS[self.log], "filter" | "firewall");
            ui.add_enabled(
                !scan_all,
                egui::TextEdit::singleline(&mut self.search).hint_text("Search phrase"),
            )
            .on_disabled_hover_text("Searching the firewall log times out on the appliance.");
            ui.label("Rows");
            ui.add(egui::DragValue::new(&mut self.count).range(1..=500));
            if ui.add_enabled(idle, egui::Button::new("Load")).clicked() {
                self.load(ui.ctx(), session);
            }
            if !idle {
                ui.spinner();
            }
            ui.label(&self.status);
        });
        // The appliance already returns the newest entries first.
        let rows = &self.rows;
        egui::ScrollArea::horizontal().show(ui, |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .column(Column::initial(165.).clip(true))
                .column(Column::initial(90.).clip(true))
                .column(Column::initial(120.).clip(true))
                .column(Column::remainder().clip(true))
                .header(26., |mut row| {
                    for title in ["Time", "Severity", "Process", "Message"] {
                        row.col(|ui| {
                            ui.strong(title);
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
    fn parses_log_rows() {
        let rows = parse(
            &json!({"rows":[{"timestamp":"2026-12-01T10:00:00","severity":"Error",
            "process_name":"dhcpd","line":" lease for &lt;10.0.0.5&gt; "}]}),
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
        assert!(parse(&json!({"status":"failed"})).is_err());
    }
}
