use crate::backend::Backend;
use crate::opnsense::Session;
use crate::style;
use eframe::egui;
use egui_extras::Column;
use serde_json::Value;
use std::{sync::mpsc, time::Duration};
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

/// Core services that may be restarted but never stopped from here.
const NO_STOP: [&str; 6] = [
    "dhcpd", "dnsmasq", "unbound", "openvpn", "openssh", "dpinger",
];
const ACTIONS: [(&str, &str); 3] = [("start", "Start"), ("restart", "Restart"), ("stop", "Stop")];
pub const DIRECT_ONLY: &str = "Services require a direct OPNsense connection.";

#[derive(Clone)]
pub(crate) struct Service {
    id: String,
    name: String,
    description: String,
    running: bool,
    locked: bool,
}
fn flag(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
        Value::String(s) => s == "1" || s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}
pub(crate) fn parse(v: &Value) -> Result<Vec<Service>, String> {
    let rows = v["rows"].as_array().ok_or(tr("Missing service list."))?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            Some(Service {
                id: r["id"].as_str()?.into(),
                name: r["name"].as_str().unwrap_or_default().into(),
                description: r["description"].as_str().unwrap_or_default().into(),
                running: flag(&r["running"]),
                locked: flag(&r["locked"]),
            })
        })
        .collect())
}
/// Ids go into a URL path: plain segments only, so `..` cannot climb out of the endpoint.
pub(crate) fn valid_id(id: &str) -> bool {
    id.split('/').all(|s| {
        !matches!(s, "" | "." | "..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
    })
}
fn can_stop(s: &Service) -> bool {
    !s.locked && !NO_STOP.contains(&s.name.as_str())
}
fn state(running: Option<bool>) -> &'static str {
    match running {
        Some(true) => "running",
        Some(false) => "stopped",
        None => "unknown",
    }
}
struct Reply {
    rows: Option<Vec<Service>>,
    status: String,
}
fn load(session: &Session) -> Result<Vec<Service>, String> {
    session.services().and_then(|v| parse(&v))
}
fn act(session: &Session, action: &str, id: &str) -> Reply {
    let before = match load(session) {
        Ok(rows) => rows,
        Err(status) => return Reply { rows: None, status },
    };
    let Some(row) = before.iter().find(|s| s.id == id).cloned() else {
        return Reply {
            rows: Some(before),
            status: trf("Service {} no longer exists; nothing was sent.", &[&id]),
        };
    };
    if action == "stop" && !can_stop(&row) {
        return Reply {
            rows: Some(before),
            status: trf("Stopping {} is blocked; use Restart instead.", &[&id]),
        };
    }
    let sent = session.service_action(action, id);
    std::thread::sleep(Duration::from_secs(2)); // give the rc script a moment before re-reading
    let after = load(session);
    let now = after
        .as_ref()
        .ok()
        .and_then(|rows| rows.iter().find(|s| s.id == id))
        .map(|s| s.running);
    let change = format!("{} → {}", tr(state(Some(row.running))), tr(state(now)));
    Reply {
        status: match sent {
            Ok(_) => format!("{action} {id}: {change}"),
            Err(e) => format!("{action} {id}: {e} ({change})"),
        },
        rows: after.ok().or(Some(before)),
    }
}

#[derive(Default)]
pub struct Services {
    rows: Vec<Service>,
    query: String,
    status: String,
    pending: Option<mpsc::Receiver<Reply>>,
    confirm: Option<(&'static str, &'static str, Service)>,
}
impl Services {
    fn run(
        &mut self,
        ctx: &egui::Context,
        session: &Session,
        job: impl FnOnce(&Session) -> Reply + Send + 'static,
    ) {
        let (tx, rx) = mpsc::channel();
        let (session, ctx) = (session.clone(), ctx.clone());
        self.pending = Some(rx);
        self.status = tr("Working…").into();
        std::thread::spawn(move || {
            let _ = tx.send(job(&session));
            ctx.request_repaint();
        });
    }
    fn poll(&mut self) {
        let Some(rx) = &self.pending else { return };
        let reply = match rx.try_recv() {
            Ok(r) => r,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(_) => Reply {
                rows: None,
                status: tr("Service task stopped.").into(),
            },
        };
        self.pending = None;
        self.status = reply.status;
        if let Some(rows) = reply.rows {
            self.rows = rows;
        }
    }
    pub fn show(&mut self, ui: &mut egui::Ui, session: Option<&Backend>) {
        style::page_header(ui, tr("Services"), tr("Start, restart and stop OPNsense services."));
        self.poll();
        let session = match session {
            Some(Backend::Direct(s)) => s,
            Some(_) => {
                style::empty_state(ui, tr(DIRECT_ONLY));
                return;
            }
            None => {
                self.rows.clear();
                self.status.clear();
                style::empty_state(ui, tr("Sign in to OPNsense to manage services."));
                return;
            }
        };
        let idle = self.pending.is_none();
        let refresh = |s: &Session| match load(s) {
            Ok(rows) => Reply {
                status: trf("{} services", &[&rows.len()]),
                rows: Some(rows),
            },
            Err(status) => Reply { rows: None, status },
        };
        if idle && self.rows.is_empty() && self.status.is_empty() {
            self.run(ui.ctx(), session, refresh);
        }
        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(idle, egui::Button::new(tr("Refresh"))).clicked() {
                self.run(ui.ctx(), session, refresh);
            }
            ui.add(egui::TextEdit::singleline(&mut self.query).hint_text(tr("Search services")));
            if !idle {
                ui.spinner();
            }
            ui.label(egui::RichText::new(&self.status).color(style::MUTED));
        });
        let needle = self.query.trim().to_lowercase();
        let rows: Vec<_> = self
            .rows
            .iter()
            .filter(|s| {
                format!("{} {} {}", s.description, s.id, s.name)
                    .to_lowercase()
                    .contains(&needle)
            })
            .collect();
        let mut confirm = None;
        if rows.is_empty() && idle {
            style::empty_state(ui, tr("No services to show."));
        } else {
            style::table(ui)
                .resizable(true)
                .column(Column::initial(280.).clip(true))
                .column(Column::initial(200.).clip(true))
                .column(Column::initial(80.))
                .column(Column::remainder())
                .header(style::HEADER_HEIGHT, |mut row| {
                    for title in ["Description", "Id", "State", "Actions"].map(tr) {
                        row.col(|ui| {
                            style::header_text(ui, title);
                        });
                    }
                })
                .body(|b| {
                    b.rows(36., rows.len(), |mut row| {
                        let s = rows[row.index()];
                        row.col(|ui| {
                            ui.label(&s.description);
                        });
                        row.col(|ui| {
                            ui.monospace(&s.id);
                        });
                        row.col(|ui| {
                            let kind = if s.running {
                                style::Kind::Success
                            } else {
                                style::Kind::Neutral
                            };
                            style::status_chip(ui, kind, tr(state(Some(s.running))));
                        });
                        row.col(|ui| {
                            ui.add_enabled_ui(idle && valid_id(&s.id), |ui| {
                                for (action, label) in ACTIONS {
                                    let blocked = action == "stop" && !can_stop(s);
                                    let button = if action == "stop" {
                                        style::danger_button(tr(label))
                                    } else {
                                        egui::Button::new(tr(label))
                                    };
                                    let r = ui.add_enabled(!blocked, button);
                                    if blocked {
                                        r.on_disabled_hover_text(
                                        tr("Locked or core service: stopping is blocked. Use Restart."),
                                    );
                                    } else if r.clicked() {
                                        confirm = Some((action, label, s.clone()));
                                    }
                                }
                            });
                        });
                    });
                });
        }
        if confirm.is_some() {
            self.confirm = confirm;
        }
        let Some((action, label, service)) = &self.confirm else {
            return;
        };
        let (mut go, mut cancel) = (false, false);
        egui::Window::new(tr("Confirm service action"))
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .show(ui.ctx(), |ui| {
                let question = match *action {
                    "start" => "Start service {} ({}) on the firewall?",
                    "restart" => "Restart service {} ({}) on the firewall?",
                    _ => "Stop service {} ({}) on the firewall?",
                };
                ui.label(trf(question, &[&service.description, &service.id]));
                ui.horizontal(|ui| {
                    let button = if *action == "stop" {
                        style::danger_button(tr(label))
                    } else {
                        style::primary_button(tr(label))
                    };
                    go = ui.add_enabled(idle, button).clicked();
                    cancel = ui.button(tr("Cancel")).clicked();
                });
            });
        if go {
            let (action, id) = (*action, service.id.clone());
            self.confirm = None;
            self.run(ui.ctx(), session, move |s| act(s, action, &id));
        } else if cancel {
            self.confirm = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_search_rows_and_guards_stop() {
        let rows = parse(&serde_json::json!({"rows":[
            {"id":"cron","name":"cron","description":"Cron","running":1,"locked":0},
            {"id":"dpinger/FILTERINGVM","name":"dpinger","description":"Gateway monitor","running":true,"locked":false},
            {"id":"configd","name":"configd","description":"System Configuration Daemon","running":"1","locked":1},
            {"name":"no id"}
        ]}))
        .unwrap();
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|s| s.running));
        assert_eq!(
            rows.iter().map(can_stop).collect::<Vec<_>>(),
            [true, false, false]
        );
        assert!(parse(&serde_json::json!({})).is_err());
    }
    #[test]
    fn service_ids_are_plain_path_segments() {
        for id in ["cron", "dpinger/FILTERINGVM", "a.b_c-d"] {
            assert!(valid_id(id), "{id}");
        }
        for id in [
            "", "..", "a/../b", "a//b", "/a", "a/", "./a", "a b", "a?b", "a%2f", "ä",
        ] {
            assert!(!valid_id(id), "{id}");
        }
    }
}
