use crate::backend::Backend;
use crate::opnsense::Session;
use crate::remote::RemoteError;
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
const ACTIONS: [&str; 3] = ["start", "restart", "stop"];

/// German canonical service action is „Starten“; the lease column key `Start` stays „Beginn“.
fn action_label(action: &str) -> String {
    match action {
        "start" => {
            if crate::i18n::german() {
                "Starten".into()
            } else {
                "Start".into()
            }
        }
        "restart" => tr("Restart").into(),
        _ => tr("Stop").into(),
    }
}

#[derive(Clone)]
pub(crate) struct Service {
    id: String,
    name: String,
    description: String,
    running: bool,
    locked: bool,
    server_can_stop: Option<bool>,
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
    let rows = v["rows"]
        .as_array()
        .or_else(|| v["services"].as_array())
        .ok_or(tr("Missing service list."))?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            Some(Service {
                id: r["id"].as_str()?.into(),
                name: r["name"].as_str().unwrap_or_default().into(),
                description: r["description"].as_str().unwrap_or_default().into(),
                running: flag(&r["running"]),
                locked: flag(&r["locked"]),
                server_can_stop: r.get("can_stop").and_then(Value::as_bool),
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
    s.server_can_stop.unwrap_or(true) && !s.locked && !NO_STOP.contains(&s.name.as_str())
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
fn load(backend: &Backend) -> Result<Vec<Service>, String> {
    backend.services_list().and_then(|v| parse(&v))
}
fn status_line(action: &str, id: &str, before: bool, after: Option<bool>, error: Option<&str>) -> String {
    let change = format!("{} → {}", tr(state(Some(before))), tr(state(after)));
    match error {
        Some(e) => format!("{} {id}: {e} ({change})", action_label(action)),
        None => format!("{} {id}: {change}", action_label(action)),
    }
}
fn act_direct(session: &Session, before: Vec<Service>, action: &str, id: &str) -> Reply {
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
    let after = session.services().and_then(|v| parse(&v));
    let now = after
        .as_ref()
        .ok()
        .and_then(|rows| rows.iter().find(|s| s.id == id))
        .map(|s| s.running);
    Reply {
        status: status_line(action, id, row.running, now, sent.err().as_deref()),
        rows: after.ok().or(Some(before)),
    }
}
fn act(backend: &Backend, action: &str, id: &str) -> Reply {
    let before = match load(backend) {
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
    match backend {
        Backend::Direct(session) => act_direct(session, before, action, id),
        Backend::Remote(remote) => {
            // A service action is a write: sent once, never retried.
            let result = remote.services_action(action, id);
            match result {
                Ok(v) => {
                    let after = parse(&v).ok();
                    let now = after
                        .as_ref()
                        .and_then(|rows| rows.iter().find(|s| s.id == id))
                        .map(|s| s.running);
                    Reply {
                        rows: after.or(Some(before)),
                        status: status_line(action, id, row.running, now, None),
                    }
                }
                Err(RemoteError::Operation(op)) => {
                    let rows = op.services.as_ref().and_then(|services| {
                        parse(&serde_json::json!({"services": services})).ok()
                    });
                    let message = if op.error.is_empty() {
                        tr("Unexpected IServ response. Check the IServ address.").to_owned()
                    } else {
                        op.error.clone()
                    };
                    Reply {
                        rows: rows.or(Some(before)),
                        status: status_line(action, id, row.running, None, Some(&message)),
                    }
                }
                Err(e) => Reply {
                    rows: Some(before),
                    status: status_line(action, id, row.running, None, Some(&e.user_message())),
                },
            }
        }
    }
}

#[derive(Default)]
pub struct Services {
    rows: Vec<Service>,
    query: String,
    status: String,
    pending: Option<mpsc::Receiver<Reply>>,
    confirm: Option<(&'static str, Service)>,
}
impl Services {
    fn run(
        &mut self,
        ctx: &egui::Context,
        backend: &Backend,
        job: impl FnOnce(&Backend) -> Reply + Send + 'static,
    ) {
        let (tx, rx) = mpsc::channel();
        let (backend, ctx) = (backend.clone(), ctx.clone());
        self.pending = Some(rx);
        self.status = tr("Working…").into();
        std::thread::spawn(move || {
            let _ = tx.send(job(&backend));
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
        let Some(backend) = session else {
            self.rows.clear();
            self.status.clear();
            style::empty_state(ui, tr("Sign in to OPNsense to manage services."));
            return;
        };
        let idle = self.pending.is_none();
        let refresh = |b: &Backend| match load(b) {
            Ok(rows) => Reply {
                status: trf("{} services", &[&rows.len()]),
                rows: Some(rows),
            },
            Err(status) => Reply { rows: None, status },
        };
        if idle && self.rows.is_empty() && self.status.is_empty() {
            self.run(ui.ctx(), backend, refresh);
        }
        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(idle, egui::Button::new(tr("Refresh"))).clicked() {
                self.run(ui.ctx(), backend, refresh);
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
                                for action in ACTIONS {
                                    let label = action_label(action);
                                    let blocked = action == "stop" && !can_stop(s);
                                    let button = if action == "stop" {
                                        style::danger_button(&label)
                                    } else {
                                        egui::Button::new(&label)
                                    };
                                    let r = ui.add_enabled(!blocked, button);
                                    if blocked {
                                        r.on_disabled_hover_text(
                                            tr("Locked or core service: stopping is blocked. Use Restart."),
                                        );
                                    } else if r.clicked() {
                                        confirm = Some((action, s.clone()));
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
        let Some((action, service)) = &self.confirm else {
            return;
        };
        let (mut go, mut cancel) = (false, false);
        egui::Window::new(tr("Confirm service action"))
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .show(ui.ctx(), |ui| {
                let question = match *action {
                    "start" => "Start service {} ({}) on the TFK Router?",
                    "restart" => "Restart service {} ({}) on the TFK Router?",
                    _ => "Stop service {} ({}) on the TFK Router?",
                };
                ui.label(trf(question, &[&service.description, &service.id]));
                ui.horizontal(|ui| {
                    let label = action_label(action);
                    let button = if *action == "stop" {
                        style::danger_button(&label)
                    } else {
                        style::primary_button(&label)
                    };
                    go = ui.add_enabled(idle, button).clicked();
                    cancel = ui.button(tr("Cancel")).clicked();
                });
            });
        if go {
            let (action, id) = (*action, service.id.clone());
            self.confirm = None;
            self.run(ui.ctx(), backend, move |b| act(b, action, &id));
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
    fn parses_remote_service_list_and_respects_can_stop() {
        let rows = parse(&serde_json::json!({"ok":true,"services":[
            {"id":"cron","name":"cron","description":"Cron","running":true,"locked":false,"can_stop":true},
            {"id":"unbound","name":"unbound","description":"DNS","running":true,"locked":false,"can_stop":false}
        ]}))
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert!(can_stop(&rows[0]));
        assert!(!can_stop(&rows[1]));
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
