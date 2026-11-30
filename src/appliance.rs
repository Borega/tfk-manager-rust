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
    Connected(Session),
    Inspect(Draft, Snapshot),
    ChangedSinceReview(Snapshot, String),
    Refreshed {
        message: String,
        published: bool,
        snapshot: Result<Snapshot, String>,
        dynamic: Result<Vec<Dynamic>, String>,
    },
    Static(Snapshot),
    Dynamic(Vec<Dynamic>),
}

#[derive(Default)]
pub struct Appliance {
    address: String,
    user: String,
    password: String,
    certificate: Option<PathBuf>,
    session: Option<Session>,
    pending: Option<Receiver<Result<Reply, String>>>,
    message: String,
    dynamic: Vec<Dynamic>,
    filter: usize,
    draft: Option<Draft>,
    snapshot: Option<Snapshot>,
    activity: Vec<String>,
    batch_cancel: Option<Arc<AtomicBool>>,
    batch_log: String,
}
impl Appliance {
    pub fn batch_destination(&self) -> Option<&str> {
        self.session
            .as_ref()
            .filter(|_| self.pending.is_none() && self.draft.is_none())
            .map(|_| self.address.as_str())
    }
    pub fn start_batch(&mut self, ctx: egui::Context, batch: crate::bulk::Batch) {
        if self.batch_destination().is_none() {
            return;
        }
        let session = self.session.clone().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        self.batch_cancel = Some(cancel.clone());
        self.batch_log.clear();
        self.run(ctx, "Applying selected static changes…", move || {
            let before = session.reservation_snapshot()?;
            let report = batch.execute(&before.managed[batch.network], &cancel, |change| {
                session.apply_reservation(change)
            });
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
            ui.collapsing("Last batch results", |ui| {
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
                self.draft = None;
                if published {
                    self.activity.push(message.clone());
                }
                match snapshot {
                    Ok(s) => {
                        workspace.set_appliance_snapshot(s.managed.clone(), &self.address);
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
            Ok(Reply::Connected(session)) => {
                self.session = Some(session);
                "Signed in to OPNsense.".into()
            }
            Ok(Reply::Static(snapshot)) => {
                let rows = snapshot.managed.clone();
                self.snapshot = Some(snapshot);
                let msg = format!(
                    "Loaded {} Grünes Netz and {} BYOD reservations into Lease management.",
                    rows[0].len(),
                    rows[1].len()
                );
                workspace.set_appliance_snapshot(rows, &self.address);
                msg
            }
            Ok(Reply::Dynamic(rows)) => {
                let msg = format!("Loaded {} dynamic leases.", rows.len());
                self.dynamic = rows;
                msg
            }
        };
        if self.batch_cancel.take().is_some() {
            self.batch_log = self.message.clone();
        }
    }
    fn refresh_after(session: &Session, message: String, published: bool) -> Reply {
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
        egui::Window::new("Move dynamic lease to static")
            .collapsible(false)
            .resizable(false)
            .show(ui.ctx(), |ui| {
                ui.add_enabled_ui(self.pending.is_none(), |ui| {
                    ui.strong(format!("{}    ·    {}", NETWORKS[draft.network], draft.mac));
                    egui::Grid::new("move-fields").show(ui, |ui| {
                        ui.label("Hostname");
                        ui.text_edit_singleline(&mut draft.name);
                        ui.end_row();
                        ui.label("IPv4 address");
                        ui.text_edit_singleline(&mut draft.ip);
                        ui.end_row();
                    });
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
                            ui.label(format!("{label}: {} · {} · {}", row.name, row.ip, row.mac));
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
                        ui.strong(format!("Update existing reservation · {}", old.name));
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
                    match session.apply_reservation(&change) {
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
    pub fn show(&mut self, ui: &mut Ui) {
        ui.heading(RichText::new("OPNsense").size(30.0));
        ui.add_space(8.0);
        card().show(ui, |ui| {
            if let Some(session) = self.session.clone() {
                ui.strong(&self.address);
                ui.label(format!("Signed in as {}", self.user));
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
                        } else if ui.button("Disconnect").clicked() {
                            self.session = None;
                            self.dynamic.clear();
                            self.snapshot = None;
                            self.activity.clear();
                            self.message = "Disconnected.".into();
                        }
                    })
                });
            } else {
                ui.add_enabled_ui(self.pending.is_none() && self.draft.is_none(), |ui| {
                    egui::Grid::new("opnsense-login")
                        .spacing([14.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("Appliance URL");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.address)
                                    .hint_text("https://firewall:port"),
                            );
                            ui.end_row();
                            ui.label("Username");
                            ui.text_edit_singleline(&mut self.user);
                            ui.end_row();
                            ui.label("Password");
                            ui.add(egui::TextEdit::singleline(&mut self.password).password(true));
                            ui.end_row();
                            ui.label("Certificate trust");
                            ui.horizontal(|ui| {
                                let title = self
                                    .certificate
                                    .as_ref()
                                    .and_then(|p| p.file_name())
                                    .map(|s| s.to_string_lossy().to_string())
                                    .unwrap_or("System trust".into());
                                if ui
                                    .button(title)
                                    .on_hover_text("Select a trusted PEM certificate")
                                    .clicked()
                                    && let Some(p) = rfd::FileDialog::new()
                                        .add_filter("PEM certificate", &["pem", "crt"])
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
                    if ui
                        .add_enabled(
                            !self.address.trim().is_empty()
                                && !self.user.trim().is_empty()
                                && !self.password.is_empty(),
                            egui::Button::new("Sign in"),
                        )
                        .clicked()
                    {
                        let address = self.address.clone();
                        let user = self.user.clone();
                        let password = std::mem::take(&mut self.password);
                        let ca = self.certificate.clone();
                        self.run(ui.ctx().clone(), "Signing in…", move || {
                            Session::login(&address, &user, &password, ca.as_deref())
                                .map(Reply::Connected)
                        });
                    }
                });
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
                    .column(Column::exact(60.0))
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
                                            self.pending.is_none() && self.draft.is_none(),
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
                                                    l.name.eq_ignore_ascii_case(&r.name),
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
