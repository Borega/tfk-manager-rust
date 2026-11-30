use crate::{
    inventory::Lease,
    opnsense::{Dynamic, NETWORKS, Session},
    workspace::{Workspace, card},
};
use eframe::egui::{self, RichText, Ui};
use egui_extras::{Column, TableBuilder};
use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver, TryRecvError},
};

enum Reply {
    Connected(Session),
    Static([Vec<Lease>; 2]),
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
}
impl Appliance {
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
            Ok(Reply::Connected(session)) => {
                self.session = Some(session);
                "Signed in to OPNsense.".into()
            }
            Ok(Reply::Static(rows)) => {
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
    }
    pub fn show(&mut self, ui: &mut Ui) {
        ui.heading(RichText::new("OPNsense").size(30.0));
        ui.add_space(8.0);
        card().show(ui, |ui| {
            if let Some(session) = self.session.clone() {
                ui.strong(&self.address);
                ui.label(format!("Signed in as {}", self.user));
                ui.add_enabled_ui(self.pending.is_none(), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Refresh static leases").clicked() {
                            let session = session.clone();
                            self.run(ui.ctx().clone(), "Loading both VLANs…", move || {
                                session.static_leases().map(Reply::Static)
                            });
                        } else if ui.button("Refresh dynamic leases").clicked() {
                            self.run(ui.ctx().clone(), "Loading dynamic leases…", move || {
                                session.dynamic_leases().map(Reply::Dynamic)
                            });
                        } else if ui.button("Disconnect").clicked() {
                            self.session = None;
                            self.dynamic.clear();
                            self.message = "Disconnected.".into();
                        }
                    })
                });
            } else {
                ui.add_enabled_ui(self.pending.is_none(), |ui| {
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
        if !self.message.is_empty() {
            ui.label(&self.message);
        }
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
        TableBuilder::new(ui)
            .striped(true)
            .column(Column::remainder().at_least(80.0).clip(true))
            .column(Column::initial(100.0))
            .column(Column::initial(110.0))
            .column(Column::initial(140.0))
            .column(Column::initial(80.0))
            .header(26.0, |mut row| {
                for name in ["Device", "Interface", "IP address", "MAC address", "Online"] {
                    row.col(|ui| {
                        ui.strong(name);
                    });
                }
            })
            .body(|body| {
                body.rows(25.0, filtered.len(), |mut row| {
                    let r = filtered[row.index()];
                    for value in [
                        r.name.as_str(),
                        &r.iface,
                        &r.ip,
                        &r.mac,
                        if r.online { "Yes" } else { "No" },
                    ] {
                        row.col(|ui| {
                            ui.label(value)
                                .on_hover_text(format!("{}   {} – {}", r.status, r.start, r.end));
                        });
                    }
                })
            });
    }
}
