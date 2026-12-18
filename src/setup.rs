//! First-run setup wizard: language, connection, address ranges, finish.
//! It reopens on start until setup was finished and Grünes Netz and BYOD have ranges.
use crate::appliance::Appliance;
use crate::backend::Backend;
use crate::i18n::{tr, trf};
use crate::opnsense::VLANS;
use crate::remote::{self, Remote};
use crate::style::{self, Kind, card};
use eframe::egui::{self, RichText, Ui};
use std::sync::mpsc::{Receiver, TryRecvError};

const FILE: &str = "setup.json";
const STEPS: usize = 4;
type Detected = Vec<Result<(String, String), String>>;

#[derive(Default)]
pub struct Setup {
    pub open: bool,
    step: usize,
    detecting: Option<Receiver<Detected>>,
    detecting_remote: Option<Receiver<Detected>>,
    saving_remote: Option<Receiver<Result<serde_json::Value, remote::RemoteError>>>,
    notes: Vec<String>,
    message: String,
}

pub fn language_picker(ui: &mut Ui) -> Result<(), String> {
    let mut german = crate::i18n::german();
    ui.horizontal(|ui| {
        ui.selectable_value(&mut german, true, "Deutsch");
        ui.selectable_value(&mut german, false, "English");
    });
    if german == crate::i18n::german() {
        return Ok(());
    }
    crate::i18n::set_german(german);
    crate::i18n::save()
}

impl Setup {
    pub fn load(appliance: &Appliance) -> Self {
        let done = crate::profile::read_own(FILE).is_some_and(|v| v["done"] == true);
        Self {
            open: !done || appliance.pools.missing_required(),
            ..Self::default()
        }
    }
    pub fn restart(&mut self) {
        *self = Self { open: true, ..Self::default() };
    }
    /// Demo mode: open straight at the address ranges step.
    pub fn demo_ranges(&mut self) {
        *self = Self { open: true, step: 2, ..Self::default() };
    }

    fn detect(&mut self, ctx: &egui::Context, session: crate::opnsense::Session) {
        let (tx, rx) = std::sync::mpsc::channel();
        self.detecting = Some(rx);
        self.notes.clear();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let found = VLANS.iter().map(|v| session.dhcp_range(v.iface)).collect();
            let _ = tx.send(found);
            ctx.request_repaint();
        });
    }
    fn detect_remote(&mut self, ctx: &egui::Context, remote: Remote) {
        let (tx, rx) = std::sync::mpsc::channel();
        self.detecting_remote = Some(rx);
        self.notes.clear();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let found = (0..VLANS.len())
                .map(|i| remote.pools_detect_desktop(i).map_err(|e| e.user_message()))
                .collect();
            let _ = tx.send(found);
            ctx.request_repaint();
        });
    }
    fn apply_detected(&mut self, appliance: &mut Appliance, found: Detected) {
        self.notes = VLANS
            .iter()
            .zip(found)
            .enumerate()
            .map(|(i, (vlan, r))| match r {
                Ok((start, end)) => {
                    let note = trf("{}: found {} – {}", &[&vlan.label, &start, &end]);
                    appliance.pools.set_edit(i, start, end);
                    note
                }
                Err(e) => trf("{}: not detected ({})", &[&vlan.label, &e]),
            })
            .collect();
    }
    fn poll(&mut self, appliance: &mut Appliance, ctx: &egui::Context) {
        if let Some(rx) = &self.detecting {
            match rx.try_recv() {
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.detecting = None;
                    self.apply_detected(
                        appliance,
                        vec![Err(tr("Detection stopped.").to_owned()); VLANS.len()],
                    );
                }
                Ok(found) => {
                    self.detecting = None;
                    self.apply_detected(appliance, found);
                }
            }
        }
        if let Some(rx) = &self.detecting_remote {
            match rx.try_recv() {
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.detecting_remote = None;
                    self.apply_detected(
                        appliance,
                        vec![Err(tr("Detection stopped.").to_owned()); VLANS.len()],
                    );
                }
                Ok(found) => {
                    self.detecting_remote = None;
                    self.apply_detected(appliance, found);
                }
            }
        }
        if let Some(rx) = &self.saving_remote {
            let result = match rx.try_recv() {
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => Err(remote::RemoteError::UnexpectedResponse),
                Ok(result) => result,
            };
            self.saving_remote = None;
            match result {
                Ok(pools) => {
                    appliance.pools.remote = true;
                    match appliance.pools.apply_remote(&pools) {
                        Ok(()) => {
                            if appliance.pools.missing_required_ranges() {
                                appliance.pools.message =
                                    tr("Enter ranges for Grünes Netz and BYOD.").into();
                            } else {
                                if let Some(session) = appliance.session().cloned()
                                    && !appliance.busy()
                                {
                                    appliance.refresh_all(ctx.clone(), session);
                                }
                                self.step += 1;
                            }
                        }
                        Err(e) => appliance.pools.message = e,
                    }
                }
                Err(e) => {
                    appliance.pools.message = e.user_message();
                }
            }
        }
    }

    /// Draw the wizard; returns true when the user finished it.
    pub fn show(&mut self, ui: &mut Ui, appliance: &mut Appliance, installing: bool) -> bool {
        self.poll(appliance, ui.ctx());
        style::page_header(
            ui,
            tr("Setup"),
            &trf("Step {} of {}", &[&(self.step + 1), &STEPS]),
        );
        let mut next = false;
        let mut finished = false;
        egui::ScrollArea::vertical().show(ui, |ui| match self.step {
            0 => {
                card(ui, |ui| {
                    style::section(ui, tr("Welcome"));
                    ui.label(tr("This wizard connects TFK Manager to your TFK Router and sets the address ranges used for the usage statistics."));
                    ui.add_space(style::SPACE_SM);
                    style::section(ui, tr("Language"));
                    if let Err(e) = language_picker(ui) {
                        self.message = e;
                    }
                });
                next = ui.add(style::primary_button(tr("Next"))).clicked();
            }
            1 => {
                card(ui, |ui| {
                    ui.label(tr("Connect directly to an OPNsense appliance or remotely through IServ."));
                    ui.add_space(style::SPACE_SM);
                    appliance.connection_form(ui, installing);
                });
                if !appliance.message.is_empty() {
                    ui.label(&appliance.message);
                }
                ui.horizontal(|ui| {
                    if ui.button(tr("Back")).clicked() {
                        self.step -= 1;
                    }
                    let has_session = appliance.session().is_some();
                    let ready = has_session
                        && (!appliance.session().is_some_and(Backend::is_remote)
                            || appliance.remote_status == remote::Status::Ready);
                    if has_session {
                        let (kind, text) = if ready {
                            (Kind::Success, tr("Connected").to_owned())
                        } else {
                            (Kind::Warning, appliance.remote_status.label())
                        };
                        style::status_chip(ui, kind, &text);
                    }
                    if ready {
                        next = ui.add(style::primary_button(tr("Next"))).clicked();
                    } else {
                        next = ui.button(tr("Continue without connection")).clicked();
                    }
                });
            }
            2 => {
                card(ui, |ui| {
                    style::section(ui, tr("Address ranges"));
                    ui.label(tr("Enter the DHCP range (first and last address) of each network. Grünes Netz and BYOD are required: the usage statistics compare their used addresses with these ranges."));
                    ui.add_space(style::SPACE_SM);
                    let busy = self.detecting.is_some()
                        || self.detecting_remote.is_some()
                        || self.saving_remote.is_some();
                    match appliance.session().cloned() {
                        Some(Backend::Direct(s)) => {
                            ui.horizontal(|ui| {
                                if ui.add_enabled(!busy, egui::Button::new(tr("Detect from appliance"))).clicked() {
                                    self.detect(ui.ctx(), s);
                                }
                                if busy {
                                    ui.spinner();
                                }
                            });
                        }
                        Some(Backend::Remote(r)) => {
                            ui.horizontal(|ui| {
                                if ui.add_enabled(!busy, egui::Button::new(tr("Detect from appliance"))).clicked() {
                                    self.detect_remote(ui.ctx(), r);
                                }
                                if busy {
                                    ui.spinner();
                                }
                            });
                        }
                        _ => {}
                    }
                    if appliance.session().is_some() {
                        for note in &self.notes {
                            ui.label(RichText::new(note).color(style::MUTED));
                        }
                        if !self.notes.is_empty() {
                            ui.label(RichText::new(tr("Check detected values against OPNsense (Services → DHCPv4) before continuing.")).small().color(style::MUTED));
                        }
                        ui.add_space(style::SPACE_SM);
                    }
                    appliance.pools.ranges_form(ui);
                    ui.label(RichText::new(tr("* needed for usage statistics")).small().color(style::MUTED));
                });
                if !appliance.pools.message.is_empty() {
                    ui.label(&appliance.pools.message);
                }
                ui.horizontal(|ui| {
                    if ui.button(tr("Back")).clicked() {
                        self.step -= 1;
                    }
                    if ui
                        .add_enabled(
                            self.saving_remote.is_none(),
                            style::primary_button(tr("Save and continue")),
                        )
                        .clicked()
                    {
                        if let Some(Backend::Remote(remote)) = appliance.session().cloned() {
                            if !appliance.pools.validate_edit() {
                                // Validation message is already set.
                            } else if appliance.pools.missing_required_ranges() {
                                appliance.pools.message =
                                    tr("Enter ranges for Grünes Netz and BYOD.").into();
                            } else if self.saving_remote.is_none() {
                                let ranges = appliance.pools.ranges().clone();
                                let (tx, rx) = std::sync::mpsc::channel();
                                self.saving_remote = Some(rx);
                                std::thread::spawn(move || {
                                    let _ = tx.send(remote.pools_save(&ranges));
                                });
                            }
                        } else if appliance.pools.save_ranges() {
                            if appliance.pools.missing_required() {
                                appliance.pools.message =
                                    tr("Enter ranges for Grünes Netz and BYOD.").into();
                            } else {
                                if let Some(session) = appliance.session().cloned()
                                    && !appliance.busy()
                                {
                                    appliance.refresh_all(ui.ctx().clone(), session);
                                }
                                next = true;
                            }
                        }
                    }
                });
            }
            _ => {
                card(ui, |ui| {
                    style::section(ui, tr("Ready"));
                    ui.label(tr("Usage for Grünes Netz and BYOD appears at the top of Live leases and in the status bar. Every change is recorded and can be exported as evidence."));
                    ui.add_space(style::SPACE_SM);
                    ui.checkbox(&mut appliance.auto_refresh, tr("Automatically refresh leases"));
                    ui.label(RichText::new(tr("Peaks are only recorded while the app is open and refreshing.")).small().color(style::MUTED));
                });
                ui.horizontal(|ui| {
                    if ui.button(tr("Back")).clicked() {
                        self.step -= 1;
                    }
                    if ui.add(style::primary_button(tr("Finish"))).clicked() {
                        finished = true;
                    }
                });
            }
        });
        if !self.message.is_empty() {
            style::error_banner(ui, &self.message);
        }
        if next {
            self.step += 1;
        }
        if finished {
            match crate::profile::write(FILE, &serde_json::json!({"done": true})) {
                Ok(()) => self.open = false,
                Err(e) => self.message = e,
            }
        }
        finished && !self.open
    }
}
