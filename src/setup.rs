//! First-run setup wizard: language, connection, address ranges, finish.
//! It reopens on start until setup was finished and Grünes Netz and BYOD have ranges.
use crate::appliance::Appliance;
use crate::backend::Backend;
use crate::i18n::{tr, trf};
use crate::opnsense::VLANS;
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
    fn poll(&mut self, appliance: &mut Appliance) {
        let Some(rx) = &self.detecting else { return };
        let found = match rx.try_recv() {
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => vec![Err(tr("Detection stopped.").to_owned()); VLANS.len()],
            Ok(found) => found,
        };
        self.detecting = None;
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

    /// Draw the wizard; returns true when the user finished it.
    pub fn show(&mut self, ui: &mut Ui, appliance: &mut Appliance, installing: bool) -> bool {
        self.poll(appliance);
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
                    ui.label(tr("This wizard connects TFK Manager to your OPNsense firewall and sets the address ranges used for the usage statistics."));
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
                    ui.label(tr("Sign in with the firewall address and the account you use for the OPNsense web interface. A school server with delegated access also works."));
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
                    if appliance.session().is_some() {
                        style::status_chip(ui, Kind::Success, tr("Connected"));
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
                    if let Some(Backend::Direct(s)) = appliance.session() {
                        let s = s.clone();
                        let busy = self.detecting.is_some();
                        ui.horizontal(|ui| {
                            if ui.add_enabled(!busy, egui::Button::new(tr("Detect from appliance"))).clicked() {
                                self.detect(ui.ctx(), s);
                            }
                            if busy {
                                ui.spinner();
                            }
                        });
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
                    if ui.add(style::primary_button(tr("Save and continue"))).clicked() && appliance.pools.save_ranges() {
                        if appliance.pools.missing_required() {
                            appliance.pools.message = tr("Enter ranges for Grünes Netz and BYOD.").into();
                        } else {
                            if let Some(session) = appliance.session().cloned()
                                && !appliance.busy()
                            {
                                appliance.refresh_all(ui.ctx().clone(), session);
                            }
                            next = true;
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
