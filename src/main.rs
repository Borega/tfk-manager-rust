#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod analysis;
mod analytics;
mod appliance;
mod backend;
mod bulk;
mod conversion;
mod demo;
mod firewall;
mod i18n;
mod inventory;
mod networks;
mod opnsense;
mod pin;
mod pool;
mod profile;
mod remote;
mod services;
mod settings;
mod setup;
mod style;
mod syslog;
mod update;
mod updates;
mod workspace;
use egui::RichText;

use style::{Kind, MINT, MUTED, PANEL, SIDEBAR};
use workspace::Workspace;

use eframe::egui;
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Appliance,
    Leases,
    Firewall,
    Services,
    SystemLog,
    Updates,
    Activity,
    History,
    Settings,
}

struct Desktop {
    page: Page,
    appliance: appliance::Appliance,
    workspace: Workspace,
    firewall: firewall::Firewall,
    services: services::Services,
    syslog: syslog::SystemLog,
    updates: updates::Updates,
    startup: bool,
    update: update::Update,
    setup: setup::Setup,
}

impl Default for Desktop {
    fn default() -> Self {
        Self {
            page: Page::Leases,
            appliance: Default::default(),
            workspace: Workspace::default(),
            firewall: Default::default(),
            services: Default::default(),
            syslog: Default::default(),
            updates: Default::default(),
            startup: true,
            update: Default::default(),
            setup: Default::default(),
        }
    }
}

impl Desktop {
    /// Connection, background work, firewall stream and update state.
    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_centered(|ui| {
            let (kind, text) = match self.appliance.session() {
                Some(backend::Backend::Direct(_)) => (
                    Kind::Success,
                    trf("Direct · {}", &[&self.appliance.active_address]),
                ),
                Some(backend::Backend::Remote(_)) => {
                    let kind = match self.appliance.remote_status {
                        remote::Status::Ready => Kind::Success,
                        remote::Status::RemoteDisabled
                        | remote::Status::AccessDenied
                        | remote::Status::NetworkError => Kind::Danger,
                        remote::Status::Unpaired => Kind::Neutral,
                        _ => Kind::Warning,
                    };
                    (
                        kind,
                        trf(
                            "IServ remote · {}",
                            &[&self.appliance.remote_status.label()],
                        ),
                    )
                }
                None => (Kind::Neutral, tr("Local workspace").to_owned()),
            };
            style::status_chip(ui, kind, &text);
            if let Some(stream) = self.firewall.stream_status() {
                let kind = if self.firewall.stream_is_ok() {
                    Kind::Success
                } else {
                    Kind::Warning
                };
                style::status_chip(ui, kind, &trf("TFK Router stream · {}", &[&stream]));
            }
            if let Some((label, usage)) = self.appliance.pools.fullest()
                && style::status_chip(
                    ui,
                    usage.kind(),
                    &trf("{} {}% full", &[&label, &usage.percent()]),
                )
                .interact(egui::Sense::click())
                .clicked()
            {
                self.page = Page::Appliance;
            }
            if self.appliance.pending.is_some() {
                ui.spinner();
                ui.add(
                    egui::Label::new(
                        RichText::new(self.appliance.connection_status()).color(MUTED),
                    )
                    .truncate(),
                );
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(concat!("v", env!("CARGO_PKG_VERSION"))).color(MUTED));
                if self.update.installing() {
                    style::status_chip(ui, Kind::Warning, tr("Installing update…"));
                } else if self.update.available()
                    && ui.add(style::primary_button(tr("Update available"))).clicked()
                {
                    self.page = Page::Settings;
                }
            });
        });
    }

    fn sidebar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(7.0);
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(29.0, 29.0), egui::Sense::hover());
            ui.painter().rect_filled(rect, 7, MINT);
            for (i, h) in [9.0, 16.0, 12.0].into_iter().enumerate() {
                let base = rect.left_bottom() + egui::vec2(6.0 + i as f32 * 6.0, -6.0);
                ui.painter().rect_filled(
                    egui::Rect::from_min_size(base - egui::vec2(0.0, h), egui::vec2(4.0, h)),
                    1,
                    PANEL,
                );
            }
            ui.label(RichText::new("TFK Manager").size(17.0).strong());
        });
        ui.add_space(style::SPACE_XL);
        ui.label(RichText::new(tr("WORKSPACE")).small().strong().color(MUTED));
        ui.add_space(style::SPACE_XS);
        ui.spacing_mut().item_spacing.y = 2.0;
        for (page, name) in [
            (Page::Leases, "Inventory sync"),
            (Page::Appliance, "Live leases"),
            (Page::Firewall, "TFK Router log"),
            (Page::Services, "Services"),
            (Page::SystemLog, "System log"),
            (Page::Updates, "Updates"),
            (Page::Activity, "Network activity"),
            (Page::History, "Run history"),
            (Page::Settings, "Settings"),
        ] {
            let active = self.page == page;
            let button = egui::Button::selectable(active, tr(name))
                .min_size(egui::vec2(ui.available_width(), 34.0));
            let response = ui.add_enabled(!self.update.installing() && !self.setup.open, button);
            if active {
                // Accent bar marks the current page beyond colour alone.
                let r = response.rect;
                ui.painter().rect_filled(
                    egui::Rect::from_min_size(r.left_top(), egui::vec2(3.0, r.height())),
                    1,
                    MINT,
                );
            }
            if response.clicked() {
                self.page = page;
            }
        }
    }
}

impl eframe::App for Desktop {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        self.update.poll(ui.ctx());
        self.appliance.poll(&mut self.workspace);
        if self.startup {
            self.startup = false;
            if let Some(mode) = demo::mode() {
                // Demo: no profile, no update check, no firewall.
                demo::load(&mut self.appliance, &mut self.workspace);
                if mode == "setup" {
                    self.setup.demo_ranges();
                }
            } else {
                i18n::load();
                self.update.check_on_startup(ui.ctx().clone());
                self.appliance.restore(ui.ctx().clone());
                self.setup = setup::Setup::load(&self.appliance);
            }
        }
        if std::mem::take(&mut self.appliance.open_setup) {
            self.setup.restart();
        }
        if std::mem::take(&mut self.appliance.open_settings) {
            self.page = Page::Settings;
        }
        if std::mem::take(&mut self.appliance.session_changed) || self.appliance.session().is_none()
        {
            self.firewall.reset();
            self.workspace.clear_live_snapshot();
        }
        let firewall_page = !self.setup.open
            && matches!(self.page, Page::Firewall | Page::Activity);
        self.firewall
            .poll(ui.ctx(), firewall_page, self.appliance.session());
        self.appliance.tick(
            ui.ctx(),
            self.workspace.reviewing(),
            self.page == Page::Activity,
        );
        self.appliance.remote_modal(ui.ctx());
        egui::Panel::bottom("status")
            .exact_size(38.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(SIDEBAR)
                    .stroke(egui::Stroke::new(1.0, style::BORDER))
                    .inner_margin(egui::Margin::symmetric(16, 4)),
            )
            .show(ui, |ui| self.status_bar(ui));
        egui::Panel::left("navigation")
            .exact_size(190.0)
            .resizable(false)
            .frame(egui::Frame::new().fill(SIDEBAR).inner_margin(16))
            .show(ui, |ui| self.sidebar(ui));
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(style::BG).inner_margin(24))
            .show(ui, |ui| match self.page {
                _ if self.setup.open => {
                    if self.setup.show(ui, &mut self.appliance, self.update.installing()) {
                        self.page = Page::Appliance;
                    }
                }
                Page::Leases => self.workspace.show(ui, &mut self.appliance),
                Page::Appliance => {
                    egui::ScrollArea::vertical().show(ui, |ui| self.appliance.show(ui));
                }
                Page::Firewall => self.firewall.show(ui, self.appliance.session(), false),
                Page::Services => self.services.show(ui, self.appliance.session()),
                Page::SystemLog => self.syslog.show(ui, self.appliance.session()),
                Page::Updates => self.updates.show(ui, self.appliance.session()),
                Page::Activity => {
                    egui::ScrollArea::vertical()
                        .show(ui, |ui| {
                            self.appliance.analytics_ui(ui, &self.firewall);
                            self.firewall.show(ui, self.appliance.session(), true);
                        })
                        .inner
                }
                Page::History => self.appliance.history_ui(ui),
                Page::Settings => self.appliance.settings(ui, &mut self.update),
            });
    }
}

fn main() -> eframe::Result {
    eframe::run_native(
        "TFK Manager Native",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_inner_size([1120.0, 740.0])
                .with_min_inner_size([830.0, 570.0])
                .with_icon(
                    eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png"))
                        .expect("bundled icon is a valid PNG"),
                ),
            ..Default::default()
        },
        Box::new(|cc| {
            style::apply(&cc.egui_ctx);
            Ok(Box::<Desktop>::default())
        }),
    )
}
