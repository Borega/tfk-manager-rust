#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod analysis;
mod analytics;
mod appliance;
mod backend;
mod bulk;
mod conversion;
mod firewall;
mod inventory;
mod opnsense;
mod pin;
mod profile;
mod services;
mod settings;
mod syslog;
mod update;
mod workspace;
use egui::{Color32, RichText};

use workspace::{MINT, MUTED, PANEL, Workspace};

use eframe::egui;

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Appliance,
    Leases,
    Firewall,
    Services,
    SystemLog,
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
    startup: bool,
    update: update::Update,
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
            startup: true,
            update: Default::default(),
        }
    }
}

impl eframe::App for Desktop {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        self.update.poll(ui.ctx());
        self.appliance.poll(&mut self.workspace);
        if self.startup {
            self.startup = false;
            self.update.check_on_startup(ui.ctx().clone());
            self.appliance.restore(ui.ctx().clone());
        }
        if std::mem::take(&mut self.appliance.open_settings) {
            self.page = Page::Settings;
        }
        if std::mem::take(&mut self.appliance.session_changed) || self.appliance.session().is_none()
        {
            self.firewall.reset();
        }
        self.firewall.poll(ui.ctx());
        self.appliance.tick(
            ui.ctx(),
            self.workspace.reviewing(),
            self.page == Page::Activity,
        );
        egui::Panel::left("navigation")
            .exact_size(170.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(16, 33, 38))
                    .inner_margin(16),
            )
            .show(ui, |ui| {
                ui.add_space(7.0);
                ui.horizontal(|ui| {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(29.0, 29.0), egui::Sense::hover());
                    ui.painter().rect_filled(rect, 7, MINT);
                    for (i, h) in [9.0, 16.0, 12.0].into_iter().enumerate() {
                        let base = rect.left_bottom() + egui::vec2(6.0 + i as f32 * 6.0, -6.0);
                        ui.painter().rect_filled(
                            egui::Rect::from_min_size(
                                base - egui::vec2(0.0, h),
                                egui::vec2(4.0, h),
                            ),
                            1,
                            PANEL,
                        );
                    }
                    ui.label(RichText::new("TFK Manager").size(17.0).strong());
                });
                ui.add_space(32.0);
                ui.label(RichText::new("WORKSPACE").small().color(MUTED));
                for (page, name) in [
                    (Page::Leases, "Lease management"),
                    (Page::Appliance, "OPNsense"),
                    (Page::Firewall, "Firewall log"),
                    (Page::Services, "Services"),
                    (Page::SystemLog, "System log"),
                    (Page::Activity, "Network activity"),
                    (Page::History, "Run history"),
                    (Page::Settings, "Settings"),
                ] {
                    let active = self.page == page;
                    let button = egui::Button::new(RichText::new(name).color(if active {
                        MINT
                    } else {
                        MUTED
                    }))
                    .fill(if active {
                        Color32::from_rgb(31, 67, 65)
                    } else {
                        Color32::TRANSPARENT
                    })
                    .min_size(egui::vec2(ui.available_width(), 34.0));
                    if ui.add_enabled(!self.update.installing(), button).clicked() {
                        self.page = page;
                    }
                }
                if self.update.available() && ui.button("Update available").clicked() {
                    self.page = Page::Settings;
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    ui.label(
                        RichText::new(if self.appliance.session().is_some() {
                            "Connected · OPNsense"
                        } else {
                            "Local workspace"
                        })
                        .color(MUTED),
                    );
                });
            });
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(13, 25, 30))
                    .inner_margin(22),
            )
            .show(ui, |ui| match self.page {
                Page::Leases => self.workspace.show(ui, &mut self.appliance),
                Page::Appliance => self.appliance.show(ui),
                Page::Firewall => self.firewall.show(ui, self.appliance.session(), false),
                Page::Services => self.services.show(ui, self.appliance.session()),
                Page::SystemLog => self.syslog.show(ui, self.appliance.session()),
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
                .with_min_inner_size([830.0, 570.0]),
            ..Default::default()
        },
        Box::new(|cc| {
            cc.egui_ctx.set_theme(egui::Theme::Dark);
            cc.egui_ctx.global_style_mut(|s| {
                s.spacing.item_spacing = egui::vec2(9.0, 7.0);
                s.spacing.button_padding = egui::vec2(10.0, 5.0);
                s.visuals.widgets.noninteractive.fg_stroke.color = Color32::from_rgb(218, 231, 233);
                s.visuals.hyperlink_color = MINT;
                s.visuals.selection.bg_fill = Color32::from_rgb(36, 80, 74);
                s.visuals.faint_bg_color = Color32::from_rgb(21, 38, 44);
            });
            Ok(Box::<Desktop>::default())
        }),
    )
}
