#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod appliance;
mod bulk;
mod conversion;
mod inventory;
mod opnsense;
mod workspace;
use egui::{Color32, RichText};
use std::collections::VecDeque;
use std::time::{Duration, Instant};
use workspace::{MINT, MUTED, PANEL, Workspace};

use eframe::egui;

const LEASE_COUNT: usize = 10_000;
const LOG_LIMIT: usize = 2_000;
const TICK: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Appliance,
    Leases,
    Firewall,
    Activity,
}

fn address(id: usize) -> String {
    format!("10.42.{}.{}", id / 254, id % 254 + 1)
}

struct Desktop {
    page: Page,
    appliance: appliance::Appliance,
    workspace: Workspace,
    logs: VecDeque<u64>,
    next_event: u64,
    playing: bool,
    last_tick: Instant,
}

impl Default for Desktop {
    fn default() -> Self {
        Self {
            page: Page::Leases,
            appliance: Default::default(),
            workspace: Workspace::default(),
            logs: VecDeque::with_capacity(LOG_LIMIT),
            next_event: 0,
            playing: false,
            last_tick: Instant::now(),
        }
    }
}

impl Desktop {
    fn replay_controls(&mut self, ui: &mut egui::Ui) {
        let label = if self.playing {
            "Pause replay"
        } else {
            "Start replay"
        };
        if ui.button(label).clicked() {
            self.playing = !self.playing;
            self.last_tick = Instant::now();
        }
        ui.label(format!(
            "{} events retained / {} generated",
            self.logs.len(),
            self.next_event
        ));
    }

    fn firewall(&mut self, ui: &mut egui::Ui) {
        ui.heading("Firewall log");
        self.replay_controls(ui);
        if self.logs.is_empty() {
            ui.label("Start replay to inspect synthetic firewall events.");
            return;
        }
        use egui_extras::{Column, TableBuilder};
        TableBuilder::new(ui)
            .striped(true)
            .column(Column::initial(100.0))
            .column(Column::initial(100.0))
            .column(Column::remainder())
            .header(28.0, |mut row| {
                for title in ["Event", "Action", "Source IP"] {
                    row.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(25.0, self.logs.len(), |mut row| {
                    let event = self.logs[self.logs.len() - 1 - row.index()];
                    row.col(|ui| {
                        ui.monospace(format!("{event:08}"));
                    });
                    row.col(|ui| {
                        if event.is_multiple_of(5) {
                            ui.colored_label(Color32::LIGHT_RED, "Block");
                        } else {
                            ui.colored_label(MINT, "Pass");
                        }
                    });
                    row.col(|ui| {
                        ui.monospace(address((event % LEASE_COUNT as u64) as usize));
                    });
                })
            });
    }
    fn activity(&mut self, ui: &mut egui::Ui) {
        ui.heading("Firewall activity");
        self.replay_controls(ui);
        let blocked = self.logs.iter().filter(|id| id.is_multiple_of(5)).count();
        for (label, count) in [("Passed", self.logs.len() - blocked), ("Blocked", blocked)] {
            let fraction = count as f32 / self.logs.len().max(1) as f32;
            ui.label(label);
            ui.add(egui::ProgressBar::new(fraction).text(format!("{count} events")));
        }
    }

    fn append_batch(&mut self) {
        for _ in 0..10 {
            if self.logs.len() == LOG_LIMIT {
                self.logs.pop_front();
            }
            self.logs.push_back(self.next_event);
            self.next_event += 1;
        }
    }
}

impl eframe::App for Desktop {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        self.appliance.poll(&mut self.workspace);
        if self.playing {
            if self.last_tick.elapsed() >= TICK {
                self.append_batch();
                self.last_tick = Instant::now();
            }
            ui.ctx()
                .request_repaint_after(TICK.saturating_sub(self.last_tick.elapsed()));
        }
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
                    (Page::Firewall, "Firewall replay"),
                    (Page::Activity, "Replay analytics"),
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
                    if ui.add(button).clicked() {
                        self.page = page;
                    }
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    ui.label(RichText::new("Local workspace").color(MUTED));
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
                Page::Firewall => self.firewall(ui),
                Page::Activity => self.activity(ui),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_evicts_oldest_events_and_keeps_sequence() {
        let mut app = Desktop::default();
        for _ in 0..(LOG_LIMIT / 10 + 1) {
            app.append_batch();
        }
        assert_eq!(app.logs.len(), LOG_LIMIT);
        assert_eq!(app.logs.front(), Some(&10));
        assert_eq!(app.logs.back(), Some(&(LOG_LIMIT as u64 + 9)));
    }
}
