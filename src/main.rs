#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use eframe::egui;

const LEASE_COUNT: usize = 10_000;
const LOG_LIMIT: usize = 2_000;
const TICK: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Leases,
    Firewall,
    Activity,
}

fn address(id: usize) -> String {
    format!("10.42.{}.{}", id / 254, id % 254 + 1)
}

struct Desktop {
    page: Page,
    leases: Vec<String>,
    matches: Vec<usize>,
    query: String,
    descending: bool,
    logs: VecDeque<u64>,
    next_event: u64,
    playing: bool,
    last_tick: Instant,
}

impl Default for Desktop {
    fn default() -> Self {
        Self {
            page: Page::Leases,
            leases: (0..LEASE_COUNT)
                .map(|id| format!("device-{id:05}     {}     DHCP", address(id)))
                .collect(),
            matches: (0..LEASE_COUNT).collect(),
            query: String::new(),
            descending: false,
            logs: VecDeque::with_capacity(LOG_LIMIT),
            next_event: 0,
            playing: false,
            last_tick: Instant::now(),
        }
    }
}

impl Desktop {
    fn leases(&mut self, ui: &mut egui::Ui) {
        ui.heading("DHCP leases");
        ui.horizontal(|ui| {
            ui.label("Filter");
            if ui.text_edit_singleline(&mut self.query).changed() {
                let needle = self.query.trim().to_ascii_lowercase();
                self.matches = self
                    .leases
                    .iter()
                    .enumerate()
                    .filter(|(_, row)| row.to_ascii_lowercase().contains(&needle))
                    .map(|(index, _)| index)
                    .collect();
            }
            ui.checkbox(&mut self.descending, "Descending IP");
        });
        ui.label(format!("{} matching leases", self.matches.len()));
        egui::ScrollArea::vertical().id_salt("leases").show_rows(
            ui,
            20.0,
            self.matches.len(),
            |ui, range| {
                for index in range {
                    let position = if self.descending {
                        self.matches.len() - 1 - index
                    } else {
                        index
                    };
                    ui.monospace(&self.leases[self.matches[position]]);
                }
            },
        );
    }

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
        egui::ScrollArea::vertical().id_salt("firewall").show_rows(
            ui,
            20.0,
            self.logs.len(),
            |ui, range| {
                for index in range {
                    let event = self.logs[self.logs.len() - 1 - index];
                    let source = address((event % LEASE_COUNT as u64) as usize);
                    let action = if event.is_multiple_of(5) {
                        "BLOCK"
                    } else {
                        "PASS "
                    };
                    ui.monospace(format!("{event:08}    {action}    {source}"));
                }
            },
        );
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
        if self.playing {
            if self.last_tick.elapsed() >= TICK {
                self.append_batch();
                self.last_tick = Instant::now();
            }
            ui.ctx()
                .request_repaint_after(TICK.saturating_sub(self.last_tick.elapsed()));
        }
        ui.label("TFK Manager  /  Synthetic data");
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.page, Page::Leases, "Leases");
            ui.selectable_value(&mut self.page, Page::Firewall, "Firewall");
            ui.selectable_value(&mut self.page, Page::Activity, "Activity");
        });
        ui.separator();
        match self.page {
            Page::Leases => self.leases(ui),
            Page::Firewall => self.firewall(ui),
            Page::Activity => self.activity(ui),
        }
    }
}

fn main() -> eframe::Result {
    eframe::run_native(
        "TFK Manager Native",
        eframe::NativeOptions::default(),
        Box::new(|_| Ok(Box::<Desktop>::default())),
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
