use crate::appliance::{Appliance, Reply};
use crate::backend::Backend;
use crate::opnsense::VLANS;
use crate::style::{self, card};
use eframe::egui::{self, RichText, Ui};

impl Appliance {
    pub(crate) fn update_range(&mut self) {
        use std::{collections::HashSet, net::Ipv4Addr};
        self.capacity = 0;
        let (Ok(start), Ok(end)) = (
            self.range.0.trim().parse::<Ipv4Addr>(),
            self.range.1.trim().parse::<Ipv4Addr>(),
        ) else {
            return;
        };
        let Some(s) = &self.snapshot else {
            return;
        };
        if end < start {
            return;
        }
        self.capacity = u64::from(u32::from(end)) - u64::from(u32::from(start)) + 1;
        self.used = s.managed[0]
            .iter()
            .map(|l| l.ip)
            .chain(
                self.dynamic
                    .iter()
                    .filter(|l| l.iface == VLANS[0].label)
                    .filter_map(|l| l.ip.parse().ok()),
            )
            .filter(|ip| (start..=end).contains(ip))
            .collect::<HashSet<_>>()
            .len() as u64;
        if self.used > self.range.2 {
            self.range.2 = self.used;
            if let Err(e) = self.save_range() {
                self.message = e;
            }
        }
    }
    fn save_range(&self) -> Result<(), String> {
        crate::profile::write(
            "range.json",
            &serde_json::json!({"greenIpRangeStart":self.range.0,"greenIpRangeEnd":self.range.1,"greenIpRangePeakUsed":self.range.2}),
        )
    }
    pub fn range_ui(&mut self, ui: &mut Ui) {
        style::section(ui, "Grünes Netz address usage");
        if self.capacity > 0 {
            ui.label(format!(
                "{} / {} addresses in use · peak {}",
                self.used, self.capacity, self.range.2
            ));
        }
        ui.collapsing("Address range", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("From");
                ui.text_edit_singleline(&mut self.range.0);
                ui.label("To");
                ui.text_edit_singleline(&mut self.range.1);
                if ui.button("Save range").clicked() {
                    self.range.2 = 0;
                    self.update_range();
                    self.message = if self.capacity == 0 {
                        "Check the IPv4 range and load leases.".into()
                    } else {
                        self.save_range().err().unwrap_or_default()
                    };
                }
            });
        });
    }
    pub fn history_ui(&mut self, ui: &mut Ui) {
        style::page_header(
            ui,
            "Run history",
            "Recorded lease changes and batch results.",
        );
        if ui.button("Reload history").clicked() {
            self.history = None;
        }
        let rows = self.history.get_or_insert_with(crate::profile::history);
        if rows.is_empty() {
            style::empty_state(ui, "No recorded runs.");
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (i, (date, text)) in rows.iter().enumerate() {
                egui::CollapsingHeader::new(date).id_salt(i).show(ui, |ui| {
                    if ui.button("Export run log…").clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .set_file_name("run-log.txt")
                            .save_file()
                        && let Err(error) = std::fs::write(path, format!("{date}\n{text}\n"))
                    {
                        self.message = format!("Could not export log: {error}");
                    }
                    ui.label(text);
                });
            }
        });
    }
    pub fn analytics_ui(&mut self, ui: &mut Ui, firewall: &crate::firewall::Firewall) {
        style::page_header(
            ui,
            "Network activity",
            "Lease and firewall analysis per segment and device.",
        );
        card(ui, |ui| {
            crate::analysis::show(ui, self.snapshot.as_ref(), &self.dynamic, firewall)
        });
        card(ui, |ui| self.range_ui(ui));
        let Some(Backend::Delegated(p)) = self.session.clone() else {
            return;
        };
        style::section(ui, "Server analysis");
        let mut now = false;
        ui.horizontal(|ui| {
            for (i, label) in ["1 hour", "6 hours", "24 hours", "7 days", "30 days"]
                .iter()
                .enumerate()
            {
                if ui.selectable_value(&mut self.window, i, *label).changed() {
                    self.analytics = None;
                    self.dashboard_due = None;
                }
            }
            now = ui
                .add_enabled(
                    self.pending.is_none(),
                    egui::Button::new("Refresh dashboard"),
                )
                .clicked();
        });
        if self.pending.is_none()
            && (now
                || self
                    .dashboard_due
                    .is_none_or(|t| t <= std::time::Instant::now()))
        {
            let hours = [1, 6, 24, 168, 720][self.window];
            self.run(ui.ctx().clone(), "Loading server analysis…", move || {
                Ok(match p.analysis(hours) {
                    Ok(result) => Reply::Analysis(Box::new(result)),
                    Err(e) => Reply::AnalysisFallback(e),
                })
            });
        }
        if let Some(t) = self.dashboard_due
            && t > std::time::Instant::now()
        {
            ui.ctx()
                .request_repaint_after(t.saturating_duration_since(std::time::Instant::now()));
        }
        ui.label(RichText::new(&self.message).color(style::MUTED));
        if let Some(analysis) = &self.analytics {
            let dashboard = &analysis.dashboard;
            let health = &analysis.health;
            for (heading, data, fields) in [
                (
                    "Server trend buckets",
                    &analysis.trends,
                    ["bucketStart", "sourceType", "bucketGrain", "eventCount"],
                ),
                (
                    "Recent server events",
                    &analysis.events,
                    [
                        "occurredAt",
                        "sourceType",
                        "sourceEntityId",
                        "confidenceState",
                    ],
                ),
            ] {
                ui.collapsing(heading, |ui| {
                    if let Some(items) = data["items"].as_array() {
                        if items.is_empty() {
                            ui.label("No records in this time window.");
                        }
                        egui::ScrollArea::vertical()
                            .id_salt(heading)
                            .max_height(180.0)
                            .show(ui, |ui| {
                                for item in items {
                                    let cells = fields.map(|field| match &item[field] {
                                        serde_json::Value::String(value) => value.clone(),
                                        other => other.to_string(),
                                    });
                                    ui.label(cells.join(" · "));
                                }
                            });
                    }
                });
            }
            let w = &dashboard["window"];
            ui.label(format!(
                "{} events · {} — {}",
                w["eventCount"],
                w["startAt"].as_str().unwrap_or(""),
                w["endAt"].as_str().unwrap_or("")
            ));
            if let Some(sources) = health["data"]["sources"].as_array() {
                ui.horizontal_wrapped(|ui| {
                    for s in sources {
                        ui.label(format!(
                            "{} · {}",
                            s["sourceKey"].as_str().unwrap_or(""),
                            s["state"].as_str().unwrap_or("")
                        ));
                    }
                });
            }
            if let Some(figures) = dashboard["dashboards"].as_object() {
                for figure in figures.values() {
                    ui.collapsing(
                        figure["layout"]["title"].as_str().unwrap_or("Series"),
                        |ui| {
                            if let Some(traces) = figure["data"].as_array() {
                                for t in traces {
                                    if let (Some(x), Some(y)) =
                                        (t["x"].as_array(), t["y"].as_array())
                                    {
                                        let max =
                                            y.iter().filter_map(|v| v.as_f64()).fold(1.0, f64::max);
                                        egui::ScrollArea::vertical()
                                            .id_salt(figure["layout"]["title"].as_str())
                                            .max_height(150.0)
                                            .show(ui, |ui| {
                                                for (label, v) in x.iter().zip(y) {
                                                    ui.horizontal(|ui| {
                                                        ui.label(label.as_str().unwrap_or(""));
                                                        ui.add(
                                                            egui::ProgressBar::new(
                                                                (v.as_f64().unwrap_or(0.0) / max)
                                                                    as f32,
                                                            )
                                                            .text(v.to_string())
                                                            .desired_height(18.0),
                                                        );
                                                    });
                                                }
                                            });
                                    }
                                }
                            }
                        },
                    );
                }
            }
        }
    }
}
