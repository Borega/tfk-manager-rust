use crate::appliance::Appliance;
use crate::backend::Backend;
use crate::i18n::{tr, trf};
use crate::style::{self, card};
use eframe::egui::{self, RichText, Ui};

fn localize_segment(label: &str) -> String {
    if let Some(rest) = label.strip_prefix("Statisch ") {
        format!("{} {rest}", tr("Static"))
    } else if let Some(rest) = label.strip_prefix("Dynamisch ") {
        format!("{} {rest}", tr("Dynamic"))
    } else {
        label.to_owned()
    }
}

impl Appliance {
    pub fn history_ui(&mut self, ui: &mut Ui) {
        style::page_header(
            ui,
            tr("Run history"),
            tr("Recorded lease changes and batch results."),
        );
        let remote = self.session.as_ref().is_some_and(Backend::is_remote);
        if remote {
            if !self.remote_history_loaded && self.pending.is_none() {
                self.load_remote_history(ui.ctx().clone());
            }
            if ui.button(tr("Reload history")).clicked() && self.pending.is_none() {
                self.remote_history_loaded = false;
                self.remote_history = None;
                self.load_remote_history(ui.ctx().clone());
            }
            if !self.message.is_empty() {
                ui.label(RichText::new(&self.message).color(style::MUTED));
            }
            let Some(rows) = &self.remote_history else {
                style::empty_state(ui, tr("Loading…"));
                return;
            };
            if rows.is_empty() {
                style::empty_state(ui, tr("No recorded runs."));
            }
            let mut export: Option<(String, String)> = None;
            egui::ScrollArea::vertical().show(ui, |ui| {
                for (i, entry) in rows.iter().enumerate() {
                    let date = if entry.user.is_empty() {
                        entry.timestamp.clone()
                    } else {
                        format!("{} · {}: {}", entry.timestamp, tr("User"), entry.user)
                    };
                    egui::CollapsingHeader::new(&date)
                        .id_salt(i)
                        .show(ui, |ui| {
                            if ui.button(tr("Export run log…")).clicked()
                                && let Some(path) = rfd::FileDialog::new()
                                    .set_file_name("run-log.txt")
                                    .save_file()
                                && let Err(error) = std::fs::write(
                                    path,
                                    format!("{}\n{}\n", entry.timestamp, entry.text),
                                )
                            {
                                export = Some((
                                    date.clone(),
                                    trf("Could not export log: {}", &[&error]),
                                ));
                            }
                            ui.label(&entry.text);
                        });
                }
            });
            if let Some((date, error)) = export {
                self.message = format!("{date} · {error}");
            }
            return;
        }
        if ui.button(tr("Reload history")).clicked() {
            self.history = None;
        }
        let rows = self.history.get_or_insert_with(crate::profile::history);
        if rows.is_empty() {
            style::empty_state(ui, tr("No recorded runs."));
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (i, (date, text)) in rows.iter().enumerate() {
                egui::CollapsingHeader::new(date).id_salt(i).show(ui, |ui| {
                    if ui.button(tr("Export run log…")).clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .set_file_name("run-log.txt")
                            .save_file()
                        && let Err(error) = std::fs::write(path, format!("{date}\n{text}\n"))
                    {
                        self.message = trf("Could not export log: {}", &[&error]);
                    }
                    ui.label(text);
                });
            }
        });
    }

    fn remote_analysis_ui(&self, ui: &mut Ui, value: &serde_json::Value) {
        style::section(ui, tr("Network analysis"));
        let unknown = value["unknown"].as_array().cloned().unwrap_or_default();
        if let Some(first) = unknown.first()
            && first["block"].as_u64().unwrap_or(0) >= 5
        {
            ui.label(trf(
                "Unknown private address {} appeared in {} blocked events.",
                &[
                    &first["ip"].as_str().unwrap_or(""),
                    &first["block"].as_u64().unwrap_or(0),
                ],
            ));
        }
        ui.label(trf(
            "{} static devices without observed TFK Router activity",
            &[&value["inactive_static"].as_u64().unwrap_or(0)],
        ));
        ui.collapsing(tr("Segment health"), |ui| {
            for segment in value["segments"].as_array().into_iter().flatten() {
                let label = localize_segment(segment["label"].as_str().unwrap_or(""));
                ui.label(trf(
                    "{} · {} of {} active · {} blocks · average risk {}",
                    &[
                        &label,
                        &segment["active"].as_u64().unwrap_or(0),
                        &segment["known"].as_u64().unwrap_or(0),
                        &segment["blocks"].as_u64().unwrap_or(0),
                        &segment["avg_risk"].as_u64().unwrap_or(0),
                    ],
                ));
            }
        });
        let devices = value["devices"].as_array().cloned().unwrap_or_default();
        ui.collapsing(
            trf("Devices by risk ({})", &[&devices.len()]),
            |ui| {
                for d in &devices {
                    let ip = d["ip"].as_str().unwrap_or("");
                    let name = d["name"].as_str().unwrap_or("");
                    ui.collapsing(
                        format!("{ip}  {name}  ·  {} {}", tr("risk"), d["risk"].as_u64().unwrap_or(0)),
                        |ui| {
                            let confidence = d["confidence"].as_str().unwrap_or("low");
                            let segment = localize_segment(d["segment_label"].as_str().unwrap_or(""));
                            ui.label(trf(
                                "{} · {} · {} identity confidence",
                                &[&segment, &d["mac"].as_str().unwrap_or(""), &tr(confidence)],
                            ));
                            ui.label(trf(
                                "{} passed · {} blocked · last seen {}",
                                &[
                                    &d["pass"].as_u64().unwrap_or(0),
                                    &d["block"].as_u64().unwrap_or(0),
                                    &d["last"].as_str().unwrap_or(""),
                                ],
                            ));
                            if let Some(destinations) = d["destinations"].as_array()
                                && !destinations.is_empty()
                            {
                                ui.collapsing(tr("Blocked destinations"), |ui| {
                                    for dest in destinations {
                                        ui.label(trf(
                                            "{} · {} blocked",
                                            &[
                                                &dest["ip"].as_str().unwrap_or(""),
                                                &dest["count"].as_u64().unwrap_or(0),
                                            ],
                                        ));
                                    }
                                });
                            }
                            ui.label(trf(
                                "TFK Router evidence: {} blocks × 6 points",
                                &[&d["block"].as_u64().unwrap_or(0)],
                            ));
                        },
                    );
                }
            },
        );
        ui.collapsing(tr("Unknown private addresses"), |ui| {
            for row in unknown.iter().take(12) {
                ui.label(trf(
                    "{} · {} passed · {} blocked",
                    &[
                        &row["ip"].as_str().unwrap_or(""),
                        &row["pass"].as_u64().unwrap_or(0),
                        &row["block"].as_u64().unwrap_or(0),
                    ],
                ));
            }
        });
    }

    pub fn analytics_ui(&mut self, ui: &mut Ui, firewall: &crate::firewall::Firewall) {
        let remote = self.session.as_ref().is_some_and(Backend::is_remote);
        style::page_header(
            ui,
            tr("Network activity"),
            tr(
                "Lease and TFK Router analysis per segment and device.",
            ),
        );
        if remote && self.snapshot.is_some() && !self.remote_analysis_loaded && self.pending.is_none()
        {
            let events: Vec<serde_json::Value> = firewall
                .events()
                .map(|(action, endpoints, time)| {
                    serde_json::json!({
                        "action": action,
                        "endpoints": endpoints,
                        "time": time,
                    })
                })
                .collect();
            self.load_remote_analysis(ui.ctx().clone(), events);
        }
        card(ui, |ui| {
            if remote {
                if let Some(value) = self.remote_analysis.clone() {
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled(
                                self.pending.is_none(),
                                egui::Button::new(tr("Refresh")),
                            )
                            .clicked()
                        {
                            let events: Vec<serde_json::Value> = firewall
                                .events()
                                .map(|(action, endpoints, time)| {
                                    serde_json::json!({
                                        "action": action,
                                        "endpoints": endpoints,
                                        "time": time,
                                    })
                                })
                                .collect();
                            self.remote_analysis_loaded = false;
                            self.load_remote_analysis(ui.ctx().clone(), events);
                        }
                    });
                    self.remote_analysis_ui(ui, &value);
                } else {
                    crate::analysis::show(ui, self.snapshot.as_ref(), &self.dynamic, firewall);
                }
            } else {
                crate::analysis::show(ui, self.snapshot.as_ref(), &self.dynamic, firewall);
            }
        });
        let mut action = None;
        card(ui, |ui| action = self.pools.ui(ui));
        if let Some(action) = action {
            self.remote_pool_action(ui.ctx().clone(), action);
        }
        if !self.message.is_empty() {
            ui.label(RichText::new(&self.message).color(style::MUTED));
        }
    }
}
