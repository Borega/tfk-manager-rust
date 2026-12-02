use crate::inventory::{Inventory, Lease, Source, Status, parse};
use crate::opnsense::VLANS;
use crate::style::{self, Kind, MUTED, card};
use eframe::egui::{self, Color32, RichText, Ui};
use egui_extras::Column;
use std::fs;
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

fn kind(s: Status) -> Kind {
    match s {
        Status::Conflict | Status::Duplicate => Kind::Warning,
        Status::Added | Status::Incoming => Kind::Success,
        Status::Missing => Kind::Danger,
        _ => Kind::Neutral,
    }
}
fn tint(s: Status) -> Color32 {
    style::kind_color(kind(s))
}
/// UTF-8, else Windows-1252: Excel's CSV default on German Windows.
fn decode_text(bytes: Vec<u8>) -> String {
    // 0x80..=0x9F differ from Latin-1; the five unassigned bytes pass through like Latin-1.
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    String::from_utf8(bytes).unwrap_or_else(|e| {
        e.into_bytes()
            .into_iter()
            .map(|b| match b {
                0x80..=0x9F => HIGH[usize::from(b - 0x80)],
                _ => char::from(b),
            })
            .collect()
    })
}

struct Paste {
    incoming: bool,
    text: String,
    error: String,
}

pub struct Workspace {
    books: [Inventory; VLANS.len()],
    network: usize,
    ignored: [[Vec<String>; 2]; VLANS.len()],
    acknowledged: [bool; VLANS.len()],
    query: String,
    filter: Option<Status>,
    descending: bool,
    visible: Vec<usize>,
    error: String,
    paste: Option<Paste>,
    detail: Option<usize>,
    bulk: Option<crate::bulk::Review>,
}
impl Default for Workspace {
    fn default() -> Self {
        let mut ws = Self {
            books: Default::default(),
            network: 0,
            ignored: Default::default(),
            acknowledged: Default::default(),
            query: String::new(),
            filter: None,
            descending: false,
            visible: Vec::new(),
            error: String::new(),
            paste: None,
            detail: None,
            bulk: None,
        };
        ws.refresh();
        ws
    }
}
impl Workspace {
    pub fn reviewing(&self) -> bool {
        self.bulk.is_some() || self.paste.is_some() || self.detail.is_some()
    }
    pub fn clear_live_snapshot(&mut self) {
        for book in &mut self.books {
            if book
                .existing
                .as_ref()
                .is_some_and(|s| s.label.starts_with("OPNsense · "))
            {
                book.existing = None;
                book.rebuild();
            }
        }
        self.bulk = None;
        self.detail = None;
        self.refresh();
    }
    pub fn set_appliance_snapshot(&mut self, rows: [Vec<Lease>; VLANS.len()], address: &str) {
        for (i, (book, rows)) in self.books.iter_mut().zip(rows).enumerate() {
            self.ignored[i][1].clear();
            book.existing = Some(Source {
                label: format!("OPNsense · {address}"),
                rows,
            });
            book.rebuild();
        }
        self.detail = None;
        self.bulk = None;
        self.error.clear();
        self.refresh();
    }
    fn refresh(&mut self) {
        let rows = &self.books[self.network].entries;
        let needle = self.query.trim().to_lowercase();
        self.visible = rows
            .iter()
            .enumerate()
            .filter(|(_, r)| self.filter.is_none_or(|s| s == r.status) && r.matches(&needle))
            .map(|(i, _)| i)
            .collect();
        self.visible.sort_by_key(|&i| rows[i].lease.ip);
        if self.descending {
            self.visible.reverse();
        }
    }

    pub(crate) fn import(&mut self, incoming: bool, label: String, text: &str) -> Result<(), String> {
        let (rows, ignored) = parse(text)?;
        self.ignored[self.network][usize::from(!incoming)] = ignored;
        self.acknowledged[self.network] = false;
        let book = &mut self.books[self.network];
        let source = Some(Source { label, rows });
        if incoming {
            book.incoming = source;
        } else {
            book.existing = source;
        }
        book.rebuild();
        self.filter = None;
        self.query.clear();
        self.detail = None;
        self.bulk = None;
        self.error.clear();
        self.refresh();
        Ok(())
    }

    fn source(&mut self, ui: &mut Ui, incoming: bool, appliance: &mut crate::appliance::Appliance) {
        let book = &self.books[self.network];
        let source = if incoming {
            &book.incoming
        } else {
            &book.existing
        };
        let caption = source
            .as_ref()
            .map(|s| trf("{}  ·  {} leases", &[&s.label, &s.rows.len()]))
            .unwrap_or_else(|| tr("Awaiting CSV").into());
        card(ui, |ui| {
            style::section(
                ui,
                if incoming {
                    tr("Incoming inventory")
                } else {
                    tr("Current reservations")
                },
            );

            ui.add(egui::Label::new(RichText::new(caption).color(MUTED)).truncate());
            ui.add_space(5.0);
            ui.horizontal(|ui| {
                if ui.button(tr("Open CSV…")).clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .add_filter("Lease CSV", &["csv", "txt"])
                        .pick_file()
                {
                    let label = path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned();
                    let result = fs::read(path)
                        .map_err(|e| e.to_string())
                        .and_then(|bytes| self.import(incoming, label, &decode_text(bytes)));
                    if let Err(e) = result {
                        self.error = e;
                    }
                }
                if ui.button(tr("Paste…")).clicked() {
                    self.paste = Some(Paste {
                        incoming,
                        text: String::new(),
                        error: String::new(),
                    });
                }
                if !incoming
                    && appliance.session().is_some()
                    && ui
                        .add_enabled(!appliance.busy(), egui::Button::new(tr("Refresh from appliance")))
                        .clicked()
                {
                    appliance.refresh_static(ui.ctx().clone());
                }
            });
        });
    }

    pub fn show(&mut self, ui: &mut Ui, appliance: &mut crate::appliance::Appliance) {
        style::page_header(
            ui,
            tr("Inventory sync"),
            tr("Compare your inventory CSV with the reservations on the appliance, review the differences and apply them as one batch."),
        );
        if appliance.session().is_none() {
            ui.label(RichText::new(appliance.connection_status()).color(MUTED));
        }
        ui.horizontal(|ui| {
            for (i, vlan) in VLANS.iter().enumerate() {
                if ui.selectable_label(self.network == i, vlan.label).clicked() && self.network != i
                {
                    self.network = i;
                    self.query.clear();
                    self.filter = None;
                    self.detail = None;
                    self.bulk = None;
                    self.paste = None;
                    self.error.clear();
                    self.refresh();
                }
            }
        });
        ui.add_space(style::SPACE_SM);
        ui.columns(2, |cols| {
            self.source(&mut cols[0], true, appliance);
            self.source(&mut cols[1], false, appliance);
        });
        let issues = &self.ignored[self.network];
        let count = issues.iter().map(Vec::len).sum::<usize>();
        if count > 0 {
            ui.collapsing(trf("{} ignored CSV rows", &[&count]), |ui| {
                egui::ScrollArea::vertical()
                    .max_height(160.0)
                    .show(ui, |ui| {
                        for (label, lines) in
                            [tr("Incoming inventory"), tr("Current reservations")].iter().zip(issues)
                        {
                            if !lines.is_empty() {
                                ui.strong(tr(label));
                            }
                            for line in lines {
                                ui.label(line);
                            }
                        }
                    });
            });
            ui.checkbox(
                &mut self.acknowledged[self.network],
                tr("I reviewed the ignored rows. Continue with valid leases."),
            );
        }
        let mut selected = None;
        let summary = &self.books[self.network].summary;
        // An empty wrapped row would still reserve a full control height.
        if !summary.is_empty() {
            ui.horizontal_wrapped(|ui| {
                for &(status, count) in summary {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(format!("{count}  {}", tr(status.label())))
                                    .color(tint(status)),
                            )
                            .selected(self.filter == Some(status)),
                        )
                        .clicked()
                    {
                        selected = Some(status);
                    }
                }
            });
        }
        if let Some(status) = selected {
            self.filter = if self.filter == Some(status) {
                None
            } else {
                Some(status)
            };
            self.refresh();
        }
        if !self.error.is_empty() {
            style::error_banner(ui, &self.error);
        }
        ui.add_space(style::SPACE_MD);
        ui.horizontal_wrapped(|ui| {
            let book = &self.books[self.network];
            if ui
                .add_enabled(
                    book.incoming.is_some()
                        && book.existing.is_some()
                        && (count == 0 || self.acknowledged[self.network]),
                    style::primary_button(tr("Review batch…")),
                )
                .clicked()
            {
                self.bulk = Some(crate::bulk::Review::new(book, self.network));
            }
            style::section(ui, tr("Lease review"));
            ui.label(RichText::new(trf("{} rows", &[&self.visible.len()])).color(MUTED));
        });
        ui.horizontal_wrapped(|ui| {
            let changed = ui
                .add(
                    egui::TextEdit::singleline(&mut self.query)
                        .desired_width(220.0)
                        .hint_text(tr("Search name, IP or MAC")),
                )
                .changed();
            let previous = self.filter;
            egui::ComboBox::from_id_salt("status")
                .selected_text(tr(self.filter.map_or(tr("All statuses"), Status::label)))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.filter, None, tr("All statuses"));
                    for s in [
                        Status::Added,
                        Status::Conflict,
                        Status::Duplicate,
                        Status::Same,
                        Status::Missing,
                        Status::Incoming,
                        Status::Existing,
                    ] {
                        ui.selectable_value(&mut self.filter, Some(s), tr(s.label()));
                    }
                });
            if ui
                .add_enabled(
                    !self.visible.is_empty(),
                    egui::Button::new(tr("Export review…")),
                )
                .clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .set_file_name("lease-review.csv")
                    .add_filter("CSV", &["csv"])
                    .save_file()
            {
                let mut writer = csv::WriterBuilder::new()
                    .delimiter(b';')
                    .from_writer(Vec::new());
                let result = (|| -> Result<(), Box<dyn std::error::Error>> {
                    writer.write_record(["Name", "IP", "MAC", "Status"])?;
                    for &index in &self.visible {
                        let entry = &self.books[self.network].entries[index];
                        writer.write_record([
                            entry.lease.name.as_str(),
                            &entry.lease.ip.to_string(),
                            &entry.lease.mac,
                            entry.status.label(),
                        ])?;
                    }
                    fs::write(path, writer.into_inner()?)?;
                    Ok(())
                })();
                if let Err(e) = result {
                    self.error = trf("Export failed: {}", &[&e]);
                }
            }
            if changed || previous != self.filter {
                self.refresh();
            }
        });
        appliance.batch_status(ui);
        if let Some(review) = &mut self.bulk
            && let Some(decision) = review.show(ui.ctx(), appliance.batch_destination())
        {
            self.bulk = None;
            match decision {
                crate::bulk::Decision::Apply(batch) => {
                    appliance.start_batch(ui.ctx().clone(), batch)
                }
                crate::bulk::Decision::Preview(report) => appliance.record_preview(report),
                crate::bulk::Decision::Close => {}
            }
        }
        ui.add_space(5.0);
        if self.visible.is_empty() {
            style::empty_state(
                ui,
                if self.books[self.network].entries.is_empty() {
                    tr("Open or paste a lease CSV to start review.")
                } else {
                    tr("No leases match these filters.")
                },
            );
        } else {
            let mut flip = false;
            style::table(ui)
                .resizable(true)
                .column(Column::remainder().at_least(100.0).clip(true))
                .column(Column::initial(130.0))
                .column(Column::initial(160.0))
                .column(Column::initial(100.0))
                .header(style::HEADER_HEIGHT, |mut row| {
                    row.col(|ui| {
                        style::header_text(ui, tr("Device"));
                    });
                    row.col(|ui| {
                        flip = ui
                            .button(if self.descending {
                                tr("IP descending")
                            } else {
                                tr("IP ascending")
                            })
                            .clicked();
                    });
                    row.col(|ui| {
                        style::header_text(ui, tr("MAC address"));
                    });
                    row.col(|ui| {
                        style::header_text(ui, tr("Status"));
                    });
                })
                .body(|body| {
                    body.rows(style::ROW_HEIGHT, self.visible.len(), |mut row| {
                        let index = self.visible[row.index()];
                        let entry = &self.books[self.network].entries[index];
                        row.col(|ui| {
                            if ui.link(entry.lease.label()).clicked() {
                                self.detail = Some(index);
                            }
                        });
                        row.col(|ui| {
                            ui.monospace(entry.lease.ip.to_string());
                        });
                        row.col(|ui| {
                            ui.monospace(&entry.lease.mac);
                        });
                        row.col(|ui| {
                            style::status_chip(ui, kind(entry.status), tr(entry.status.label()));
                        });
                    })
                });
            if flip {
                self.descending = !self.descending;
                self.visible.reverse();
            }
        }
        let ctx = ui.ctx().clone();
        if let Some(mut paste) = self.paste.take() {
            let mut keep = true;
            let done = egui::Window::new(if paste.incoming {
                tr("Paste incoming inventory")
            } else {
                tr("Paste existing export")
            })
            .open(&mut keep)
            .show(&ctx, |ui| {
                ui.label(tr("Semicolon-separated CSV with Name, IP and MAC columns."));
                ui.add(
                    egui::TextEdit::multiline(&mut paste.text)
                        .desired_rows(9)
                        .desired_width(450.0),
                );
                if !paste.error.is_empty() {
                    style::error_banner(ui, &paste.error);
                }
                if ui.add(style::primary_button(tr("Import rows"))).clicked() {
                    match self.import(paste.incoming, tr("Pasted CSV").into(), &paste.text) {
                        Ok(()) => return true,
                        Err(e) => paste.error = e,
                    }
                }
                false
            })
            .and_then(|r| r.inner)
            .unwrap_or(false);
            if keep && !done {
                self.paste = Some(paste);
            }
        }
        if let Some(index) = self.detail {
            let entry = &self.books[self.network].entries[index];
            let mut keep = true;
            egui::Window::new(tr("Lease details"))
                .open(&mut keep)
                .show(&ctx, |ui| {
                    let display = |ui: &mut Ui, lease: &Lease| {
                        ui.strong(lease.label());
                        ui.monospace(format!("{}   {}", lease.ip, lease.mac));
                    };
                    style::status_chip(ui, kind(entry.status), tr(entry.status.label()));
                    display(ui, &entry.lease);
                    if !entry.existing.is_empty() {
                        ui.separator();
                        ui.label(tr("Matching records in existing export"));
                        for lease in &entry.existing {
                            display(ui, lease);
                        }
                    }
                });
            if !keep {
                self.detail = None;
                self.bulk = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mixed_csv_keeps_valid_rows_and_resets_only_its_vlan_acknowledgement() {
        let mut ws = Workspace {
            acknowledged: [true; VLANS.len()],
            ..Default::default()
        };
        let csv = "Name;MAC;IP\nIncomplete;\nBad MAC;xy;10.0.0.1\nGood;01-02-03-04-05-06;10.0.0.2;extra\nBad IP;01:02:03:04:05:07;bad";
        ws.import(true, "mixed".into(), csv).unwrap();
        assert_eq!(ws.books[0].entries.len(), 1);
        assert_eq!(ws.books[0].entries[0].lease.name, "Good");
        assert_eq!(ws.acknowledged, [false, true, true]);
        let errors = &ws.ignored[0][0];
        assert_eq!(errors.len(), 3);
        assert!(errors[0].contains("Line 2: Missing fields"));
        assert!(errors[1].contains("Line 3: Invalid MAC"));
        assert!(errors[2].contains("Line 5: Invalid IP"));
    }
    #[test]
    fn imports_replace_samples_atomically_and_networks_stay_independent() {
        let mut ws = Workspace::default();
        let data = "Name;MAC;IP\nLibrary;00:11:22:33:44:55;10.0.0.1";
        ws.import(true, "Inventory".into(), data).unwrap();
        assert_eq!(ws.visible.len(), 1);
        assert_eq!(ws.books[0].entries[0].status, Status::Incoming);
        assert!(ws.import(false, "Invalid".into(), "X;Y").is_err());
        assert!(ws.books[0].existing.is_none());
        ws.import(false, "Export".into(), data).unwrap();
        assert_eq!(ws.books[0].entries[0].status, Status::Same);
        assert!(ws.books[1].entries.is_empty());
    }
    #[test]
    fn non_utf8_csv_is_decoded_as_windows_1252() {
        let bytes = b"Gr\xfcn;M\xfcller \x80\x96".to_vec();
        assert_eq!(decode_text(bytes), "Grün;Müller €–");
        assert_eq!(decode_text("Grün".as_bytes().to_vec()), "Grün");
    }
}
