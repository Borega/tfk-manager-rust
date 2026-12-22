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

#[derive(Clone, Debug)]
pub struct RemoteInput {
    pub source: String,
    pub text: Option<String>,
    pub text_b64: Option<String>,
    pub label: Option<String>,
}
impl RemoteInput {
    pub fn body(&self, network: usize) -> serde_json::Value {
        let mut body = serde_json::json!({"network": network, "source": self.source});
        if let Some(text) = &self.text {
            body["text"] = text.clone().into();
        }
        if let Some(text_b64) = &self.text_b64 {
            body["text_b64"] = text_b64.clone().into();
        }
        if let Some(label) = &self.label {
            body["label"] = label.clone().into();
        }
        body
    }
}

#[derive(Clone, Default)]
struct RemoteMeta {
    incoming_label: String,
    incoming_count: usize,
    incoming_filtered: usize,
    existing_label: String,
    existing_count: usize,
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
    remote_inputs: [Option<RemoteInput>; VLANS.len()],
    remote_meta: [Option<RemoteMeta>; VLANS.len()],
    remote_review: Option<crate::bulk::RemoteReview>,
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
            remote_inputs: Default::default(),
            remote_meta: Default::default(),
            remote_review: None,
        };
        ws.refresh();
        ws
    }
}
impl Workspace {
    pub fn reviewing(&self) -> bool {
        self.bulk.is_some()
            || self.remote_review.is_some()
            || self.paste.is_some()
            || self.detail.is_some()
    }
    pub fn clear_remote_compare(&mut self) {
        for i in 0..VLANS.len() {
            if self.remote_meta[i].is_some() {
                self.books[i] = Inventory::default();
                self.ignored[i] = Default::default();
                self.acknowledged[i] = false;
            }
        }
        self.remote_review = None;
        self.remote_inputs = Default::default();
        self.remote_meta = Default::default();
        self.refresh();
    }
    pub fn discard_remote_review(&mut self) {
        self.remote_review = None;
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
        self.clear_remote_compare();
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
        self.remote_review = None;
        self.error.clear();
        self.refresh();
    }
    fn start_remote_compare(
        &mut self,
        ctx: &egui::Context,
        appliance: &mut crate::appliance::Appliance,
        input: RemoteInput,
    ) {
        self.remote_inputs[self.network] = Some(input.clone());
        self.acknowledged[self.network] = false;
        self.detail = None;
        self.bulk = None;
        self.remote_review = None;
        self.error.clear();
        let book = &mut self.books[self.network];
        book.incoming = None;
        book.existing = None;
        book.entries.clear();
        book.summary.clear();
        self.remote_meta[self.network] = None;
        self.ignored[self.network] = Default::default();
        self.query.clear();
        self.filter = None;
        self.refresh();
        appliance.remote_compare(ctx.clone(), self.network, input);
    }
    pub fn apply_remote_compare(
        &mut self,
        network: usize,
        result: Result<serde_json::Value, crate::remote::RemoteError>,
    ) {
        let v = match result {
            Ok(v) => v,
            Err(e) => {
                self.error = e.user_message();
                return;
            }
        };
        let mut entries = Vec::new();
        if let Some(rows) = v["entries"].as_array() {
            for row in rows {
                let Some(lease) = crate::remote::parse_api_lease(&row["lease"]) else {
                    self.error = tr("Unexpected IServ response. Check the IServ address.").into();
                    return;
                };
                let status = match row["status"].as_str().unwrap_or("") {
                    "added" => Status::Added,
                    "conflict" => Status::Conflict,
                    "duplicate" => Status::Duplicate,
                    "missing" => Status::Missing,
                    "same" => Status::Same,
                    "incoming" => Status::Incoming,
                    "existing" => Status::Existing,
                    _ => {
                        self.error = tr("Unexpected IServ response. Check the IServ address.").into();
                        return;
                    }
                };
                let matches = crate::remote::parse_api_lease_list(&row["matches"]);
                entries.push(crate::inventory::Entry::from_remote(&lease, status, matches));
            }
        } else {
            self.error = tr("Unexpected IServ response. Check the IServ address.").into();
            return;
        }
        let input_label = self.remote_inputs[network].as_ref().and_then(|i| i.label.clone());
        let incoming_label = v["incoming"]["label"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or(input_label)
            .unwrap_or_else(|| {
                if self
                    .remote_inputs[network]
                    .as_ref()
                    .is_some_and(|i| i.source == "iserv")
                {
                    "IServ".into()
                } else {
                    "CSV".into()
                }
            });
        let existing_label = v["existing"]["label"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("OPNsense")
            .to_owned();
        let incoming_count = v["incoming"]["count"]
            .as_u64()
            .map(|n| n as usize)
            .unwrap_or(entries.len());
        let incoming_filtered = v["incoming"]["filtered"].as_u64().unwrap_or(0) as usize;
        let existing_count = v["existing"]["count"]
            .as_u64()
            .map(|n| n as usize)
            .unwrap_or_else(|| {
                entries
                    .iter()
                    .filter(|e| matches!(e.status, Status::Missing | Status::Existing))
                    .count()
            });
        let ignored: Vec<String> = v["ignored"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
            .unwrap_or_default();
        self.ignored[network][0] = ignored;
        self.ignored[network][1].clear();
        self.acknowledged[network] = false;
        {
            let book = &mut self.books[network];
            book.apply_remote(entries, incoming_label.clone(), existing_label.clone());
        }
        self.remote_meta[network] = Some(RemoteMeta {
            incoming_label,
            incoming_count,
            incoming_filtered,
            existing_label,
            existing_count,
        });
        self.detail = None;
        self.bulk = None;
        self.remote_review = None;
        self.error.clear();
        self.refresh();
    }
    pub fn apply_remote_prepared(
        &mut self,
        network: usize,
        result: Result<serde_json::Value, crate::remote::RemoteError>,
    ) {
        match result {
            Ok(v) => match crate::bulk::RemoteReview::from_prepare(network, VLANS[network].label, &v) {
                Ok(review) => {
                    if !review.ignored.is_empty() {
                        self.ignored[network][0] = review.ignored.clone();
                    }
                    self.remote_review = Some(review);
                    self.bulk = None;
                    self.error.clear();
                }
                Err(e) => self.error = e,
            },
            Err(e) => self.error = e.user_message(),
        }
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
        let remote = appliance.session().is_some_and(|s| s.is_remote());
        let caption = if remote && let Some(meta) = &self.remote_meta[self.network] {
            if incoming {
                let mut text = trf(
                    "{}  ·  {} leases",
                    &[&meta.incoming_label, &meta.incoming_count],
                );
                if meta.incoming_filtered > 0 {
                    text.push_str(" · ");
                    text.push_str(&trf("{} filtered", &[&meta.incoming_filtered]));
                }
                text
            } else {
                trf(
                    "{}  ·  {} leases",
                    &[&meta.existing_label, &meta.existing_count],
                )
            }
        } else {
            let book = &self.books[self.network];
            let source = if incoming {
                &book.incoming
            } else {
                &book.existing
            };
            source
                .as_ref()
                .map(|s| trf("{}  ·  {} leases", &[&s.label, &s.rows.len()]))
                .unwrap_or_else(|| tr("Awaiting CSV").into())
        };
        let mut open_action: Option<RemoteInput> = None;
        let mut refresh_existing = false;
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
            ui.horizontal_wrapped(|ui| {
                if incoming || !remote {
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
                        if remote {
                            match fs::read(&path) {
                                Ok(bytes) => {
                                    open_action = Some(RemoteInput {
                                        source: "csv".into(),
                                        text: None,
                                        text_b64: Some(crate::remote::base64_encode(&bytes)),
                                        label: Some(label),
                                    });
                                }
                                Err(e) => self.error = e.to_string(),
                            }
                        } else {
                            let result = fs::read(path)
                                .map_err(|e| e.to_string())
                                .and_then(|bytes| self.import(incoming, label, &decode_text(bytes)));
                            if let Err(e) = result {
                                self.error = e;
                            }
                        }
                    }
                    if ui.button(tr("Paste…")).clicked() {
                        self.paste = Some(Paste {
                            incoming,
                            text: String::new(),
                            error: String::new(),
                        });
                    }
                }
                if remote && incoming && ui.button(tr("Import from IServ")).clicked() {
                    open_action = Some(RemoteInput {
                        source: "iserv".into(),
                        text: None,
                        text_b64: None,
                        label: None,
                    });
                }
                if !incoming
                    && appliance.session().is_some()
                    && ui
                        .add_enabled(!appliance.busy(), egui::Button::new(tr("Refresh from appliance")))
                        .clicked()
                {
                    if remote && self.remote_inputs[self.network].is_some() {
                        refresh_existing = true;
                    } else {
                        appliance.refresh_static(ui.ctx().clone());
                    }
                }
            });
        });
        if let Some(input) = open_action {
            self.start_remote_compare(ui.ctx(), appliance, input);
        }
        if refresh_existing
            && let Some(input) = self.remote_inputs[self.network].clone()
        {
            self.start_remote_compare(ui.ctx(), appliance, input);
        }
    }

    pub fn show(&mut self, ui: &mut Ui, appliance: &mut crate::appliance::Appliance) {
        let remote_session = appliance.session().is_some_and(|s| s.is_remote());
        style::page_header(
            ui,
            tr("Inventory sync"),
            tr("Compare your inventory CSV with the reservations on the appliance, review the differences and apply them as one batch."),
        );
        if appliance.session().is_none() {
            ui.label(RichText::new(appliance.connection_status()).color(MUTED));
        }
        ui.horizontal(|ui| {
            let available = appliance.available();
            if !available[self.network] {
                self.network = available.iter().position(|&a| a).unwrap_or(0);
                self.refresh();
            }
            for (i, vlan) in VLANS.iter().enumerate().filter(|&(i, _)| available[i]) {
                if ui.selectable_label(self.network == i, vlan.label).clicked() && self.network != i
                {
                    self.network = i;
                    self.query.clear();
                    self.filter = None;
                    self.detail = None;
                    self.bulk = None;
                    self.remote_review = None;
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
            let can_review = book.incoming.is_some()
                && book.existing.is_some()
                && self.remote_inputs[self.network].is_some()
                && (count == 0 || self.acknowledged[self.network]);
            if ui
                .add_enabled(can_review, style::primary_button(tr("Review batch…")))
                .clicked()
            {
                if remote_session {
                    if let Some(input) = self.remote_inputs[self.network].clone() {
                        appliance.remote_prepare(ui.ctx().clone(), self.network, input);
                    }
                } else {
                    self.bulk = Some(crate::bulk::Review::new(book, self.network));
                }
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
        let remote_decision = if let Some(review) = &mut self.remote_review {
            review
                .show(ui.ctx(), appliance.batch_destination())
                .map(|decision| (decision, review.label.clone()))
        } else {
            None
        };
        if let Some((decision, label)) = remote_decision {
            match decision {
                crate::bulk::RemoteDecision::Close => self.remote_review = None,
                crate::bulk::RemoteDecision::Preview { selected } => {
                    self.remote_review = None;
                    appliance.remote_batch_preview(ui.ctx().clone(), label, selected);
                }
                crate::bulk::RemoteDecision::Apply { selected } => {
                    self.remote_review = None;
                    appliance.remote_batch_apply(ui.ctx().clone(), label, selected);
                }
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
            let mut done = false;
            let mut remote_paste: Option<(usize, RemoteInput)> = None;
            egui::Window::new(if paste.incoming {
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
                    if remote_session && paste.incoming {
                        remote_paste = Some((
                            self.network,
                            RemoteInput {
                                source: "csv".into(),
                                text: Some(paste.text.clone()),
                                text_b64: None,
                                label: None,
                            },
                        ));
                        done = true;
                    } else {
                        match self.import(paste.incoming, tr("Pasted CSV").into(), &paste.text) {
                            Ok(()) => done = true,
                            Err(e) => paste.error = e,
                        }
                    }
                }
            });
            if keep && !done {
                self.paste = Some(paste);
            }
            if let Some((network, input)) = remote_paste
                && network == self.network
            {
                self.start_remote_compare(&ctx, appliance, input);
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
