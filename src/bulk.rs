use crate::{
    conversion::Change,
    inventory::{Inventory, Lease, Status},
    opnsense::VLANS,
};
use eframe::egui;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

#[derive(Clone, Debug)]
pub enum Operation {
    Delete(Lease),
    Update { old: Lease, new: Lease },
    Add(Lease),
}
impl Operation {
    fn lease(&self) -> &Lease {
        match self {
            Self::Delete(row) | Self::Add(row) => row,
            Self::Update { new, .. } => new,
        }
    }
    fn verb(&self) -> &str {
        match self {
            Self::Delete(_) => "Delete",
            Self::Update { .. } => "Update",
            Self::Add(_) => "Add",
        }
    }
    fn description(&self) -> String {
        let row = self.lease();
        match self {
            Self::Update { old, .. } => trf(
                "Update {} {} {} → {} {} {}",
                &[&old.label(), &old.ip, &old.mac, &row.label(), &row.ip, &row.mac],
            ),
            _ => format!("{} {} · {} · {}", tr(self.verb()), row.label(), row.ip, row.mac),
        }
    }
    fn change(&self, network: usize) -> Change {
        let iface = VLANS[network].iface;
        let row = self.lease();
        let body = serde_json::json!({"if":iface,"ip":row.ip.to_string(),"mac":row.mac,"hostname":row.name});
        let (path, body) = match self {
            Self::Delete(_) => (
                "del_static_lease",
                serde_json::json!({"if":iface,"ip":row.ip.to_string(),"mac":row.mac}),
            ),
            Self::Update { old, .. } => {
                let mut body = body;
                body["oldmac"] = old.mac.clone().into();
                ("update_static_lease", body)
            }
            Self::Add(_) => ("add_static_lease", body),
        };
        Change {
            path,
            body,
            description: self.description(),
        }
    }
}
struct Choice {
    op: Operation,
    selected: bool,
    blockers: Vec<Lease>,
}

pub struct Review {
    network: usize,
    choices: Vec<Choice>,
    confirmed: bool,
    dry_run: bool,

    baseline: Vec<Lease>,
    pub message: String,
}
pub struct Batch {
    pub network: usize,
    pub operations: Vec<Operation>,
}
pub enum Decision {
    Preview(String),
    Close,
    Apply(Batch),
}
impl Review {
    pub fn new(book: &Inventory, network: usize) -> Self {
        let mut choices = Vec::new();
        for entry in &book.entries {
            let lease = entry.lease.clone();
            let (op, selected, blockers) = match entry.status {
                Status::Missing => (Operation::Delete(lease), false, vec![]),
                Status::Added => (Operation::Add(lease), true, vec![]),
                Status::Conflict => {
                    let (old, secondary) = entry
                        .existing
                        .split_first()
                        .expect("conflict has an existing lease");
                    (
                        Operation::Update {
                            old: old.clone(),
                            new: lease,
                        },
                        secondary.is_empty(),
                        secondary.to_vec(),
                    )
                }
                _ => continue,
            };
            choices.push(Choice {
                op,
                selected,
                blockers,
            });
        }
        Self {
            network,
            choices,
            confirmed: false,
            dry_run: true,

            baseline: book
                .existing
                .as_ref()
                .map(|s| s.rows.clone())
                .unwrap_or_default(),
            message: String::new(),
        }
    }
    fn batch(&self) -> Batch {
        let mut deleted = HashSet::new();
        let mut ops = Vec::new();
        for choice in self.choices.iter().filter(|c| c.selected) {
            let explicit = if let Operation::Delete(row) = &choice.op {
                Some(row)
            } else {
                None
            };
            for row in explicit.into_iter().chain(choice.blockers.iter()) {
                if deleted.insert(row.clone()) {
                    ops.push(Operation::Delete(row.clone()));
                }
            }
        }
        for kind in ["Update", "Add"] {
            ops.extend(
                self.choices
                    .iter()
                    .filter(|c| c.selected && c.op.verb() == kind)
                    .map(|c| c.op.clone()),
            );
        }
        Batch {
            network: self.network,
            operations: ops,
        }
    }
    pub fn show(&mut self, ctx: &egui::Context, live: Option<&str>) -> Option<Decision> {
        let mut decision = None;
        let mut open = true;
        let title = trf("Review static changes · {}", &[&VLANS[self.network].label]);
        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .default_width(630.0)
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    for verb in ["Add", "Update", "Delete"] {
                        let group = |c: &&Choice| c.op.verb() == verb && c.blockers.is_empty();
                        let count = self.choices.iter().filter(group).count();
                        let all =
                            count > 0 && self.choices.iter().filter(group).all(|c| c.selected);
                        let action = if all { "Clear: {}" } else { "Select all: {}" };
                        if ui
                            .add_enabled(count > 0, egui::Button::new(trf(action, &[&tr(verb)])))
                            .clicked()
                        {
                            for choice in &mut self.choices {
                                if choice.op.verb() == verb && choice.blockers.is_empty() {
                                    choice.selected = !all;
                                }
                            }
                            self.confirmed = false;
                            self.message.clear();
                        }
                    }
                });
                egui::ScrollArea::vertical()
                    .max_height(280.0)
                    .show(ui, |ui| {
                        for choice in &mut self.choices {
                            if ui
                                .checkbox(&mut choice.selected, choice.op.description())
                                .changed()
                            {
                                self.confirmed = false;
                                self.message.clear();
                            }
                            for row in &choice.blockers {
                                ui.colored_label(
                                    crate::style::DANGER,
                                    trf(
                                        "Selecting this update also deletes {} · {} · {}",
                                        &[&row.label(), &row.ip, &row.mac],
                                    ),
                                );
                            }
                        }
                    });
                if live.is_none() {
                    self.dry_run = true;
                    self.confirmed = false;
                }
                ui.add_enabled_ui(live.is_some(), |ui| {
                    if ui.checkbox(&mut self.dry_run, tr("Dry run")).changed() {
                        self.confirmed = false;
                        self.message.clear();
                    }
                });
                if !self.dry_run {
                    ui.label(trf(
                        "Destination: {} · {}",
                        &[&live.unwrap_or_default(), &VLANS[self.network].label],
                    ));
                    ui.checkbox(&mut self.confirmed, tr("I confirm the selected changes"));
                }
                if !self.message.is_empty() {
                    crate::style::error_banner(ui, &self.message);
                }
                let ready =
                    self.choices.iter().any(|c| c.selected) && (self.dry_run || self.confirmed);
                let label = if self.dry_run {
                    tr("Run preview")
                } else {
                    tr("Apply selected changes")
                };
                // A live apply writes to the firewall, so it gets the destructive style.
                let button = if self.dry_run {
                    crate::style::primary_button(label)
                } else {
                    crate::style::danger_button(label)
                };
                if ui.add_enabled(ready, button).clicked() {
                    let batch = self.batch();
                    match batch.validate(&self.baseline) {
                        Err(e) => self.message = e,
                        Ok(()) if self.dry_run => {
                            let lines = batch
                                .operations
                                .iter()
                                .map(|op| trf("Dry run · {}", &[&op.description()]))
                                .collect::<Vec<_>>();
                            decision = Some(Decision::Preview(format!(
                                "{}\n{}",
                                trf(
                                    "{} · {} planned changes",
                                    &[&VLANS[self.network].label, &lines.len()],
                                ),
                                lines.join("\n")
                            )));
                        }
                        Ok(()) => decision = Some(Decision::Apply(batch)),
                    }
                }
            });
        if !open {
            Some(Decision::Close)
        } else {
            decision
        }
    }
}
struct Reservations {
    rows: HashSet<Lease>,
    keys: std::collections::HashMap<String, usize>,
}
impl Reservations {
    fn new(rows: &[Lease]) -> Self {
        let mut state = Self {
            rows: HashSet::new(),
            keys: Default::default(),
        };
        for row in rows {
            state.insert(row);
        }
        state
    }
    fn keys(row: &Lease) -> [String; 3] {
        [
            // Nameless reservations must not collide with each other by name.
            if row.name.is_empty() {
                format!("nameless:{}", row.mac.to_ascii_uppercase())
            } else {
                format!("name:{}", row.name.to_lowercase())
            },
            format!("mac:{}", row.mac.to_ascii_uppercase().replace('-', ":")),
            format!("ip:{}", row.ip),
        ]
    }
    fn insert(&mut self, row: &Lease) {
        if self.rows.insert(row.clone()) {
            for key in Self::keys(row) {
                *self.keys.entry(key).or_default() += 1;
            }
        }
    }
    fn check(&self, op: &Operation) -> Result<(), String> {
        let old = match op {
            Operation::Delete(row) | Operation::Update { old: row, .. } => Some(row),
            Operation::Add(_) => None,
        };
        if let Some(old) = old {
            if !self.rows.contains(old) {
                return Err(trf(
                    "Reservation changed: {} · {}. Refresh and review again.",
                    &[&old.label(), &old.ip],
                ));
            }
            let mac = Self::keys(old)[1].clone();
            if self.keys.get(&mac) != Some(&1) {
                return Err(trf("Multiple reservations use {}.", &[&old.mac]));
            }
        }
        if matches!(op, Operation::Delete(_)) {
            return Ok(());
        }
        let previous = old.map(Self::keys);
        for key in Self::keys(op.lease()) {
            let own = usize::from(previous.as_ref().is_some_and(|keys| keys.contains(&key)));
            if self.keys.get(&key).copied().unwrap_or_default() > own {
                return Err(trf(
                    "{} conflicts with existing {}.",
                    &[&op.lease().name, &key],
                ));
            }
        }
        Ok(())
    }
    fn record(&mut self, op: &Operation) {
        if let Operation::Delete(old) | Operation::Update { old, .. } = op {
            self.rows.remove(old);
            for key in Self::keys(old) {
                *self.keys.get_mut(&key).expect("checked reservation") -= 1;
            }
        }
        if !matches!(op, Operation::Delete(_)) {
            self.insert(op.lease());
        }
    }
}
impl Batch {
    pub fn validate(&self, current: &[Lease]) -> Result<(), String> {
        let mut state = Reservations::new(current);
        for op in &self.operations {
            state.check(op)?;
            state.record(op);
        }
        Ok(())
    }
    #[cfg(test)]
    fn execute(
        &self,
        current: &[Lease],
        cancel: &AtomicBool,
        send: impl FnMut(&Change) -> Result<(), crate::opnsense::WriteFailure>,
    ) -> Vec<String> {
        let mut lines = Vec::new();
        self.execute_with_progress(current, cancel, send, |line| lines.push(line));
        lines
    }
    pub fn execute_with_progress(
        &self,
        current: &[Lease],
        cancel: &AtomicBool,
        mut send: impl FnMut(&Change) -> Result<(), crate::opnsense::WriteFailure>,
        mut report: impl FnMut(String),
    ) {
        if let Err(e) = self.validate(current) {
            report(trf("Precheck stopped batch: {}", &[&e]));
            return;
        }
        let mut state = Reservations::new(current);

        for (i, op) in self.operations.iter().enumerate() {
            if cancel.load(Ordering::Acquire) {
                report(trf(
                    "Cancelled before item {} of {}.",
                    &[&(i + 1), &self.operations.len()],
                ));
                break;
            }
            if let Err(e) = state.check(op) {
                report(trf("Skipped · {}: {}", &[&op.description(), &e]));
                continue;
            }
            let change = op.change(self.network);
            match send(&change) {
                Ok(()) => {
                    state.record(op);
                    report(trf("OK · {}", &[&change.description]));
                }
                Err(crate::opnsense::WriteFailure::Rejected(e)) => {
                    report(trf("Rejected · {}: {}", &[&change.description, &e]))
                }
                Err(crate::opnsense::WriteFailure::Uncertain(e)) => {
                    report(trf(
                        "Unconfirmed · {}: {}. {} remaining operations skipped.",
                        &[&change.description, &e, &(self.operations.len() - i - 1)],
                    ));
                    break;
                }
            }
        }
    }
}

// --- remote (IServ) batch review -------------------------------------------

#[derive(Clone)]
pub struct RemoteChoice {
    pub id: i64,
    pub verb: String,
    pub lease: Lease,
    pub old: Option<Lease>,
    pub blockers: Vec<Lease>,
    pub selected: bool,
    #[allow(dead_code)]
    pub blocked: bool,
    #[allow(dead_code)]
    pub server_description: String,
}
impl RemoteChoice {
    pub fn description(&self) -> String {
        match self.verb.as_str() {
            "iserv_add" => trf(
                "Create in IServ {} · {} · {}",
                &[&self.lease.label(), &self.lease.ip, &self.lease.mac],
            ),
            "iserv_update" => match &self.old {
                Some(old) => trf(
                    "Update in IServ {} {} {} → {} {} {}",
                    &[&old.label(), &old.ip, &old.mac, &self.lease.label(), &self.lease.ip, &self.lease.mac],
                ),
                None => trf(
                    "Update in IServ {} {} {}",
                    &[&self.lease.label(), &self.lease.ip, &self.lease.mac],
                ),
            },
            "add" => format!(
                "{} {} · {} · {}",
                tr("Add"),
                self.lease.label(),
                self.lease.ip,
                self.lease.mac
            ),
            "delete" => format!(
                "{} {} · {} · {}",
                tr("Delete"),
                self.lease.label(),
                self.lease.ip,
                self.lease.mac
            ),
            _ => match &self.old {
                Some(old) => trf(
                    "Update {} {} {} → {} {} {}",
                    &[
                        &old.label(),
                        &old.ip,
                        &old.mac,
                        &self.lease.label(),
                        &self.lease.ip,
                        &self.lease.mac,
                    ],
                ),
                None => format!(
                    "{} {} · {} · {}",
                    tr("Update"),
                    self.lease.label(),
                    self.lease.ip,
                    self.lease.mac
                ),
            },
        }
    }
}
pub struct RemoteReview {
    pub network: usize,
    pub label: String,
    pub ignored: Vec<String>,
    pub choices: Vec<RemoteChoice>,
    pub adds: u64,
    pub updates: u64,
    pub deletes: u64,
    pub confirmed: bool,
    pub dry_run: bool,
    pub message: String,
}
pub enum RemoteDecision {
    Preview { selected: Vec<i64> },
    Apply { selected: Vec<i64> },
    Close,
}
impl RemoteReview {
    pub fn from_prepare(
        network: usize,
        fallback_label: &str,
        response: &serde_json::Value,
    ) -> Result<Self, String> {
        let rows = response["choices"]
            .as_array()
            .ok_or_else(|| tr("Unexpected IServ response. Check the IServ address.").to_owned())?;
        let mut choices = Vec::new();
        for row in rows {
            let verb = row["verb"].as_str().unwrap_or("");
            if !matches!(verb, "add" | "update" | "delete" | "iserv_add" | "iserv_update") {
                continue;
            }
            let id = row["id"]
                .as_i64()
                .or_else(|| row["id"].as_str().and_then(|s| s.parse().ok()))
                .ok_or_else(|| tr("Unexpected IServ response. Check the IServ address.").to_owned())?;
            let lease = crate::remote::parse_api_lease(&row["lease"])
                .ok_or_else(|| tr("Unexpected IServ response. Check the IServ address.").to_owned())?;
            let old = row["old"].as_object().and_then(|_| crate::remote::parse_api_lease(&row["old"]));
            let blockers = crate::remote::parse_api_lease_list(&row["blockers"]);
            choices.push(RemoteChoice {
                id,
                verb: verb.to_owned(),
                lease,
                old,
                blockers,
                selected: row["selected"].as_bool().unwrap_or(verb == "add"),
                blocked: row["blocked"].as_bool().unwrap_or(false),
                server_description: row["description"].as_str().unwrap_or("").to_owned(),
            });
        }
        let ignored = response["ignored"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect())
            .unwrap_or_default();
        let label = response["label"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_label)
            .to_owned();
        Ok(Self {
            network,
            label,
            ignored,
            choices,
            adds: response["adds"].as_u64().unwrap_or(0),
            updates: response["updates"].as_u64().unwrap_or(0),
            deletes: response["deletes"].as_u64().unwrap_or(0),
            confirmed: false,
            dry_run: true,
            message: String::new(),
        })
    }
    fn selected_ids(&self) -> Vec<i64> {
        self.choices.iter().filter(|c| c.selected).map(|c| c.id).collect()
    }
    /// A TFK update and an IServ update of the same device are opposite directions.
    fn partner(&self, index: usize) -> Option<usize> {
        let tfk_mac = |c: &RemoteChoice| match c.verb.as_str() {
            "update" => c.old.as_ref().map(|old| old.mac.to_lowercase()),
            "iserv_update" => Some(c.lease.mac.to_lowercase()),
            _ => None,
        };
        let mac = tfk_mac(&self.choices[index])?;
        let verb = &self.choices[index].verb;
        self.choices
            .iter()
            .position(|c| c.verb != *verb && tfk_mac(c).as_ref() == Some(&mac))
    }
    fn select(&mut self, index: usize, selected: bool) {
        self.choices[index].selected = selected;
        if selected && let Some(other) = self.partner(index) {
            self.choices[other].selected = false;
        }
    }
    /// Choice indices in display order: an IServ update sits right under its TFK update.
    fn rows(&self) -> Vec<(usize, bool)> {
        let mut rows = Vec::new();
        for (i, c) in self.choices.iter().enumerate() {
            match (c.verb.as_str(), self.partner(i)) {
                ("iserv_update", Some(_)) => {}
                ("update", Some(other)) => rows.extend([(i, false), (other, true)]),
                _ => rows.push((i, false)),
            }
        }
        rows
    }
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        live: Option<&str>,
    ) -> Option<RemoteDecision> {
        let mut decision = None;
        let mut open = true;
        let title = trf("Review static changes · {}", &[&VLANS[self.network].label]);
        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .default_width(630.0)
            .show(ctx, |ui| {
                if !self.ignored.is_empty() {
                    ui.label(
                        egui::RichText::new(trf(
                            "{} ignored CSV rows",
                            &[&self.ignored.len()],
                        ))
                        .color(crate::style::WARNING),
                    );
                }
                ui.horizontal_wrapped(|ui| {
                    for verb in ["add", "update", "delete", "iserv_add", "iserv_update"] {
                        if verb.starts_with("iserv_") && !self.choices.iter().any(|c| c.verb == verb) {
                            continue;
                        }
                        let group = |c: &&RemoteChoice| c.verb == verb && c.blockers.is_empty();
                        let count = self.choices.iter().filter(group).count();
                        let all = count > 0 && self.choices.iter().filter(group).all(|c| c.selected);
                        let label = match verb {
                            "add" => tr("Add"),
                            "update" => tr("Update"),
                            "iserv_add" => tr("Create in IServ"),
                            "iserv_update" => tr("Update in IServ"),
                            _ => tr("Delete"),
                        };
                        let action = if all { "Clear: {}" } else { "Select all: {}" };
                        if ui
                            .add_enabled(count > 0, egui::Button::new(trf(action, &[&label])))
                            .clicked()
                        {
                            for i in 0..self.choices.len() {
                                if self.choices[i].verb == verb && self.choices[i].blockers.is_empty() {
                                    self.select(i, !all);
                                }
                            }
                            self.confirmed = false;
                            self.message.clear();
                        }
                    }
                });
                ui.label(
                    egui::RichText::new(trf(
                        "{} · {} planned changes",
                        &[
                            &self.label,
                            &(self.adds
                                + self.updates
                                + self.deletes
                                + self.choices.iter().filter(|c| c.verb.starts_with("iserv_")).count() as u64),
                        ],
                    ))
                    .color(crate::style::MUTED),
                );
                egui::ScrollArea::vertical()
                    .max_height(280.0)
                    .show(ui, |ui| {
                        for (i, nested) in self.rows() {
                            let description = self.choices[i].description();
                            let mut selected = self.choices[i].selected;
                            let changed = ui
                                .horizontal(|ui| {
                                    if nested {
                                        ui.add_space(24.0);
                                    }
                                    ui.checkbox(&mut selected, description).changed()
                                })
                                .inner;
                            if changed {
                                self.select(i, selected);
                                self.confirmed = false;
                                self.message.clear();
                            }
                            for row in &self.choices[i].blockers {
                                ui.colored_label(
                                    crate::style::DANGER,
                                    trf(
                                        "Selecting this update also deletes {} · {} · {}",
                                        &[&row.label(), &row.ip, &row.mac],
                                    ),
                                );
                            }
                        }
                    });
                if live.is_none() {
                    self.dry_run = true;
                    self.confirmed = false;
                }
                ui.add_enabled_ui(live.is_some(), |ui| {
                    if ui.checkbox(&mut self.dry_run, tr("Dry run")).changed() {
                        self.confirmed = false;
                        self.message.clear();
                    }
                });
                if !self.dry_run {
                    ui.label(trf(
                        "Destination: {} · {}",
                        &[&live.unwrap_or_default(), &VLANS[self.network].label],
                    ));
                    ui.checkbox(&mut self.confirmed, tr("I confirm the selected changes"));
                }
                if !self.message.is_empty() {
                    crate::style::error_banner(ui, &self.message);
                }
                let ready = self.choices.iter().any(|c| c.selected)
                    && (self.dry_run || self.confirmed);
                let label = if self.dry_run {
                    tr("Run preview")
                } else {
                    tr("Apply selected changes")
                };
                let button = if self.dry_run {
                    crate::style::primary_button(label)
                } else {
                    crate::style::danger_button(label)
                };
                if ui.add_enabled(ready, button).clicked() {
                    let selected = self.selected_ids();
                    decision = Some(if self.dry_run {
                        RemoteDecision::Preview { selected }
                    } else {
                        RemoteDecision::Apply { selected }
                    });
                }
            });
        if !open {
            Some(RemoteDecision::Close)
        } else {
            decision
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{inventory::Source, opnsense::WriteFailure};
    fn lease(n: u8) -> Lease {
        Lease {
            name: format!("device-{n}"),
            ip: [10, 0, 1, n].into(),
            mac: format!("02:00:00:00:00:{n:02X}"),
        }
    }
    #[test]
    fn remote_iserv_choice_is_nested_and_exclusive() {
        let row = |ip: &str| serde_json::json!({"name": "pc", "ip": ip, "mac": "02:00:00:00:00:01"});
        let response = serde_json::json!({"choices": [
            {"id": 0, "verb": "update", "lease": row("10.0.1.2"), "old": row("10.0.1.1"), "selected": true},
            {"id": 1, "verb": "add", "lease": row("10.0.1.9")},
            {"id": 2, "verb": "iserv_update", "lease": row("10.0.1.1"), "old": row("10.0.1.2"), "selected": false},
        ]});
        let mut review = RemoteReview::from_prepare(1, "x", &response).unwrap();
        assert_eq!(review.rows(), [(0, false), (2, true), (1, false)]);
        review.select(2, true);
        assert_eq!(review.selected_ids(), [1, 2]);
        review.select(0, true);
        assert_eq!(review.selected_ids(), [0, 1]);
    }
    fn review() -> (Review, Vec<Lease>) {
        let first = lease(1);
        let second = lease(2);
        let third = lease(3);
        let mut updated = first.clone();
        updated.ip = second.ip;
        let existing = vec![first, second, third];
        let source = |rows| {
            Some(Source {
                label: "Fixture".into(),
                rows,
            })
        };
        let mut book = Inventory {
            existing: source(existing.clone()),
            incoming: source(vec![updated, lease(4)]),
            ..Inventory::default()
        };
        book.rebuild();
        (Review::new(&book, 1), existing)
    }
    #[test]
    #[ignore = "writes and removes a disposable green reservation; requires an explicitly supplied unused TFK_TEST_RESERVATION_IP"]
    fn live_disposable_reservation_roundtrip() {
        let ip = std::env::var("TFK_TEST_RESERVATION_IP")
            .expect("explicit test IP")
            .parse()
            .unwrap();
        let (start, end, _) = crate::profile::green_range();
        assert!(
            (start.parse::<std::net::Ipv4Addr>().unwrap()..=end.parse().unwrap()).contains(&ip)
        );
        let id = uuid::Uuid::new_v4().simple().to_string();
        let lease = Lease {
            ip,
            name: format!("tfk-test-{}", &id[..10]),
            mac: format!(
                "02:{}:{}:{}:{}:{}",
                &id[..2],
                &id[2..4],
                &id[4..6],
                &id[6..8],
                &id[8..10]
            )
            .to_uppercase(),
        };
        let saved = crate::profile::Saved::load().expect("installed profile");
        let s = crate::opnsense::Session::login(
            &saved.address,
            &saved.username,
            &saved.password().unwrap(),
            saved.certificate.as_deref(),
        )
        .unwrap();
        let before = s.reservation_snapshot().unwrap();
        let fresh = s.dynamic_leases().unwrap();
        assert!(
            !before
                .managed
                .iter()
                .flatten()
                .chain(&before.other)
                .any(|l| l.ip == ip || l.name == lease.name || l.mac == lease.mac)
                && !fresh
                    .iter()
                    .any(|d| d.ip == ip.to_string() || d.name == lease.name || d.mac == lease.mac),
            "Candidate already occupied; no write sent"
        );
        eprintln!(
            "Testing temporary reservation {} {} {} on lan",
            lease.name, lease.ip, lease.mac
        );
        let create = s.apply_reservation(&Operation::Add(lease.clone()).change(0));
        let mut observed = false;
        for _ in 0..5 {
            if s.reservation_snapshot()
                .is_ok_and(|snap| snap.managed[0].contains(&lease))
            {
                observed = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        assert!(
            observed,
            "Could not confirm exact created record; inspect printed identity: {create:?}"
        );
        let deletion = s.apply_reservation(&Operation::Delete(lease.clone()).change(0));
        for _ in 0..5 {
            if let Ok(after) = s.reservation_snapshot()
                && !after
                    .managed
                    .iter()
                    .flatten()
                    .chain(&after.other)
                    .any(|l| l.ip == ip || l.mac == lease.mac || l.name == lease.name)
            {
                eprintln!(
                    "Verified created record and its removal; green count {} before, {} after.",
                    before.managed[0].len(),
                    after.managed[0].len()
                );
                assert!(
                    create.is_ok() && deletion.is_ok(),
                    "Unexpected response despite confirmed changes: {create:?}, {deletion:?}"
                );
                return;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        panic!("Cleanup not confirmed: {deletion:?}");
    }
    #[test]
    fn only_selected_conflicts_force_deletions_before_updates() {
        let (mut review, existing) = review();
        assert_eq!(review.batch().operations.len(), 1);
        for c in &mut review.choices {
            c.selected = true;
        }
        let batch = review.batch();
        for (network, vlan) in VLANS.iter().enumerate() {
            let paths: Vec<_> = batch
                .operations
                .iter()
                .map(|op| {
                    let change = op.change(network);
                    assert_eq!(change.body["if"], vlan.iface);
                    if change.path == "del_static_lease" {
                        assert!(change.body.get("hostname").is_none());
                    }
                    if change.path == "update_static_lease" {
                        assert_eq!(change.body["oldmac"], lease(1).mac);
                    }
                    change.path
                })
                .collect();
            assert_eq!(
                paths,
                [
                    "del_static_lease",
                    "del_static_lease",
                    "update_static_lease",
                    "add_static_lease"
                ]
            );
        }
        assert!(batch.validate(&existing).is_ok());
    }
    #[test]
    fn failed_prerequisite_skips_dependent_update_but_independent_add_runs() {
        let (mut review, existing) = review();
        for c in &mut review.choices {
            c.selected = !matches!(c.op, Operation::Delete(_));
        }
        let mut sent = Vec::new();
        let log = review
            .batch()
            .execute(&existing, &AtomicBool::new(false), |change| {
                sent.push(change.path);
                if change.path == "del_static_lease" {
                    Err(WriteFailure::Rejected("validation_failed".into()))
                } else {
                    Ok(())
                }
            });
        assert_eq!(sent, ["del_static_lease", "add_static_lease"]);
        assert!(log[1].starts_with("Skipped"));
        assert!(log[2].starts_with("OK"));
    }
    #[test]
    fn stale_snapshot_cancellation_and_unconfirmed_writes_stop_dispatch() {
        let batch = Batch {
            network: 0,
            operations: vec![Operation::Delete(lease(1)), Operation::Add(lease(2))],
        };
        let cancel = AtomicBool::new(false);
        let log = batch.execute(&[], &cancel, |_| panic!("stale snapshot sent a write"));
        assert!(log[0].starts_with("Precheck"));
        let log = batch.execute(&[lease(1)], &cancel, |_| {
            Err(WriteFailure::Uncertain("timeout".into()))
        });
        assert_eq!(log.len(), 1);
        let log = batch.execute(&[lease(1)], &cancel, |_| {
            cancel.store(true, Ordering::Release);
            Ok(())
        });
        assert!(log[1].starts_with("Cancelled"));
    }
}
