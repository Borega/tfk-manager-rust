//! Address pool usage per VLAN: current use, the all-time peak with its date, and an
//! append-only sample log (`usage.csv`) that can be exported as evidence.
use crate::inventory::Lease;
use crate::opnsense::{Dynamic, VLANS};
use crate::style::{self, Kind};
use eframe::egui::{self, RichText, Ui};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

const FILE: &str = "pools.json";
const LOG: &str = "usage.csv";
const LOG_HEADER: &str = "Time;Network;Used;Capacity;Static;Dynamic;StaticHandedOutAsDynamic\n";

#[derive(Clone, Default)]
pub struct Pool {
    pub start: String,
    pub end: String,
    pub peak: u64,
    pub peak_at: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub struct Usage {
    pub capacity: u64,
    pub used: u64,
    pub statics: u64,
    pub dynamic: u64,
    /// Dynamic leases on an address reserved for a different MAC.
    pub clashes: u64,
}
impl Usage {
    pub fn percent(&self) -> u64 {
        (self.used * 100).checked_div(self.capacity).unwrap_or(0)
    }
    pub fn kind(&self) -> Kind {
        match self.percent() {
            95.. => Kind::Danger,
            85.. => Kind::Warning,
            _ => Kind::Success,
        }
    }
}

pub fn parse_range(start: &str, end: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let (s, e) = (start.trim().parse().ok()?, end.trim().parse().ok()?);
    (s <= e).then_some((s, e))
}

/// ISC binding states that do not hold an address.
fn holds_address(status: &str) -> bool {
    !matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "free" | "expired" | "released" | "reset" | "backup"
    )
}

pub fn usage(range: (Ipv4Addr, Ipv4Addr), statics: &[Lease], dynamic: &[&Dynamic]) -> Usage {
    let inside = |ip: &Ipv4Addr| (range.0..=range.1).contains(ip);
    let reserved: HashMap<Ipv4Addr, &str> = statics
        .iter()
        .filter(|l| inside(&l.ip))
        .map(|l| (l.ip, l.mac.as_str()))
        .collect();
    let mut used: HashSet<Ipv4Addr> = reserved.keys().copied().collect();
    let (mut dyn_count, mut clashes) = (0, 0);
    for d in dynamic.iter().filter(|d| holds_address(&d.status)) {
        let Ok(ip) = d.ip.parse::<Ipv4Addr>() else {
            continue;
        };
        if !inside(&ip) {
            continue;
        }
        dyn_count += 1;
        if reserved
            .get(&ip)
            .is_some_and(|mac| !mac.eq_ignore_ascii_case(&d.mac))
        {
            clashes += 1;
        }
        used.insert(ip);
    }
    Usage {
        capacity: u64::from(u32::from(range.1)) - u64::from(u32::from(range.0)) + 1,
        used: used.len() as u64,
        statics: reserved.len() as u64,
        dynamic: dyn_count,
        clashes,
    }
}

/// Grünes Netz and BYOD need a range for usage statistics; Peripherie is optional.
pub const REQUIRED: usize = 2;

#[derive(Default)]
pub struct Pools {
    pub pools: [Pool; VLANS.len()],
    pub usage: [Option<Usage>; VLANS.len()],
    /// First time any sample was recorded; the peak only covers time since then.
    pub since: String,
    logged: [Option<Usage>; VLANS.len()],
    edit: [(String, String); VLANS.len()],
    pub message: String,
    /// Demo mode keeps everything in memory.
    pub demo: bool,
}

impl Pools {
    pub fn load() -> Self {
        let mut p = Self::default();
        let saved = crate::profile::read_own(FILE).unwrap_or(Value::Null);
        if let Some(rows) = saved["pools"].as_array() {
            for (pool, row) in p.pools.iter_mut().zip(rows) {
                *pool = Pool {
                    start: row["start"].as_str().unwrap_or("").into(),
                    end: row["end"].as_str().unwrap_or("").into(),
                    peak: row["peak"].as_u64().unwrap_or(0),
                    peak_at: row["peakAt"].as_str().unwrap_or("").into(),
                };
            }
            p.since = saved["since"].as_str().unwrap_or("").into();
        } else {
            // Older native and legacy builds stored only the Grünes Netz range.
            let (start, end, peak) = crate::profile::legacy_green_range();
            p.pools[0] = Pool { start, end, peak, peak_at: String::new() };
        }
        p.edit = std::array::from_fn(|i| (p.pools[i].start.clone(), p.pools[i].end.clone()));
        p
    }
    fn save(&self) -> Result<(), String> {
        if self.demo {
            return Ok(());
        }
        let rows: Vec<_> = self
            .pools
            .iter()
            .map(|p| json!({"start":p.start,"end":p.end,"peak":p.peak,"peakAt":p.peak_at}))
            .collect();
        crate::profile::write(FILE, &json!({"since":self.since,"pools":rows}))
    }
    /// Recompute from a complete lease refresh; record new peaks and changed samples.
    pub fn update(&mut self, statics: &[Vec<Lease>; VLANS.len()], dynamic: &[Dynamic]) {
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
        let mut changed = false;
        let mut lines = String::new();
        for (i, vlan) in VLANS.iter().enumerate() {
            let pool = &mut self.pools[i];
            let rows: Vec<_> = dynamic.iter().filter(|d| d.iface == vlan.label).collect();
            let u = parse_range(&pool.start, &pool.end).map(|r| usage(r, &statics[i], &rows));
            self.usage[i] = u;
            let Some(u) = u else { continue };
            if u.used > pool.peak || pool.peak_at.is_empty() && u.used == pool.peak {
                pool.peak = u.used;
                pool.peak_at.clone_from(&now);
                changed = true;
            }
            if self.logged[i] != Some(u) {
                self.logged[i] = Some(u);
                lines.push_str(&format!(
                    "{now};{};{};{};{};{};{}\n",
                    vlan.label, u.used, u.capacity, u.statics, u.dynamic, u.clashes
                ));
            }
        }
        if !lines.is_empty() && !self.demo {
            if self.since.is_empty() {
                self.since.clone_from(&now);
                changed = true;
            }
            if let Err(e) = crate::profile::append_own(LOG, LOG_HEADER, &lines) {
                self.message = format!("Could not record usage: {e}");
            }
        }
        if changed && let Err(e) = self.save() {
            self.message = e;
        }
    }
    pub fn missing_required(&self) -> bool {
        self.pools[..REQUIRED]
            .iter()
            .any(|p| parse_range(&p.start, &p.end).is_none())
    }
    pub fn set_edit(&mut self, i: usize, start: String, end: String) {
        self.edit[i] = (start, end);
    }
    pub fn ranges_form(&mut self, ui: &mut Ui) {
        style::form_grid("pool-ranges").show(ui, |ui| {
            for (i, vlan) in VLANS.iter().enumerate() {
                ui.label(if i < REQUIRED {
                    format!("{} *", vlan.label)
                } else {
                    vlan.label.to_owned()
                });
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.edit[i].0).desired_width(120.0).hint_text("10.0.0.10"));
                    ui.label("–");
                    ui.add(egui::TextEdit::singleline(&mut self.edit[i].1).desired_width(120.0).hint_text("10.0.0.250"));
                });
                ui.end_row();
            }
        });
    }
    pub fn clear(&mut self) {
        self.usage = Default::default();
    }
    /// The fullest pool, for the status bar.
    pub fn fullest(&self) -> Option<(&'static str, Usage)> {
        VLANS
            .iter()
            .zip(&self.usage)
            .filter_map(|(v, u)| Some((v.label, (*u)?)))
            .max_by_key(|(_, u)| u.percent())
    }

    pub fn ui(&mut self, ui: &mut Ui) {
        style::section(ui, crate::i18n::tr("Address pool usage"));
        let mut any = false;
        for (i, vlan) in VLANS.iter().enumerate() {
            let pool = &self.pools[i];
            let Some(u) = self.usage[i] else { continue };
            any = true;
            ui.add_space(style::SPACE_SM);
            ui.horizontal(|ui| {
                ui.label(RichText::new(vlan.label).strong());
                ui.label(
                    RichText::new(crate::i18n::trf(
                        "{} of {} addresses in use ({}%)",
                        &[&u.used, &u.capacity, &u.percent()],
                    ))
                    .size(18.0)
                    .strong()
                    .color(style::kind_color(u.kind())),
                );
            });
            ui.add(
                egui::ProgressBar::new(u.used as f32 / u.capacity.max(1) as f32)
                    .fill(style::kind_color(u.kind()))
                    .desired_height(10.0),
            );
            ui.label(
                RichText::new(crate::i18n::trf(
                    "{} static · {} dynamic · {} free · range {} – {}",
                    &[&u.statics, &u.dynamic, &(u.capacity - u.used.min(u.capacity)), &pool.start, &pool.end],
                ))
                .color(style::MUTED),
            );
            if u.clashes > 0 {
                ui.colored_label(
                    style::DANGER,
                    crate::i18n::trf(
                        "{} reserved addresses are handed out dynamically to other devices.",
                        &[&u.clashes],
                    ),
                );
            }
            if pool.peak > 0 {
                ui.label(crate::i18n::trf(
                    "All-time peak: {} of {} on {}",
                    &[&pool.peak, &u.capacity, &if pool.peak_at.is_empty() { "?".to_owned() } else { pool.peak_at.clone() }],
                ));
            }
        }
        if !any {
            ui.label(
                RichText::new(crate::i18n::tr(
                    "Set an address range below and refresh leases to see pool usage.",
                ))
                .color(style::MUTED),
            );
        } else if !self.since.is_empty() {
            ui.label(
                RichText::new(crate::i18n::trf(
                    "Peaks cover the times this app refreshed leases since {}.",
                    &[&self.since],
                ))
                .small()
                .color(style::MUTED),
            );
        }
        ui.add_space(style::SPACE_SM);
        ui.horizontal_wrapped(|ui| {
            if ui.button(crate::i18n::tr("Export usage history…")).clicked()
                && let Some(path) = rfd::FileDialog::new().set_file_name("usage-history.csv").save_file()
            {
                let copy = |src| -> std::io::Result<()> {
                    let mut text = std::fs::read(src)?;
                    if !text.starts_with("\u{FEFF}".as_bytes()) {
                        text.splice(0..0, "\u{FEFF}".bytes());
                    }
                    std::fs::write(path, text)
                };
                self.message = match crate::profile::own_path(LOG).map(copy) {
                    Some(Ok(_)) => crate::i18n::tr("Exported usage history.").into(),
                    Some(Err(e)) => e.to_string(),
                    None => crate::i18n::tr("No usage recorded yet.").into(),
                };
            }
        });
        egui::CollapsingHeader::new(crate::i18n::tr("Address ranges"))
            .id_salt("pool-ranges")
            .show(ui, |ui| {
                self.ranges_form(ui);
                if ui.button(crate::i18n::tr("Save ranges")).clicked() {
                    self.save_ranges();
                }
                ui.label(RichText::new(crate::i18n::tr("* needed for usage statistics")).small().color(style::MUTED));
            });
        if !self.message.is_empty() {
            ui.label(&self.message);
        }
    }
    /// Validate and store the edited ranges; returns whether they were saved.
    pub fn save_ranges(&mut self) -> bool {
        for (i, (start, end)) in self.edit.iter().enumerate() {
            let (start, end) = (start.trim(), end.trim());
            if !(start.is_empty() && end.is_empty()) && parse_range(start, end).is_none() {
                self.message = crate::i18n::trf("Check the IPv4 range for {}.", &[&VLANS[i].label]);
                return false;
            }
        }
        for (pool, (start, end)) in self.pools.iter_mut().zip(&self.edit) {
            let (start, end) = (start.trim(), end.trim());
            // A different pool makes the old peak meaningless; an unchanged one keeps it.
            if pool.start != start || pool.end != end {
                *pool = Pool { start: start.into(), end: end.into(), ..Pool::default() };
            }
        }
        self.logged = Default::default();
        match self.save() {
            Ok(()) => {
                self.message = crate::i18n::tr("Ranges saved. Refresh leases to update usage.").into();
                true
            }
            Err(e) => {
                self.message = e;
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn lease(ip: &str, mac: &str) -> Lease {
        Lease { name: "x".into(), ip: ip.parse().unwrap(), mac: mac.into() }
    }
    fn dynamic(ip: &str, mac: &str, status: &str) -> Dynamic {
        Dynamic {
            iface: "BYOD".into(),
            ip: ip.into(),
            mac: mac.into(),
            name: String::new(),
            start: String::new(),
            end: String::new(),
            status: status.into(),
            online: true,
        }
    }
    #[test]
    fn counts_union_skips_inactive_and_flags_reserved_addresses_handed_out() {
        let range = parse_range("10.0.0.10", "10.0.0.19").unwrap();
        let statics = [lease("10.0.0.10", "AA"), lease("10.0.0.11", "BB"), lease("10.0.0.99", "CC")];
        let rows = [
            dynamic("10.0.0.10", "aa", "active"),   // its own reservation: no clash
            dynamic("10.0.0.11", "DD", "active"),   // reserved for BB: clash
            dynamic("10.0.0.12", "EE", ""),         // unknown status counts
            dynamic("10.0.0.13", "FF", "expired"),  // does not hold the address
            dynamic("10.0.0.50", "GG", "active"),   // outside the range
        ];
        let refs: Vec<_> = rows.iter().collect();
        let u = usage(range, &statics, &refs);
        assert_eq!(u, Usage { capacity: 10, used: 3, statics: 2, dynamic: 3, clashes: 1 });
        assert_eq!(u.percent(), 30);
        assert!(parse_range("10.0.0.9", "10.0.0.1").is_none());
    }
}
