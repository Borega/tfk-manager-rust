use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Lease {
    pub name: String,
    pub ip: Ipv4Addr,
    pub mac: String,
}
impl Lease {
    /// OPNsense does not require hostnames; show nameless reservations explicitly.
    pub fn label(&self) -> &str {
        if self.name.is_empty() {
            "(no hostname)"
        } else {
            &self.name
        }
    }
}

pub fn parse(input: &str) -> Result<(Vec<Lease>, Vec<String>), String> {
    let mut csv = csv::ReaderBuilder::new()
        .delimiter(b';')
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(input.trim_start_matches('\u{feff}').as_bytes());
    let headers = csv.headers().map_err(|e| e.to_string())?.clone();
    let column = |aliases: &[&str]| {
        headers
            .iter()
            .position(|s| aliases.iter().any(|a| s.eq_ignore_ascii_case(a)))
            .ok_or_else(|| trf("Missing column: {}", &[&aliases[0]]))
    };
    let name = column(&["Name", "Geraet"])?;
    let ip = column(&["IP", "IP-Adresse", "IPAdresse"])?;
    let mac = column(&["MAC", "MAC-Adresse", "MACAdresse"])?;
    let mut rows = Vec::new();
    let mut ignored = Vec::new();
    for record in csv.records() {
        let row = record.map_err(|e| e.to_string())?;
        let line = row.position().map_or(0, |p| p.line());
        let name = row.get(name).unwrap_or_default();
        let ip = row.get(ip).unwrap_or_default();
        let mac = row
            .get(mac)
            .unwrap_or_default()
            .replace('-', ":")
            .to_ascii_uppercase();
        let missing: Vec<_> = [("Name", name), ("IP", ip), ("MAC", mac.as_str())]
            .into_iter()
            .filter(|(_, value)| value.is_empty())
            .map(|(key, _)| key)
            .collect();
        let problem = if !missing.is_empty() {
            Some(trf("Missing fields: {}", &[&missing.join(", ")]))
        } else if mac.split(':').count() != 6
            || !mac
                .split(':')
                .all(|s| s.len() == 2 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            Some(trf("Invalid MAC {}", &[&mac]))
        } else if let Ok(ip) = ip.parse() {
            rows.push(Lease {
                name: name.into(),
                mac,
                ip,
            });
            None
        } else {
            Some(trf("Invalid IP {}", &[&ip]))
        };
        if let Some(reason) = problem {
            ignored.push(trf(
                "Line {}: {}  ({})",
                &[&line, &reason, &row.iter().collect::<Vec<_>>().join(";")],
            ));
        }
    }
    Ok((rows, ignored))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Incoming,
    Existing,
    Added,
    Conflict,
    Same,
    Duplicate,
    Missing,
}
impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::Incoming => "Incoming",
            Self::Existing => "Existing",
            Self::Added => "New",
            Self::Conflict => "Conflict",
            Self::Same => "Unchanged",
            Self::Duplicate => "Duplicate",
            Self::Missing => "Existing only",
        }
    }
}

pub struct Source {
    pub label: String,
    pub rows: Vec<Lease>,
}
pub struct Entry {
    pub lease: Lease,
    pub status: Status,
    pub existing: Vec<Lease>,
    search: String,
}
impl Entry {
    fn new(lease: &Lease, status: Status, existing: Vec<Lease>) -> Self {
        Self {
            search: format!("{} {} {}", lease.name, lease.ip, lease.mac).to_lowercase(),
            lease: lease.clone(),
            status,
            existing,
        }
    }
    pub fn from_remote(lease: &Lease, status: Status, matches: Vec<Lease>) -> Self {
        Self::new(lease, status, matches)
    }
    pub fn matches(&self, query: &str) -> bool {
        self.search.contains(query)
    }
}

#[derive(Default)]
pub struct Inventory {
    pub incoming: Option<Source>,
    pub existing: Option<Source>,
    pub entries: Vec<Entry>,

    pub summary: Vec<(Status, usize)>,
}
impl Inventory {
    /// Replace the book with an IServ `inventory/compare` result (statuses already mapped from tokens).
    pub fn apply_remote(&mut self, entries: Vec<Entry>, incoming_label: String, existing_label: String) {
        self.incoming = Some(Source { label: incoming_label, rows: Vec::new() });
        self.existing = Some(Source { label: existing_label, rows: Vec::new() });
        self.entries = entries;
        self.summary.clear();
        for status in [Status::Added, Status::Conflict, Status::Duplicate, Status::Missing, Status::Same] {
            let count = self.entries.iter().filter(|e| e.status == status).count();
            if count > 0 {
                self.summary.push((status, count));
            }
        }
    }
    pub fn rebuild(&mut self) {
        self.entries.clear();
        let incoming = self
            .incoming
            .as_ref()
            .map(|s| s.rows.as_slice())
            .unwrap_or_default();
        let existing = self
            .existing
            .as_ref()
            .map(|s| s.rows.as_slice())
            .unwrap_or_default();
        let mut names = HashMap::<&str, Vec<usize>>::new();
        let mut macs = HashMap::<&str, Vec<usize>>::new();
        let mut ips = HashMap::<Ipv4Addr, Vec<usize>>::new();
        for (i, row) in existing.iter().enumerate() {
            if !row.name.is_empty() {
                names.entry(&row.name).or_default().push(i);
            }
            macs.entry(&row.mac).or_default().push(i);
            ips.entry(row.ip).or_default().push(i);
        }
        let mut seen_names = HashSet::new();
        let mut seen_macs = HashSet::new();
        let mut seen_ips = HashSet::new();
        let mut used = HashSet::new();
        for row in incoming {
            let mut ids = Vec::new();
            for hits in [
                names.get(row.name.as_str()),
                macs.get(row.mac.as_str()),
                ips.get(&row.ip),
            ]
            .into_iter()
            .flatten()
            {
                ids.extend_from_slice(hits);
            }
            ids.sort_unstable();
            ids.dedup();
            used.extend(ids.iter().copied());
            let repeated = (!row.name.is_empty() && seen_names.contains(&row.name))
                || seen_macs.contains(&row.mac)
                || seen_ips.contains(&row.ip);
            if !repeated {
                seen_names.insert(&row.name);
                seen_macs.insert(&row.mac);
                seen_ips.insert(&row.ip);
            }
            let status = if repeated {
                Status::Duplicate
            } else if self.existing.is_none() {
                Status::Incoming
            } else if ids.is_empty() {
                Status::Added
            } else if ids.len() == 1 && existing[ids[0]] == *row {
                Status::Same
            } else {
                Status::Conflict
            };
            let peers = if status == Status::Conflict {
                ids.iter().map(|&i| existing[i].clone()).collect()
            } else {
                Vec::new()
            };
            self.entries.push(Entry::new(row, status, peers));
        }
        for (_, row) in existing
            .iter()
            .enumerate()
            .filter(|(i, _)| !used.contains(i))
        {
            self.entries.push(Entry::new(
                row,
                if self.incoming.is_some() {
                    Status::Missing
                } else {
                    Status::Existing
                },
                Vec::new(),
            ));
        }
        self.summary.clear();
        for status in [
            Status::Added,
            Status::Conflict,
            Status::Duplicate,
            Status::Missing,
            Status::Same,
        ] {
            let count = self.entries.iter().filter(|e| e.status == status).count();
            if count > 0 {
                self.summary.push((status, count));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compares_reordered_quoted_columns_and_conflicts() {
        let parse_set = |text| {
            Some(Source {
                label: String::new(),
                rows: parse(text).unwrap().0,
            })
        };
        let mut book = Inventory {
            incoming: parse_set("Geraet;IP-Adresse;MAC\n\"Desk;1\";10.0.0.1;00-11-22-33-44-55"),
            existing: parse_set("MAC;Name;IP\n00:11:22:33:44:55;Old;10.0.0.1"),
            ..Default::default()
        };
        book.rebuild();
        assert_eq!(book.entries.len(), 1);
        assert_eq!(book.entries[0].status, Status::Conflict);
        assert_eq!(book.entries[0].existing[0].name, "Old");
    }
}
