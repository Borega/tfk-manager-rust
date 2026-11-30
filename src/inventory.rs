use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Lease {
    pub name: String,
    pub ip: Ipv4Addr,
    pub mac: String,
}

pub fn parse(input: &str) -> Result<Vec<Lease>, String> {
    let mut csv = csv::ReaderBuilder::new()
        .delimiter(b';')
        .trim(csv::Trim::All)
        .from_reader(input.trim_start_matches('\u{feff}').as_bytes());
    let headers = csv.headers().map_err(|e| e.to_string())?.clone();
    let column = |aliases: &[&str]| {
        headers
            .iter()
            .position(|s| aliases.iter().any(|a| s.eq_ignore_ascii_case(a)))
            .ok_or_else(|| format!("Missing column: {}", aliases[0]))
    };
    let name = column(&["Name", "Geraet"])?;
    let ip = column(&["IP", "IP-Adresse", "IPAdresse"])?;
    let mac = column(&["MAC", "MAC-Adresse", "MACAdresse"])?;
    let mut rows = Vec::new();
    for record in csv.records() {
        let row = record.map_err(|e| e.to_string())?;
        let line = row.position().map_or(0, |p| p.line());
        let addr = row[ip]
            .parse()
            .map_err(|_| format!("Line {line}: invalid IPv4 address"))?;
        let mac = row[mac].replace('-', ":").to_ascii_uppercase();
        if row[name].is_empty()
            || mac.split(':').count() != 6
            || !mac
                .split(':')
                .all(|s| s.len() == 2 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(format!(
                "Line {line}: check the device name and MAC address"
            ));
        }
        rows.push(Lease {
            name: row[name].to_owned(),
            ip: addr,
            mac,
        });
    }
    Ok(rows)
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
    pub fn matches(&self, query: &str) -> bool {
        self.search.contains(query)
    }
}

#[derive(Default)]
pub struct Inventory {
    pub incoming: Option<Source>,
    pub existing: Option<Source>,
    pub entries: Vec<Entry>,
    pub demo: bool,
    pub summary: Vec<(Status, usize)>,
}
impl Inventory {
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
            names.entry(&row.name).or_default().push(i);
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
            let repeated = seen_names.contains(&row.name)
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

    pub fn sample() -> Self {
        let groups = ["classroom", "library", "staff", "tablet", "printer"];
        let rows: Vec<_> = (0..10000usize)
            .map(|id| Lease {
                name: format!("{}-{:04}", groups[id % 5], id / 5 + 1),
                ip: Ipv4Addr::new(10, 42, (id / 254) as u8, (id % 254 + 1) as u8),
                mac: format!("02:00:42:00:{:02X}:{:02X}", id / 256, id % 256),
            })
            .collect();
        let mut old = rows[3..].to_vec();
        old[0].name = "tablet-spare".into();
        let mut result = Self {
            incoming: Some(Source {
                label: "Sample inventory".into(),
                rows,
            }),
            existing: Some(Source {
                label: "Sample export".into(),
                rows: old,
            }),
            demo: true,
            entries: Vec::new(),
            summary: Vec::new(),
        };
        result.rebuild();
        result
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
                rows: parse(text).unwrap(),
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
