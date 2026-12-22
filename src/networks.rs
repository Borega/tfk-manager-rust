//! Finds the school networks on the TFK Router by name. Every router names them the same way,
//! but the interface behind a name (`lan`, `opt4`, …) differs from school to school.
use crate::opnsense::VLANS;
use serde_json::Value;
use std::net::Ipv4Addr;

/// Accepted names per entry of `VLANS`, in `normalize` form: exact ones, then a part of a name.
const NAMES: [(&[&str], &str); VLANS.len()] = [
    (&["gruen", "gruenesnetz"], "gruen"),
    (&["byod", "wlanbyod"], "byod"),
    (&["peripherie"], "peripherie"),
];
const FILE: &str = "networks.json";

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Interface {
    pub iface: String,
    pub name: String,
    /// Address ranges, or a sample address for the manual choice.
    pub ranges: Vec<String>,
}
impl Interface {
    pub fn label(&self) -> String {
        let mut text = if self.name.is_empty() {
            self.iface.clone()
        } else {
            format!("{} · {}", self.name, self.iface)
        };
        if let Some(range) = self.ranges.first() {
            text.push_str(&format!(" ({range})"));
        }
        text
    }
}

/// Lower case, umlauts spelled out, letters and digits only.
pub fn normalize(name: &str) -> String {
    let mut out = String::new();
    for c in name.to_lowercase().chars() {
        match c {
            'ä' => out.push_str("ae"),
            'ö' => out.push_str("oe"),
            'ü' => out.push_str("ue"),
            'ß' => out.push_str("ss"),
            // Combining diaeresis: the base letter is already there.
            '\u{308}' => out.push('e'),
            c if c.is_ascii_alphanumeric() => out.push(c),
            _ => {}
        }
    }
    out
}

/// The network a name stands for, used for dynamic leases, which carry the router's name.
pub fn by_name(name: &str) -> Option<usize> {
    let name = normalize(name);
    NAMES.iter().position(|(exact, _)| exact.contains(&name.as_str()))
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}
/// A name that only repeats the interface id says nothing.
fn useful(name: &str, iface: &str) -> String {
    let name = name.trim();
    if name.eq_ignore_ascii_case(iface) { String::new() } else { name.to_owned() }
}

/// The vendor's lease API: one bucket per interface id, usually with its name, e.g.
/// `{"opt4": {"name": "WLANBYOD", "leases": {…}}}`.
pub fn from_static(payload: &Value) -> Vec<Interface> {
    fn sample(node: &Value) -> Option<String> {
        match node {
            Value::Object(map) => map
                .get("ip")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| map.values().find_map(sample)),
            Value::Array(items) => items.iter().find_map(sample),
            _ => None,
        }
    }
    let root = payload.get("rows").filter(|v| v.is_object()).unwrap_or(payload);
    root.as_object()
        .into_iter()
        .flatten()
        .filter(|(id, bucket)| valid_id(id) && (bucket.is_object() || bucket.is_array()))
        .map(|(id, bucket)| Interface {
            iface: id.clone(),
            name: bucket
                .get("leases")
                .and(bucket["name"].as_str())
                .map(|n| useful(n, id))
                .unwrap_or_default(),
            ranges: sample(bucket.get("leases").unwrap_or(bucket)).into_iter().collect(),
        })
        .collect()
}

fn in_range(ip: Ipv4Addr, cidr: &str) -> bool {
    let Some((net, bits)) = cidr.split_once('/') else { return false };
    let (Ok(net), Ok(bits)) = (net.parse::<Ipv4Addr>(), bits.parse::<u32>()) else { return false };
    let mask = match bits {
        0 => 0,
        1..=32 => u32::MAX << (32 - bits),
        _ => return false,
    };
    u32::from(ip) & mask == u32::from(net) & mask
}

/// The router's interface list. Firmware differs, so the name is taken from any field that has one.
pub fn from_list(payload: &Value) -> Vec<Interface> {
    payload["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["enabled"] != false)
        .filter_map(|row| {
            let id = row["identifier"].as_str().or(row["config"]["identifier"].as_str())?.trim();
            if !valid_id(id) {
                return None;
            }
            let name = [&row["description"], &row["descr"], &row["config"]["descr"], &row["name"]]
                .into_iter()
                .filter_map(Value::as_str)
                .map(|n| useful(n, id))
                .find(|n| !n.is_empty())
                .unwrap_or_default();
            let routes = row["routes"].as_array().into_iter().flatten();
            let addresses = row["ipv4"].as_array().into_iter().flatten();
            let ranges = routes
                .chain(addresses.map(|a| a.get("ipaddr").unwrap_or(a)))
                .filter_map(Value::as_str)
                .filter(|c| c.split_once('/').is_some_and(|(net, _)| net.parse::<Ipv4Addr>().is_ok()))
                .map(str::to_owned)
                .collect();
            Some(Interface { iface: id.to_owned(), name, ranges })
        })
        .collect()
}

/// The interface list, completed and corrected by the names from the lease API.
pub fn merge(mut list: Vec<Interface>, from_api: Vec<Interface>) -> Vec<Interface> {
    for row in from_api {
        match list.iter_mut().find(|i| i.iface == row.iface) {
            None => list.push(row),
            Some(known) if !row.name.is_empty() => known.name = row.name,
            Some(_) => {}
        }
    }
    list
}

/// Fill missing names from dynamic leases: they carry the network's name, and their address shows
/// which interface it belongs to. Contradicting rows give no name.
pub fn name_by_leases(list: &mut [Interface], payload: &Value) {
    let ids: Vec<String> = list.iter().map(|i| i.iface.clone()).collect();
    for interface in list.iter_mut().filter(|i| i.name.is_empty()) {
        let mut names: Vec<&str> = payload["rows"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| {
                let name = row["iface"].as_str()?.trim();
                let ip = row["ip"].as_str()?.trim().parse().ok()?;
                (!name.is_empty()
                    && !ids.iter().any(|id| id.eq_ignore_ascii_case(name))
                    && interface.ranges.iter().any(|r| in_range(ip, r)))
                .then_some(name)
            })
            .collect();
        names.sort_unstable();
        names.dedup();
        if let [name] = names[..] {
            interface.name = name.to_owned();
        }
    }
}

/// Which interface carries which entry of `VLANS`.
#[derive(Clone, Debug, PartialEq)]
pub struct Networks {
    pub ifaces: [Option<String>; VLANS.len()],
    /// Several interfaces fit and none was chosen.
    pub ambiguous: Vec<usize>,
    /// Recognised by name or confirmed by the user. Until then nothing is written.
    pub confirmed: bool,
    pub interfaces: Vec<Interface>,
}
impl Default for Networks {
    fn default() -> Self {
        Self {
            ifaces: VLANS.map(|v| Some(v.iface.to_owned())),
            ambiguous: Vec::new(),
            confirmed: false,
            interfaces: Vec::new(),
        }
    }
}
impl Networks {
    /// Exact name first, then a name containing it. An unnamed `lan` counts as Grünes Netz when
    /// nothing else does. Without any names the usual interfaces are shown, but not confirmed.
    pub fn detect(interfaces: Vec<Interface>) -> Self {
        let mut found: [Option<String>; VLANS.len()] = Default::default();
        let mut ambiguous = Vec::new();
        for (i, (exact, part)) in NAMES.iter().enumerate() {
            let pick = |test: &dyn Fn(&str) -> bool| -> Vec<&String> {
                interfaces.iter().filter(|f| test(&normalize(&f.name))).map(|f| &f.iface).collect()
            };
            let mut hits = pick(&|n| exact.contains(&n));
            if hits.is_empty() {
                hits = pick(&|n| n.contains(part));
            }
            if hits.is_empty() && i == 0 {
                hits = interfaces.iter().filter(|f| f.iface == "lan" && f.name.is_empty()).map(|f| &f.iface).collect();
            }
            match hits[..] {
                [one] => found[i] = Some(one.clone()),
                [] => {}
                _ => ambiguous.push(i),
            }
        }
        if interfaces.iter().all(|f| f.name.is_empty()) {
            return Self { interfaces, ..Self::default() };
        }
        Self { ifaces: found, ambiguous, confirmed: true, interfaces }
    }
    pub fn chosen(ifaces: [Option<String>; VLANS.len()], interfaces: Vec<Interface>) -> Self {
        // An interface that no longer exists must not be written to.
        let ifaces = ifaces.map(|id| {
            id.filter(|id| interfaces.is_empty() || interfaces.iter().any(|f| f.iface == *id))
        });
        Self { ifaces, ambiguous: Vec::new(), confirmed: true, interfaces }
    }
    pub fn position(&self, iface: &str) -> Option<usize> {
        self.ifaces
            .iter()
            .position(|id| id.as_deref() == Some(iface))
            .or_else(|| by_name(iface))
    }
    /// The interface to write to, or why that is not possible.
    pub fn writable(&self, network: usize) -> Result<&str, String> {
        use crate::i18n::{tr, trf};
        if !self.confirmed {
            return Err(tr("The networks were not recognised on the TFK Router. Confirm the assignment under Live leases first.").into());
        }
        self.ifaces[network]
            .as_deref()
            .ok_or_else(|| trf("{} was not found on the TFK Router.", &[&VLANS[network].label]))
    }
}

/// Manual assignment for one router; `None` when it is automatic.
pub fn load_choice(origin: &str) -> Option<[Option<String>; VLANS.len()]> {
    let saved = crate::profile::read_own(FILE)?;
    let row = saved[origin].as_array().filter(|r| r.len() == VLANS.len())?;
    Some(std::array::from_fn(|i| row[i].as_str().filter(|s| valid_id(s)).map(str::to_owned)))
}
pub fn save_choice(origin: &str, choice: Option<&[Option<String>; VLANS.len()]>) -> Result<(), String> {
    let mut saved = crate::profile::read_own(FILE).filter(Value::is_object).unwrap_or_else(|| serde_json::json!({}));
    saved[origin] = serde_json::json!(choice);
    crate::profile::write(FILE, &saved)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same cases run in the IServ package and the iOS app.
    #[test]
    fn shared_cases() {
        let cases: Value = serde_json::from_str(include_str!("../tests-data/networks.json")).unwrap();
        for case in cases.as_array().unwrap() {
            let mut list = merge(from_list(case), from_static(&case["static"]));
            name_by_leases(&mut list, &serde_json::json!({"rows": case["dynamic"]}));
            let got = Networks::detect(list);
            let expect: Vec<Option<String>> = serde_json::from_value(case["expect"].clone()).unwrap();
            let ambiguous: Vec<usize> = serde_json::from_value(case["ambiguous"].clone()).unwrap();
            assert!(got.confirmed, "{}", case["name"]);
            assert_eq!(got.ifaces.to_vec(), expect, "{}", case["name"]);
            assert_eq!(got.ambiguous, ambiguous, "{}", case["name"]);
        }
    }
    #[test]
    fn unnamed_interfaces_are_shown_but_not_writable() {
        let got = Networks::detect(from_static(&serde_json::json!({"lan": [], "opt4": [], "opt10": []})));
        assert_eq!(got.position("opt4"), Some(1));
        assert!(got.writable(1).is_err());
        let chosen = Networks::chosen([Some("opt4".into()), Some("gone".into()), None], got.interfaces);
        assert_eq!(chosen.writable(0), Ok("opt4"));
        assert!(chosen.writable(1).is_err() && chosen.writable(2).is_err());
    }
    #[test]
    fn dynamic_leases_use_the_router_name() {
        let got = Networks::detect(from_static(&serde_json::json!({
            "opt2": {"name": "Gruen", "leases": {}}, "opt4": {"name": "Verwaltung", "leases": {}}
        })));
        assert_eq!(got.position("Gruen"), Some(0));
        assert_eq!(got.position("WLANBYOD"), Some(1));
        assert_eq!(got.position("opt4"), None, "opt4 is another network here");
    }
}
