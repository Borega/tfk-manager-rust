use crate::{
    inventory::Lease,
    opnsense::{Dynamic, VLANS},
};
use std::{collections::HashSet, net::Ipv4Addr};
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

pub struct Snapshot {
    pub managed: [Vec<Lease>; VLANS.len()],
    pub other: Vec<Lease>,
}
impl Snapshot {
    fn rows(&self, network: usize) -> impl Iterator<Item = &Lease> {
        // Own VLAN first so reviews prefer a match on the target interface.
        self.managed[network]
            .iter()
            .chain(
                self.managed
                    .iter()
                    .enumerate()
                    .filter(move |&(i, _)| i != network)
                    .flat_map(|(_, rows)| rows),
            )
            .chain(&self.other)
    }
}

#[derive(Clone)]
pub struct Draft {
    pub network: usize,
    pub name: String,
    pub ip: String,
    pub mac: String,
    pub update_ip: bool,
    pub update_mac: bool,
}
fn same_mac(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes().zip(b.bytes()).all(|(a, b)| {
            a.eq_ignore_ascii_case(&b) || matches!((a, b), (b':', b'-') | (b'-', b':'))
        })
}
fn valid_mac(mac: &str) -> bool {
    mac.len() == 17
        && mac.bytes().enumerate().all(|(i, b)| {
            if i % 3 == 2 {
                b == b':' || b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
impl Draft {
    pub fn from_dynamic(row: &Dynamic) -> Option<Self> {
        Some(Self {
            network: VLANS.iter().position(|v| v.label == row.iface)?,
            name: row.name.clone(),
            ip: row.ip.clone(),
            mac: row.mac.clone(),
            update_ip: true,
            update_mac: true,
        })
    }
    pub fn lease(&self) -> Result<Lease, String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(tr("Enter a hostname.").into());
        }
        if !valid_mac(&self.mac) {
            return Err(tr("Invalid dynamic MAC address.").into());
        }
        Ok(Lease {
            name: name.into(),
            ip: self
                .ip
                .trim()
                .parse()
                .map_err(|_| tr("Enter a valid IPv4 address."))?,
            mac: self.mac.clone(),
        })
    }
}

#[derive(Default)]
pub struct Review<'a> {
    pub ip: Option<&'a Lease>,
    pub name: Option<&'a Lease>,
    pub mac: Option<&'a Lease>,
    pub exists: Option<&'a Lease>,
    pub free_ip: Option<Ipv4Addr>,
    pub free_name: Option<String>,
}
impl<'a> Review<'a> {
    pub fn target(&self) -> Option<&'a Lease> {
        self.ip.or(self.name).or(self.mac).or(self.exists)
    }
}
pub fn review<'a>(draft: &Draft, snapshot: &'a Snapshot) -> Review<'a> {
    let mut r = Review::default();
    let ip = draft.ip.trim().parse::<Ipv4Addr>().ok();
    for row in snapshot.rows(draft.network) {
        let addr = Some(row.ip) == ip;
        let mac = same_mac(&row.mac, &draft.mac);
        let name = !row.name.is_empty() && row.name.eq_ignore_ascii_case(draft.name.trim());
        if addr && mac {
            r.exists.get_or_insert(row);
        }
        if addr && !mac {
            r.ip.get_or_insert(row);
        }
        if name && !mac {
            r.name.get_or_insert(row);
        }
        if mac && !addr {
            r.mac.get_or_insert(row);
        }
    }
    if r.ip.is_some()
        && let Some(ip) = ip
    {
        let used: HashSet<_> = snapshot.rows(draft.network).map(|row| row.ip).collect();
        let [a, b, c, _] = ip.octets();
        r.free_ip = (2..=254)
            .map(|d| Ipv4Addr::new(a, b, c, d))
            .find(|ip| !used.contains(ip));
    }
    if r.name.is_some() {
        let used: HashSet<_> = snapshot
            .rows(draft.network)
            .map(|row| row.name.to_lowercase())
            .collect();
        r.free_name = (2..=999)
            .map(|i| format!("{}-{i}", draft.name.trim()))
            .find(|n| !used.contains(&n.to_lowercase()));
    }
    r
}

#[derive(Clone)]
pub enum Action {
    Add,
    Update(Lease),
}
pub struct Change {
    /// Index into `VLANS`; the session replaces `if` with this router's interface.
    pub network: usize,
    pub path: &'static str,
    pub body: serde_json::Value,
    pub description: String,
}
impl Change {
    pub fn payload(&self, iface: &str) -> serde_json::Value {
        let mut payload = self.body.clone();
        payload["if"] = iface.into();
        // Firmware looks up stored MAC addresses using lowercase colon-separated text.
        for key in ["mac", "oldmac"] {
            if let Some(value) = payload[key].as_str() {
                payload[key] = value.to_ascii_lowercase().replace('-', ":").into();
            }
        }
        payload
    }
}

pub fn prepare(draft: &Draft, action: &Action, snapshot: &Snapshot) -> Result<Change, String> {
    let mut lease = draft.lease()?;
    let review = review(draft, snapshot);
    let iface = VLANS[draft.network].iface;
    let (path, verb, old) = match action {
        Action::Add => {
            if review.target().is_some() {
                return Err(
                    tr("A static reservation conflicts with this lease. Review the current values.")
                        .into(),
                );
            }
            ("add_static_lease", "Added", None)
        }
        Action::Update(old) => {
            if !draft.update_ip && !draft.update_mac {
                return Err(tr("Select IP or MAC to update.").into());
            }
            if !snapshot.managed[draft.network].contains(old)
                || review.target() != Some(old)
                || !valid_mac(&old.mac)
            {
                return Err(
                    tr("The selected static reservation has changed or belongs to another interface.")
                        .into(),
                );
            }
            lease.name = old.name.clone();
            if !draft.update_ip {
                lease.ip = old.ip;
            }
            if !draft.update_mac {
                lease.mac = old.mac.clone();
            }
            if snapshot.rows(draft.network).any(|row| {
                row != old
                    && ((lease.ip != old.ip && row.ip == lease.ip)
                        || (!same_mac(&lease.mac, &old.mac) && same_mac(&lease.mac, &row.mac)))
            }) {
                return Err(tr("Another static reservation owns a selected value.").into());
            }
            ("update_static_lease", "Updated", Some(&old.mac))
        }
    };
    let mut body = serde_json::json!({"if":iface,"hostname":lease.name,"ip":lease.ip.to_string(),"mac":lease.mac});
    if let Some(old) = old {
        body["oldmac"] = old.clone().into();
    }
    Ok(Change {
        network: draft.network,
        path,
        body,
        description: format!(
            "{verb} {} · {} · {} on {}",
            lease.name, lease.ip, lease.mac, VLANS[draft.network].label
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn draft(network: usize) -> Draft {
        Draft {
            network,
            name: "Tablet".into(),
            ip: "10.7.1.7".into(),
            mac: "02:11:22:33:44:55".into(),
            update_ip: true,
            update_mac: true,
        }
    }
    fn empty() -> Snapshot {
        Snapshot {
            managed: Default::default(),
            other: Vec::new(),
        }
    }
    #[test]
    fn both_interfaces_and_update_field_combinations() {
        for (n, vlan) in VLANS.iter().enumerate() {
            let mut s = empty();
            let mut d = draft(n);
            let add = prepare(&d, &Action::Add, &s).unwrap();
            assert_eq!(add.body["if"], vlan.iface);
            assert_eq!(add.path, "add_static_lease");
            let mut old = d.lease().unwrap();
            old.ip = "10.7.1.9".parse().unwrap();
            old.mac = "02:09:08:07:06:05".into();
            old.name = "TABLET".into();
            let update = Action::Update(old.clone());
            s.managed[n].push(old.clone());
            assert!(prepare(&d, &Action::Add, &s).is_err());
            for (ip, mac) in [(true, false), (false, true), (true, true), (false, false)] {
                d.update_ip = ip;
                d.update_mac = mac;
                let result = prepare(&d, &update, &s);
                if !ip && !mac {
                    assert!(result.is_err());
                    continue;
                }
                let c = result.unwrap();
                assert_eq!(c.path, "update_static_lease");
                assert_eq!(c.body["hostname"], old.name);
                assert_eq!(c.body["oldmac"], old.mac);
                assert_eq!(c.body["if"], vlan.iface);
                assert_eq!(
                    c.body["mac"],
                    if mac {
                        d.mac.as_str()
                    } else {
                        old.mac.as_str()
                    }
                );
                assert_eq!(c.body["ip"], if ip { "10.7.1.7" } else { "10.7.1.9" });
            }
        }
    }
    #[test]
    fn suggestions_check_all_interfaces_and_updates_stay_on_source_vlan() {
        let d = draft(0);
        let mut s = empty();
        let mut old = d.lease().unwrap();
        old.mac = "00:00:00:00:00:01".into();
        s.managed[1].push(old.clone());
        let mut used = old.clone();
        used.name = "tablet-2".into();
        used.ip = "10.7.1.2".parse().unwrap();
        s.other.push(used);
        let r = review(&d, &s);
        assert_eq!(r.free_name.as_deref(), Some("Tablet-3"));
        assert_eq!(r.free_ip.unwrap().to_string(), "10.7.1.3");
        assert!(prepare(&d, &Action::Update(old), &s).is_err());
    }
    #[test]
    fn stale_updates_invalid_inputs_and_duplicate_leases_are_blocked() {
        let mut d = draft(0);
        let mut s = empty();
        let old = d.lease().unwrap();
        s.managed[0].push(old.clone());
        assert!(review(&d, &s).exists.is_some());
        assert!(prepare(&d, &Action::Add, &s).is_err());
        s.managed[0][0].name = "Changed".into();
        assert!(prepare(&d, &Action::Update(old), &s).is_err());
        d.ip = "999.1.0.0".into();
        assert!(d.lease().is_err());
        d.ip = "10.1.1.1".into();
        d.mac = "aa-b".into();
        assert!(d.lease().is_err());
    }
}
