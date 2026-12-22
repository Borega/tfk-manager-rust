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

#[derive(Clone, Default, PartialEq)]
pub enum Kind {
    /// Turn a dynamic lease into a reservation; its MAC address is fixed.
    #[default]
    Move,
    Create,
    /// Change or delete this reservation.
    Edit(Lease),
    Delete(Lease),
}

#[derive(Clone)]
pub struct Draft {
    pub kind: Kind,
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
            kind: Kind::Move,
            network: VLANS.iter().position(|v| v.label == row.iface)?,
            name: row.name.clone(),
            ip: row.ip.clone(),
            mac: row.mac.clone(),
            update_ip: true,
            update_mac: true,
        })
    }
    pub fn create(network: usize) -> Self {
        Self {
            kind: Kind::Create,
            network,
            name: String::new(),
            ip: String::new(),
            mac: String::new(),
            update_ip: true,
            update_mac: true,
        }
    }
    pub fn edit(network: usize, lease: &Lease) -> Self {
        Self {
            kind: Kind::Edit(lease.clone()),
            name: lease.name.clone(),
            ip: lease.ip.to_string(),
            mac: lease.mac.clone(),
            ..Self::create(network)
        }
    }
    pub fn delete(network: usize, lease: &Lease) -> Self {
        Self {
            kind: Kind::Delete(lease.clone()),
            ..Self::edit(network, lease)
        }
    }
    /// The reservation being edited or deleted.
    pub fn original(&self) -> Option<&Lease> {
        match &self.kind {
            Kind::Edit(old) | Kind::Delete(old) => Some(old),
            Kind::Move | Kind::Create => None,
        }
    }
    pub fn lease(&self) -> Result<Lease, String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(tr("Enter a hostname.").into());
        }
        let mac = self.mac.trim();
        if !valid_mac(mac) {
            return Err(tr("Enter a valid MAC address.").into());
        }
        Ok(Lease {
            name: name.into(),
            ip: self
                .ip
                .trim()
                .parse()
                .map_err(|_| tr("Enter a valid IPv4 address."))?,
            mac: mac.into(),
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
    let others = || {
        snapshot
            .rows(draft.network)
            .filter(|row| draft.original() != Some(*row))
    };
    for row in others() {
        let addr = Some(row.ip) == ip;
        let mac = same_mac(&row.mac, draft.mac.trim());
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
        let used: HashSet<_> = others().map(|row| row.ip).collect();
        let [a, b, c, _] = ip.octets();
        r.free_ip = (2..=254)
            .map(|d| Ipv4Addr::new(a, b, c, d))
            .find(|ip| !used.contains(ip));
    }
    if r.name.is_some() {
        let used: HashSet<_> = others().map(|row| row.name.to_lowercase()).collect();
        r.free_name = (2..=999)
            .map(|i| format!("{}-{i}", draft.name.trim()))
            .find(|n| !used.contains(&n.to_lowercase()));
    }
    r
}

#[derive(Clone)]
pub enum Action {
    Add,
    /// Give an existing reservation the values of a dynamic lease.
    Update(Lease),
    Edit,
    Delete,
}
impl Action {
    /// Name in the IServ remote API.
    pub fn remote(&self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Update(_) | Self::Edit => "update",
            Self::Delete => "delete",
        }
    }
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

/// The managed network a reservation belongs to, `first` preferred.
pub fn owner(snapshot: &Snapshot, lease: &Lease, first: usize) -> Option<usize> {
    std::iter::once(first)
        .chain(0..VLANS.len())
        .find(|&i| snapshot.managed[i].contains(lease))
}

pub fn prepare(draft: &Draft, action: &Action, snapshot: &Snapshot) -> Result<Change, String> {
    if let Some(old) = draft.original()
        && !(snapshot.managed[draft.network].contains(old) && valid_mac(&old.mac))
    {
        return Err(
            tr("The selected static reservation has changed or belongs to another interface.").into(),
        );
    }
    if let (Action::Delete, Some(old)) = (action, draft.original()) {
        return Ok(Change {
            network: draft.network,
            path: "del_static_lease",
            body: serde_json::json!({"if":VLANS[draft.network].iface,"ip":old.ip.to_string(),"mac":old.mac}),
            description: format!(
                "Deleted {} · {} · {} on {}",
                old.label(), old.ip, old.mac, VLANS[draft.network].label
            ),
        });
    }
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
        Action::Edit | Action::Delete => {
            let old = draft.original().ok_or_else(|| tr("No reservation selected.").to_owned())?;
            // The router finds the entry by its old MAC address, so that has to be unique.
            let same = |row: &&Lease| same_mac(&row.mac, &old.mac);
            if snapshot.managed[draft.network].iter().filter(same).count() > 1 {
                return Err(
                    tr("This MAC address is reserved more than once in this network. Delete one of the entries first.")
                        .into(),
                );
            }
            // Only changed values may not clash: a conflict that is already there has to be
            // solvable one value at a time.
            let ip = lease.ip != old.ip;
            let mac = !same_mac(&lease.mac, &old.mac);
            let name = !lease.name.eq_ignore_ascii_case(old.name.trim());
            if (ip && review.ip.is_some())
                || (name && review.name.is_some())
                || (mac && review.mac.is_some())
                || ((ip || mac) && review.exists.is_some())
            {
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
            kind: Kind::Move,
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
    /// The same cases run in the IServ package and the iOS app.
    #[test]
    fn shared_edit_cases() {
        let row = |v: &serde_json::Value| Lease {
            name: v[0].as_str().unwrap().into(),
            ip: v[1].as_str().unwrap().parse().unwrap(),
            mac: v[2].as_str().unwrap().into(),
        };
        let rows = |v: &serde_json::Value| v.as_array().unwrap().iter().map(row).collect::<Vec<_>>();
        let cases: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../tests-data/lease_edit.json")).unwrap();
        for case in cases {
            let snapshot = Snapshot {
                managed: std::array::from_fn(|i| rows(&case["managed"][i])),
                other: rows(&case["other"]),
            };
            let network = case["network"].as_u64().unwrap() as usize;
            let (action, mut draft) = match case["action"].as_str().unwrap() {
                "edit" => (Action::Edit, Draft::edit(network, &row(&case["original"]))),
                "delete" => (Action::Delete, Draft::delete(network, &row(&case["original"]))),
                _ => (Action::Add, Draft::create(network)),
            };
            draft.name = case["draft"][0].as_str().unwrap().into();
            draft.ip = case["draft"][1].as_str().unwrap().into();
            draft.mac = case["draft"][2].as_str().unwrap().into();
            let plan = prepare(&draft, &action, &snapshot);
            assert_eq!(plan.is_ok(), !case["body"].is_null(), "{}", case["name"]);
            if let Ok(change) = plan {
                assert_eq!(change.path, case["path"], "{}", case["name"]);
                let mut sent = change.payload("x");
                sent.as_object_mut().unwrap().remove("if");
                assert_eq!(sent, case["body"], "{}", case["name"]);
            }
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
