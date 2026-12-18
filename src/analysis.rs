use crate::{
    conversion::Snapshot,
    firewall::Firewall,
    opnsense::{Dynamic, VLANS},
};
use eframe::egui;
use std::{cmp::Reverse, collections::BTreeMap, net::Ipv4Addr};
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

/// Static segments come first, one per VLAN, followed by the dynamic ones.
fn segment_label(segment: usize) -> String {
    let kind = if segment < VLANS.len() { "Static" } else { "Dynamic" };
    format!("{} {}", tr(kind), VLANS[segment % VLANS.len()].label)
}

#[derive(Default)]
struct Activity {
    pass: usize,
    block: usize,
    last: String,
    blocked_destinations: BTreeMap<String, usize>,
}
struct Device<'a> {
    name: &'a str,
    mac: &'a str,
    segment: usize,
    corroborated: bool,
    activity: Activity,
}
impl Device<'_> {
    fn confidence(&self) -> &str {
        if self.corroborated {
            "high"
        } else if self.name.is_empty() && self.mac.is_empty() {
            "low"
        } else {
            "medium"
        }
    }
    fn risk(&self) -> usize {
        (self.activity.block * 6
            + usize::from(self.activity.block > 0 && self.confidence() == "low") * 2)
            .min(100)
    }
}

pub fn show(
    ui: &mut egui::Ui,
    snapshot: Option<&Snapshot>,
    dynamic: &[Dynamic],
    firewall: &Firewall,
) {
    let mut devices = BTreeMap::new();
    if let Some(snapshot) = snapshot {
        for (segment, leases) in snapshot.managed.iter().enumerate() {
            for lease in leases {
                devices.insert(
                    lease.ip,
                    Device {
                        name: &lease.name,
                        mac: &lease.mac,
                        segment,
                        corroborated: false,
                        activity: Activity::default(),
                    },
                );
            }
        }
    }
    for lease in dynamic {
        let Ok(ip) = lease.ip.parse::<Ipv4Addr>() else {
            continue;
        };
        let row = devices.entry(ip).or_insert_with(|| Device {
            name: "",
            mac: "",
            segment: VLANS.len() + VLANS.iter().position(|v| v.label == lease.iface).unwrap_or(0),
            corroborated: false,
            activity: Activity::default(),
        });
        row.corroborated |= row.segment < VLANS.len()
            && ((!row.mac.is_empty() && row.mac.eq_ignore_ascii_case(&lease.mac))
                || (!row.name.is_empty() && row.name.eq_ignore_ascii_case(&lease.name)));
        if row.mac.is_empty() {
            row.mac = &lease.mac;
        }
        if row.name.is_empty() {
            row.name = &lease.name;
        }
    }
    let mut unknown = BTreeMap::<Ipv4Addr, Activity>::new();
    for (action, endpoints, time) in firewall.events() {
        for (idx, endpoint) in endpoints.iter().enumerate() {
            if idx == 1 && endpoint == &endpoints[0] {
                continue;
            }
            let Ok(ip) = endpoint.parse::<Ipv4Addr>() else {
                continue;
            };
            let activity = if let Some(device) = devices.get_mut(&ip) {
                &mut device.activity
            } else if ip.is_private() && !matches!(ip.octets()[3], 1 | 255) {
                unknown.entry(ip).or_default()
            } else {
                continue;
            };
            match action {
                "pass" => activity.pass += 1,
                "drop" | "block" => {
                    activity.block += 1;
                    if idx == 0 && !endpoints[1].is_empty() {
                        *activity
                            .blocked_destinations
                            .entry(endpoints[1].clone())
                            .or_default() += 1;
                    }
                }
                _ => continue,
            }
            if time > activity.last.as_str() {
                activity.last = time.into();
            }
        }
    }
    let mut active: Vec<_> = devices
        .iter()
        .filter(|(_, d)| d.activity.block + d.activity.pass > 0)
        .collect();
    active.sort_by_key(|(_, d)| Reverse(d.risk() * 10 + d.activity.block * 3 + d.activity.pass));
    let mut unknown: Vec<_> = unknown.iter().collect();
    unknown.sort_by_key(|(_, a)| Reverse(a.block + a.pass));
    crate::style::section(ui, tr("Network analysis"));
    if let Some((ip, a)) = unknown.first()
        && a.block >= 5
    {
        ui.label(trf(
            "Unknown private address {} appeared in {} blocked events.",
            &[ip, &a.block],
        ));
    }
    let inactive = devices
        .values()
        .filter(|d| d.segment < VLANS.len() && d.activity.pass + d.activity.block == 0)
        .count();
    ui.label(trf(
        "{} static devices without observed TFK Router activity",
        &[&inactive],
    ));
    ui.collapsing(tr("Segment health"), |ui| {
        for i in 0..2 * VLANS.len() {
            let label = segment_label(i);
            let known = devices.values().filter(|d| d.segment == i).count();
            let rows: Vec<_> = active.iter().filter(|(_, d)| d.segment == i).collect();
            let blocks: usize = rows.iter().map(|(_, d)| d.activity.block).sum();
            let risk: usize = rows.iter().map(|(_, d)| d.risk()).sum();
            let avg = (risk as f64 / rows.len().max(1) as f64).round();
            ui.label(trf(
                "{} · {} of {} active · {} blocks · average risk {}",
                &[&label, &rows.len(), &known, &blocks, &avg],
            ));
        }
    });
    ui.collapsing(trf("Devices by risk ({})", &[&active.len()]), |ui| {
        for (ip, d) in &active {
            let name = if ip.octets()[3] == 1 {
                "TFK-Router"
            } else {
                d.name
            };
            ui.collapsing(format!("{ip}  {name}  ·  {} {}", tr("risk"), d.risk()), |ui| {
                ui.label(trf(
                    "{} · {} · {} identity confidence",
                    &[&segment_label(d.segment), &d.mac, &tr(d.confidence())],
                ));
                ui.label(trf(
                    "{} passed · {} blocked · last seen {}",
                    &[&d.activity.pass, &d.activity.block, &d.activity.last],
                ));
                if !d.activity.blocked_destinations.is_empty() {
                    ui.collapsing(tr("Blocked destinations"), |ui| {
                        let mut peers: Vec<_> = d.activity.blocked_destinations.iter().collect();
                        peers.sort_by_key(|(_, n)| Reverse(**n));
                        for (peer, n) in peers {
                            ui.label(trf("{} · {} blocked", &[peer, n]));
                        }
                    });
                }
                ui.label(trf(
                    "TFK Router evidence: {} blocks × 6 points",
                    &[&d.activity.block],
                ));
            });
        }
    });
    ui.collapsing(tr("Unknown private addresses"), |ui| {
        for (ip, a) in unknown.iter().take(12) {
            ui.label(trf("{} · {} passed · {} blocked", &[ip, &a.pass, &a.block]));
        }
    });
}
