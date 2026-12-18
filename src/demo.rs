//! Demo mode (`TFK_DEMO=1`, or `TFK_DEMO=setup` to open the wizard at the ranges step):
//! made-up school data for screenshots and trying the app. Nothing is read from or written
//! to the firewall or the profile; the stand-in session points at an unresolvable host.
use crate::appliance::Appliance;
use crate::backend::Backend;
use crate::conversion::Snapshot;
use crate::inventory::Lease;
use crate::opnsense::{Dynamic, Session, VLANS};
use crate::workspace::Workspace;
use std::net::Ipv4Addr;

pub fn mode() -> Option<String> {
    std::env::var("TFK_DEMO").ok().filter(|v| !v.is_empty())
}

fn mac(net: u8, i: u32) -> String {
    format!("02:5C:{net:02X}:{:02X}:{:02X}:{:02X}", (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff)
}
fn lease(name: String, ip: [u8; 4], mac: String) -> Lease {
    Lease { name, ip: Ipv4Addr::from(ip), mac }
}
fn dynamic(iface: &str, ip: [u8; 4], mac: String, name: &str, minute: u32) -> Dynamic {
    Dynamic {
        iface: iface.into(),
        ip: Ipv4Addr::from(ip).to_string(),
        mac,
        name: name.into(),
        start: format!("2026/12/02 07:{:02}:00", minute % 60),
        end: format!("2026/12/02 11:{:02}:00", minute % 60),
        status: "active".into(),
        online: !minute.is_multiple_of(5),
    }
}

/// Grünes Netz: staff devices; BYOD: pupils' tablets and phones. Both nearly full.
fn data() -> (Snapshot, Vec<Dynamic>) {
    const ROOMS: [&str; 8] = ["R101", "R102", "R103", "R201", "R202", "NW1", "NW2", "Aula"];
    let mut green = Vec::new();
    for i in 0..168u32 {
        let name = match i % 6 {
            0 => format!("Lehrer-PC-{:02}", i / 6 + 1),
            1 => format!("Beamer-{:02}", i / 6 + 1),
            2 => format!("Drucker-{:02}", i / 6 + 1),
            3 => format!("Notebook-Verw-{:02}", i / 6 + 1),
            4 => format!("Tafel-{:02}", i / 6 + 1),
            _ => format!("Kopierer-{:02}", i / 6 + 1),
        };
        green.push(lease(name, [10, 20, 0, 10 + i as u8], mac(1, i)));
    }
    let mut byod_static = Vec::new();
    for i in 0..60u32 {
        byod_static.push(lease(format!("iPad-Klasse{}-{:02}", 5 + i / 12, i % 12 + 1), [10, 30, 0, 10 + i as u8], mac(2, i)));
    }
    let peripherie = (0..24u32)
        .map(|i| lease(format!("AP-{}-{}", ROOMS[i as usize % ROOMS.len()], i / 8 + 1), [10, 40, 0, 10 + i as u8], mac(3, i)))
        .collect();
    let mut dynamic_rows = Vec::new();
    for i in 0..37u32 {
        dynamic_rows.push(dynamic(VLANS[0].label, [10, 20, 0, 178 + i as u8], mac(4, i), &format!("Gast-Laptop-{:02}", i + 1), i));
    }
    // BYOD pool 10.30.0.10–10.30.2.234 (737 addresses): 60 reserved, 655 dynamic.
    for i in 0..655u32 {
        let n = 70 + i;
        let ip = [10, 30, (n / 256) as u8, (n % 256) as u8];
        let name = if i % 3 == 0 { format!("iPhone-{:03}", i) } else { format!("Galaxy-{:03}", i) };
        dynamic_rows.push(dynamic(VLANS[1].label, ip, mac(5, i), &name, i));
    }
    // Reserved tablets whose addresses the DHCP server handed to other devices.
    for i in 0..4u32 {
        dynamic_rows.push(dynamic(VLANS[1].label, [10, 30, 0, 10 + i as u8 * 7], mac(6, i), "unbekannt", i));
    }
    (Snapshot { managed: [green, byod_static, peripherie], other: Vec::new() }, dynamic_rows)
}

pub fn load(appliance: &mut Appliance, workspace: &mut Workspace) {
    let address = "https://tfk-router.schule.example:81";
    let session = Session::offline(address.parse().expect("demo address"));
    let (snapshot, dynamic_rows) = data();
    appliance.pools.demo = true;
    for (i, (start, end, peak, at)) in [
        ("10.20.0.10", "10.20.0.250", 216, "2026-11-24 09:12"),
        ("10.30.0.10", "10.30.2.234", 737, "2026-11-30 10:41"),
        ("10.40.0.10", "10.40.0.60", 24, "2026-11-18 08:02"),
    ]
    .into_iter()
    .enumerate()
    {
        let pool = &mut appliance.pools.pools[i];
        (pool.start, pool.end, pool.peak, pool.peak_at) = (start.into(), end.into(), peak, at.into());
        appliance.pools.set_edit(i, start.into(), end.into());
    }
    appliance.pools.since = "2026-11-02 07:45".into();
    appliance.pools.update(&snapshot.managed, &dynamic_rows);
    appliance.active_address = address.into();
    appliance.active_user = "admin".into();
    appliance.lease_success = Some(std::time::Instant::now());
    workspace.set_appliance_snapshot(snapshot.managed.clone(), address);
    let mut csv = String::from("Name;MAC;IP\n");
    for l in snapshot.managed[0].iter().take(150) {
        csv.push_str(&format!("{};{};{}\n", l.name, l.mac, l.ip));
    }
    csv.push_str("Lehrer-PC-29;02:5C:01:00:00:F0;10.20.0.240\nBeamer-29;02:5C:01:00:00:F1;10.20.0.241\n");
    csv.push_str("Drucker-02;02:5C:01:00:0A:AA;10.20.0.18\n");
    let _ = workspace.import(true, "inventar-2026.csv".into(), &csv);
    appliance.snapshot = Some(snapshot);
    appliance.dynamic = dynamic_rows;
    appliance.session = Some(Backend::Direct(session));
    appliance.message.clear();
}
