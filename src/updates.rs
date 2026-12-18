use crate::backend::Backend;
use crate::style;
use eframe::egui;
use egui_extras::Column;
use serde_json::{Value, json};
use std::sync::mpsc;
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

/// One package change from the `pkg` log: time, package, change, from, to.
#[derive(Debug, PartialEq)]
pub(crate) struct Change {
    cells: [String; 5],
}

/// pkg writes `name upgraded: a -> b`, `name-ver installed`, `name-ver deinstalled`.
fn change(time: &str, message: &str) -> Option<Change> {
    let row = |pkg: &str, kind: &str, from: &str, to: &str| Change {
        cells: [time, pkg, kind, from, to].map(String::from),
    };
    if let Some((pkg, rest)) = message.split_once(" upgraded: ") {
        let (from, to) = rest.split_once(" -> ")?;
        return Some(row(pkg, "Upgraded", from, to));
    }
    if let Some((pkg, rest)) = message.split_once(" downgraded: ") {
        let (from, to) = rest.split_once(" -> ")?;
        return Some(row(pkg, "Downgraded", from, to));
    }
    if let Some(pkg) = message.strip_suffix(" deinstalled") {
        return Some(row(pkg, "Removed", "", ""));
    }
    if let Some(pkg) = message.strip_suffix(" installed") {
        return Some(row(pkg, "Installed", "", ""));
    }
    None
}

/// Merge the search replies, newest first, without duplicates ("installed" also finds "deinstalled").
fn collect(replies: &[Value]) -> Result<Vec<Change>, String> {
    let mut out: Vec<Change> = Vec::new();
    for reply in replies {
        let (rows, _) = crate::syslog::parse(reply)?;
        for e in rows {
            if let Some(c) = change(&e.cells[0], &e.cells[3])
                && !out.contains(&c)
            {
                out.push(c);
            }
        }
    }
    out.sort_by(|a, b| b.cells[0].cmp(&a.cells[0]));
    Ok(out)
}

/// Version lines from systemInformation plus uptime and last change from systemTime.
fn product(info: &Value, time: &Value) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = info["versions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| Some(("Version".to_owned(), v.as_str()?.to_string())))
        .collect();
    for (label, key) in [("Uptime", "uptime"), ("Last config change", "config")] {
        if let Some(v) = time[key].as_str() {
            out.push((label.to_owned(), v.to_string()));
        }
    }
    out
}

/// Audit lines read `user U changed configuration to /conf/backup/F in SCRIPT DESCRIPTION`.
fn revision(time: &str, line: &str) -> Option<[String; 3]> {
    let rest = line.trim().strip_prefix("user ")?;
    let (user, rest) = rest.split_once(" changed configuration to ")?;
    let what = rest.split_once(" in ").map_or("", |(_, w)| w);
    // The script path is repeated at the start of API descriptions; keep it once.
    let what = match what.split_once(' ') {
        Some((script, desc)) if desc.starts_with(script) => desc,
        _ => what,
    };
    Some([time.into(), user.into(), what.trim().into()])
}
fn history(v: &Value) -> Result<Vec<[String; 3]>, String> {
    let (rows, _) = crate::syslog::parse(v)?;
    Ok(rows.iter().filter_map(|e| revision(&e.cells[0], &e.cells[3])).collect())
}

struct Loaded {
    product: Result<Vec<(String, String)>, String>,
    changes: Result<Vec<Change>, String>,
    config: Result<Vec<[String; 3]>, String>,
    remote_errors: Vec<String>,
}
#[derive(Default, PartialEq)]
enum View {
    #[default]
    Packages,
    Config,
}

fn map_kind(kind: &str) -> String {
    match kind {
        "Aktualisiert" => "Upgraded",
        "Herabgestuft" => "Downgraded",
        "Installiert" => "Installed",
        "Entfernt" => "Removed",
        other => other,
    }
    .to_owned()
}

fn map_product_label(label: &str) -> String {
    match label {
        "Betriebszeit" => "Uptime",
        "Letzte Konfigurationsänderung" => "Last config change",
        "Version" => "Version",
        other => other,
    }
    .to_owned()
}

fn map_remote_error(error: &str) -> String {
    if let Some(rest) = error.strip_prefix("Version nicht lesbar: ") {
        trf("Version not readable: {}", &[&rest])
    } else if let Some(rest) = error.strip_prefix("Paket-Log nicht lesbar: ") {
        trf("Package log not readable: {}", &[&rest])
    } else if let Some(rest) = error.strip_prefix("Konfigurationsverlauf nicht lesbar: ") {
        trf("Config history not readable: {}", &[&rest])
    } else {
        error.to_owned()
    }
}

fn parse_remote(v: &Value) -> Loaded {
    let product = v["product"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .filter_map(|row| {
                    Some((
                        map_product_label(row["label"].as_str()?),
                        row["value"].as_str().unwrap_or("").to_owned(),
                    ))
                })
                .collect()
        })
        .ok_or_else(|| tr("Unexpected IServ response. Check the IServ address.").to_owned());
    let changes = v["changes"]
        .as_array()
        .map(|rows| {
            let mut out = Vec::new();
            for row in rows {
                if let Some(cells) = row["cells"].as_array() {
                    let mut c = std::array::from_fn(|i| {
                        cells.get(i).and_then(Value::as_str).unwrap_or("").to_owned()
                    });
                    c[2] = map_kind(&c[2]);
                    let change = Change { cells: c };
                    if !out.contains(&change) {
                        out.push(change);
                    }
                }
            }
            out.sort_by(|a: &Change, b: &Change| b.cells[0].cmp(&a.cells[0]));
            out
        })
        .ok_or_else(|| tr("Unexpected IServ response. Check the IServ address.").to_owned());
    let config = v["config"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .filter_map(|row| {
                    let cells = row["cells"].as_array()?;
                    Some(std::array::from_fn(|i| {
                        cells.get(i).and_then(Value::as_str).unwrap_or("").to_owned()
                    }))
                })
                .collect()
        })
        .ok_or_else(|| tr("Unexpected IServ response. Check the IServ address.").to_owned());
    let remote_errors = v["errors"]
        .as_array()
        .map(|e| {
            e.iter()
                .filter_map(Value::as_str)
                .map(map_remote_error)
                .collect()
        })
        .unwrap_or_default();
    Loaded { product, changes, config, remote_errors }
}

#[derive(Default)]
pub struct Updates {
    product: Vec<(String, String)>,
    changes: Vec<Change>,
    config: Vec<[String; 3]>,
    view: View,
    status: String,
    pending: Option<mpsc::Receiver<Result<Loaded, String>>>,
    loaded: bool,
}
impl Updates {
    fn load(&mut self, ctx: &egui::Context, backend: &Backend) {
        let (tx, rx) = mpsc::channel();
        let (backend, ctx) = (backend.clone(), ctx.clone());
        self.pending = Some(rx);
        self.loaded = true;
        self.status = tr("Loading…").into();
        std::thread::spawn(move || {
            let loaded: Result<Loaded, String> = match &backend {
                Backend::Direct(session) => Ok({
                    let product = session
                        .system_information()
                        .and_then(|i| Ok(product(&i, &session.system_time()?)));
                    let changes = ["upgraded", "downgraded", "installed"]
                        .iter()
                        .map(|phrase| {
                            let body = json!({"current": 1, "rowCount": 500, "severity": "", "searchPhrase": phrase});
                            session.system_log("pkg", &body)
                        })
                        .collect::<Result<Vec<_>, _>>()
                        .and_then(|r| collect(&r));
                    let body = json!({"current": 1, "rowCount": 500, "severity": "", "searchPhrase": "changed configuration"});
                    let config = session.system_log("audit", &body).and_then(|v| history(&v));
                    Loaded { product, changes, config, remote_errors: vec![] }
                }),
                Backend::Remote(remote) => remote
                    .updates_load()
                    .map(|v| parse_remote(&v))
                    .map_err(|e| e.user_message()),
            };
            let _ = tx.send(loaded);
            ctx.request_repaint();
        });
    }
    fn poll(&mut self) {
        let Some(rx) = &self.pending else { return };
        let loaded = match rx.try_recv() {
            Ok(r) => r,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(_) => Err(tr("Update task stopped.").into()),
        };
        self.pending = None;
        let loaded = match loaded {
            Ok(loaded) => loaded,
            Err(e) => {
                self.status = e;
                return;
            }
        };
        let mut errors = loaded.remote_errors;
        match loaded.product {
            Ok(p) => self.product = p,
            Err(e) => errors.push(trf("Version not readable: {}", &[&e])),
        }
        match loaded.changes {
            Ok(c) => self.changes = c,
            Err(e) => errors.push(trf("Package log not readable: {}", &[&e])),
        }
        match loaded.config {
            Ok(c) => self.config = c,
            Err(e) if e.is_empty() => {}
            Err(e) => errors.push(trf("Config history not readable: {}", &[&e])),
        }
        self.status = if errors.is_empty() {
            trf(
                "{} package changes · {} config changes.",
                &[&self.changes.len(), &self.config.len()],
            )
        } else {
            errors.join(" · ")
        };
    }
    pub fn show(&mut self, ui: &mut egui::Ui, session: Option<&Backend>) {
        style::page_header(
            ui,
            tr("Updates"),
            tr("Installed version, every logged package change and the configuration changes in the audit log."),
        );
        self.poll();
        let Some(backend) = session else {
            self.loaded = false;
            (self.product, self.changes, self.config) = Default::default();
            style::empty_state(ui, tr("Sign in to OPNsense to read updates."));
            return;
        };
        if !self.loaded {
            self.load(ui.ctx(), backend);
        }
        let idle = self.pending.is_none();
        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(idle, style::primary_button(tr("Reload"))).clicked() {
                self.load(ui.ctx(), backend);
            }
            if !idle {
                ui.spinner();
            }
            ui.label(&self.status);
        });
        egui::Grid::new("firmware").num_columns(2).show(ui, |ui| {
            for (label, value) in &self.product {
                style::header_text(ui, tr(label));
                ui.label(value);
                ui.end_row();
            }
            if let Some(last) = self.changes.first() {
                style::header_text(ui, tr("Last package change"));
                ui.label(&last.cells[0]);
                ui.end_row();
            }
        });
        ui.add_space(style::SPACE_XS);
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.view, View::Packages, tr("Packages"));
            ui.selectable_value(&mut self.view, View::Config, tr("Config changes"));
        });
        match self.view {
            View::Packages => {
                let rows: Vec<&[String]> = self.changes.iter().map(|c| &c.cells[..]).collect();
                table(ui, idle, &["Time", "Package", "Change", "From", "To"], &[165., 200., 100., 130.], Some(2), &rows);
            }
            View::Config => {
                let rows: Vec<&[String]> = self.config.iter().map(|c| &c[..]).collect();
                table(ui, idle, &["Time", "User", "Description"], &[165., 230.], None, &rows);
            }
        }
    }
}

/// Fixed-width leading columns, the last one takes the rest; `translated` names a column of keys.
fn table(ui: &mut egui::Ui, idle: bool, titles: &[&str], widths: &[f32], translated: Option<usize>, rows: &[&[String]]) {
    if rows.is_empty() {
        if idle {
            style::empty_state(ui, tr("Nothing recorded."));
        }
        return;
    }
    egui::ScrollArea::horizontal().show(ui, |ui| {
        let mut t = style::table(ui).resizable(true);
        for w in widths {
            t = t.column(Column::initial(*w).clip(true));
        }
        t.column(Column::remainder().clip(true))
            .header(style::HEADER_HEIGHT, |mut row| {
                for title in titles {
                    row.col(|ui| style::header_text(ui, tr(title)));
                }
            })
            .body(|b| {
                b.rows(24., rows.len(), |mut row| {
                    for (i, cell) in rows[row.index()].iter().enumerate() {
                        let text = if Some(i) == translated { tr(cell) } else { cell };
                        row.col(|ui| {
                            ui.label(text).on_hover_text(text);
                        });
                    }
                })
            });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pkg_messages() {
        let c = change("t", "php82 upgraded: 8.2.27 -> 8.2.35_1").unwrap();
        assert_eq!(c.cells, ["t", "php82", "Upgraded", "8.2.27", "8.2.35_1"]);
        assert_eq!(change("t", "os-foo-1.2 deinstalled").unwrap().cells[2], "Removed");
        assert_eq!(change("t", "os-foo-1.2 installed").unwrap().cells[1], "os-foo-1.2");
        assert_eq!(change("t", "x downgraded: 2 -> 1").unwrap().cells[2], "Downgraded");
        assert!(change("t", "Invoked with name=['os-tfk-base'] state=latest").is_none());
    }
    #[test]
    fn merges_dedupes_and_sorts_newest_first() {
        let row = |t: &str, line: &str| json!({"timestamp": t, "severity": "Notice", "process_name": "pkg", "line": line});
        let a = json!({"rows": [row("2026-10-26T08:36:58", "php82 upgraded: 8.2.27 -> 8.2.35_1")]});
        let b = json!({"rows": [row("2026-10-26T20:03:29", "os-tfk-dhcp upgraded: 1.0.2 -> 1.0.4"),
                                row("2026-10-26T08:36:58", "php82 upgraded: 8.2.27 -> 8.2.35_1")]});
        let c = collect(&[a, b]).unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].cells[1], "os-tfk-dhcp");
        assert!(collect(&[json!({"status": "failed"})]).is_err());
    }
    #[test]
    fn reads_audit_config_changes() {
        let r = revision("t", " user tfkconfapiuser@10.6.168.2 changed configuration to /conf/backup/config-1.xml in /api/firewall/filter/add_rule /api/firewall/filter/add_rule made changes").unwrap();
        assert_eq!(r, ["t", "tfkconfapiuser@10.6.168.2", "/api/firewall/filter/add_rule made changes"]);
        let r = revision("t", "user (root) changed configuration to /conf/backup/c.xml in /usr/local/x/register_plugin.php Registered plugin \"os-tfk-base\".").unwrap();
        assert_eq!(r[2], "/usr/local/x/register_plugin.php Registered plugin \"os-tfk-base\".");
        assert!(revision("t", "user soeren authenticated successfully for WebGui").is_none());
        assert!(history(&json!({"status": "failed"})).is_err());
    }
    #[test]
    fn reads_product_fields() {
        let p = product(
            &json!({"versions": ["Schulrouter Plus 4 based on OPNsense 24.7.12_4-amd64", "FreeBSD 14.1-RELEASE-p6"]}),
            &json!({"uptime": "29 Tage", "config": "Sat Dec 5 23:03:26 CET 2026"}),
        );
        assert_eq!(p.len(), 4);
        assert_eq!(p[0], ("Version".to_owned(), "Schulrouter Plus 4 based on OPNsense 24.7.12_4-amd64".into()));
        assert_eq!(p[3], ("Last config change".to_owned(), "Sat Dec 5 23:03:26 CET 2026".into()));
    }
}
