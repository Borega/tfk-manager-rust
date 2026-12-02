use reqwest::Url;
use serde_json::Value;
use std::path::PathBuf;
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

pub struct Saved {
    pub address: String,
    pub username: String,
    pub certificate: Option<PathBuf>,
    native: bool,
}
impl Saved {
    pub fn load() -> Option<Self> {
        if let Some(v) = read("tfk-manager-native/profile.json") {
            return Some(Self {
                address: v["address"].as_str()?.into(),
                username: v["username"].as_str()?.into(),
                certificate: v["certificate"].as_str().map(PathBuf::from),
                native: true,
            });
        }
        let dir = dirs::data_dir()?.join("com.soesc.tauri-app");
        let value: Value =
            serde_json::from_slice(&std::fs::read(dir.join("settings.json")).ok()?).ok()?;
        let mut base = Url::parse(value.get("baseUrl")?.as_str()?).ok()?;
        if base.scheme() != "https" || !base.username().is_empty() || base.password().is_some() {
            return None;
        }
        base.set_port(Some(81)).ok()?;
        Some(Self {
            address: base.origin().ascii_serialization(),
            username: value.get("username")?.as_str()?.to_owned(),
            certificate: None,
            native: false,
        })
    }
    fn entry(&self) -> keyring::Result<keyring::Entry> {
        if self.native {
            keyring::Entry::new(
                "tfk-manager-native",
                &format!("{} {}", self.address, self.username),
            )
        } else {
            keyring::Entry::new("tfk-manager", "opnsense")
        }
    }
    pub fn remember(
        address: &str,
        user: &str,
        password: &str,
        cert: Option<PathBuf>,
    ) -> Result<(), String> {
        let saved = Self {
            address: address.to_owned(),
            username: user.to_owned(),
            certificate: cert,
            native: true,
        };
        saved
            .entry()
            .and_then(|entry| entry.set_password(password))
            .map_err(|e| e.to_string())?;
        write(
            "profile.json",
            &serde_json::json!({"address":address,"username":user,"certificate":saved.certificate}),
        )
    }
    pub fn password(&self) -> Result<String, String> {
        self.entry()
            .and_then(|e| e.get_password())
            .map_err(|_| tr("Saved OPNsense password unavailable in the OS credential store.").into())
    }
}
pub fn pin_file(base: &Url) -> Option<PathBuf> {
    let file = base
        .origin()
        .ascii_serialization()
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    Some(
        dirs::data_dir()?
            .join("tfk-manager-native")
            .join("certificates")
            .join(format!("{file}.der")),
    )
}

/// Server URL, username and proxy request audience.
pub fn saved_server() -> Option<(String, String, String)> {
    let v = read("tfk-manager-native/server.json")?;
    Some((
        v["address"].as_str()?.into(),
        v["username"].as_str()?.into(),
        audience(&v["audience"]),
    ))
}
fn audience(v: &Value) -> String {
    v.as_str().unwrap_or(crate::backend::DEFAULT_AUDIENCE).into()
}
pub fn server() -> Option<(String, String, String)> {
    if let Some(saved) = saved_server() {
        return Some(saved);
    }
    let data: Value = serde_json::from_slice(
        &std::fs::read(dirs::data_dir()?.join("com.soesc.tauri-app/settings.json")).ok()?,
    )
    .ok()?;
    Some((
        data["serverBaseUrl"].as_str()?.into(),
        data["serverUsername"].as_str()?.into(),
        audience(&data["proxyRequestAudience"]),
    ))
}

fn read(relative: &str) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(dirs::data_dir()?.join(relative)).ok()?).ok()
}
pub fn write(file: &str, v: &Value) -> Result<(), String> {
    let dir = dirs::data_dir()
        .ok_or(tr("No application data directory"))?
        .join("tfk-manager-native");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut tmp = tempfile::NamedTempFile::new_in(&dir).map_err(|e| e.to_string())?;
    serde_json::to_writer(&mut tmp, v).map_err(|e| e.to_string())?;
    tmp.persist(dir.join(file)).map_err(|e| e.to_string())?;
    Ok(())
}
/// Grünes Netz range for the live write test; `pools.json` first, then older files.
#[cfg(test)]
pub fn green_range() -> (String, String, u64) {
    if let Some(p) = read_own("pools.json").and_then(|v| v["pools"].get(0).cloned()) {
        return (
            p["start"].as_str().unwrap_or("").into(),
            p["end"].as_str().unwrap_or("").into(),
            p["peak"].as_u64().unwrap_or_default(),
        );
    }
    legacy_green_range()
}
pub fn legacy_green_range() -> (String, String, u64) {
    let v = read("tfk-manager-native/range.json")
        .or_else(|| read("com.soesc.tauri-app/settings.json"))
        .unwrap_or_default();
    (
        v["greenIpRangeStart"].as_str().unwrap_or("").into(),
        v["greenIpRangeEnd"].as_str().unwrap_or("").into(),
        v["greenIpRangePeakUsed"].as_u64().unwrap_or_default(),
    )
}
pub fn own_path(file: &str) -> Option<PathBuf> {
    Some(dirs::data_dir()?.join("tfk-manager-native").join(file)).filter(|p| p.exists())
}
pub fn read_own(file: &str) -> Option<Value> {
    read(&format!("tfk-manager-native/{file}"))
}
/// Append text, writing `header` first when the file is new.
pub fn append_own(file: &str, header: &str, text: &str) -> Result<(), String> {
    use std::io::Write;
    let dir = dirs::data_dir()
        .ok_or(tr("No application data directory"))?
        .join("tfk-manager-native");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join(file);
    let new = !path.exists();
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    if new {
        f.write_all(header.as_bytes()).map_err(|e| e.to_string())?;
    }
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())
}
pub fn record_history(text: &str) -> Result<(), String> {
    use std::io::Write;
    let dir = dirs::data_dir()
        .ok_or(tr("No application data directory"))?
        .join("tfk-manager-native");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("history.jsonl"))
        .map_err(|e| e.to_string())?;
    let line = serde_json::json!({"timestamp":chrono::Local::now().to_rfc3339(),"lines":text.lines().collect::<Vec<_>>()});
    f.write_all(format!("{line}\n").as_bytes())
        .map_err(|e| e.to_string())
}
pub fn history() -> Vec<(String, String)> {
    fn unpack(v: &Value) -> Option<(String, String)> {
        Some((
            v["timestamp"].as_str()?.into(),
            v["lines"]
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
        ))
    }
    let mut rows = Vec::new();
    if let Some(dir) = dirs::data_dir()
        && let Ok(text) = std::fs::read_to_string(dir.join("tfk-manager-native/history.jsonl"))
    {
        rows.extend(
            text.lines()
                .rev()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .filter_map(|v| unpack(&v)),
        );
    }
    if let Some(v) = read("com.soesc.tauri-app/history.json")
        && let Some(entries) = v.as_array()
    {
        rows.extend(entries.iter().filter_map(unpack));
    }
    rows
}
