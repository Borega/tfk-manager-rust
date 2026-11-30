use crate::inventory::Lease;
use regex::Regex;
use reqwest::{Url, blocking::Client, redirect::Policy};
use scraper::{Html, Selector};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    time::Duration,
};

pub const NETWORKS: [&str; 2] = ["Grünes Netz", "BYOD"];

#[derive(Debug)]
pub enum WriteFailure {
    Rejected(String),
    Uncertain(String),
}
impl std::fmt::Display for WriteFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(msg) | Self::Uncertain(msg) => f.write_str(msg),
        }
    }
}
#[derive(Clone)]
pub struct Session {
    base: Url,
    client: Client,
    csrf: Option<String>,
}

fn error(e: reqwest::Error) -> String {
    format!("OPNsense request failed: {}", e.without_url())
}

impl Session {
    pub fn login(
        address: &str,
        user: &str,
        password: &str,
        ca: Option<&Path>,
    ) -> Result<Self, String> {
        let base =
            Url::parse(address.trim()).map_err(|_| "Enter the HTTPS address of the appliance.")?;
        if base.scheme() != "https"
            && !(cfg!(test) && base.scheme() == "http" && base.host_str() == Some("127.0.0.1"))
        {
            return Err("The appliance address must use HTTPS.".into());
        }
        if !base.username().is_empty()
            || base.password().is_some()
            || base.path() != "/"
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err("Enter the appliance origin, including its port.".into());
        }
        let origin = base.origin();
        let mut builder = Client::builder()
            .cookie_store(true)
            .connect_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(60))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
            .redirect(Policy::none());
        if let Some(path) = ca {
            let bytes = std::fs::read(path).map_err(|e| format!("Certificate: {e}"))?;
            builder = builder
                .add_root_certificate(reqwest::Certificate::from_pem(&bytes).map_err(error)?);
        }
        let client = builder.build().map_err(error)?;
        let page = |mut response: reqwest::blocking::Response| -> Result<String, String> {
            for _ in 0..8 {
                if !response.status().is_redirection() {
                    return response
                        .error_for_status()
                        .and_then(|r| r.text())
                        .map_err(error);
                }
                let location = response
                    .headers()
                    .get("Location")
                    .and_then(|h| h.to_str().ok())
                    .ok_or("Missing login redirect.")?;
                let next = response
                    .url()
                    .join(location)
                    .map_err(|_| "Invalid login redirect.")?;
                if next.origin() != origin {
                    return Err("Login redirected away from the configured appliance.".into());
                }
                response = client.get(next).send().map_err(error)?;
            }
            Err("Too many login redirects.".into())
        };
        let login = page(client.get(base.clone()).send().map_err(error)?)?;
        let selector = Selector::parse("input[type=hidden][name]").unwrap();
        let mut fields: HashMap<String, String> = Html::parse_document(&login)
            .select(&selector)
            .map(|n| {
                (
                    n.attr("name").unwrap().into(),
                    n.attr("value").unwrap_or("").into(),
                )
            })
            .collect();
        fields.insert("usernamefld".into(), user.into());
        fields.insert("passwordfld".into(), password.into());
        fields.insert("login".into(), "1".into());
        let response = page(
            client
                .post(base.clone())
                .header("Referer", base.as_str())
                .header("Origin", base.origin().ascii_serialization())
                .form(&fields)
                .send()
                .map_err(error)?,
        )?;
        let dashboard = page(
            client
                .get(base.join("ui/core/dashboard").unwrap())
                .send()
                .map_err(error)?,
        )?;
        if dashboard.to_lowercase().contains("anmelden")
            || Html::parse_document(&dashboard)
                .select(&Selector::parse("input[name=usernamefld], #usernamefld").unwrap())
                .next()
                .is_some()
        {
            return Err("Login declined or session expired.".into());
        }
        let header = Regex::new(r#"X-CSRFToken"\s*,\s*"([^"]+)""#).unwrap();
        let csrf = [&dashboard, &response, &login]
            .into_iter()
            .find_map(|html| {
                header.captures(html).map(|c| c[1].to_owned()).or_else(|| {
                    Html::parse_document(html)
                        .select(&selector)
                        .next()
                        .and_then(|n| n.attr("value"))
                        .map(str::to_owned)
                })
            });
        Ok(Self { base, client, csrf })
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::blocking::RequestBuilder {
        let mut request = self
            .client
            .request(method, self.base.join(path).unwrap())
            .header("Accept", "application/json")
            .header("X-Requested-With", "XMLHttpRequest")
            .header("Origin", self.base.origin().ascii_serialization())
            .header(
                "Referer",
                self.base.join("ui/core/dashboard").unwrap().as_str(),
            );
        if let Some(token) = &self.csrf {
            request = request.header("X-CSRFToken", token);
        }
        request
    }
    fn get(&self, path: &str) -> Result<Value, String> {
        let request = self.request(reqwest::Method::GET, path);
        request
            .send()
            .and_then(|r| r.error_for_status())
            .map_err(error)?
            .json()
            .map_err(|_| "Expected lease data. Check session and account permissions.".into())
    }

    pub fn reservation_snapshot(&self) -> Result<crate::conversion::Snapshot, String> {
        let data = self.get("/api/tfk/dhcp/static_leases")?;
        let managed = parse_static(&data)?;
        let mut other = Vec::new();
        let mut seen = HashSet::new();
        let root = data.get("rows").unwrap_or(&data);
        for (key, bucket) in root.as_object().ok_or("Missing interface buckets.")? {
            if !matches!(key.as_str(), "lan" | "Gruen" | "opt4" | "WLANBYOD") {
                collect_static(
                    bucket.get("leases").unwrap_or(bucket),
                    &mut other,
                    &mut seen,
                )?;
            }
        }
        Ok(crate::conversion::Snapshot { managed, other })
    }
    pub fn apply_reservation(
        &self,
        change: &crate::conversion::Change,
    ) -> Result<(), WriteFailure> {
        let path = format!("/api/tfk/dhcp/{}", change.path);
        let response = self
            .request(reqwest::Method::POST, &path)
            .json(&change.body)
            .send()
            .map_err(|_| {
                WriteFailure::Uncertain(
                    "Write response unavailable. Refresh leases to verify the result.".into(),
                )
            })?;
        let status = response.status();
        let data: Value = response.json().map_err(|_| {
            WriteFailure::Uncertain(format!(
                "Unrecognized write response (HTTP {status}). Refresh leases to verify."
            ))
        })?;
        let outcome = field(&data, &["result", "status"]);
        if status.is_success()
            && matches!(
                outcome.to_ascii_lowercase().as_str(),
                "ok" | "success" | "saved" | "done"
            )
        {
            Ok(())
        } else {
            let msg = format!(
                "Appliance response (HTTP {status}): {outcome} {}",
                field(&data, &["message"])
            );
            if matches!(
                outcome,
                "failed" | "validation_failed" | "find_lease_failed" | "error"
            ) {
                Err(WriteFailure::Rejected(msg))
            } else {
                Err(WriteFailure::Uncertain(msg))
            }
        }
    }
    pub fn dynamic_leases(&self) -> Result<Vec<Dynamic>, String> {
        parse_dynamic(&self.get("/api/tfk/dhcp/dynamic_leases")?)
    }
}

fn field<'a>(item: &'a Value, aliases: &[&str]) -> &'a str {
    aliases
        .iter()
        .find_map(|alias| {
            item.as_object()?
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(alias))?
                .1
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
}
fn collect_static(
    node: &Value,
    out: &mut Vec<Lease>,
    seen: &mut HashSet<Lease>,
) -> Result<(), String> {
    match node {
        Value::Array(items) => {
            for item in items {
                collect_static(item, out, seen)?;
            }
        }
        Value::Object(map) => {
            let ip = field(node, &["ip", "ipv4", "address"]);
            let mac = field(node, &["mac"]);
            if !ip.is_empty() || !mac.is_empty() {
                let name = field(node, &["hostname", "name"]);
                if name.is_empty() || mac.is_empty() {
                    return Err("Incomplete static lease in snapshot.".into());
                }
                let lease = Lease {
                    name: name.into(),
                    ip: ip.parse().map_err(|_| "Invalid static IPv4 address.")?,
                    mac: mac.to_ascii_uppercase(),
                };
                if seen.insert(lease.clone()) {
                    out.push(lease);
                }
            } else {
                for item in map.values() {
                    collect_static(item, out, seen)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}
fn parse_static(payload: &Value) -> Result<[Vec<Lease>; 2], String> {
    let root = payload.get("rows").unwrap_or(payload);
    let mut result = [Vec::new(), Vec::new()];
    for (i, aliases) in [["lan", "Gruen"], ["opt4", "WLANBYOD"]].iter().enumerate() {
        let mut found = false;
        let mut seen = HashSet::new();
        for bucket in aliases.iter().filter_map(|k| root.get(k)) {
            let leases = bucket.get("leases").unwrap_or(bucket);
            if !(leases.is_array() || leases.is_object()) {
                return Err(format!("Invalid {} snapshot", NETWORKS[i]));
            }
            collect_static(leases, &mut result[i], &mut seen)?;
            found = true;
        }
        if !found {
            return Err(format!("Missing {} in static lease response", NETWORKS[i]));
        }
    }
    Ok(result)
}

pub struct Dynamic {
    pub iface: String,
    pub ip: String,
    pub mac: String,
    pub name: String,
    pub start: String,
    pub end: String,
    pub status: String,
    pub online: bool,
}
fn parse_dynamic(payload: &Value) -> Result<Vec<Dynamic>, String> {
    let rows = payload
        .get("rows")
        .and_then(Value::as_array)
        .ok_or("Missing dynamic lease rows.")?;
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    for row in rows {
        let iface = field(row, &["iface"]);
        let ip = field(row, &["ip"]);
        let mac = field(row, &["mac"]).to_ascii_uppercase();
        if iface.is_empty()
            || ip.is_empty()
            || mac.is_empty()
            || !seen.insert((iface, ip, mac.clone()))
        {
            continue;
        }
        let online = match &row["online"] {
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_i64().is_some_and(|v| v != 0),
            Value::String(s) => matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "y" | "on"
            ),
            _ => false,
        };
        result.push(Dynamic {
            iface: match iface {
                "lan" | "Gruen" => NETWORKS[0],
                "opt4" | "WLANBYOD" => NETWORKS[1],
                other => other,
            }
            .into(),
            ip: ip.into(),
            mac,
            name: field(row, &["hostname"]).into(),
            start: field(row, &["start"]).into(),
            end: field(row, &["end"]).into(),
            status: field(row, &["status"]).into(),
            online,
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
    };

    #[test]
    fn authenticated_session_reads_each_vlan_and_dynamic_leases() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            for step in 0..8 {
                let (mut sock, _) = server.accept().unwrap();
                let mut reader = BufReader::new(&sock);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut headers = String::new();
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if h.trim().is_empty() {
                        break;
                    }
                    headers.push_str(&h.to_lowercase());
                }
                let (status, extra, body) = match step {
                    0 => {
                        assert!(line.starts_with("GET / "));
                        (
                            "200 OK",
                            "Set-Cookie: initial=sample; Path=/\r\n",
                            "<input name='csrf' value='a&amp;b' type='hidden'>",
                        )
                    }
                    1 => {
                        assert!(line.starts_with("POST / "));
                        assert!(headers.contains("initial=sample"));
                        let length = headers
                            .lines()
                            .find_map(|s| s.strip_prefix("content-length: "))
                            .unwrap()
                            .parse()
                            .unwrap();
                        let mut body = vec![0; length];
                        reader.read_exact(&mut body).unwrap();
                        let form = String::from_utf8(body).unwrap();
                        for key in [
                            "csrf=a%26b",
                            "usernamefld=test",
                            "passwordfld=fixture",
                            "login=1",
                        ] {
                            assert!(form.contains(key));
                        }
                        (
                            "302 Found",
                            "Location: /welcome\r\nSet-Cookie: session=fixture; Path=/\r\n",
                            "",
                        )
                    }
                    2 => {
                        assert!(line.starts_with("GET /welcome "));
                        ("200 OK", "", "Welcome")
                    }
                    3 => {
                        assert!(line.starts_with("GET /ui/core/dashboard "));
                        (
                            "200 OK",
                            "",
                            r#"<script>set("X-CSRFToken", "dashboard-token")</script>"#,
                        )
                    }
                    4 => {
                        assert!(line.starts_with("GET /api/tfk/dhcp/static_leases "));
                        assert!(headers.contains("session=fixture"));
                        assert!(headers.contains("x-csrftoken: dashboard-token"));
                        (
                            "200 OK",
                            "",
                            r#"{"lan":{"name":"Gruen","leases":{"0":{"hostname":"Desk","ip":"10.0.0.1","mac":"00:11:22:33:44:55"}}},"opt4":{"name":"WLANBYOD","leases":{}}}"#,
                        )
                    }
                    5 => {
                        assert!(line.starts_with("GET /api/tfk/dhcp/dynamic_leases "));
                        (
                            "200 OK",
                            "",
                            r#"{"rows":[{"iface":"WLANBYOD","ip":"10.7.0.1","mac":"00:11:22:33:44:56","online":"1"}]}"#,
                        )
                    }
                    _ => {
                        let op = if step == 6 {
                            "add_static_lease"
                        } else {
                            "update_static_lease"
                        };
                        assert!(line.starts_with(&format!("POST /api/tfk/dhcp/{op} ")));
                        assert!(
                            headers.contains("session=fixture")
                                && headers.contains("x-csrftoken: dashboard-token")
                        );
                        let length = headers
                            .lines()
                            .find_map(|s| s.strip_prefix("content-length: "))
                            .unwrap()
                            .parse()
                            .unwrap();
                        let mut bytes = vec![0; length];
                        reader.read_exact(&mut bytes).unwrap();
                        let p: Value = serde_json::from_slice(&bytes).unwrap();
                        assert_eq!(p["if"], "opt4");
                        assert_eq!(p["hostname"], "Tablet");
                        if step == 6 {
                            assert!(p.get("oldmac").is_none());
                            ("200 OK", "", r#"{"result":"ok"}"#)
                        } else {
                            assert_eq!(p["oldmac"], "02:00:00:00:00:11");
                            ("200 OK", "", r#"{"status":"find_lease_failed"}"#)
                        }
                    }
                };
                write!(sock,"HTTP/1.1 {status}\r\n{extra}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len()).unwrap();
            }
        });
        let session = Session::login(&base, "test", "fixture", None).unwrap();
        let [green, byod] = session.reservation_snapshot().unwrap().managed;
        assert_eq!(green[0].name, "Desk");
        assert!(byod.is_empty());
        let dynamic = session.dynamic_leases().unwrap();
        assert_eq!(dynamic[0].iface, "BYOD");
        assert!(dynamic[0].online);
        use crate::conversion::{self, Action, Draft, Snapshot};
        let mut draft = Draft::from_dynamic(&dynamic[0]).unwrap();
        draft.name = "Tablet".into();
        let mut snapshot = Snapshot {
            managed: [green, byod],
            other: Vec::new(),
        };
        session
            .apply_reservation(&conversion::prepare(&draft, &Action::Add, &snapshot).unwrap())
            .unwrap();
        let mut old = draft.lease().unwrap();
        old.mac = "02:00:00:00:00:11".into();
        snapshot.managed[1].push(old.clone());
        let update = conversion::prepare(&draft, &Action::Update(old), &snapshot).unwrap();
        assert!(
            session
                .apply_reservation(&update)
                .unwrap_err()
                .to_string()
                .contains("find_lease_failed")
        );
        handle.join().unwrap();
    }
    #[test]
    fn vlan_buckets_are_isolated_and_incomplete_snapshots_fail() {
        let row =
            serde_json::json!({"hostname":"Mobile","ip":"10.0.0.2","mac":"02:00:00:00:00:01"});
        let data = serde_json::json!({"rows":{"lan":[],"opt4":[row],"opt10":[row]}});
        let [green, byod] = parse_static(&data).unwrap();
        assert!(green.is_empty());
        assert_eq!(byod.len(), 1);
        assert!(parse_static(&serde_json::json!({"lan":[]})).is_err());
    }
}
