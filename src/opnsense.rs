use crate::inventory::Lease;
use crate::networks::{self, Networks};
use regex::Regex;
use reqwest::{Url, blocking::Client, redirect::Policy};
use scraper::{Html, Selector};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

pub struct Vlan {
    pub label: &'static str,
    pub iface: &'static str,
    pub aliases: &'static [&'static str],
}
/// Managed networks. `iface` is only the usual interface; `networks` finds the real one by name.
/// `aliases[1]` is the interface code used in exported CSV files.
pub const VLANS: [Vlan; 3] = [
    Vlan { label: "Grünes Netz", iface: "lan", aliases: &["lan", "Gruen"] },
    Vlan { label: "BYOD", iface: "opt4", aliases: &["opt4", "WLANBYOD"] },
    Vlan { label: "Peripherie", iface: "opt10", aliases: &["opt10", "Peripherie"] },
];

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
/// Login failure; `Untrusted` carries the appliance origin and its unverified leaf certificate.
#[derive(Debug)]
pub enum LoginError {
    Untrusted(Url, Vec<u8>),
    Failed(String),
}
impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Untrusted(_, der) => f.write_str(&trf(
                "Untrusted certificate, SHA-256 fingerprint {}",
                &[&crate::pin::fingerprint(der)],
            )),
            Self::Failed(msg) => f.write_str(msg),
        }
    }
}
impl From<String> for LoginError {
    fn from(msg: String) -> Self {
        Self::Failed(msg)
    }
}
impl From<&str> for LoginError {
    fn from(msg: &str) -> Self {
        Self::Failed(msg.into())
    }
}
struct Live {
    client: Client,
    csrf: Option<String>,
    stream_client: reqwest::Client,
    generation: u64,
}
/// What `authenticate` needs to sign in again when the GUI session expires.
struct Credentials {
    address: String,
    user: String,
    password: String,
    ca: Option<std::path::PathBuf>,
    cookies: String,
}
#[derive(Clone)]
pub struct Session {
    base: Url,
    live: Arc<Mutex<Live>>,
    credentials: Arc<Mutex<Credentials>>,
    expired: Arc<AtomicBool>,
    networks: Arc<Mutex<Networks>>,
}
const EXPIRED: &str = "Session expired. Sign in again.";
/// Without redirects followed, an expired GUI session answers with a login redirect or page.
fn looks_expired(status: reqwest::StatusCode, content_type: Option<&reqwest::header::HeaderValue>) -> bool {
    status.is_redirection()
        || matches!(status.as_u16(), 401 | 403)
        || content_type
            .and_then(|h| h.to_str().ok())
            .is_some_and(|t| t.contains("text/html"))
}

/// Validates an appliance origin; without an explicit port it gets :81 like the original app.
/// The raw text is checked because `Url::port()` also hides an explicit default `:443`.
pub fn normalize_origin(address: &str) -> Result<Url, String> {
    let address = address.trim();
    let mut base = Url::parse(address).map_err(|_| tr("Enter the HTTPS address of the appliance."))?;
    if base.scheme() != "https"
        && !(cfg!(test) && base.scheme() == "http" && base.host_str() == Some("127.0.0.1"))
    {
        return Err(tr("The appliance address must use HTTPS.").into());
    }
    if !base.username().is_empty()
        || base.password().is_some()
        || base.path() != "/"
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err(tr("Enter the appliance origin, including its port.").into());
    }
    let authority = address.split_once("://").map_or("", |(_, rest)| rest);
    let host_port = authority.split('/').next().unwrap_or_default();
    if !host_port.rsplit(']').next().unwrap_or_default().contains(':') {
        base.set_port(Some(81)).map_err(|()| tr("Invalid appliance address."))?;
    }
    Ok(base)
}
/// The page's X-CSRFToken, else a hidden input named like a CSRF field; never an arbitrary one.
fn csrf_token(html: &str) -> Option<String> {
    let header = Regex::new(r#"X-CSRFToken"\s*,\s*"([^"]+)""#).unwrap();
    header.captures(html).map(|c| c[1].to_owned()).or_else(|| {
        let doc = Html::parse_document(html);
        let hidden: Vec<_> = doc
            .select(&Selector::parse("input[type=hidden][name]").unwrap())
            .collect();
        // OPNsense's login form token is a hidden input with a random name, so fall back to the
        // first hidden input like the live-proven Python client did.
        hidden
            .iter()
            .find(|n| n.attr("name").unwrap().to_ascii_lowercase().contains("csrf"))
            .or(hidden.first())
            .and_then(|n| n.attr("value"))
            .map(str::to_owned)
    })
}
fn error(e: reqwest::Error) -> String {
    trf("OPNsense request failed: {}", &[&e.without_url()])
}

impl Session {
    #[cfg(test)]
    pub fn login(
        address: &str,
        user: &str,
        password: &str,
        ca: Option<&Path>,
    ) -> Result<Self, String> {
        Self::authenticate(address, user, password, ca, "").map_err(|e| e.to_string())
    }
    pub fn authenticate(
        address: &str,
        user: &str,
        password: &str,
        ca: Option<&Path>,
        cookies: &str,
    ) -> Result<Self, LoginError> {
        let base = normalize_origin(address)?;
        let origin = base.origin();
        let pinned = crate::profile::pin_file(&base).filter(|p| p.exists());
        let jar = std::sync::Arc::new(reqwest::cookie::Jar::default());
        let build_client = || -> Result<reqwest::ClientBuilder, String> {
            let mut builder = reqwest::Client::builder()
            .cookie_provider(jar.clone())
            .connect_timeout(Duration::from_secs(30))

            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
            .redirect(Policy::none());
            if let Some(path) = ca {
                let bytes = std::fs::read(path).map_err(|e| format!("Certificate: {e}"))?;
                builder = if crate::pin::is_pem(&bytes) {
                    builder
                        .tls_built_in_root_certs(false)
                        .add_root_certificate(
                            reqwest::Certificate::from_pem(&bytes).map_err(error)?,
                        )
                } else {
                    builder
                        .use_preconfigured_tls(crate::pin::config(bytes)?)
                        .no_proxy()
                };
            }
            if let Some(path) = pinned.as_ref().filter(|_| ca.is_none()) {
                let pin = std::fs::read(path).map_err(|e| e.to_string())?;
                builder = builder
                    .use_preconfigured_tls(crate::pin::config(pin)?)
                    .no_proxy();
            }
            Ok(builder)
        };
        let stream_client = build_client()?.build().map_err(error)?;
        let client = reqwest::blocking::ClientBuilder::from(build_client()?)
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(error)?;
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
        let selector = Selector::parse("input[type=hidden][name]").unwrap();
        for pair in cookies
            .trim()
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !pair.contains('=') || pair.bytes().any(|b| b.is_ascii_control()) {
                return Err("Invalid session cookie header.".into());
            }
            jar.add_cookie_str(&format!("{pair}; Path=/; Secure"), &base);
        }
        // A TLS handshake the system trust rejects surfaces as a connect error; if an
        // unverified probe then succeeds, offer trust on first use instead. With a pin,
        // only a certificate that differs from it is offered for replacement.
        let first = |url: Url| -> Result<reqwest::blocking::Response, LoginError> {
            client.get(url).send().map_err(|e| {
                if e.is_connect()
                    && !e.is_timeout()
                    && ca.is_none()
                    && let Ok(der) = crate::pin::probe(&base)
                    && pinned
                        .as_ref()
                        .is_none_or(|p| std::fs::read(p).ok().as_ref() != Some(&der))
                {
                    return LoginError::Untrusted(base.clone(), der);
                }
                error(e).into()
            })
        };
        let (login, response) = if password.is_empty() && !cookies.trim().is_empty() {
            (String::new(), String::new())
        } else {
            let login = page(first(base.clone())?)?;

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
            (login, response)
        };
        let dashboard = page(first(base.join("ui/core/dashboard").unwrap())?)?;
        if dashboard.to_lowercase().contains("anmelden")
            || Html::parse_document(&dashboard)
                .select(&Selector::parse("input[name=usernamefld], #usernamefld").unwrap())
                .next()
                .is_some()
        {
            return Err("Login declined or session expired.".into());
        }
        let csrf = [&dashboard, &response, &login]
            .into_iter()
            .find_map(|html| csrf_token(html));
        Ok(Self {
            base,
            live: Arc::new(Mutex::new(Live {
                client,
                csrf,
                stream_client,
                generation: 0,
            })),
            credentials: Arc::new(Mutex::new(Credentials {
                address: address.into(),
                user: user.into(),
                password: password.into(),
                ca: ca.map(Path::to_path_buf),
                cookies: cookies.into(),
            })),
            expired: Arc::default(),
            networks: Arc::default(),
        })
    }
    /// A session that never signed in, for demo mode. Use an unresolvable host (`.example`).
    pub fn offline(base: Url) -> Self {
        Self {
            base,
            live: Arc::new(Mutex::new(Live {
                client: Client::new(),
                csrf: None,
                stream_client: reqwest::Client::new(),
                generation: 0,
            })),
            credentials: Arc::new(Mutex::new(Credentials {
                address: String::new(),
                user: String::new(),
                password: String::new(),
                ca: None,
                cookies: String::new(),
            })),
            expired: Arc::default(),
            networks: Arc::default(),
        }
    }
    fn generation(&self) -> u64 {
        self.live.lock().unwrap().generation
    }
    /// Signs in again unless another clone already did since `seen` was read.
    fn relogin(&self, seen: u64) -> Result<(), String> {
        let c = self.credentials.lock().unwrap();
        if self.generation() != seen {
            return Ok(());
        }
        let fresh = Self::authenticate(&c.address, &c.user, &c.password, c.ca.as_deref(), &c.cookies)
            .map_err(|_| tr(EXPIRED))?;
        let mut live = self.live.lock().unwrap();
        std::mem::swap(&mut *live, &mut fresh.live.lock().unwrap());
        live.generation = seen + 1;
        self.expired.store(false, Ordering::Release);
        Ok(())
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::blocking::RequestBuilder {
        let live = self.live.lock().unwrap();
        let mut request = live
            .client
            .request(method, self.base.join(path).unwrap())
            .header("Accept", "application/json")
            .header("X-Requested-With", "XMLHttpRequest")
            .header("Origin", self.base.origin().ascii_serialization())
            .header(
                "Referer",
                self.base.join("ui/core/dashboard").unwrap().as_str(),
            );
        if let Some(token) = &live.csrf {
            request = request.header("X-CSRFToken", token);
        }
        request
    }
    fn get(&self, path: &str) -> Result<Value, String> {
        let seen = self.generation();
        let mut response = self.request(reqwest::Method::GET, path).send().map_err(error)?;
        if looks_expired(response.status(), response.headers().get("content-type")) {
            self.expired.store(true, Ordering::Release);
            self.relogin(seen)?;
            response = self.request(reqwest::Method::GET, path).send().map_err(error)?;
            if looks_expired(response.status(), response.headers().get("content-type")) {
                return Err(tr(EXPIRED).into());
            }
        }
        response
            .error_for_status()
            .map_err(error)?
            .json()
            .map_err(|_| "Expected lease data. Check session and account permissions.".into())
    }

    pub fn reservation_snapshot(&self) -> Result<crate::conversion::Snapshot, String> {
        let session_read = self
            .get("/api/tfk/dhcp/static_leases")
            .and_then(|v| {
                self.learn_networks(&v);
                Self::decode_snapshot(&v, &self.networks())
            });
        let error = match session_read {
            Ok(s) => return Ok(s),
            Err(e) => e,
        };
        // OPNsense API accounts authenticate with basic auth key:secret.
        if let Some([_, key, secret]) = self.api_account()?
            && !key.is_empty()
            && !secret.is_empty()
        {
            for path in ["/api/tfk/dhcp/static_leases", "/api/tfk/staticleases/get"] {
                if let Ok(data) = self
                    .request(reqwest::Method::GET, path)
                    .basic_auth(&key, Some(&secret))
                    .send()
                    .and_then(|r| r.error_for_status())
                    .and_then(|r| r.json::<Value>())
                    && let Ok(snapshot) = {
                        self.learn_networks(&data);
                        Self::decode_snapshot(&data, &self.networks())
                    }
                {
                    return Ok(snapshot);
                }
            }
        }
        Err(error)
    }
    pub fn networks(&self) -> Networks {
        self.networks.lock().unwrap().clone()
    }
    fn origin(&self) -> String {
        self.base.origin().ascii_serialization()
    }
    /// Match the networks to this router's interfaces. The lease API usually names them; only if
    /// some stay without a name are the interface list and the dynamic leases read as well.
    fn learn_networks(&self, static_leases: &Value) {
        let known = self.networks().interfaces;
        let from_api = networks::from_static(static_leases);
        let mut list = from_api;
        if list.is_empty() || list.iter().any(|i| i.name.is_empty()) {
            let unread = known.is_empty() || known.iter().any(|i| i.name.is_empty());
            if unread {
                let rows = self.get("/api/interfaces/overview/interfacesInfo").unwrap_or_default();
                list = networks::merge(networks::from_list(&rows), list);
                if let Ok(dynamic) = self.get("/api/tfk/dhcp/dynamic_leases") {
                    networks::name_by_leases(&mut list, &dynamic);
                }
            }
            // What was found earlier stays known: interfaces without reservations and names that
            // only a lease showed.
            for old in &known {
                let replaced = |i: &networks::Interface| i.iface == old.iface || (!old.name.is_empty() && i.name == old.name);
                if !list.iter().any(replaced) {
                    list.push(old.clone());
                }
            }
            for interface in list.iter_mut().filter(|i| i.name.is_empty()) {
                if let Some(old) = known.iter().find(|k| k.iface == interface.iface) {
                    interface.name.clone_from(&old.name);
                }
            }
        }
        let found = match networks::load_choice(&self.origin()) {
            Some(choice) => Networks::chosen(choice, list),
            None => Networks::detect(list),
        };
        *self.networks.lock().unwrap() = found;
    }
    /// Store a manual assignment (`None`: automatic) and use it at once.
    pub fn choose_networks(&self, choice: Option<[Option<String>; VLANS.len()]>) -> Result<(), String> {
        networks::save_choice(&self.origin(), choice.as_ref())?;
        let mut current = self.networks.lock().unwrap();
        let interfaces = std::mem::take(&mut current.interfaces);
        *current = match choice {
            Some(choice) => Networks::chosen(choice, interfaces),
            None => Networks::detect(interfaces),
        };
        Ok(())
    }
    fn decode_snapshot(data: &Value, networks: &Networks) -> Result<crate::conversion::Snapshot, String> {
        let managed = parse_static(data, networks)?;
        let mut other = Vec::new();
        let mut seen = HashSet::new();
        let root = data.get("rows").unwrap_or(data);
        for (key, bucket) in root.as_object().ok_or("Missing interface buckets.")? {
            if networks.position(key).is_none() {
                collect_static(
                    bucket.get("leases").unwrap_or(bucket),
                    &mut other,
                    &mut seen,
                    false,
                )?;
            }
        }
        Ok(crate::conversion::Snapshot { managed, other })
    }
    pub fn apply_reservation(
        &self,
        change: &crate::conversion::Change,
    ) -> Result<(), WriteFailure> {
        let networks = self.networks();
        let iface = networks.writable(change.network).map_err(WriteFailure::Rejected)?;
        let path = format!("/api/tfk/dhcp/{}", change.path);
        if self.expired.load(Ordering::Acquire) {
            self.relogin(self.generation())
                .map_err(WriteFailure::Rejected)?;
        }
        let response = self
            .request(reqwest::Method::POST, &path)
            .json(&change.payload(iface))
            .send()
            .map_err(|_| {
                WriteFailure::Uncertain(
                    "Write response unavailable. Refresh leases to verify the result.".into(),
                )
            })?;
        let status = response.status();
        if looks_expired(status, response.headers().get("content-type")) {
            self.expired.store(true, Ordering::Release);
            return Err(WriteFailure::Uncertain(
                tr("Session expired during the write. Refresh leases to verify the result.").into(),
            ));
        }
        let data: Value = response.json().map_err(|_| {
            WriteFailure::Uncertain(format!(
                "Unrecognized write response (HTTP {status}). Refresh leases to verify."
            ))
        })?;
        let outcome = field(&data, &["result", "status"]);
        if status.is_success()
            && (matches!(
                outcome.to_ascii_lowercase().as_str(),
                "ok" | "success" | "saved" | "done"
            ) || matches!(
                (change.path, outcome),
                ("add_static_lease", "added")
                    | ("del_static_lease", "deleted")
                    | ("update_static_lease", "updated")
            ))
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
    pub fn discover_api_account(&self) -> Result<String, String> {
        fn find(v: &Value) -> Option<(String, String, String)> {
            if let Some(obj) = v.as_object() {
                let key = field(v, &["apikey", "api_key", "key", "token"]);
                let secret = field(v, &["apisecret", "api_secret", "secret"]);
                if !key.is_empty() && !secret.is_empty() {
                    return Some((
                        field(
                            v,
                            &[
                                "username",
                                "apiusername",
                                "api_username",
                                "apikeyname",
                                "user",
                                "name",
                            ],
                        )
                        .into(),
                        key.into(),
                        secret.into(),
                    ));
                }
                return obj.values().find_map(find);
            }
            v.as_array()?.iter().find_map(find)
        }
        let v = self.get("/api/tfk/dhcp/apiuserinformation")?;
        let (user, key, secret) = find(&v).ok_or("The appliance returned no API credentials.")?;
        self.save_api_account(&user, &key, &secret)?;
        Ok(format!(
            "API account {user} saved in the OS credential store."
        ))
    }
    pub fn api_account(&self) -> Result<Option<[String; 3]>, String> {
        let entry = self.api_entry()?;
        match entry.get_password() {
            Ok(raw) => {
                let v: Value =
                    serde_json::from_str(&raw).map_err(|_| "Invalid saved API account")?;
                Ok(Some(
                    ["username", "key", "secret"].map(|k| v[k].as_str().unwrap_or_default().into()),
                ))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
    fn api_entry(&self) -> Result<keyring::Entry, String> {
        keyring::Entry::new(
            "tfk-manager-native-api",
            &self.base.origin().ascii_serialization(),
        )
        .map_err(|e| e.to_string())
    }
    pub fn save_api_account(&self, user: &str, key: &str, secret: &str) -> Result<(), String> {
        self.api_entry()?
            .set_password(
                &serde_json::json!({"username":user,"key":key,"secret":secret}).to_string(),
            )
            .map_err(|e| e.to_string())
    }
    pub async fn stream(&self) -> Result<reqwest::Response, String> {
        let (client, seen) = {
            let live = self.live.lock().unwrap();
            (live.stream_client.clone(), live.generation)
        };
        let response = client
            .get(
                self.base
                    .join("/api/diagnostics/firewall/streamLog")
                    .unwrap(),
            )
            .header("Accept", "text/event-stream, application/json, */*")
            .header("X-Requested-With", "XMLHttpRequest")
            .header(
                "Referer",
                self.base
                    .join("/ui/diagnostics/firewall/log")
                    .unwrap()
                    .as_str(),
            )
            .send()
            .await
            .map_err(error)?;
        if looks_expired(response.status(), response.headers().get("content-type")) {
            // Sign in again now so the next retry streams with a fresh session.
            let session = self.clone();
            tokio::task::spawn_blocking(move || session.relogin(seen))
                .await
                .map_err(|e| e.to_string())??;
            return Err("TFK Router session expired; signed in again.".into());
        }
        response.error_for_status().map_err(error)
    }
    pub fn dynamic_leases(&self) -> Result<Vec<Dynamic>, String> {
        parse_dynamic(&self.get("/api/tfk/dhcp/dynamic_leases")?, &self.networks())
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
/// Hostnames are optional. `strict` (managed VLANs) fails on a missing MAC or invalid IP;
/// other interfaces skip such rows, since they only feed conflict checks.
fn collect_static(
    node: &Value,
    out: &mut Vec<Lease>,
    seen: &mut HashSet<Lease>,
    strict: bool,
) -> Result<(), String> {
    match node {
        Value::Array(items) => {
            for item in items {
                collect_static(item, out, seen, strict)?;
            }
        }
        Value::Object(map) => {
            let ip = field(node, &["ip", "ipv4", "address"]);
            let mac = field(node, &["mac"]);
            if !ip.is_empty() || !mac.is_empty() {
                let parsed = ip.parse();
                if !strict && (mac.is_empty() || parsed.is_err()) {
                    return Ok(());
                }
                if mac.is_empty() {
                    return Err("Incomplete static lease in snapshot.".into());
                }
                let lease = Lease {
                    name: field(node, &["hostname", "name"]).into(),
                    ip: parsed.map_err(|_| "Invalid static IPv4 address.")?,
                    mac: mac.to_ascii_uppercase(),
                };
                if seen.insert(lease.clone()) {
                    out.push(lease);
                }
            } else {
                for item in map.values() {
                    collect_static(item, out, seen, strict)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}
fn parse_static(payload: &Value, networks: &Networks) -> Result<[Vec<Lease>; VLANS.len()], String> {
    let root = payload.get("rows").unwrap_or(payload);
    let mut result: [Vec<Lease>; VLANS.len()] = Default::default();
    for (i, vlan) in VLANS.iter().enumerate() {
        let mut found = false;
        let mut seen = HashSet::new();
        let buckets = root.as_object().into_iter().flatten();
        for (_, bucket) in buckets.filter(|(key, _)| networks.position(key) == Some(i)) {
            let leases = bucket.get("leases").unwrap_or(bucket);
            if !(leases.is_array() || leases.is_object()) {
                return Err(format!("Invalid {} snapshot", vlan.label));
            }
            collect_static(leases, &mut result[i], &mut seen, true)?;
            found = true;
        }
        // A recognised network without a bucket means a broken reply, except for Peripherie,
        // which older appliances leave out.
        if !found && i < 2 && networks.confirmed && networks.ifaces[i].is_some() {
            return Err(format!("Missing {} in static lease response", vlan.label));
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
/// `range_from`/`range_to` inputs of `services_dhcp.php`; only valid IPv4 values count.
pub(crate) fn parse_dhcp_range(html: &str) -> Option<(String, String)> {
    let doc = Html::parse_document(html);
    let value = |name: &str| {
        let selector = Selector::parse(&format!("input[name={name}]")).ok()?;
        let v = doc.select(&selector).next()?.attr("value")?.trim();
        v.parse::<std::net::Ipv4Addr>().is_ok().then(|| v.to_owned())
    };
    Some((value("range_from")?, value("range_to")?))
}
pub(crate) fn parse_dynamic(payload: &Value, networks: &Networks) -> Result<Vec<Dynamic>, String> {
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
            iface: networks.position(iface).map_or(iface, |i| VLANS[i].label).into(),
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

const UNCERTAIN: &str = "Action response unavailable. Refresh to verify the result.";
impl Session {
    /// JSON read; an expired GUI session signs in again and the read is retried once.
    fn read_json(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        let send = || {
            let mut request = self.request(method.clone(), path);
            if let Some(body) = body {
                request = request.json(body);
            }
            request.send().map_err(error)
        };
        let seen = self.generation();
        let mut response = send()?;
        if looks_expired(response.status(), response.headers().get("content-type")) {
            self.expired.store(true, Ordering::Release);
            self.relogin(seen)?;
            response = send()?;
            if looks_expired(response.status(), response.headers().get("content-type")) {
                return Err(tr(EXPIRED).into());
            }
        }
        response
            .error_for_status()
            .map_err(error)?
            .json()
            .map_err(|_| "Unexpected appliance response. Check account permissions.".into())
    }
    /// Read an interface's ISC DHCP pool from the legacy GUI page (best effort).
    pub fn dhcp_range(&self, network: usize) -> Result<(String, String), String> {
        let networks = self.networks();
        let iface = networks.ifaces[network].as_deref().ok_or_else(|| {
            trf("{} was not found on the TFK Router.", &[&VLANS[network].label])
        })?;
        let html = self
            .request(reqwest::Method::GET, &format!("/services_dhcp.php?if={iface}"))
            .send()
            .and_then(|r| r.error_for_status())
            .map_err(error)?
            .text()
            .map_err(error)?;
        parse_dhcp_range(&html).ok_or_else(|| tr("No DHCP range found on the appliance page.").into())
    }
    pub fn services(&self) -> Result<Value, String> {
        self.read_json(reqwest::Method::GET, "/api/core/service/search", None)
    }
    /// A write: sent at most once and never resent, even after an expired session.
    pub fn service_action(&self, action: &str, id: &str) -> Result<Value, String> {
        if !matches!(action, "start" | "restart" | "stop") || !crate::services::valid_id(id) {
            return Err("Invalid service action.".into());
        }
        if self.expired.load(Ordering::Acquire) {
            self.relogin(self.generation())?;
        }
        let response = self
            .request(reqwest::Method::POST, &format!("/api/core/service/{action}/{id}"))
            .json(&serde_json::json!({}))
            .send()
            .map_err(|_| UNCERTAIN)?;
        let status = response.status();
        if looks_expired(status, response.headers().get("content-type")) {
            self.expired.store(true, Ordering::Release);
            return Err(UNCERTAIN.into());
        }
        let data: Value = response.json().map_err(|_| UNCERTAIN)?;
        if !status.is_success() {
            return Err(format!("Appliance answered HTTP {status}: {data}"));
        }
        Ok(data)
    }
    pub fn system_log(&self, log: &str, body: &Value) -> Result<Value, String> {
        if !crate::syslog::valid_log(log) {
            return Err("Invalid log name.".into());
        }
        let path = format!("/api/diagnostics/log/core/{log}");
        self.read_json(reqwest::Method::POST, &path, Some(body))
    }
    /// Dashboard widget data: readable by ordinary GUI accounts, unlike core/firmware/status.
    pub fn system_information(&self) -> Result<Value, String> {
        self.read_json(reqwest::Method::GET, "/api/diagnostics/system/systemInformation", None)
    }
    /// Uptime and last config change, also from the dashboard widget.
    pub fn system_time(&self) -> Result<Value, String> {
        self.read_json(reqwest::Method::GET, "/api/diagnostics/system/systemTime", None)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_dhcp_pool_from_gui_page() {
        let html = r#"<form><input type="text" name="range_from" id="range_from" value="10.7.0.10">
            <input name="range_to" value=" 10.7.2.250 "></form>"#;
        assert_eq!(
            super::parse_dhcp_range(html),
            Some(("10.7.0.10".into(), "10.7.2.250".into()))
        );
        assert_eq!(super::parse_dhcp_range(r#"<input name="range_from" value="">"#), None);
        assert_eq!(super::parse_dhcp_range("<html>login</html>"), None);
    }
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
    };

    /// The usual interfaces, recognised.
    fn usual() -> Networks {
        Networks { confirmed: true, ..Networks::default() }
    }

    #[test]
    fn other_interfaces_are_read_and_written_by_name() {
        let data = serde_json::json!({
            "opt2": {"name": "Gruen", "leases": {"0": {"hostname": "pc", "ip": "10.0.0.1", "mac": "00:11:22:33:44:55"}}},
            "opt4": {"name": "Verwaltung", "leases": {"0": {"hostname": "x", "ip": "10.5.0.1", "mac": "00:11:22:33:44:56"}}},
            "opt7": {"name": "WLANBYOD", "leases": {}}
        });
        let networks = Networks::detect(networks::from_static(&data));
        let snapshot = Session::decode_snapshot(&data, &networks).unwrap();
        assert_eq!(snapshot.managed[0].len(), 1);
        assert!(snapshot.managed[1].is_empty() && snapshot.managed[2].is_empty());
        assert_eq!(snapshot.other.len(), 1, "opt4 is another network here");
        assert_eq!(networks.writable(1), Ok("opt7"));
        assert!(networks.writable(2).is_err());
        let dynamic = serde_json::json!({"rows": [{"iface": "WLANBYOD", "ip": "10.7.0.1", "mac": "00:11:22:33:44:57"}]});
        assert_eq!(parse_dynamic(&dynamic, &networks).unwrap()[0].iface, "BYOD");
    }
    #[test]
    fn authenticated_session_reads_each_vlan_and_dynamic_leases() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            for step in 0..14 {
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
                        if step >= 8 {
                            let index = step - 8;
                            assert_eq!(p["if"], ["lan", "opt4"][index / 3]);
                            assert_eq!(p["hostname"], "Tablet");
                            assert_eq!(p["oldmac"], "02:ab:cd:ef:12:34");
                            assert_eq!(
                                p["ip"],
                                if index % 3 == 1 {
                                    "10.7.0.8"
                                } else {
                                    "10.7.0.1"
                                }
                            );
                            assert_eq!(
                                p["mac"],
                                if index % 3 == 0 {
                                    "02:ab:cd:ef:12:34"
                                } else {
                                    "00:11:22:33:44:56"
                                }
                            );
                            ("200 OK", "", r#"{"status":"updated"}"#)
                        } else {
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
                    }
                };
                write!(sock,"HTTP/1.1 {status}\r\n{extra}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len()).unwrap();
            }
        });
        let session = Session::login(&base, "test", "fixture", None).unwrap();
        let [green, byod, peripherie] = session.reservation_snapshot().unwrap().managed;
        assert_eq!(green[0].name, "Desk");
        assert!(byod.is_empty());
        let dynamic = session.dynamic_leases().unwrap();
        assert_eq!(dynamic[0].iface, "BYOD");
        assert!(dynamic[0].online);
        use crate::conversion::{self, Action, Draft, Snapshot};
        let mut draft = Draft::from_dynamic(&dynamic[0]).unwrap();
        draft.name = "Tablet".into();
        let mut snapshot = Snapshot {
            managed: [green, byod, peripherie],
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
        for network in 0..2 {
            draft.network = network;
            let mut original = draft.lease().unwrap();
            original.mac = "02:AB:CD:EF:12:34".into();
            original.ip = "10.7.0.8".parse().unwrap();
            let mut fresh = Snapshot {
                managed: Default::default(),
                other: Vec::new(),
            };
            fresh.managed[network].push(original.clone());
            for (ip, mac) in [(true, false), (false, true), (true, true)] {
                draft.update_ip = ip;
                draft.update_mac = mac;
                let update =
                    conversion::prepare(&draft, &Action::Update(original.clone()), &fresh).unwrap();
                session.apply_reservation(&update).unwrap();
            }
        }
        handle.join().unwrap();
    }
    #[test]
    fn expired_session_signs_in_again_and_retries_the_read_once() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (mut logins, mut reads) = (0, 0);
            for _ in 0..10 {
                let (mut sock, _) = server.accept().unwrap();
                let mut reader = BufReader::new(&sock);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut length = 0;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if let Some(n) = h.to_lowercase().strip_prefix("content-length: ") {
                        length = n.trim().parse().unwrap();
                    }
                    if h.trim().is_empty() {
                        break;
                    }
                }
                reader.read_exact(&mut vec![0; length]).unwrap();
                let path = line.split(' ').nth(1).unwrap();
                let (status, extra, body) = match (line.split(' ').next().unwrap(), path) {
                    ("POST", "/") => {
                        logins += 1;
                        ("302 Found", "Location: /welcome
", "")
                    }
                    (_, "/ui/core/dashboard") => ("200 OK", "", r#"set("X-CSRFToken", "t")"#),
                    (_, "/api/tfk/dhcp/dynamic_leases") => {
                        reads += 1;
                        if reads == 1 {
                            ("302 Found", "Location: /
", "")
                        } else {
                            ("200 OK", "", r#"{"rows":[]}"#)
                        }
                    }
                    _ => ("200 OK", "", "<input type='hidden' name='x' value='y'>"),
                };
                write!(sock, "HTTP/1.1 {status}
{extra}Connection: close
Content-Length: {}

{body}", body.len()).unwrap();
            }
            (logins, reads)
        });
        let session = Session::login(&base, "test", "fixture", None).unwrap();
        assert!(session.dynamic_leases().unwrap().is_empty());
        assert_eq!(handle.join().unwrap(), (2, 2));
        assert_eq!(session.generation(), 1);
        assert!(!session.expired.load(Ordering::Acquire));
    }
    #[test]
    fn appliance_port_defaults_to_81() {
        let port = |s: &str| normalize_origin(s).map(|u| u.port_or_known_default());
        assert_eq!(port("https://10.0.0.1"), Ok(Some(81)));
        assert_eq!(port(" https://fw.example/ "), Ok(Some(81)));
        assert_eq!(port("https://fw.example:443"), Ok(Some(443)));
        assert_eq!(port("https://fw.example:8443/"), Ok(Some(8443)));
        assert_eq!(port("https://[::1]"), Ok(Some(81)));
        assert_eq!(port("https://[::1]:4443"), Ok(Some(4443)));
        assert!(normalize_origin("https://fw.example/ui").is_err());
    }
    #[test]
    fn vlan_buckets_are_isolated_and_incomplete_snapshots_fail() {
        let row =
            serde_json::json!({"hostname":"Mobile","ip":"10.0.0.2","mac":"02:00:00:00:00:01"});
        let data = serde_json::json!({"rows":{"lan":[],"opt4":[row],"opt10":[row]}});
        let [green, byod, peripherie] = parse_static(&data, &usual()).unwrap();
        assert!(green.is_empty());
        assert_eq!(byod.len(), 1);
        assert_eq!(peripherie.len(), 1);
        let older = parse_static(&serde_json::json!({"lan":[],"opt4":[],"Peripherie":[row]}), &usual()).unwrap();
        assert_eq!(older[2].len(), 1);
        let older = parse_static(&serde_json::json!({"lan":[],"opt4":[row]}), &usual()).unwrap();
        assert!(older[2].is_empty());
        assert!(parse_static(&serde_json::json!({"lan":[]}), &usual()).is_err());
        assert!(parse_static(&serde_json::json!({"opt4":[],"opt10":[]}), &usual()).is_err());
    }
    #[test]
    fn nameless_reservations_are_kept_and_broken_other_rows_skipped() {
        let data = serde_json::json!({
            "lan":[{"ip":"10.0.0.3","mac":"02:00:00:00:00:03"}],
            "opt4":[],
            "opt2":[{"ip":"10.9.0.1","mac":"02:00:00:00:00:09"},{"ip":"bad","mac":"02:00:00:00:00:0A"},{"ip":"10.9.0.2"}]
        });
        let snapshot = Session::decode_snapshot(&data, &usual()).unwrap();
        assert_eq!(snapshot.managed[0][0].name, "");
        assert_eq!(snapshot.managed[0][0].label(), "(no hostname)");
        assert_eq!(snapshot.other.len(), 1);
        assert_eq!(snapshot.other[0].ip.to_string(), "10.9.0.1");
        let broken = serde_json::json!({"lan":[{"ip":"bad","mac":"02:00:00:00:00:03"}],"opt4":[]});
        assert!(Session::decode_snapshot(&broken, &usual()).is_err());
    }
    #[test]
    fn csrf_fallback_prefers_csrf_named_inputs() {
        assert_eq!(csrf_token(r#"set("X-CSRFToken", "t")"#).as_deref(), Some("t"));
        let form = "<input type='hidden' name='x' value='y'><input type='hidden' name='__CSRF_magic' value='z'>";
        assert_eq!(csrf_token(form).as_deref(), Some("z"));
        assert_eq!(csrf_token("<input type='hidden' name='x' value='y'>").as_deref(), Some("y"));
        assert_eq!(csrf_token("<p>no token</p>"), None);
    }
}

#[cfg(test)]
mod installed_appliance {
    use super::*;
    #[test]
    #[ignore = "explicit read-only verification against the installed desktop profile"]
    fn reads_live_leases_and_firewall() {
        let saved = crate::profile::Saved::load().expect("installed profile");
        let s = Session::login(
            &saved.address,
            &saved.username,
            &saved.password().unwrap(),
            None,
        )
        .unwrap();
        let data = s.reservation_snapshot().unwrap();
        let dynamic = s.dynamic_leases().unwrap();
        eprintln!(
            "Verified static leases: green={}, BYOD={}, other={}; dynamic={}",
            data.managed[0].len(),
            data.managed[1].len(),
            data.other.len(),
            dynamic.len()
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(30), async {
                let mut stream = s.stream().await.unwrap();
                let mut buf = Vec::new();
                while let Some(bytes) = stream.chunk().await.unwrap() {
                    buf.extend_from_slice(&bytes);
                    while let Some(i) = buf.iter().position(|&b| b == b'\n') {
                        let line: Vec<_> = buf.drain(..=i).collect();
                        if crate::firewall::Event::parse(&line).is_some() {
                            return;
                        }
                    }
                }
                panic!("stream ended before event");
            })
            .await
            .expect("timed out waiting for live event");
        });
        eprintln!("Verified authenticated live firewall event");
    }
}
