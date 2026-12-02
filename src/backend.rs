use crate::{
    conversion::{Change, Snapshot},
    inventory::Lease,
    opnsense::{self, Dynamic, Session, VLANS, WriteFailure},
};
use hmac::{Hmac, Mac};
use reqwest::{Url, blocking::Client};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

pub struct ServerAnalysis {
    pub dashboard: Value,
    pub health: Value,
    pub trends: Value,
    pub events: Value,
}

struct Tokens {
    access: String,
    refresh: String,
}
#[derive(Clone)]
pub struct Proxy {
    base: Url,
    client: Client,
    tokens: Arc<Mutex<Tokens>>,
    secret: Arc<String>,
    audience: Arc<String>,
    pub admin: bool,
    saved_user: Option<String>,
}
pub const DEFAULT_AUDIENCE: &str = "tfk-manager-server";
fn audience(value: &str) -> Arc<String> {
    let value = value.trim();
    Arc::new(if value.is_empty() { DEFAULT_AUDIENCE } else { value }.into())
}
fn tokens(v: &Value) -> Result<Tokens, String> {
    Ok(Tokens {
        access: v["accessToken"]
            .as_str()
            .ok_or(tr("Missing access token"))?
            .into(),
        refresh: v["refreshToken"]
            .as_str()
            .ok_or(tr("Missing refresh token"))?
            .into(),
    })
}
fn canonical(v: &Value) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for c in v.to_string().chars() {
        if c.is_ascii() && c != '\u{7f}' {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                write!(out, "\\u{unit:04x}").unwrap();
            }
        }
    }
    out
}
impl Proxy {
    fn connection(url: &str) -> Result<(Url, Client), String> {
        let base = Url::parse(url.trim()).map_err(|_| tr("Invalid server URL"))?;
        if base.scheme() != "https"
            && !(base.scheme() == "http"
                && matches!(base.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
        {
            return Err(tr("Use HTTPS or a local server.").into());
        }
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| e.to_string())?;
        Ok((base, client))
    }
    pub fn login(
        url: &str,
        user: &str,
        password: &str,
        secret: String,
        request_audience: &str,
    ) -> Result<Self, String> {
        let (base, client) = Self::connection(url)?;
        let resp = client
            .post(base.join("/api/auth/login").unwrap())
            .json(&json!({"username":user,"password":password}))
            .send()
            .and_then(|r| r.error_for_status())
            .map_err(|e| e.without_url().to_string())?;
        let v: Value = resp.json().map_err(|_| tr("Invalid server login response"))?;
        Ok(Self {
            base,
            client,
            tokens: Arc::new(Mutex::new(tokens(&v)?)),
            secret: Arc::new(secret),
            audience: audience(request_audience),
            admin: v["role"] == "admin",
            saved_user: None,
        })
    }
    fn credential(base: &Url, user: &str) -> Result<keyring::Entry, String> {
        keyring::Entry::new(
            "tfk-manager-native-server",
            &format!("{} {}", base.origin().ascii_serialization(), user),
        )
        .map_err(|e| e.to_string())
    }
    fn persist(&self, user: &str, tokens: &Tokens) -> Result<(), String> {
        Self::credential(&self.base, user)?
            .set_password(
                &json!({
                    "refresh": tokens.refresh, "secret": self.secret.as_str(), "admin": self.admin,
                    "audience": self.audience.as_str()
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())
    }
    pub fn remember(&mut self, user: &str) -> Result<(), String> {
        self.persist(user, &self.tokens.lock().unwrap())?;
        crate::profile::write(
            "server.json",
            &json!({"address": self.base.as_str(), "username": user, "audience": self.audience.as_str()}),
        )?;
        self.saved_user = Some(user.into());
        Ok(())
    }
    pub fn restore(url: &str, user: &str) -> Result<Self, String> {
        let (base, client) = Self::connection(url)?;
        let value = Self::credential(&base, user)?
            .get_password()
            .map_err(|_| tr("Saved server credentials unavailable. Sign in again."))?;
        let data: Value = serde_json::from_str(&value).map_err(|_| "Invalid saved session")?;
        let proxy = Self {
            base,
            client,
            admin: data["admin"] == true,
            audience: audience(data["audience"].as_str().unwrap_or("")),
            saved_user: Some(user.into()),
            secret: Arc::new(
                data["secret"]
                    .as_str()
                    .ok_or(tr("Missing saved secret"))?
                    .into(),
            ),
            tokens: Arc::new(Mutex::new(Tokens {
                access: String::new(),
                refresh: data["refresh"]
                    .as_str()
                    .ok_or(tr("Missing saved refresh token"))?
                    .into(),
            })),
        };
        proxy.refresh("")?;
        Ok(proxy)
    }
    fn refresh(&self, token: &str) -> Result<(), String> {
        let mut saved = self.tokens.lock().unwrap();
        if saved.access == token {
            let v: Value = self
                .client
                .post(self.base.join("/api/auth/refresh").unwrap())
                .json(&json!({"refreshToken":saved.refresh}))
                .send()
                .and_then(|r| r.error_for_status())
                .and_then(|r| r.json())
                .map_err(|_| tr("Server session expired."))?;
            *saved = tokens(&v)?;
            if let Some(user) = &self.saved_user {
                self.persist(user, &saved)?;
            }
        }
        Ok(())
    }
    fn get(&self, path: &str, query: &[(&str, String)]) -> Result<Value, String> {
        for attempt in 0..2 {
            let token = self.tokens.lock().unwrap().access.clone();
            let response = self
                .client
                .get(self.base.join(path).unwrap())
                .query(query)
                .bearer_auth(&token)
                .send()
                .map_err(|e| e.without_url().to_string())?;
            if attempt == 0 && response.status().as_u16() == 401 {
                self.refresh(&token)?;
                continue;
            }
            return response
                .error_for_status()
                .and_then(|r| r.json())
                .map_err(|e| e.without_url().to_string());
        }
        Err(tr("Server session expired.").into())
    }
    pub fn analysis(&self, hours: i64) -> Result<ServerAnalysis, String> {
        let end = chrono::Utc::now();
        let start = end - chrono::Duration::hours(hours);
        let window = [
            ("startAt", start.to_rfc3339()),
            ("endAt", end.to_rfc3339()),
            (
                "bucketGrain",
                if hours <= 6 { "fine" } else { "coarse" }.to_owned(),
            ),
        ];
        let event_window = [
            window[0].clone(),
            window[1].clone(),
            ("limit", "200".into()),
        ];
        Ok(ServerAnalysis {
            health: self.get("/api/status/freshness", &[])?,
            trends: self.get("/api/history/trends", &window)?,
            events: self.get("/api/history/events", &event_window)?,
            dashboard: self.get("/api/analysis/dashboard", &window)?,
        })
    }
    pub fn execute(&self, op: &str, payload: Value) -> Result<Value, WriteFailure> {
        use WriteFailure::{Rejected, Uncertain};
        for attempt in 0..2 {
            let nonce = uuid::Uuid::new_v4().simple().to_string();
            let stamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let audience = self.audience.as_str();
            let mut mac = Hmac::<sha2::Sha256>::new_from_slice(self.secret.as_bytes())
                .expect("HMAC accepts any key");
            mac.update(
                [op, &nonce, &stamp, audience, &canonical(&payload)]
                    .join("\n")
                    .as_bytes(),
            );
            let signature = format!("{:x}", mac.finalize().into_bytes());
            let token = self.tokens.lock().unwrap().access.clone();
            let res=self.client.post(self.base.join("/api/proxy/execute").unwrap()).bearer_auth(&token)
                .header("X-Proxy-Signature",signature).json(&json!({"operation":op,"payload":payload,"requestNonce":nonce,"requestTimestamp":stamp,"requestAudience":audience}))
                .send().map_err(|_|Uncertain(tr("No server response. Verify current state.").into()))?;
            let status = res.status();
            let data: Value = res
                .json()
                .map_err(|_| Uncertain(tr("Invalid server response.").into()))?;
            // Only replay a request rejected by the server's own access-token check.
            if status.as_u16() == 401
                && attempt == 0
                && matches!(
                    data["errorCode"].as_str(),
                    Some("token_expired" | "token_invalid")
                )
            {
                self.refresh(&token).map_err(Rejected)?;
                continue;
            }
            if !status.is_success() {
                let msg = format!(
                    "Server {status}: {} · {}",
                    data["errorCode"].as_str().unwrap_or("error"),
                    data["requestId"].as_str().unwrap_or("")
                );
                return Err(if status.is_client_error() {
                    Rejected(msg)
                } else {
                    Uncertain(msg)
                });
            }
            if data["operation"] != op
                || data["requestId"].as_str().is_none()
                || data["result"]["ok"] != true
            {
                return Err(Uncertain(
                    tr("Unrecognized delegated operation response.").into(),
                ));
            }
            return Ok(data["result"].clone());
        }
        Err(Rejected(tr("Server session expired.").into()))
    }
}

#[derive(Clone)]
pub enum Backend {
    Direct(Session),
    Delegated(Proxy),
}
impl Backend {
    pub fn writable(&self) -> bool {
        match self {
            Self::Direct(_) => true,
            Self::Delegated(p) => p.admin,
        }
    }
    pub fn reservation_snapshot(&self) -> Result<Snapshot, String> {
        match self {
            Self::Direct(s) => s.reservation_snapshot(),
            Self::Delegated(p) => {
                let v = p
                    .execute("getStaticLeases", json!({}))
                    .map_err(|e| e.to_string())?;
                let mut snap = Snapshot {
                    managed: Default::default(),
                    other: Vec::new(),
                };
                for row in v["rows"]
                    .as_array()
                    .ok_or(tr("Missing delegated static lease rows."))?
                {
                    let iface = row["iface"].as_str().unwrap_or("");
                    let managed = VLANS
                        .iter()
                        .position(|v| v.aliases.iter().any(|a| a.eq_ignore_ascii_case(iface)));
                    let ip = row["ip"].as_str().unwrap_or("").parse();
                    let mac = row["mac"].as_str().filter(|m| !m.is_empty());
                    // Other interfaces only feed conflict checks; skip rows that cannot conflict.
                    if managed.is_none() && (ip.is_err() || mac.is_none()) {
                        continue;
                    }
                    let lease = Lease {
                        name: row["hostname"].as_str().unwrap_or("").into(),
                        ip: ip.map_err(|_| tr("Invalid lease IP"))?,
                        mac: mac.ok_or(tr("Missing MAC"))?.to_ascii_uppercase(),
                    };
                    match managed {
                        Some(i) => snap.managed[i].push(lease),
                        None => snap.other.push(lease),
                    }
                }
                Ok(snap)
            }
        }
    }
    pub fn dynamic_leases(&self) -> Result<Vec<Dynamic>, String> {
        match self {
            Self::Direct(s) => s.dynamic_leases(),
            Self::Delegated(p) => opnsense::parse_dynamic(
                &p.execute("getDynamicLeases", json!({}))
                    .map_err(|e| e.to_string())?,
            ),
        }
    }
    pub fn apply(&self, c: &Change, from_dynamic: bool) -> Result<(), WriteFailure> {
        match self {
            Self::Direct(s) => s.apply_reservation(c),
            Self::Delegated(p) => {
                if !p.admin {
                    return Err(WriteFailure::Rejected(
                        tr("An admin server session is required.").into(),
                    ));
                }
                let op = match (c.path, from_dynamic) {
                    ("add_static_lease", true) => "moveDynamicToStatic",
                    ("update_static_lease", true) => "updateStaticFromDynamic",
                    ("add_static_lease", false) => "addStaticLease",
                    ("update_static_lease", false) => "updateStaticLease",
                    ("del_static_lease", false) => "deleteStaticLease",
                    _ => return Err(WriteFailure::Rejected(tr("Unknown lease operation.").into())),
                };
                let mut payload = c.payload();
                let iface = payload.as_object_mut().unwrap().remove("if").unwrap();
                // The delegated server only manages Grünes Netz and BYOD.
                let Some(vlan) = VLANS[..2].iter().find(|v| iface == v.iface) else {
                    return Err(WriteFailure::Rejected(if iface == VLANS[2].iface {
                        tr("Peripherie changes are not supported by the delegated server.").into()
                    } else {
                        tr("Invalid source VLAN.").into()
                    }));
                };
                payload["iface"] = if from_dynamic { vlan.aliases[1] } else { vlan.iface }.into();
                p.execute(op, payload).map(|_| ())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blank_proxy_audience_falls_back_to_the_default() {
        assert_eq!(audience(" ").as_str(), DEFAULT_AUDIENCE);
        assert_eq!(audience(" school-proxy ").as_str(), "school-proxy");
    }
    #[test]
    fn delegated_peripherie_writes_are_rejected_before_sending() {
        let (base, client) = Proxy::connection("http://127.0.0.1:9").unwrap();
        let proxy = Proxy {
            base,
            client,
            tokens: Arc::new(Mutex::new(Tokens {
                access: String::new(),
                refresh: String::new(),
            })),
            secret: Arc::new(String::new()),
            audience: audience(""),
            admin: true,
            saved_user: None,
        };
        let change = Change {
            path: "add_static_lease",
            body: json!({"if":"opt10","hostname":"Printer","ip":"10.9.0.5","mac":"02:00:00:00:00:05"}),
            description: String::new(),
        };
        for from_dynamic in [true, false] {
            let err = Backend::Delegated(proxy.clone())
                .apply(&change, from_dynamic)
                .unwrap_err();
            assert!(err.to_string().contains("not supported by the delegated server"));
        }
    }
    #[test]
    #[ignore = "requires an explicitly configured read-only server"]
    fn delegated_live_reads() {
        let var = |name| std::env::var(name).unwrap();
        let proxy = Proxy::login(
            &var("TFK_TEST_SERVER"),
            &var("TFK_TEST_USER"),
            &var("TFK_TEST_PASSWORD"),
            var("TFK_TEST_SECRET"),
            DEFAULT_AUDIENCE,
        )
        .unwrap();
        assert!(!proxy.admin);
        let analysis = proxy.analysis(24).unwrap();
        assert!(
            analysis.dashboard["window"]["eventCount"].is_number()
                && analysis.health["data"]["sources"].is_array()
        );
        let b = Backend::Delegated(proxy.clone());
        let s = b.reservation_snapshot().unwrap();
        let d = b.dynamic_leases().unwrap();
        let fw = proxy
            .execute("getFirewallSnapshot", json!({"limit":1}))
            .unwrap();
        assert!(fw["rows"].as_array().is_some_and(|r| !r.is_empty()));
        eprintln!(
            "Verified delegated reads: green={}, BYOD={}, dynamic={}, firewall event received",
            s.managed[0].len(),
            s.managed[1].len(),
            d.len()
        );
    }
}
