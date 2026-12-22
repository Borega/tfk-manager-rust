//! IServ remote executor mode: meta discovery, loopback PKCE pairing, Bearer token
//! refresh, session bootstrap and remote API operations.
//! Tokens live only in the OS credential store; non-secret profile data lives in `remote.json`.
use crate::conversion::{Draft, Snapshot};
use crate::i18n::{tr, trf};
use crate::inventory::Lease;
use crate::opnsense::{Dynamic, VLANS};
use chrono::{DateTime, Utc};
use reqwest::{Url, blocking::Client, redirect::Policy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub const KEYRING_SERVICE: &str = "tfk-manager-native-iserv";
pub const PRODUCT: &str = "iserv-tfk-manager";
const PROFILE_FILE: &str = "remote.json";
const BATCH_FILE: &str = "remote-batch.json";
const PAIR_TIMEOUT: Duration = Duration::from_secs(180);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// --- base64url / PKCE -------------------------------------------------------

pub fn b64url(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 63) as usize] as char);
        }
    }
    out
}

pub fn pkce_challenge(verifier: &str) -> String {
    b64url(&Sha256::digest(verifier.as_bytes()))
}

fn random_bytes(len: usize) -> Result<Vec<u8>, RemoteError> {
    let mut buf = vec![0u8; len];
    getrandom::getrandom(&mut buf).map_err(|_| RemoteError::PairingFailed)?;
    Ok(buf)
}

pub fn new_pkce() -> Result<(String, String), RemoteError> {
    let verifier = b64url(&random_bytes(32)?);
    let challenge = pkce_challenge(&verifier);
    Ok((verifier, challenge))
}

fn new_state() -> Result<String, RemoteError> {
    Ok(b64url(&random_bytes(24)?))
}

pub fn sanitize_device_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter_map(|c| match c {
            '\n' | '\r' | '\t' => Some(' '),
            c if c.is_control() => None,
            c => Some(c),
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "Gerät".into();
    }
    trimmed.chars().take(80).collect::<String>().trim_end().to_owned()
}

// --- errors -----------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct OperationError {
    pub error: String,
    pub needs_login: bool,
    pub username: Option<String>,
    pub stale: bool,
    pub uncertain: bool,
    pub services: Option<Value>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum RemoteError {
    InvalidAddress,
    HttpsRequired,
    PackageNotFound,
    WrongProduct,
    UnexpectedResponse,
    Network,
    Timeout,
    Http { status: u16, code: String, server_error: String },
    Operation(OperationError),
    RePair,
    NoTokens,
    PairingCancelled,
    PairingDenied,
    PairingStateMismatch,
    PairingCodeMissing,
    PairingRejected(String),
    PairingSessionExpired,
    PairingFailed,
    Store(String),
    UnsupportedVlan(String),
}

impl RemoteError {
    pub fn http_code(&self) -> Option<&str> {
        match self {
            Self::Http { code, .. } if !code.is_empty() => Some(code),
            _ => None,
        }
    }
    pub fn needs_login(&self) -> bool {
        matches!(self, Self::Operation(op) if op.needs_login)
    }
    pub fn stale(&self) -> bool {
        matches!(self, Self::Operation(op) if op.stale)
    }
    pub fn uncertain(&self) -> bool {
        matches!(self, Self::Operation(op) if op.uncertain)
    }
    pub fn username(&self) -> Option<&str> {
        match self {
            Self::Operation(op) => op.username.as_deref(),
            _ => None,
        }
    }
    pub fn is_repair_required(&self) -> bool {
        match self {
            Self::RePair | Self::NoTokens => true,
            Self::Http { status: 401, code, .. } => {
                matches!(code.as_str(), "token_invalid" | "refresh_invalid")
            }
            _ => false,
        }
    }
    pub fn user_message(&self) -> String {
        match self {
            Self::InvalidAddress => tr("Invalid IServ address.").into(),
            Self::HttpsRequired => tr("The IServ address must use HTTPS.").into(),
            Self::PackageNotFound => {
                tr("TFK Manager was not found at this address. Check the IServ address.").into()
            }
            Self::WrongProduct => {
                tr("No IServ TFK Manager package is running at this address.").into()
            }
            Self::UnexpectedResponse => {
                tr("Unexpected IServ response. Check the IServ address.").into()
            }
            Self::Network => tr("IServ is not reachable. Check the network and IServ address.").into(),
            Self::Timeout => tr("The IServ request timed out.").into(),
            Self::Http { status, code, server_error } => match code.as_str() {
                "remote_disabled" => {
                    tr("Remote access is not enabled on this IServ.").into()
                }
                "forbidden" => tr(
                    "No access to TFK Manager. The IServ account is not in an allowed group or role.",
                )
                .into(),
                "access_check_failed" => tr(
                    "The IServ permission could not be checked. Please try again later.",
                )
                .into(),
                "token_expired" => tr(
                    "The IServ sign-in has expired. The connection is being renewed automatically.",
                )
                .into(),
                "token_invalid" => tr(
                    "This device's IServ sign-in is no longer valid. Please pair the device again.",
                )
                .into(),
                "refresh_invalid" => tr(
                    "The IServ sign-in has expired. Please pair the device again.",
                )
                .into(),
                "pairing_invalid" => tr(
                    "The pairing code is invalid or has expired. Please start pairing again.",
                )
                .into(),
                "pairing_expired" => tr(
                    "The pairing code has expired. Please pair the device again.",
                )
                .into(),
                "pkce_failed" => tr(
                    "The security check (PKCE) failed. Please pair the device again.",
                )
                .into(),
                "invalid_request" => tr("Invalid request to the remote API.").into(),
                "payload_too_large" => tr("The request is too large for the remote API.").into(),
                "not_found" => tr(
                    "The IServ remote API was not found. Check the IServ address and package version.",
                )
                .into(),
                "method_not_allowed" => {
                    tr("The IServ remote API rejected the request method.").into()
                }
                "internal_error" => {
                    tr("The IServ remote API reported an internal error.").into()
                }
                _ if !server_error.is_empty() => server_error.clone(),
                _ => format!("HTTP {status}: {}", if code.is_empty() { "error" } else { code }),
            },
            Self::Operation(op) => {
                if op.error.is_empty() {
                    if op.needs_login {
                        tr("Not signed in to OPNsense.").into()
                    } else {
                        tr("Unexpected IServ response. Check the IServ address.").into()
                    }
                } else {
                    op.error.clone()
                }
            }
            Self::RePair | Self::NoTokens => {
                tr("The IServ sign-in has expired. Please pair the device again.").into()
            }
            Self::PairingCancelled => tr("Pairing cancelled.").into(),
            Self::PairingDenied => tr("Pairing was cancelled on IServ.").into(),
            Self::PairingStateMismatch => {
                tr("The pairing response could not be verified. Please start pairing again.")
                    .into()
            }
            Self::PairingCodeMissing => {
                tr("The pairing page did not return a code. Please start pairing again.").into()
            }
            Self::PairingRejected(code) => {
                trf("Pairing was rejected ({}). Please start pairing again.", &[code])
            }
            Self::PairingSessionExpired => {
                tr("The session has expired. Please start pairing again.").into()
            }
            Self::PairingFailed => tr("Pairing failed. Please try again.").into(),
            Self::Store(e) => e.clone(),
            Self::UnsupportedVlan(message) => message.clone(),
        }
    }
}

pub fn decode_http_error(status: u16, body: &str) -> RemoteError {
    let v: Option<Value> = serde_json::from_str(body).ok();
    let code = v
        .as_ref()
        .and_then(|v| v["code"].as_str())
        .unwrap_or("")
        .to_owned();
    let server_error = v
        .as_ref()
        .and_then(|v| v["error"].as_str())
        .unwrap_or("")
        .to_owned();
    RemoteError::Http { status, code, server_error }
}

pub fn decode_operation_error(v: &Value) -> OperationError {
    OperationError {
        error: v["error"].as_str().unwrap_or("").to_owned(),
        needs_login: v["needs_login"].as_bool().unwrap_or(false),
        username: v["username"].as_str().map(str::to_owned),
        stale: v["stale"].as_bool().unwrap_or(false),
        uncertain: v["uncertain"].as_bool().unwrap_or(false),
        services: v["services"].as_array().map(|_| v["services"].clone()),
    }
}

fn transport_error(e: &reqwest::Error) -> RemoteError {
    if e.is_timeout() { RemoteError::Timeout } else { RemoteError::Network }
}

// --- meta discovery ---------------------------------------------------------

fn allow_loopback_http(u: &Url) -> bool {
    cfg!(test)
        && u.scheme() == "http"
        && matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
}

fn https_ok(u: &Url) -> bool {
    u.scheme() == "https" || allow_loopback_http(u)
}

fn join_url(base: &str, suffix: &str) -> Result<Url, RemoteError> {
    Url::parse(&format!("{}/{}", base.trim_end_matches('/'), suffix))
        .map_err(|_| RemoteError::UnexpectedResponse)
}

pub fn normalize_package_url(input: &str) -> Result<Url, RemoteError> {
    let raw = input.trim();
    let mut url = Url::parse(raw).map_err(|_| RemoteError::InvalidAddress)?;
    if !https_ok(&url) {
        return Err(RemoteError::HttpsRequired);
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(RemoteError::InvalidAddress);
    }
    let path = url.path().trim_end_matches('/').to_owned();
    let path = if path.is_empty() { "/tfk-manager".to_owned() } else { path };
    url.set_path(&path);
    Ok(url)
}

pub fn meta_url(input: &str) -> Result<Url, RemoteError> {
    let pkg = normalize_package_url(input)?;
    join_url(pkg.as_str(), "remote-api/v1/meta")
}

#[derive(Clone, Debug, PartialEq)]
pub struct Meta {
    pub product: String,
    pub version: String,
    pub instance: String,
    pub remote_enabled: bool,
    pub api_base: String,
    pub pair_url: String,
}

fn same_origin_as(url: &str, probe: &Url) -> Option<Url> {
    let parsed = Url::parse(url.trim()).ok()?;
    if !https_ok(&parsed)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.origin() != probe.origin()
    {
        return None;
    }
    Some(parsed)
}

fn parse_meta(v: &Value, probe: &Url) -> Result<Meta, RemoteError> {
    if v["ok"].as_bool() != Some(true) {
        return Err(RemoteError::UnexpectedResponse);
    }
    if v["product"].as_str() != Some(PRODUCT) {
        return Err(RemoteError::WrongProduct);
    }
    let version = v["version"].as_str().unwrap_or("").to_owned();
    let instance = v["instance"].as_str().ok_or(RemoteError::UnexpectedResponse)?;
    let api_base = v["api_base"].as_str().ok_or(RemoteError::UnexpectedResponse)?;
    let pair_url = v["pair_url"].as_str().ok_or(RemoteError::UnexpectedResponse)?;
    let remote_enabled = v["remote_enabled"]
        .as_bool()
        .ok_or(RemoteError::UnexpectedResponse)?;
    if same_origin_as(instance, probe).is_none()
        || same_origin_as(api_base, probe).is_none()
        || same_origin_as(pair_url, probe).is_none()
    {
        return Err(RemoteError::UnexpectedResponse);
    }
    Ok(Meta {
        product: PRODUCT.into(),
        version,
        instance: instance.trim().trim_end_matches('/').into(),
        remote_enabled,
        api_base: api_base.trim().trim_end_matches('/').into(),
        pair_url: pair_url.trim().trim_end_matches('/').into(),
    })
}

pub fn probe_meta(input: &str) -> Result<Meta, RemoteError> {
    let probe = meta_url(input)?;
    let client = Client::builder()
        .redirect(Policy::none())
        .cookie_store(false)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| RemoteError::Network)?;
    let response = client
        .get(probe.clone())
        .header("Accept", "application/json")
        .send()
        .map_err(|e| transport_error(&e))?;
    let status = response.status().as_u16();
    let text = response.text().map_err(|e| transport_error(&e))?;
    if status == 404 {
        return Err(RemoteError::PackageNotFound);
    }
    if !(200..300).contains(&status) {
        return Err(RemoteError::UnexpectedResponse);
    }
    let v: Value = serde_json::from_str(&text).map_err(|_| RemoteError::UnexpectedResponse)?;
    parse_meta(&v, &probe)
}

// --- pairing ----------------------------------------------------------------

pub struct Pairing {
    listener: TcpListener,
    #[allow(dead_code)]
    pub redirect_uri: String,
    pub url: Url,
    pub state: String,
    pub verifier: String,
}

impl Pairing {
    pub fn begin(meta: &Meta, device_name: &str) -> Result<Self, RemoteError> {
        if !meta.remote_enabled {
            return Err(RemoteError::Http {
                status: 403,
                code: "remote_disabled".into(),
                server_error: String::new(),
            });
        }
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|_| RemoteError::PairingFailed)?;
        let port = listener.local_addr().map_err(|_| RemoteError::PairingFailed)?.port();
        let redirect_uri = format!("http://127.0.0.1:{port}/pair");
        let (verifier, challenge) = new_pkce()?;
        let state = new_state()?;
        let device_name = sanitize_device_name(device_name);
        let mut url = Url::parse(&meta.pair_url).map_err(|_| RemoteError::UnexpectedResponse)?;
        url.query_pairs_mut()
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("state", &state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("device_name", &device_name);
        listener.set_nonblocking(true).map_err(|_| RemoteError::PairingFailed)?;
        let _ = (&meta.api_base, device_name);
        Ok(Self {
            listener,
            redirect_uri,
            url,
            state,
            verifier,
        })
    }

    pub fn open_browser(&self) -> Result<(), RemoteError> {
        open_system_browser(self.url.as_str()).map_err(|_| RemoteError::PairingFailed)
    }

    pub fn wait_callback(
        &self,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<String, RemoteError> {
        let deadline = Instant::now() + timeout;
        loop {
            if cancel.load(Ordering::Acquire) {
                return Err(RemoteError::PairingCancelled);
            }
            if Instant::now() >= deadline {
                return Err(RemoteError::PairingSessionExpired);
            }
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if let Some(result) = self.handle_connection(stream) {
                        return result;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => return Err(RemoteError::PairingFailed),
            }
        }
    }

    fn handle_connection(&self, mut stream: TcpStream) -> Option<Result<String, RemoteError>> {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        while buf.len() <= 16 * 1024 {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let text = String::from_utf8_lossy(&buf);
        let first = text.lines().next().unwrap_or("");
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if method != "GET" || path != "/pair" {
            let html = html_page(
                "Kopplung",
                "Diese Adresse gehört nicht zur Kopplung.",
            );
            let _ = stream.write_all(http_response("404 Not Found", &html).as_bytes());
            let _ = stream.flush();
            return None;
        }
        let result = parse_callback_query(query, &self.state);
        let (status, heading, message) = match &result {
            Ok(_) => (
                "200 OK",
                "Gerät gekoppelt",
                "Die App wurde erfolgreich mit IServ gekoppelt. Sie können dieses Browserfenster schließen.",
            ),
            Err(RemoteError::PairingDenied) | Err(RemoteError::PairingCancelled) => (
                "200 OK",
                "Kopplung abgebrochen",
                "Die Kopplung wurde abgebrochen. Sie können dieses Browserfenster schließen.",
            ),
            Err(_) => (
                "400 Bad Request",
                "Kopplung fehlgeschlagen",
                "Die Kopplung konnte nicht abgeschlossen werden. Bitte in der App erneut versuchen.",
            ),
        };
        let html = html_page(heading, message);
        let _ = stream.write_all(http_response(status, &html).as_bytes());
        let _ = stream.flush();
        Some(result)
    }
}

fn html_page(heading: &str, message: &str) -> String {
    format!(
        "<!doctype html><html lang=\"de\"><head><meta charset=\"utf-8\"><title>{heading}</title></head><body><h1>{heading}</h1><p>{message}</p></body></html>"
    )
}

fn http_response(status: &str, html: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        html.len(),
        html
    )
}

pub fn parse_callback_query(query: &str, expected_state: &str) -> Result<String, RemoteError> {
    let url = Url::parse(&format!("http://127.0.0.1/pair?{query}"))
        .map_err(|_| RemoteError::PairingFailed)?;
    let mut params = std::collections::HashMap::new();
    for (k, v) in url.query_pairs() {
        params.insert(k.into_owned(), v.into_owned());
    }
    if params.get("state").map(String::as_str) != Some(expected_state) {
        return Err(RemoteError::PairingStateMismatch);
    }
    if let Some(error) = params.get("error") {
        return Err(if error == "access_denied" {
            RemoteError::PairingDenied
        } else {
            RemoteError::PairingRejected(error.clone())
        });
    }
    match params.get("code") {
        Some(code) if !code.is_empty() => Ok(code.clone()),
        _ => Err(RemoteError::PairingCodeMissing),
    }
}

#[cfg(target_os = "macos")]
fn open_system_browser(url: &str) -> std::io::Result<()> {
    std::process::Command::new("open").arg(url).spawn().map(|_| ())
}

#[cfg(target_os = "windows")]
fn open_system_browser(url: &str) -> std::io::Result<()> {
    // Not `cmd /C start`: cmd treats the `&` between query parameters as a command separator.
    std::process::Command::new("rundll32")
        .arg("url.dll,FileProtocolHandler")
        .arg(url)
        .spawn()
        .map(|_| ())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn open_system_browser(url: &str) -> std::io::Result<()> {
    std::process::Command::new("xdg-open").arg(url).spawn().map(|_| ())
}

#[cfg(not(any(unix, target_os = "windows")))]
fn open_system_browser(_url: &str) -> std::io::Result<()> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "no browser opener"))
}

// --- tokens & profile -------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tokens {
    pub access: String,
    pub refresh: String,
}

pub struct TokenEnvelope {
    pub access_token: String,
    pub refresh_token: String,
    #[allow(dead_code)]
    pub expires_in: Option<u64>,
    #[allow(dead_code)]
    pub access_expires_at: String,
    #[allow(dead_code)]
    pub refresh_expires_at: String,
    pub device_id: String,
    pub device_name: String,
    pub device_created_at: String,
    pub iserv_user: String,
    pub server: Meta,
}

impl TokenEnvelope {
    pub fn tokens(&self) -> Tokens {
        Tokens {
            access: self.access_token.clone(),
            refresh: self.refresh_token.clone(),
        }
    }
}

pub fn parse_utc(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw).ok().map(|d| d.with_timezone(&Utc))
}

/// Standard base64 with padding, used for `text_b64` raw CSV uploads.
pub fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn parse_token_envelope(v: &Value, probe: &Url) -> Result<TokenEnvelope, RemoteError> {
    if v["ok"].as_bool() != Some(true) || v["token_type"].as_str() != Some("Bearer") {
        return Err(RemoteError::UnexpectedResponse);
    }
    let access_token = v["access_token"].as_str().unwrap_or("");
    let refresh_token = v["refresh_token"].as_str().unwrap_or("");
    if access_token.is_empty() || refresh_token.is_empty() {
        return Err(RemoteError::UnexpectedResponse);
    }
    let device = &v["device"];
    let user = &v["user"];
    let server = &v["server"];
    if server["product"].as_str() != Some(PRODUCT) {
        return Err(RemoteError::WrongProduct);
    }
    let access_expires_at = v["access_expires_at"].as_str().unwrap_or("").to_owned();
    let refresh_expires_at = v["refresh_expires_at"].as_str().unwrap_or("").to_owned();
    let device_created_at = device["created_at"].as_str().unwrap_or("").to_owned();
    for date in [&access_expires_at, &refresh_expires_at, &device_created_at] {
        if !date.is_empty() && parse_utc(date).is_none() {
            return Err(RemoteError::UnexpectedResponse);
        }
    }
    let instance = server["instance"].as_str().ok_or(RemoteError::UnexpectedResponse)?;
    let api_base = server["api_base"].as_str().ok_or(RemoteError::UnexpectedResponse)?;
    let pair_url = server["pair_url"].as_str().ok_or(RemoteError::UnexpectedResponse)?;
    if same_origin_as(instance, probe).is_none()
        || same_origin_as(api_base, probe).is_none()
        || same_origin_as(pair_url, probe).is_none()
    {
        return Err(RemoteError::UnexpectedResponse);
    }
    let device_id = device["id"].as_str().ok_or(RemoteError::UnexpectedResponse)?;
    let iserv_user = user["iserv_user"].as_str().ok_or(RemoteError::UnexpectedResponse)?;
    if device_id.is_empty() || iserv_user.is_empty() {
        return Err(RemoteError::UnexpectedResponse);
    }
    Ok(TokenEnvelope {
        access_token: access_token.to_owned(),
        refresh_token: refresh_token.to_owned(),
        expires_in: v["expires_in"].as_u64(),
        access_expires_at,
        refresh_expires_at,
        device_id: device_id.to_owned(),
        device_name: device["device_name"].as_str().unwrap_or("Gerät").to_owned(),
        device_created_at,
        iserv_user: iserv_user.to_owned(),
        server: Meta {
            product: PRODUCT.into(),
            version: server["version"].as_str().unwrap_or("").to_owned(),
            instance: instance.trim().trim_end_matches('/').to_owned(),
            remote_enabled: true,
            api_base: api_base.trim().trim_end_matches('/').to_owned(),
            pair_url: pair_url.trim().trim_end_matches('/').to_owned(),
        },
    })
}

pub fn exchange_token(api_base: &str, code: &str, verifier: &str) -> Result<TokenEnvelope, RemoteError> {
    let probe = Url::parse(api_base.trim()).map_err(|_| RemoteError::UnexpectedResponse)?;
    if !https_ok(&probe)
        || !probe.username().is_empty()
        || probe.password().is_some()
        || probe.query().is_some()
        || probe.fragment().is_some()
    {
        return Err(RemoteError::UnexpectedResponse);
    }
    let url = join_url(api_base, "device/token")?;
    let client = Client::builder()
        .redirect(Policy::none())
        .cookie_store(false)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| RemoteError::Network)?;
    let response = client
        .post(url)
        .header("Accept", "application/json")
        .json(&json!({"code": code, "code_verifier": verifier}))
        .send()
        .map_err(|e| transport_error(&e))?;
    let status = response.status().as_u16();
    let text = response.text().map_err(|e| transport_error(&e))?;
    if !(200..300).contains(&status) {
        return Err(decode_http_error(status, &text));
    }
    let v: Value = serde_json::from_str(&text).map_err(|_| RemoteError::UnexpectedResponse)?;
    parse_token_envelope(&v, &probe)
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Profile {
    pub iserv_url: String,
    pub instance: String,
    pub api_base: String,
    pub pair_url: String,
    pub version: String,
    pub device_id: String,
    pub device_name: String,
    pub device_created_at: String,
    pub iserv_user: String,
}

impl Profile {
    pub fn from_envelope(iserv_url: &str, meta: &Meta, env: &TokenEnvelope) -> Self {
        Self {
            iserv_url: iserv_url.to_owned(),
            instance: meta.instance.clone(),
            api_base: meta.api_base.clone(),
            pair_url: meta.pair_url.clone(),
            version: if meta.version.is_empty() {
                env.server.version.clone()
            } else {
                meta.version.clone()
            },
            device_id: env.device_id.clone(),
            device_name: env.device_name.clone(),
            device_created_at: env.device_created_at.clone(),
            iserv_user: env.iserv_user.clone(),
        }
    }
    pub fn load() -> Option<Self> {
        let v = crate::profile::read_own(PROFILE_FILE)?;
        Some(Self {
            iserv_url: v["iserv_url"].as_str()?.to_owned(),
            instance: v["instance"].as_str()?.to_owned(),
            api_base: v["api_base"].as_str()?.to_owned(),
            pair_url: v["pair_url"].as_str()?.to_owned(),
            version: v["version"].as_str().unwrap_or("").to_owned(),
            device_id: v["device_id"].as_str().unwrap_or("").to_owned(),
            device_name: v["device_name"].as_str().unwrap_or("").to_owned(),
            device_created_at: v["device_created_at"].as_str().unwrap_or("").to_owned(),
            iserv_user: v["iserv_user"].as_str().unwrap_or("").to_owned(),
        })
    }
    pub fn save(&self) -> Result<(), String> {
        crate::profile::write(
            PROFILE_FILE,
            &json!({
                "iserv_url": self.iserv_url,
                "instance": self.instance,
                "api_base": self.api_base,
                "pair_url": self.pair_url,
                "version": self.version,
                "device_id": self.device_id,
                "device_name": self.device_name,
                "device_created_at": self.device_created_at,
                "iserv_user": self.iserv_user,
            }),
        )
    }
    pub fn remove() -> Result<(), String> {
        let dir = dirs::data_dir()
            .ok_or_else(|| "No application data directory".to_owned())?
            .join("tfk-manager-native");
        remove_profile_file(&dir.join(PROFILE_FILE))
    }
}
fn remove_profile_file(path: &std::path::Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}
fn validate_profile(profile: &Profile) -> Result<(), RemoteError> {
    let probe = normalize_package_url(&profile.iserv_url).map_err(|_| RemoteError::RePair)?;
    for raw in [&profile.instance, &profile.api_base, &profile.pair_url] {
        if same_origin_as(raw, &probe).is_none() {
            return Err(RemoteError::RePair);
        }
    }
    Ok(())
}

pub trait TokenStore: Send + Sync {
    fn load(&self) -> Result<Option<Tokens>, String>;
    fn save(&self, tokens: &Tokens) -> Result<(), String>;
    fn clear(&self) -> Result<(), String>;
}

pub struct KeyringStore {
    account: String,
}
impl KeyringStore {
    pub fn new(instance: &str) -> Self {
        Self { account: instance.to_owned() }
    }
    fn entry(&self) -> Result<keyring::Entry, String> {
        keyring::Entry::new(KEYRING_SERVICE, &self.account).map_err(|e| e.to_string())
    }
}
impl TokenStore for KeyringStore {
    fn load(&self) -> Result<Option<Tokens>, String> {
        match self.entry()?.get_password() {
            Ok(raw) => {
                let v: Value = serde_json::from_str(&raw).map_err(|_| "Invalid saved IServ tokens".to_owned())?;
                Ok(Some(Tokens {
                    access: v["access"].as_str().ok_or("Missing access token")?.to_owned(),
                    refresh: v["refresh"].as_str().ok_or("Missing refresh token")?.to_owned(),
                }))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
    fn save(&self, tokens: &Tokens) -> Result<(), String> {
        self.entry()?
            .set_password(&json!({"access": tokens.access, "refresh": tokens.refresh}).to_string())
            .map_err(|e| e.to_string())
    }
    fn clear(&self) -> Result<(), String> {
        match self.entry()?.delete_password() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

#[cfg(test)]
#[derive(Default)]
pub struct MemoryStore(pub Mutex<Option<Tokens>>);
#[cfg(test)]
impl TokenStore for MemoryStore {
    fn load(&self) -> Result<Option<Tokens>, String> {
        Ok(lock(&self.0).clone())
    }
    fn save(&self, tokens: &Tokens) -> Result<(), String> {
        *lock(&self.0) = Some(tokens.clone());
        Ok(())
    }
    fn clear(&self) -> Result<(), String> {
        *lock(&self.0) = None;
        Ok(())
    }
}

pub fn save_tokens(instance: &str, tokens: &Tokens) -> Result<(), String> {
    KeyringStore::new(instance).save(tokens)
}

// --- session / config / shared state ---------------------------------------

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Status {
    #[default]
    Unpaired,
    Pairing,
    RemoteDisabled,
    AccessDenied,
    Bootstrapping,
    OpnsenseLoginRequired,
    Ready,
    NetworkError,
    Reconnecting,
    RefreshingSession,
    SessionChecking,
    Disconnected,
}
impl Status {
    pub fn key(self) -> &'static str {
        match self {
            Self::Unpaired => "Not paired",
            Self::Pairing => "Pairing…",
            Self::RemoteDisabled => "Remote access disabled",
            Self::AccessDenied => "Access denied",
            Self::Bootstrapping => "Connecting to IServ…",
            Self::OpnsenseLoginRequired => "OPNsense sign-in required",
            Self::Ready => "Ready",
            Self::NetworkError => "Network error",
            Self::Reconnecting => "Reconnecting…",
            Self::RefreshingSession => "Renewing IServ sign-in…",
            Self::SessionChecking => "Checking IServ session…",
            Self::Disconnected => "Disconnected from IServ.",
        }
    }
    pub fn label(self) -> String {
        tr(self.key()).into()
    }
}

pub fn status_for_error(e: &RemoteError) -> Status {
    if e.needs_login() {
        return Status::OpnsenseLoginRequired;
    }
    match e {
        RemoteError::Http { code, .. } if code == "remote_disabled" => Status::RemoteDisabled,
        RemoteError::Http { code, .. } if code == "forbidden" => Status::AccessDenied,
        RemoteError::Http { code, .. }
            if matches!(code.as_str(), "token_invalid" | "refresh_invalid") =>
        {
            Status::Unpaired
        }
        RemoteError::RePair
        | RemoteError::NoTokens
        | RemoteError::PairingCancelled
        | RemoteError::PairingDenied
        | RemoteError::PairingStateMismatch
        | RemoteError::PairingCodeMissing
        | RemoteError::PairingRejected(_)
        | RemoteError::PairingSessionExpired
        | RemoteError::PairingFailed => Status::Unpaired,
        RemoteError::InvalidAddress
        | RemoteError::HttpsRequired
        | RemoteError::PackageNotFound
        | RemoteError::WrongProduct
        | RemoteError::UnexpectedResponse => Status::Unpaired,
        _ => Status::NetworkError,
    }
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct OpnsenseStatus {
    pub connected: bool,
    pub username: Option<String>,
    pub saved: bool,
    pub disconnected: bool,
}
impl OpnsenseStatus {
    pub fn parse(v: &Value) -> Self {
        Self {
            connected: v["connected"].as_bool().unwrap_or(false),
            username: v["username"].as_str().map(str::to_owned),
            saved: v["saved"].as_bool().unwrap_or(false),
            disconnected: v["disconnected"].as_bool().unwrap_or(false),
        }
    }
    fn merge_from(&mut self, v: &Value) {
        let source = if v.get("opnsense").is_some() { &v["opnsense"] } else { v };
        if source.is_object() {
            if let Some(v) = source.get("connected").and_then(Value::as_bool) {
                self.connected = v;
            }
            if let Some(v) = source.get("username") {
                self.username = v.as_str().map(str::to_owned);
            }
            if let Some(v) = source.get("saved").and_then(Value::as_bool) {
                self.saved = v;
            }
            if let Some(v) = source.get("disconnected").and_then(Value::as_bool) {
                self.disconnected = v;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptReason {
    NeedsLogin,
    Expired,
    LoginFailed,
    SavedRejected,
    ConnectFailed,
    SavedUnavailable,
}
impl PromptReason {
    pub fn message(self) -> String {
        match self {
            Self::NeedsLogin => String::new(),
            Self::Expired => tr("The OPNsense session has expired. Please sign in again.").into(),
            Self::LoginFailed => {
                tr("OPNsense sign-in failed. Check the username or password.").into()
            }
            Self::SavedRejected => tr(
                "The saved OPNsense sign-in was rejected. Please sign in again.",
            )
            .into(),
            Self::ConnectFailed => tr("Could not connect to OPNsense.").into(),
            Self::SavedUnavailable => {
                tr("Saved OPNsense credentials are unavailable. Please sign in again.").into()
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct LoginPrompt {
    pub username: Option<String>,
    pub saved: bool,
    pub reason: PromptReason,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VlanConfig {
    pub label: String,
    pub iface: String,
    pub aliases: Vec<String>,
    /// False when this school's router has no such network.
    pub available: bool,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub opnsense_url: String,
    pub vlans: Vec<VlanConfig>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SessionInfo {
    pub version: String,
    pub iserv_user: String,
    pub remote_enabled: bool,
    pub config: Config,
    pub opnsense: OpnsenseStatus,
}

pub fn parse_config(config: &Value) -> Result<Config, RemoteError> {
    let vlans = config["vlans"]
        .as_array()
        .ok_or(RemoteError::UnexpectedResponse)?;
    let mut parsed = Vec::with_capacity(vlans.len());
    for row in vlans {
        let label = row["label"].as_str().ok_or(RemoteError::UnexpectedResponse)?;
        let iface = row["iface"].as_str().ok_or(RemoteError::UnexpectedResponse)?;
        let aliases = row["aliases"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
            .unwrap_or_default();
        parsed.push(VlanConfig { label: label.to_owned(), iface: iface.to_owned(), aliases, available: row["available"] != false });
    }
    Ok(Config {
        opnsense_url: config["opnsense_url"].as_str().unwrap_or("").to_owned(),
        vlans: parsed,
    })
}

pub fn parse_session(v: &Value) -> Result<SessionInfo, RemoteError> {
    Ok(SessionInfo {
        version: v["version"].as_str().unwrap_or("").to_owned(),
        iserv_user: v["iserv_user"].as_str().unwrap_or("").to_owned(),
        remote_enabled: v["remote_enabled"].as_bool().unwrap_or(true),
        config: parse_config(&v["config"])?,
        opnsense: OpnsenseStatus::parse(&v["opnsense"]),
    })
}

fn vlan_matches(vlan: &VlanConfig, candidate: &str) -> bool {
    let c = candidate.trim();
    !c.is_empty()
        && (vlan.label.eq_ignore_ascii_case(c)
            || vlan.iface.eq_ignore_ascii_case(c)
            || vlan.aliases.iter().any(|a| a.eq_ignore_ascii_case(c)))
}

fn desktop_match(candidate: &str) -> Option<usize> {
    let c = candidate.trim();
    if c.is_empty() {
        return None;
    }
    VLANS.iter().position(|v| {
        v.label.eq_ignore_ascii_case(c)
            || v.iface.eq_ignore_ascii_case(c)
            || v.aliases.iter().any(|a| a.eq_ignore_ascii_case(c))
    })
}

/// Server index -> desktop VLAN index. Only the fixed three-VLAN desktop layout is supported.
pub fn vlan_map(config: &Config) -> Result<Vec<usize>, String> {
    if config.vlans.len() != VLANS.len() {
        let labels: Vec<_> = config.vlans.iter().map(|v| v.label.as_str()).collect();
        return Err(trf(
            "Unsupported VLAN configuration from IServ: {}",
            &[&labels.join(", ")],
        ));
    }
    let mut map = Vec::with_capacity(config.vlans.len());
    let mut seen = [false; VLANS.len()];
    for vlan in &config.vlans {
        let found = desktop_match(&vlan.label)
            .or_else(|| desktop_match(&vlan.iface))
            .or_else(|| vlan.aliases.iter().find_map(|a| desktop_match(a)));
        let Some(index) = found.filter(|&i| {
            vlan_matches(vlan, VLANS[i].label)
                || desktop_match(&vlan.label) == Some(i)
                || desktop_match(&vlan.iface) == Some(i)
        }) else {
            return Err(trf("Unsupported VLAN configuration from IServ: {}", &[&vlan.label]));
        };
        if seen[index] {
            return Err(trf("Unsupported VLAN configuration from IServ: {}", &[&vlan.label]));
        }
        seen[index] = true;
        map.push(index);
    }
    if seen.iter().any(|s| !s) {
        return Err(trf(
            "Unsupported VLAN configuration from IServ: {}",
            &[&config.vlans.iter().map(|v| v.label.as_str()).collect::<Vec<_>>().join(", ")],
        ));
    }
    Ok(map)
}

fn parse_lease_row(row: &Value) -> Option<Lease> {
    let name = row["name"]
        .as_str()
        .or_else(|| row["hostname"].as_str())
        .unwrap_or("")
        .to_owned();
    let ip = row["ip"].as_str()?.trim().parse().ok()?;
    let mac = row["mac"].as_str()?.trim().to_ascii_uppercase();
    if mac.is_empty() {
        return None;
    }
    Some(Lease { name, ip, mac })
}

/// Parse an API lease/matches/lease-object `{name, ip, mac}`; null/invalid becomes `None`.
pub fn parse_api_lease(row: &Value) -> Option<Lease> {
    parse_lease_row(row)
}

pub fn parse_api_lease_list(rows: &Value) -> Vec<Lease> {
    rows.as_array()
        .into_iter()
        .flatten()
        .filter_map(parse_lease_row)
        .collect()
}

fn parse_lease_list(rows: &Value) -> Result<Vec<Lease>, String> {
    let Some(items) = rows.as_array() else {
        return Err(tr("Unexpected IServ response. Check the IServ address.").into());
    };
    items
        .iter()
        .map(|row| {
            parse_lease_row(row)
                .ok_or_else(|| tr("Unexpected IServ response. Check the IServ address.").to_owned())
        })
        .collect()
}

pub fn parse_snapshot_remote(v: &Value, config: &Config) -> Result<Snapshot, String> {
    let managed = v["managed"]
        .as_array()
        .ok_or_else(|| tr("Unexpected IServ response. Check the IServ address.").to_owned())?;
    let map = vlan_map(config)?;
    if managed.len() != map.len() {
        return Err(trf(
            "Unsupported VLAN configuration from IServ: {}",
            &[&managed.len().to_string()],
        ));
    }
    let mut out: [Vec<Lease>; VLANS.len()] = Default::default();
    for (server_index, rows) in managed.iter().enumerate() {
        out[map[server_index]] = parse_lease_list(rows)?;
    }
    let other = match v.get("other") {
        Some(Value::Null) | None => Vec::new(),
        Some(rows) => parse_lease_list(rows)?,
    };
    Ok(Snapshot { managed: out, other })
}

fn parse_dynamic_rows(rows: &Value, config: &Config) -> Result<Vec<Dynamic>, String> {
    let Some(items) = rows.as_array() else {
        return Err(tr("Unexpected IServ response. Check the IServ address.").into());
    };
    let map = vlan_map(config).ok();
    let mut out = Vec::new();
    for row in items {
        let iface_raw = row["iface"].as_str().unwrap_or("");
        let ip = row["ip"].as_str().unwrap_or("");
        let mac = row["mac"].as_str().unwrap_or("").to_ascii_uppercase();
        if iface_raw.is_empty() || ip.is_empty() || mac.is_empty() {
            continue;
        }
        let iface = VLANS
            .iter()
            .position(|v| v.label.eq_ignore_ascii_case(iface_raw))
            .map(|i| VLANS[i].label.to_owned())
            .or_else(|| {
                config.vlans.iter().enumerate().find_map(|(server_index, vlan)| {
                    if vlan.label.eq_ignore_ascii_case(iface_raw)
                        || vlan.iface.eq_ignore_ascii_case(iface_raw)
                        || vlan.aliases.iter().any(|a| a.eq_ignore_ascii_case(iface_raw))
                    {
                        let desktop_index = map.as_ref()?.get(server_index).copied()?;
                        Some(VLANS[desktop_index].label.to_owned())
                    } else {
                        None
                    }
                })
            })
            .unwrap_or_else(|| iface_raw.to_owned());
        let online = match &row["online"] {
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_i64().is_some_and(|v| v != 0),
            Value::String(s) => matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "y" | "on"
            ),
            _ => false,
        };
        let name = row["name"]
            .as_str()
            .or_else(|| row["hostname"].as_str())
            .unwrap_or("")
            .to_owned();
        out.push(Dynamic {
            iface,
            ip: ip.to_owned(),
            mac,
            name,
            start: row["start"].as_str().unwrap_or("").to_owned(),
            end: row["end"].as_str().unwrap_or("").to_owned(),
            status: row["status"].as_str().unwrap_or("").to_owned(),
            online,
        });
    }
    Ok(out)
}

pub fn parse_dynamic_remote(v: &Value, config: &Config) -> Result<Vec<Dynamic>, String> {
    parse_dynamic_rows(&v["dynamic"], config)
}

#[derive(Clone, Debug, Default)]
struct Shared {
    session: Option<SessionInfo>,
    opnsense: OpnsenseStatus,
    login: Option<LoginPrompt>,
}

// --- remote client ----------------------------------------------------------

pub struct Inner {
    profile: Mutex<Profile>,
    client: Client,
    tokens: Mutex<Option<Tokens>>,
    store: Arc<dyn TokenStore>,
    refresh_lock: Mutex<()>,
    shared: Mutex<Shared>,
}

#[derive(Clone)]
pub struct Remote {
    inner: Arc<Inner>,
}

pub struct LeasesResponse {
    pub snapshot: Snapshot,
    pub dynamic: Vec<Dynamic>,
    pub pools: Value,
}

impl Remote {
    fn build(profile: Profile, tokens: Option<Tokens>, store: Arc<dyn TokenStore>) -> Self {
        Self {
            inner: Arc::new(Inner {
                profile: Mutex::new(profile),
                client: Client::builder()
                    .redirect(Policy::none())
                    .cookie_store(false)
                    .connect_timeout(Duration::from_secs(15))
                    .build()
                    .unwrap_or_else(|_| Client::new()),
                tokens: Mutex::new(tokens),
                store,
                refresh_lock: Mutex::new(()),
                shared: Mutex::new(Shared::default()),
            }),
        }
    }
    pub fn open(profile: Profile) -> Result<Option<Self>, RemoteError> {
        let store = Arc::new(KeyringStore::new(&profile.instance));
        let result = Self::open_with_store(profile, store);
        if matches!(result, Err(RemoteError::RePair)) {
            let _ = Profile::remove();
        }
        result
    }
    fn open_with_store(profile: Profile, store: Arc<dyn TokenStore>) -> Result<Option<Self>, RemoteError> {
        if validate_profile(&profile).is_err() {
            let _ = store.clear();
            return Err(RemoteError::RePair);
        }
        let tokens = store.load().map_err(RemoteError::Store)?;
        Ok(tokens.map(|tokens| Self::build(profile, Some(tokens), store)))
    }
    pub fn production(profile: Profile, tokens: Tokens) -> Self {
        let store = Arc::new(KeyringStore::new(&profile.instance));
        Self::build(profile, Some(tokens), store)
    }
    #[cfg(test)]
    pub fn with_store(profile: Profile, tokens: Tokens, store: Arc<dyn TokenStore>) -> Self {
        Self::build(profile, Some(tokens), store)
    }
    pub fn profile(&self) -> Profile {
        lock(&self.inner.profile).clone()
    }
    pub fn has_tokens(&self) -> bool {
        lock(&self.inner.tokens).is_some()
    }
    pub fn clear_local_tokens(&self) {
        let _ = self.inner.store.clear();
        *lock(&self.inner.tokens) = None;
    }
    fn current_tokens(&self) -> Result<Tokens, RemoteError> {
        lock(&self.inner.tokens).clone().ok_or(RemoteError::NoTokens)
    }
    pub fn opnsense(&self) -> OpnsenseStatus {
        lock(&self.inner.shared).opnsense.clone()
    }
    pub fn login_prompt(&self) -> Option<LoginPrompt> {
        lock(&self.inner.shared).login.clone()
    }
    pub fn config(&self) -> Option<Config> {
        lock(&self.inner.shared).session.as_ref().map(|s| s.config.clone())
    }
    pub fn dismiss_login(&self) {
        lock(&self.inner.shared).login = None;
    }
    pub fn require_login(&self, username: Option<String>, detail: String) {
        let mut shared = lock(&self.inner.shared);
        shared.opnsense.connected = false;
        shared.login = Some(LoginPrompt {
            username: username.or_else(|| shared.opnsense.username.clone()),
            saved: shared.opnsense.saved,
            reason: PromptReason::NeedsLogin,
            detail,
        });
    }

    fn post(
        &self,
        url: &str,
        body: &Value,
        bearer: Option<&str>,
        timeout: Duration,
    ) -> Result<(u16, String), RemoteError> {
        let mut req = self
            .inner
            .client
            .post(url)
            .header("Accept", "application/json")
            .timeout(timeout)
            .json(body);
        if let Some(token) = bearer {
            req = req.bearer_auth(token);
        }
        let response = req.send().map_err(|e| transport_error(&e))?;
        let status = response.status().as_u16();
        let text = response.text().map_err(|e| transport_error(&e))?;
        Ok((status, text))
    }

    fn clear_tokens(&self) {
        let _ = self.inner.store.clear();
        *lock(&self.inner.tokens) = None;
    }

    fn refresh_once(&self, used_access: &str) -> Result<(), RemoteError> {
        let _guard = lock(&self.inner.refresh_lock);
        let tokens = self.current_tokens()?;
        if tokens.access != used_access {
            return Ok(());
        }
        let profile = self.profile();
        let trust = normalize_package_url(&profile.iserv_url).map_err(|_| RemoteError::RePair)?;
        let url = join_url(&profile.api_base, "device/refresh")?;
        let (status, text) = match self.post(
            url.as_str(),
            &json!({"refresh_token": tokens.refresh}),
            None,
            Duration::from_secs(30),
        ) {
            Ok(v) => v,
            Err(RemoteError::Timeout) | Err(RemoteError::Network) => {
                self.clear_tokens();
                return Err(RemoteError::RePair);
            }
            Err(e) => return Err(e),
        };
        if (200..300).contains(&status) {
            let parsed = serde_json::from_str::<Value>(&text)
                .map_err(|_| RemoteError::UnexpectedResponse)
                .and_then(|v| parse_token_envelope(&v, &trust));
            let env = match parsed {
                Ok(env) => env,
                Err(_) => {
                    self.clear_tokens();
                    return Err(RemoteError::RePair);
                }
            };
            let rotated = env.tokens();
            self.inner.store.save(&rotated).map_err(RemoteError::Store)?;
            *lock(&self.inner.tokens) = Some(rotated);
            {
                let mut profile = lock(&self.inner.profile);
                profile.device_id = env.device_id;
                profile.device_name = env.device_name;
                profile.iserv_user = env.iserv_user;
                profile.version = env.server.version;
                profile.instance = env.server.instance;
                profile.api_base = env.server.api_base;
                profile.pair_url = env.server.pair_url;
            }
            return Ok(());
        }
        let err = decode_http_error(status, &text);
        if matches!(&err, RemoteError::Http { code, .. } if code == "refresh_invalid") {
            self.clear_tokens();
        }
        Err(err)
    }

    fn handle_operation_error(&self, v: &Value) -> OperationError {
        let op = decode_operation_error(v);
        if op.needs_login {
            let mut shared = lock(&self.inner.shared);
            shared.opnsense.connected = false;
            shared.login = Some(LoginPrompt {
                username: op.username.clone().or_else(|| shared.opnsense.username.clone()),
                saved: shared.opnsense.saved,
                reason: PromptReason::Expired,
                detail: op.error.clone(),
            });
        }
        op
    }

    pub fn op_with_timeout(
        &self,
        path: &str,
        body: Value,
        timeout: Duration,
    ) -> Result<Value, RemoteError> {
        let api_base = self.profile().api_base;
        let url = join_url(&api_base, path)?;
        let mut attempt = 0;
        loop {
            let token = self.current_tokens()?.access;
            let (status, text) = self.post(url.as_str(), &body, Some(&token), timeout)?;
            if status == 401 {
                let code = decode_http_error(status, &text).http_code().unwrap_or("").to_owned();
                if attempt == 0 && code == "token_expired" {
                    self.refresh_once(&token)?;
                    attempt = 1;
                    continue;
                }
                if matches!(code.as_str(), "token_invalid" | "refresh_invalid") {
                    self.clear_tokens();
                }
                return Err(decode_http_error(status, &text));
            }
            if !(200..300).contains(&status) {
                return Err(decode_http_error(status, &text));
            }
            let v: Value =
                serde_json::from_str(&text).map_err(|_| RemoteError::UnexpectedResponse)?;
            return match v.get("ok").and_then(Value::as_bool) {
                Some(true) => Ok(v),
                Some(false) => {
                    let op = self.handle_operation_error(&v);
                    Err(RemoteError::Operation(op))
                }
                None => Err(RemoteError::UnexpectedResponse),
            };
        }
    }

    pub fn op(&self, path: &str, body: Value) -> Result<Value, RemoteError> {
        self.op_with_timeout(path, body, Duration::from_secs(60))
    }

    pub fn session(&self) -> Result<SessionInfo, RemoteError> {
        let v = self.op("session", json!({}))?;
        let info = parse_session(&v)?;
        {
            let mut shared = lock(&self.inner.shared);
            shared.opnsense = info.opnsense.clone();
            shared.session = Some(info.clone());
        }
        Ok(info)
    }

    pub fn connect(&self, force: bool) -> Result<OpnsenseStatus, RemoteError> {
        let body = if force { json!({"force": true}) } else { json!({}) };
        match self.op("opnsense/connect", body) {
            Ok(v) => {
                let mut shared = lock(&self.inner.shared);
                shared.opnsense.merge_from(&v);
                shared.opnsense.connected = true;
                shared.opnsense.disconnected = false;
                shared.login = None;
                Ok(shared.opnsense.clone())
            }
            Err(RemoteError::Operation(op)) => {
                let mut shared = lock(&self.inner.shared);
                shared.opnsense.connected = false;
                let reason = if op.needs_login {
                    if !op.error.is_empty() && shared.opnsense.saved {
                        PromptReason::SavedRejected
                    } else {
                        PromptReason::NeedsLogin
                    }
                } else if shared.opnsense.saved && op.error.contains("gespeicherte") {
                    PromptReason::SavedUnavailable
                } else {
                    PromptReason::ConnectFailed
                };
                if op.needs_login {
                    shared.opnsense.username =
                        op.username.clone().or_else(|| shared.opnsense.username.clone());
                }
                shared.login = Some(LoginPrompt {
                    username: op.username.clone().or_else(|| shared.opnsense.username.clone()),
                    saved: shared.opnsense.saved,
                    reason,
                    detail: op.error.clone(),
                });
                Err(RemoteError::Operation(op))
            }
            Err(e) => Err(e),
        }
    }

    pub fn login(&self, username: &str, password: &str) -> Result<OpnsenseStatus, RemoteError> {
        match self.op(
            "opnsense/login",
            json!({"username": username, "password": password}),
        ) {
            Ok(v) => {
                let mut shared = lock(&self.inner.shared);
                shared.opnsense.merge_from(&v);
                shared.opnsense.connected = true;
                shared.opnsense.username = Some(username.to_owned());
                shared.opnsense.saved = true;
                shared.opnsense.disconnected = false;
                shared.login = None;
                Ok(shared.opnsense.clone())
            }
            Err(RemoteError::Operation(op)) => {
                let mut shared = lock(&self.inner.shared);
                shared.opnsense.connected = false;
                shared.login = Some(LoginPrompt {
                    username: op
                        .username
                        .clone()
                        .or_else(|| Some(username.to_owned())),
                    saved: shared.opnsense.saved,
                    reason: PromptReason::LoginFailed,
                    detail: op.error.clone(),
                });
                Err(RemoteError::Operation(op))
            }
            Err(e) => Err(e),
        }
    }

    pub fn disconnect(&self) -> Result<OpnsenseStatus, RemoteError> {
        let v = self.op("opnsense/disconnect", json!({}))?;
        let mut shared = lock(&self.inner.shared);
        shared.opnsense.merge_from(&v);
        shared.opnsense.connected = false;
        shared.opnsense.disconnected = true;
        shared.login = None;
        Ok(shared.opnsense.clone())
    }

    pub fn forget(&self) -> Result<OpnsenseStatus, RemoteError> {
        let v = self.op("opnsense/forget", json!({}))?;
        let mut shared = lock(&self.inner.shared);
        shared.opnsense = OpnsenseStatus::parse(&v);
        if !v.get("opnsense").is_some_and(Value::is_object) {
            shared.opnsense = OpnsenseStatus {
                connected: false,
                username: None,
                saved: false,
                disconnected: true,
            };
        }
        shared.opnsense.connected = false;
        shared.opnsense.saved = false;
        shared.opnsense.username = None;
        shared.opnsense.disconnected = true;
        shared.login = None;
        Ok(shared.opnsense.clone())
    }

    pub fn revoke(&self) -> Result<(), RemoteError> {
        match self.op("device/revoke", json!({})) {
            Ok(_) => {
                self.clear_local_tokens();
                Ok(())
            }
            Err(RemoteError::Http { status: 401, code, .. }) if code == "token_invalid" => {
                self.clear_local_tokens();
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    pub fn leases_refresh(&self) -> Result<LeasesResponse, RemoteError> {
        let v = self.op("leases/refresh", json!({}))?;
        // The server may have recognised the networks only during this refresh.
        if v["config"].is_object()
            && let Some(session) = lock(&self.inner.shared).session.as_mut()
        {
            session.config = parse_config(&v["config"])?;
        }
        let config = self.config().ok_or(RemoteError::UnexpectedResponse)?;
        let snapshot = parse_snapshot_remote(&v["snapshot"], &config)
            .map_err(RemoteError::UnsupportedVlan)?;
        let dynamic = parse_dynamic_remote(&v, &config)
            .map_err(|_| RemoteError::UnexpectedResponse)?;
        Ok(LeasesResponse {
            snapshot,
            dynamic,
            pools: v["pools"].clone(),
        })
    }

    pub fn pools_save(&self, ranges: &[(String, String); VLANS.len()]) -> Result<Value, RemoteError> {
        let config = self.config().ok_or(RemoteError::UnexpectedResponse)?;
        let map = vlan_map(&config).map_err(RemoteError::UnsupportedVlan)?;
        let mut by_server: Vec<Option<(String, String)>> = vec![None; map.len()];
        for (server_index, &desktop_index) in map.iter().enumerate() {
            by_server[server_index] = Some(ranges[desktop_index].clone());
        }
        let payload: Vec<Value> = by_server
            .into_iter()
            .flatten()
            .map(|(start, end)| json!({"start": start, "end": end}))
            .collect();
        let v = self.op("pools/save", json!({"ranges": payload}))?;
        Ok(v["pools"].clone())
    }

    pub fn pools_detect_desktop(&self, desktop_index: usize) -> Result<(String, String), RemoteError> {
        let config = self
            .config()
            .ok_or(RemoteError::UnexpectedResponse)?;
        let map = vlan_map(&config).map_err(RemoteError::UnsupportedVlan)?;
        let iface = map
            .iter()
            .position(|&i| i == desktop_index)
            .and_then(|server_index| config.vlans.get(server_index))
            .map_or(VLANS[desktop_index].iface, |v| v.iface.as_str());
        let v = self.op("pools/detect", json!({"iface": iface}))?;
        Ok((
            v["start"].as_str().unwrap_or("").to_owned(),
            v["end"].as_str().unwrap_or("").to_owned(),
        ))
    }

    pub fn pools_usage_csv(&self) -> Result<String, RemoteError> {
        let v = self.op("pools/usage_csv", json!({}))?;
        Ok(v["csv"].as_str().unwrap_or("").to_owned())
    }

    /// Which networks this school's router has, in the order of `VLANS`.
    pub fn available(&self) -> [bool; VLANS.len()] {
        let mut out = [true; VLANS.len()];
        if let Some(config) = self.config()
            && let Ok(map) = vlan_map(&config)
        {
            for (server_index, &desktop_index) in map.iter().enumerate() {
                out[desktop_index] = config.vlans[server_index].available;
            }
        }
        out
    }
    fn addressed(&self, body: Value) -> Result<Value, RemoteError> {
        let config = self.config().ok_or(RemoteError::UnexpectedResponse)?;
        address_network(body, &config).map_err(RemoteError::UnsupportedVlan)
    }

    pub fn inventory_compare(&self, body: &Value) -> Result<Value, RemoteError> {
        self.op("inventory/compare", self.addressed(body.clone())?)
    }

    pub fn batch_prepare(&self, body: &Value) -> Result<Value, RemoteError> {
        self.op("batch/prepare", self.addressed(body.clone())?)
    }

    pub fn batch_apply(&self, selected: &[i64], dry_run: bool) -> Result<Value, RemoteError> {
        self.op("batch/apply", json!({"selected": selected, "dry_run": dry_run}))
    }

    pub fn batch_run(&self, max_steps: u32, time_budget_ms: u32) -> Result<BatchChunk, RemoteError> {
        let (max_steps, time_budget_ms) = clamp_batch_limits(max_steps, time_budget_ms);
        let v = self.op(
            "batch/run",
            json!({"max_steps": max_steps, "time_budget_ms": time_budget_ms}),
        )?;
        parse_batch_chunk(&v).map_err(|_| RemoteError::UnexpectedResponse)
    }

    pub fn batch_cancel(&self) -> Result<Value, RemoteError> {
        self.op("batch/cancel", json!({}))
    }

    pub fn move_review(&self, draft: &Draft) -> Result<MoveReview, RemoteError> {
        let v = self.op("leases/move/review", self.addressed(move_payload(draft))?)?;
        parse_move_review(&v).map_err(|_| RemoteError::UnexpectedResponse)
    }

    pub fn move_apply(&self, draft: &Draft, action: &str) -> Result<String, RemoteError> {
        let mut body = self.addressed(move_payload(draft))?;
        body["action"] = json!(action);
        let v = self.op("leases/move/apply", body)?;
        Ok(v["description"].as_str().unwrap_or("").to_owned())
    }

    pub fn firewall_poll(&self) -> Result<Value, RemoteError> {
        self.op_with_timeout("firewall/poll", json!({}), Duration::from_secs(20))
    }

    pub fn services_list(&self) -> Result<Value, RemoteError> {
        self.op("services/list", json!({}))
    }

    pub fn services_action(&self, action: &str, id: &str) -> Result<Value, RemoteError> {
        self.op("services/action", json!({"action": action, "id": id}))
    }

    pub fn syslog_probe(&self, log: &str) -> Result<Value, RemoteError> {
        self.op("syslog/probe", json!({"log": log}))
    }

    pub fn syslog_read(&self, body: &Value) -> Result<Value, RemoteError> {
        self.op("syslog/read", body.clone())
    }

    pub fn updates_load(&self) -> Result<Value, RemoteError> {
        self.op("updates/load", json!({}))
    }

    pub fn activity_analyze(&self, body: &Value) -> Result<Value, RemoteError> {
        self.op("activity/analyze", body.clone())
    }

    pub fn history_list(&self) -> Result<Vec<HistoryEntry>, RemoteError> {
        let v = self.op("history/list", json!({}))?;
        parse_history(&v).map_err(|_| RemoteError::UnexpectedResponse)
    }

    #[cfg(test)]
    fn force_tokens_for_test(&self, tokens: Tokens) {
        *lock(&self.inner.tokens) = Some(tokens);
    }
}

/// Replace the app's network number with the server's, and add the interface so that a server
/// with a different assignment refuses the request instead of changing another network.
fn address_network(mut body: Value, config: &Config) -> Result<Value, String> {
    let desktop_index = body["network"].as_u64().unwrap_or(u64::MAX) as usize;
    let server_index = vlan_map(config)?
        .iter()
        .position(|&i| i == desktop_index)
        .ok_or_else(|| tr("Unexpected IServ response. Check the IServ address.").to_owned())?;
    body["network"] = server_index.into();
    body["iface"] = config.vlans[server_index].iface.clone().into();
    Ok(body)
}

fn move_payload(draft: &Draft) -> Value {
    json!({
        "network": draft.network,
        "name": draft.name,
        "ip": draft.ip,
        "mac": draft.mac,
        "update_ip": draft.update_ip,
        "update_mac": draft.update_mac,
    })
}

// --- move review ------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct MovePlan {
    pub ok: bool,
    pub description: String,
    pub error: String,
}
#[derive(Clone, Debug, PartialEq)]
pub struct MoveReview {
    pub ip: Option<Lease>,
    pub name: Option<Lease>,
    pub mac: Option<Lease>,
    pub exists: Option<Lease>,
    pub free_ip: Option<String>,
    pub free_name: Option<String>,
    pub target: Option<Lease>,
    pub target_on_network: bool,
    pub lease_valid: bool,
    pub lease_error: String,
    pub add: MovePlan,
    pub update: MovePlan,
}

fn parse_plan(v: &Value) -> MovePlan {
    MovePlan {
        ok: v["ok"].as_bool().unwrap_or(false),
        description: v["description"].as_str().unwrap_or("").to_owned(),
        error: v["error"].as_str().unwrap_or("").to_owned(),
    }
}

pub fn parse_move_review(v: &Value) -> Result<MoveReview, String> {
    let report = v.get("report").unwrap_or(v);
    if !report.is_object() {
        return Err(tr("Unexpected IServ response. Check the IServ address.").into());
    }
    Ok(MoveReview {
        ip: parse_lease_row(&report["ip"]),
        name: parse_lease_row(&report["name"]),
        mac: parse_lease_row(&report["mac"]),
        exists: parse_lease_row(&report["exists"]),
        free_ip: report["free_ip"].as_str().map(str::to_owned),
        free_name: report["free_name"].as_str().map(str::to_owned),
        target: parse_lease_row(&report["target"]),
        target_on_network: report["target_on_network"].as_bool().unwrap_or(false),
        lease_valid: report["lease_valid"].as_bool().unwrap_or(true),
        lease_error: report["lease_error"].as_str().unwrap_or("").to_owned(),
        add: parse_plan(&report["add"]),
        update: parse_plan(&report["update"]),
    })
}

// --- batch chunks loop ------------------------------------------------------

pub const BATCH_DEFAULT_STEPS: u32 = 10;
pub const BATCH_DEFAULT_BUDGET_MS: u32 = 12000;

pub fn clamp_batch_limits(max_steps: u32, time_budget_ms: u32) -> (u32, u32) {
    (max_steps.clamp(1, 50), time_budget_ms.clamp(2000, 30000))
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BatchCounts {
    pub ok: u64,
    pub rejected: u64,
    pub skipped: u64,
    pub uncertain: u64,
}
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BatchProgress {
    pub done_steps: u64,
    pub total: u64,
}
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BatchChunk {
    pub done: bool,
    pub halted: bool,
    pub uncertain: bool,
    pub needs_login: bool,
    pub username: Option<String>,
    pub reason: Option<String>,
    pub error: Option<String>,
    pub lines: Vec<String>,
    pub total: u64,
    pub processed: u64,
    pub counts: BatchCounts,
    pub progress: BatchProgress,
}

pub fn parse_batch_chunk(v: &Value) -> Result<BatchChunk, String> {
    let lines = v["lines"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
        .unwrap_or_default();
    Ok(BatchChunk {
        done: v["done"].as_bool().unwrap_or(false),
        halted: v["halted"].as_bool().unwrap_or(false),
        uncertain: v["uncertain"].as_bool().unwrap_or(false),
        needs_login: v["needs_login"].as_bool().unwrap_or(false),
        username: v["username"].as_str().map(str::to_owned),
        reason: v["reason"].as_str().map(str::to_owned),
        error: v["error"].as_str().map(str::to_owned),
        lines,
        total: v["total"].as_u64().unwrap_or(0),
        processed: v["processed"].as_u64().unwrap_or(0),
        counts: BatchCounts {
            ok: v["counts"]["ok"].as_u64().unwrap_or(0),
            rejected: v["counts"]["rejected"].as_u64().unwrap_or(0),
            skipped: v["counts"]["skipped"].as_u64().unwrap_or(0),
            uncertain: v["counts"]["uncertain"].as_u64().unwrap_or(0),
        },
        progress: BatchProgress {
            done_steps: v["progress"]["done_steps"].as_u64().unwrap_or(0),
            total: v["progress"]["total"].as_u64().unwrap_or(0),
        },
    })
}

pub fn server_batch_error(text: &str) -> Option<&'static str> {
    let t = text.trim();
    if t.contains("Kein Stapel aktiv") || t.eq_ignore_ascii_case("No active batch.") {
        Some("No active batch.")
    } else if t.contains("Kein Stapel vorbereitet") || t.eq_ignore_ascii_case("No batch prepared.") {
        Some("No batch prepared.")
    } else if t.contains("Keine Änderungen ausgewählt")
        || t.eq_ignore_ascii_case("No changes selected.")
    {
        Some("No changes selected.")
    } else if t.contains("Stapel abgelaufen") || t.eq_ignore_ascii_case("Batch expired (24 hours).") {
        Some("Batch expired (24 hours).")
    } else {
        None
    }
}

pub fn error_is_no_active(err: &RemoteError) -> bool {
    match err {
        RemoteError::Operation(op) => server_batch_error(&op.error) == Some("No active batch."),
        _ => false,
    }
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct BatchLoopOutcome {
    pub lines: Vec<String>,
    pub done: bool,
    pub halted: bool,
    pub uncertain: bool,
    pub needs_login: bool,
    pub username: Option<String>,
    pub reason: Option<String>,
    pub error: Option<String>,
    pub total: u64,
    pub processed: u64,
    pub counts: BatchCounts,
    pub progress: BatchProgress,
    pub cancelled: bool,
    pub no_active: bool,
    pub transport_error: bool,
    pub chunks: u32,
}
impl BatchLoopOutcome {
    #[cfg(test)]
    pub fn is_success(&self) -> bool {
        self.done && !self.halted && !self.transport_error && !self.cancelled
    }
}

pub fn halt_reason_for_error(err: &RemoteError) -> &'static str {
    match err {
        RemoteError::Http { code, .. } if code == "remote_disabled" => "remote_disabled",
        RemoteError::Http { status: 401, code, .. } if code == "token_invalid" => "device_revoked",
        RemoteError::Network | RemoteError::Timeout => "transport",
        RemoteError::Operation(op) if op.needs_login => "needs_login",
        _ => "transport",
    }
}

pub fn run_batch_loop(
    cancel: &AtomicBool,
    mut run_chunk: impl FnMut() -> Result<BatchChunk, RemoteError>,
    mut cancel_batch: impl FnMut() -> Result<Value, RemoteError>,
    mut report: impl FnMut(&str),
) -> BatchLoopOutcome {
    let mut out = BatchLoopOutcome::default();
    loop {
        if cancel.load(Ordering::Acquire) {
            out.cancelled = true;
            out.halted = true;
            out.reason = Some("cancelled".into());
            match cancel_batch() {
                Ok(v) => {
                    if let Some(lines) = v["lines"].as_array() {
                        for line in lines.iter().filter_map(Value::as_str) {
                            out.lines.push(line.to_owned());
                            report(line);
                        }
                    }
                }
                Err(err) => {
                    if error_is_no_active(&err) {
                        out.no_active = true;
                        out.error = Some(tr("No active batch.").into());
                    } else if let RemoteError::Operation(op) = &err {
                        if let Some(key) = server_batch_error(&op.error) {
                            out.error = Some(tr(key).into());
                        } else if !op.error.is_empty() {
                            out.error = Some(op.error.clone());
                        } else {
                            out.error = Some(err.user_message());
                        }
                    } else {
                        out.error = Some(err.user_message());
                    }
                }
            }
            return out;
        }
        match run_chunk() {
            Ok(chunk) => {
                out.chunks += 1;
                out.lines.extend(chunk.lines.iter().cloned());
                for line in &chunk.lines {
                    report(line);
                }
                out.done = chunk.done;
                out.halted = chunk.halted;
                out.uncertain = chunk.uncertain;
                out.needs_login = chunk.needs_login;
                out.username = chunk.username.clone();
                out.reason = chunk.reason.clone();
                out.error = chunk.error.clone();
                out.total = chunk.total;
                out.processed = chunk.processed;
                out.counts = chunk.counts.clone();
                out.progress = chunk.progress.clone();
                if chunk.halted || chunk.done {
                    return out;
                }
            }
            Err(err) => {
                if error_is_no_active(&err) {
                    out.no_active = true;
                    out.halted = true;
                    out.error = Some(tr("No active batch.").into());
                    return out;
                }
                out.halted = true;
                out.transport_error = matches!(err, RemoteError::Network | RemoteError::Timeout);
                out.reason = Some(halt_reason_for_error(&err).into());
                if out.reason.as_deref() == Some("needs_login") {
                    out.needs_login = true;
                    out.username = err.username().map(str::to_owned);
                }
                if out.reason.as_deref() == Some("uncertain") {
                    out.uncertain = true;
                }
                let message = match &err {
                    RemoteError::Operation(op) => {
                        if op.error.is_empty() { err.user_message() } else { op.error.clone() }
                    }
                    _ => err.user_message(),
                };
                out.error = Some(message);
                return out;
            }
        }
    }
}

// --- history / batch durable flag ------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct HistoryEntry {
    pub timestamp: String,
    pub user: String,
    pub text: String,
}
pub fn parse_history(v: &Value) -> Result<Vec<HistoryEntry>, String> {
    let entries = v["entries"]
        .as_array()
        .ok_or_else(|| tr("Unexpected IServ response. Check the IServ address.").to_owned())?;
    Ok(entries
        .iter()
        .map(|e| HistoryEntry {
            timestamp: e["timestamp"].as_str().unwrap_or("").to_owned(),
            user: e["user"].as_str().unwrap_or("").to_owned(),
            text: e["text"].as_str().unwrap_or("").to_owned(),
        })
        .collect())
}

#[derive(Clone, Debug, PartialEq)]
pub struct BatchFlag {
    pub label: String,
    pub total: u64,
    pub started_at: String,
}
impl BatchFlag {
    pub fn load() -> Option<Self> {
        let v = crate::profile::read_own(BATCH_FILE)?;
        Some(Self {
            label: v["label"].as_str()?.to_owned(),
            total: v["total"].as_u64().unwrap_or(0),
            started_at: v["started_at"].as_str().unwrap_or("").to_owned(),
        })
    }
    pub fn save(&self) -> Result<(), String> {
        crate::profile::write(
            BATCH_FILE,
            &json!({"label": self.label, "total": self.total, "started_at": self.started_at}),
        )
    }
    pub fn clear() -> Result<(), String> {
        crate::profile::remove_own(BATCH_FILE)
    }
}

pub fn pair_timeout() -> Duration {
    PAIR_TIMEOUT
}

// --- tests ------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader},
        sync::atomic::AtomicUsize,
        thread,
    };

    fn meta_fixture() -> Meta {
        Meta {
            product: PRODUCT.into(),
            version: "1.1.0".into(),
            instance: "https://iserv.example".into(),
            remote_enabled: true,
            api_base: "https://iserv.example/tfk-manager/remote-api/v1".into(),
            pair_url: "https://iserv.example/tfk-manager/remote/pair".into(),
        }
    }

    fn profile_fixture() -> Profile {
        Profile {
            iserv_url: "https://iserv.example".into(),
            instance: "https://iserv.example".into(),
            api_base: "https://iserv.example/tfk-manager/remote-api/v1".into(),
            pair_url: "https://iserv.example/tfk-manager/remote/pair".into(),
            version: "1.1.0".into(),
            device_id: "0123456789abcdef01234567".into(),
            device_name: "Testgerät".into(),
            device_created_at: "2026-12-17T10:00:00Z".into(),
            iserv_user: "muster".into(),
        }
    }

    fn config_fixture() -> Config {
        Config {
            opnsense_url: "https://10.6.168.2:81".into(),
            vlans: vec![
                VlanConfig { label: "Grünes Netz".into(), iface: "lan".into(), aliases: vec!["lan".into(), "Gruen".into()], available: true },
                VlanConfig { label: "BYOD".into(), iface: "opt4".into(), aliases: vec!["opt4".into(), "WLANBYOD".into()], available: true },
                VlanConfig { label: "Peripherie".into(), iface: "opt10".into(), aliases: vec!["opt10".into(), "Peripherie".into()], available: true },
            ],
        }
    }

    fn token_envelope_json() -> Value {
        json!({
            "ok": true,
            "token_type": "Bearer",
            "access_token": "wX3d9mJ2kQ7pL0vN4cR8bT6yH1sF5gA2zE9uK3iO7jM",
            "refresh_token": "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2yZ3aB4c",
            "expires_in": 604800,
            "access_expires_at": "2026-12-24T10:00:00Z",
            "refresh_expires_at": "2027-03-17T10:00:00Z",
            "device": {"id": "0123456789abcdef01234567", "device_name": "Testgerät", "created_at": "2026-12-17T10:00:00Z"},
            "user": {"iserv_user": "muster"},
            "server": {"product": PRODUCT, "version": "1.1.0", "instance": "https://iserv.example", "api_base": "https://iserv.example/tfk-manager/remote-api/v1", "pair_url": "https://iserv.example/tfk-manager/remote/pair"},
            "unknown_future_key": {"nested": [1, 2, 3]}
        })
    }

    #[test]
    fn normalizes_origin_and_package_urls() {
        assert_eq!(
            meta_url("https://iserv.schule.de").unwrap().as_str(),
            "https://iserv.schule.de/tfk-manager/remote-api/v1/meta"
        );
        assert_eq!(
            meta_url(" https://iserv.schule.de/tfk-manager/ ").unwrap().as_str(),
            "https://iserv.schule.de/tfk-manager/remote-api/v1/meta"
        );
        assert_eq!(
            meta_url("https://iserv.schule.de:8443/tfk-manager/").unwrap().as_str(),
            "https://iserv.schule.de:8443/tfk-manager/remote-api/v1/meta"
        );
        assert_eq!(normalize_package_url("https://x.example/tfk-manager").unwrap().path(), "/tfk-manager");
        assert!(matches!(normalize_package_url("http://iserv.example"), Err(RemoteError::HttpsRequired)));
        assert!(matches!(normalize_package_url("not a url"), Err(RemoteError::InvalidAddress)));
        assert!(matches!(normalize_package_url("https://u:p@iserv.example"), Err(RemoteError::InvalidAddress)));
        assert!(matches!(normalize_package_url("https://iserv.example/?x=1"), Err(RemoteError::InvalidAddress)));
    }

    #[test]
    fn parses_meta_and_rejects_wrong_product_origin_and_http() {
        let probe = Url::parse("https://iserv.schule.de/tfk-manager/remote-api/v1/meta").unwrap();
        let ok = json!({
            "ok": true, "product": PRODUCT, "version": "1.1.0",
            "instance": "https://iserv.schule.de", "remote_enabled": true,
            "api_base": "https://iserv.schule.de/tfk-manager/remote-api/v1",
            "pair_url": "https://iserv.schule.de/tfk-manager/remote/pair",
            "extra": 7
        });
        let meta = parse_meta(&ok, &probe).unwrap();
        assert_eq!(meta.product, PRODUCT);
        assert!(meta.remote_enabled);
        let disabled = json!({ "ok": true, "product": PRODUCT, "version": "1.1.0", "instance": "https://iserv.schule.de", "remote_enabled": false, "api_base": "https://iserv.schule.de/tfk-manager/remote-api/v1", "pair_url": "https://iserv.schule.de/tfk-manager/remote/pair" });
        assert!(!parse_meta(&disabled, &probe).unwrap().remote_enabled);
        let mut wrong = ok.clone();
        wrong["product"] = json!("other");
        assert!(matches!(parse_meta(&wrong, &probe), Err(RemoteError::WrongProduct)));
        let mut other_origin = ok.clone();
        other_origin["api_base"] = json!("https://evil.example/tfk-manager/remote-api/v1");
        assert!(matches!(parse_meta(&other_origin, &probe), Err(RemoteError::UnexpectedResponse)));
        let mut plain = ok.clone();
        plain["pair_url"] = json!("http://iserv.schule.de/tfk-manager/remote/pair");
        assert!(matches!(parse_meta(&plain, &probe), Err(RemoteError::UnexpectedResponse)));
        assert!(matches!(parse_meta(&json!({"ok":false}), &probe), Err(RemoteError::UnexpectedResponse)));
    }

    #[test]
    fn probes_meta_against_local_fixture_and_reports_http_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            for step in 0..3 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&sock);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert!(line.starts_with("GET /tfk-manager/remote-api/v1/meta "));
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if h.trim().is_empty() { break; }
                }
                let (status, body) = match step {
                    0 => ("200 OK", json!({"ok": true, "product": PRODUCT, "version": "1.1.0", "instance": format!("http://{addr}"), "remote_enabled": true, "api_base": format!("http://{addr}/tfk-manager/remote-api/v1"), "pair_url": format!("http://{addr}/tfk-manager/remote/pair")}).to_string()),
                    1 => ("404 Not Found", "{}".to_string()),
                    _ => ("200 OK", json!({"ok": true, "product": "other"}).to_string()),
                };
                write!(sock, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let base = format!("http://{addr}");
        let meta = probe_meta(&base).unwrap();
        assert_eq!(meta.instance, base);
        assert!(matches!(probe_meta(&base), Err(RemoteError::PackageNotFound)));
        assert!(matches!(probe_meta(&base), Err(RemoteError::WrongProduct)));
        handle.join().unwrap();
    }

    #[test]
    fn pkce_vectors_and_callback_parsing() {
        assert_eq!(b64url(b"hello"), "aGVsbG8");
        assert_eq!(b64url(&[255, 254, 253]), "__79");
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(pkce_challenge(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let (verifier, challenge) = new_pkce().unwrap();
        assert_eq!(verifier.len(), 43);
        assert_eq!(challenge.len(), 43);
        assert!(verifier.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert!(challenge.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_eq!(pkce_challenge(&verifier), challenge);
        assert_eq!(sanitize_device_name("  \tMein\nGerät\u{7}\r  "), "Mein Gerät");
        assert_eq!(sanitize_device_name(""), "Gerät");
        assert_eq!(sanitize_device_name(&"x".repeat(120)).chars().count(), 80);

        let state = "state-123";
        assert_eq!(parse_callback_query("code=abc&state=state-123", state).unwrap(), "abc");
        assert_eq!(parse_callback_query("code=a%2Bb&state=state-123", state).unwrap(), "a+b");
        assert!(matches!(parse_callback_query("error=access_denied&state=state-123", state), Err(RemoteError::PairingDenied)));
        assert!(matches!(parse_callback_query("error=server_error&state=state-123", state), Err(RemoteError::PairingRejected(e)) if e == "server_error"));
        assert!(matches!(parse_callback_query("code=abc&state=wrong", state), Err(RemoteError::PairingStateMismatch)));
        assert!(matches!(parse_callback_query("state=state-123", state), Err(RemoteError::PairingCodeMissing)));
        assert!(matches!(parse_callback_query("code=&state=state-123", state), Err(RemoteError::PairingCodeMissing)));
    }

    #[test]
    fn pairing_redirects_to_loopback_and_accepts_one_get() {
        let mut meta = meta_fixture();
        // Meta must match the request path; use a fake HTTPS pair URL for URL construction, and drive
        // the listener directly for callback validation.
        let pairing = Pairing::begin(&meta, "Mein PC").unwrap();
        let redirect = Url::parse(pairing.url.as_str()).unwrap();
        assert!(redirect.as_str().starts_with("https://iserv.example/tfk-manager/remote/pair?"));
        let params: std::collections::HashMap<_, _> = redirect.query_pairs().into_owned().collect();
        assert_eq!(params.get("redirect_uri").unwrap(), &pairing.redirect_uri);
        assert_eq!(params.get("code_challenge_method").unwrap(), "S256");
        assert_eq!(params.get("code_challenge").unwrap().len(), 43);
        assert_eq!(params.get("device_name").unwrap(), "Mein PC");
        assert_eq!(params.get("state").unwrap(), &pairing.state);
        assert!(pairing.redirect_uri.starts_with("http://127.0.0.1:"));
        assert!(pairing.redirect_uri.ends_with("/pair"));
        // Cancel is immediate.
        let cancel = AtomicBool::new(true);
        assert!(matches!(pairing.wait_callback(Duration::from_secs(1), &cancel), Err(RemoteError::PairingCancelled)));
        // Drive the callback with a real local connection.
        let port: u16 = pairing.redirect_uri.trim_start_matches("http://127.0.0.1:").trim_end_matches("/pair").parse().unwrap();
        let state = pairing.state.clone();
        let client = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            let req = "GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            stream.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp);
            assert!(resp.contains("404 Not Found"));
            let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            let req = format!("GET /pair?code=secret-code&state={state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            stream.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp);
            assert!(resp.starts_with("HTTP/1.1 200 OK"));
            assert!(resp.contains("Gerät gekoppelt"));
        });
        let code = pairing.wait_callback(Duration::from_secs(5), &AtomicBool::new(false)).unwrap();
        assert_eq!(code, "secret-code");
        client.join().unwrap();
        meta.remote_enabled = false;
        assert!(Pairing::begin(&meta, "x").is_err());
    }

    #[test]
    fn token_envelope_ignores_unknown_keys_and_parses_dates() {
        let probe = Url::parse("https://iserv.example/tfk-manager/remote-api/v1").unwrap();
        let env = parse_token_envelope(&token_envelope_json(), &probe).unwrap();
        assert_eq!(env.device_id, "0123456789abcdef01234567");
        assert_eq!(env.iserv_user, "muster");
        assert_eq!(env.expires_in, Some(604800));
        assert_eq!(env.server.instance, "https://iserv.example");
        assert!(parse_utc("2026-12-17T10:00:00Z").is_some());
        assert!(parse_utc("not-a-date").is_none());
        let mut bad = token_envelope_json();
        bad["access_expires_at"] = json!("not-a-date");
        assert!(parse_token_envelope(&bad, &probe).is_err());
        for (field, value) in [
            ("instance", "https://evil.example"),
            ("api_base", "https://iserv.example:8443/tfk-manager/remote-api/v1"),
            ("pair_url", "http://iserv.example/tfk-manager/remote/pair"),
            ("api_base", "https://user:pass@iserv.example/tfk-manager/remote-api/v1"),
            ("api_base", "https://iserv.example/tfk-manager/remote-api/v1?x=1"),
            ("pair_url", "https://iserv.example/tfk-manager/remote/pair#frag"),
        ] {
            let mut bad = token_envelope_json();
            bad["server"][field] = json!(value);
            assert!(parse_token_envelope(&bad, &probe).is_err(), "{field}={value}");
        }
    }

    #[test]
    fn rejects_poisoned_profiles_and_profiles_are_removed_safely() {
        let store = Arc::new(MemoryStore::default());
        let tokens = Tokens { access: "access".into(), refresh: "refresh".into() };
        for (field, value) in [
            ("instance", "https://evil.example"),
            ("api_base", "http://iserv.example/tfk-manager/remote-api/v1"),
            ("pair_url", "https://iserv.example/tfk-manager/remote/pair?x=1"),
            ("api_base", "https://evil.example/tfk-manager/remote-api/v1"),
        ] {
            store.save(&tokens).unwrap();
            let mut profile = profile_fixture();
            match field {
                "instance" => profile.instance = value.into(),
                "api_base" => profile.api_base = value.into(),
                _ => profile.pair_url = value.into(),
            }
            let dyn_store: Arc<dyn TokenStore> = store.clone();
            assert!(matches!(Remote::open_with_store(profile, dyn_store), Err(RemoteError::RePair)), "{field}={value}");
            assert!(store.load().unwrap().is_none(), "{field}={value} tokens cleared");
        }
        assert!(validate_profile(&profile_fixture()).is_ok());
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("remote.json");
        std::fs::write(&path, b"{}").unwrap();
        remove_profile_file(&path).unwrap();
        assert!(!path.exists());
        remove_profile_file(&path).unwrap();
    }

    #[test]
    fn decodes_http_and_operation_errors() {
        let err = decode_http_error(403, r#"{"ok":false,"code":"remote_disabled","error":"Remote-Zugriff ist auf diesem IServ nicht aktiviert."}"#);
        assert_eq!(err.http_code(), Some("remote_disabled"));
        assert_eq!(err.user_message(), "Remote access is not enabled on this IServ.");
        let op = decode_operation_error(&json!({"ok":false,"error":"Anmeldung nötig","needs_login":true,"username":"admin","services":[{"id":"cron"}]}));
        assert!(op.needs_login);
        assert_eq!(op.username.as_deref(), Some("admin"));
        assert_eq!(op.services.as_ref().unwrap()[0]["id"], "cron");
        let err = RemoteError::Operation(op);
        assert!(err.needs_login());
        assert!(!err.stale());
        assert_eq!(err.username(), Some("admin"));
        assert!(RemoteError::Http { status: 401, code: "token_invalid".into(), server_error: String::new() }.is_repair_required());
        assert!(!RemoteError::Http { status: 403, code: "forbidden".into(), server_error: String::new() }.is_repair_required());
    }

    #[test]
    fn refresh_rotates_tokens_and_401_rules_retry_once() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}/tfk-manager/remote-api/v1");
        let mut profile = profile_fixture();
        profile.iserv_url = format!("http://{addr}");
        profile.api_base = base.clone();
        profile.instance = format!("http://{addr}");
        profile.pair_url = format!("http://{addr}/tfk-manager/remote/pair");
        let store = Arc::new(MemoryStore::default());
        let old = Tokens { access: "old-access-43".into(), refresh: "old-refresh-43".into() };
        store.save(&old).unwrap();
        let remote = Remote::with_store(profile, old, store.clone());
        let new_env = json!({
            "ok": true, "token_type": "Bearer",
            "access_token": "new-access-43", "refresh_token": "new-refresh-43",
            "expires_in": 604800,
            "access_expires_at": "2026-12-24T10:00:00Z", "refresh_expires_at": "2027-03-17T10:00:00Z",
            "device": {"id": "0123456789abcdef01234567", "device_name": "Testgerät", "created_at": "2026-12-17T10:00:00Z"},
            "user": {"iserv_user": "muster"},
            "server": {"product": PRODUCT, "version": "1.1.0", "instance": format!("http://{addr}"), "api_base": base.clone(), "pair_url": format!("http://{addr}/tfk-manager/remote/pair")}
        });
        let handle = thread::spawn(move || {
            let mut refresh_calls = 0;
            let mut session_calls = 0;
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&sock);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut auth = String::new();
                let mut length = 0usize;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    let lower = h.to_lowercase();
                    if let Some(pos) = lower.find("authorization: bearer ") {
                        auth = h[pos + "authorization: bearer ".len()..].trim().to_owned();
                    }
                    if let Some(v) = lower.strip_prefix("content-length: ") { length = v.trim().parse().unwrap(); }
                    if h.trim().is_empty() { break; }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let path = line.split(' ').nth(1).unwrap().to_owned();
                let (status, extra, resp_body) = if path.ends_with("/device/refresh") {
                    refresh_calls += 1;
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(req["refresh_token"], "old-refresh-43");
                    assert!(auth.is_empty());
                    ("200 OK", "", new_env.to_string())
                } else if path.ends_with("/session") {
                    session_calls += 1;
                    if session_calls == 1 {
                        assert_eq!(auth, "old-access-43");
                        ("401 Unauthorized", "", r#"{"ok":false,"code":"token_expired","error":"abgelaufen"}"#.to_string())
                    } else {
                        assert_eq!(auth, "new-access-43");
                        ("200 OK", "", json!({"ok":true,"version":"1.1.0","iserv_user":"muster","remote_enabled":true,"config":{"opnsense_url":"https://fw","vlans":[{"label":"Grünes Netz","iface":"lan","aliases":[]},{"label":"BYOD","iface":"opt4","aliases":[]},{"label":"Peripherie","iface":"opt10","aliases":[]}]},"opnsense":{"connected":true,"username":"admin","saved":true,"disconnected":false}}).to_string())
                    }
                } else {
                    panic!("unexpected path {path}");
                };
                write!(sock, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra}Connection: close\r\nContent-Length: {}\r\n\r\n{resp_body}", resp_body.len()).unwrap();
            }
            (refresh_calls, session_calls)
        });
        let info = remote.session().unwrap();
        assert_eq!(info.iserv_user, "muster");
        assert_eq!(handle.join().unwrap(), (1, 2));
        assert_eq!(remote.current_tokens().unwrap(), Tokens { access: "new-access-43".into(), refresh: "new-refresh-43".into() });
        assert_eq!(store.load().unwrap().unwrap().access, "new-access-43");
    }

    #[test]
    fn token_invalid_clears_tokens_and_forbidden_keeps_them() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}/tfk-manager/remote-api/v1");
        let mut profile = profile_fixture();
        profile.api_base = base.clone();
        profile.instance = format!("http://{addr}");
        let store = Arc::new(MemoryStore::default());
        let tokens = Tokens { access: "access".into(), refresh: "refresh".into() };
        store.save(&tokens).unwrap();
        let remote = Remote::with_store(profile, tokens.clone(), store.clone());
        let handle = thread::spawn(move || {
            for step in 0..2 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&sock);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut length = 0usize;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if let Some(v) = h.to_lowercase().strip_prefix("content-length: ") { length = v.trim().parse().unwrap(); }
                    if h.trim().is_empty() { break; }
                }
                reader.read_exact(&mut vec![0; length]).unwrap();
                let (status, body) = if step == 0 {
                    ("403 Forbidden", r#"{"ok":false,"code":"forbidden","error":"Kein Zugriff"}"#)
                } else {
                    ("401 Unauthorized", r#"{"ok":false,"code":"token_invalid","error":"ungültig"}"#)
                };
                write!(sock, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let first = remote.op("session", json!({})).unwrap_err();
        assert_eq!(first.http_code(), Some("forbidden"));
        assert!(remote.has_tokens());
        let second = remote.op("session", json!({})).unwrap_err();
        assert_eq!(second.http_code(), Some("token_invalid"));
        assert!(!remote.has_tokens());
        assert!(store.load().unwrap().is_none());
        handle.join().unwrap();
        remote.force_tokens_for_test(tokens);
    }

    #[test]
    fn refresh_transport_error_clears_tokens_and_no_auto_retry_for_writes() {
        // Refresh transport timeout/connection failure must not retry; tokens are cleared.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}/tfk-manager/remote-api/v1");
        let mut profile = profile_fixture();
        profile.iserv_url = format!("http://{addr}");
        profile.api_base = base.clone();
        profile.instance = format!("http://{addr}");
        let store = Arc::new(MemoryStore::default());
        let tokens = Tokens { access: "old-access".into(), refresh: "old-refresh".into() };
        store.save(&tokens).unwrap();
        let remote = Remote::with_store(profile, tokens, store.clone());
        let handle = thread::spawn(move || {
            let mut accepted = 0;
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().unwrap();
                accepted += 1;
                let mut reader = BufReader::new(&sock);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut length = 0usize;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if let Some(v) = h.to_lowercase().strip_prefix("content-length: ") { length = v.trim().parse().unwrap(); }
                    if h.trim().is_empty() { break; }
                }
                reader.read_exact(&mut vec![0; length]).unwrap();
                let path = line.split(' ').nth(1).unwrap();
                if path.ends_with("/batch/run") {
                    let body = r#"{"ok":false,"code":"token_expired","error":"abgelaufen"}"#;
                    write!(sock, "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
                } else if path.ends_with("/device/refresh") {
                    // Close without response -> transport error on refresh.
                } else {
                    panic!("unexpected {path}");
                }
            }
            accepted
        });
        let err = remote.op("batch/run", json!({"max_steps": 1})).unwrap_err();
        assert!(matches!(err, RemoteError::RePair));
        assert!(!remote.has_tokens());
        assert!(store.load().unwrap().is_none());
        assert_eq!(handle.join().unwrap(), 2);
    }

    #[test]
    fn parses_session_vlans_and_snapshot_dynamic_mapping() {
        assert_eq!(vlan_map(&config_fixture()).unwrap(), vec![0, 1, 2]);
        let session = parse_session(&json!({
            "ok": true, "version": "1.1.0", "iserv_user": "muster", "remote_enabled": true,
            "config": {"opnsense_url": "https://10.6.168.2:81", "vlans": [
                {"label": "BYOD", "iface": "opt4", "aliases": ["opt4", "WLANBYOD"]},
                {"label": "Grünes Netz", "iface": "lan", "aliases": ["lan", "Gruen"]},
                {"label": "Peripherie", "iface": "opt10", "aliases": ["opt10", "Peripherie"]}
            ]},
            "opnsense": {"connected": false, "username": null, "saved": false, "disconnected": false}
        })).unwrap();
        assert_eq!(vlan_map(&session.config).unwrap(), vec![1, 0, 2]);
        let snapshot = parse_snapshot_remote(&json!({
            "managed": [
                [{"name": "tablet", "ip": "10.7.0.5", "mac": "aa:bb:cc:dd:ee:ff"}],
                [],
                [{"name": "ap", "ip": "10.9.0.2", "mac": "02:00:00:00:00:02"}]
            ],
            "other": [{"name": "printer", "ip": "10.99.0.2", "mac": "02:00:00:00:00:03"}]
        }), &session.config).unwrap();
        assert_eq!(snapshot.managed[1][0].name, "tablet");
        assert!(snapshot.managed[0].is_empty());
        assert_eq!(snapshot.managed[2][0].name, "ap");
        assert_eq!(snapshot.other.len(), 1);
        let dynamic = parse_dynamic_remote(&json!({"dynamic": [
            {"iface": "WLANBYOD", "ip": "10.7.0.20", "mac": "aa:bb:cc:dd:ee:01", "name": "phone", "start": "a", "end": "b", "status": "active", "online": true},
            {"iface": "opt0", "ip": "10.70.0.20", "mac": "aa:bb:cc:dd:ee:02", "name": "other", "start": "", "end": "", "status": "", "online": 1}
        ]}), &session.config).unwrap();
        assert_eq!(dynamic[0].iface, "BYOD");
        assert_eq!(dynamic[1].iface, "opt0");
        assert!(dynamic[0].online);
        let mut bad = session.config.clone();
        bad.vlans[0].label = "Gast".into();
        bad.vlans[0].iface = "opt99".into();
        bad.vlans[0].aliases.clear();
        assert!(vlan_map(&bad).is_err());
        let mut wrong_order = session.config.clone();
        wrong_order.vlans = vec![VlanConfig { label: "Grünes Netz".into(), iface: "lan".into(), aliases: vec![], available: true }];
        assert!(vlan_map(&wrong_order).is_err());
    }

    #[test]
    fn parses_batch_chunks_and_clamps_limits() {
        assert_eq!(clamp_batch_limits(0, 0), (1, 2000));
        assert_eq!(clamp_batch_limits(99, 99999), (50, 30000));
        assert_eq!(clamp_batch_limits(BATCH_DEFAULT_STEPS, BATCH_DEFAULT_BUDGET_MS), (10, 12000));
        let chunk = parse_batch_chunk(&json!({
            "ok": true, "done": false, "halted": false, "uncertain": false, "needs_login": false,
            "username": null, "reason": null, "error": null,
            "lines": ["OK · Hinzufügen pc-1 · 10.6.1.5 · AA:BB:CC:DD:EE:FF"],
            "total": 3, "processed": 1,
            "counts": {"ok": 1, "rejected": 0, "skipped": 0, "uncertain": 0},
            "progress": {"done_steps": 1, "total": 3},
            "extra": "ignored"
        })).unwrap();
        assert!(!chunk.done);
        assert_eq!(chunk.lines.len(), 1);
        assert_eq!(chunk.counts.ok, 1);
        assert_eq!(chunk.progress.done_steps, 1);
        assert_eq!(chunk.total, 3);
        assert_eq!(chunk.processed, 1);
    }

    #[test]
    fn batch_loop_stops_on_done_and_reports_halt_fields() {
        let calls = AtomicUsize::new(0);
        let mut lines = Vec::new();
        let outcome = run_batch_loop(
            &AtomicBool::new(false),
            || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                Ok(if n == 0 {
                    BatchChunk { done: false, lines: vec!["OK · a".into()], total: 2, processed: 1, counts: BatchCounts { ok: 1, ..Default::default() }, progress: BatchProgress { done_steps: 1, total: 2 }, ..Default::default() }
                } else {
                    BatchChunk { done: true, lines: vec!["OK · b".into()], total: 2, processed: 1, counts: BatchCounts { ok: 1, ..Default::default() }, progress: BatchProgress { done_steps: 2, total: 2 }, ..Default::default() }
                })
            },
            || panic!("cancel should not run"),
            |line| lines.push(line.to_owned()),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(outcome.done && !outcome.halted && outcome.is_success());
        assert_eq!(outcome.lines, ["OK · a", "OK · b"]);
        assert_eq!(lines, outcome.lines);

        let mut halted_calls = 0;
        let outcome = run_batch_loop(
            &AtomicBool::new(false),
            || {
                halted_calls += 1;
                Ok(BatchChunk {
                    done: true, halted: true, uncertain: true,
                    reason: Some("uncertain".into()), error: Some("Schreibvorgang unklar".into()),
                    username: Some("admin".into()), lines: vec!["Unbestätigt · x".into()],
                    total: 3, processed: 1, counts: BatchCounts { ok: 1, uncertain: 1, skipped: 2, ..Default::default() },
                    progress: BatchProgress { done_steps: 3, total: 3 }, ..Default::default()
                })
            },
            || panic!("cancel should not run"),
            |_| {},
        );
        assert_eq!(halted_calls, 1);
        assert!(outcome.done && outcome.halted && outcome.uncertain);
        assert!(!outcome.is_success());
        assert_eq!(outcome.reason.as_deref(), Some("uncertain"));
        assert_eq!(outcome.error.as_deref(), Some("Schreibvorgang unklar"));
        assert_eq!(outcome.username.as_deref(), Some("admin"));
        assert_eq!(outcome.counts.skipped, 2);
        assert_eq!(outcome.lines, ["Unbestätigt · x"]);
    }

    #[test]
    fn batch_loop_cancel_between_chunks_and_no_active_and_transport_no_retry() {
        let cancel = AtomicBool::new(false);
        let calls = AtomicUsize::new(0);
        let cancel_calls = AtomicUsize::new(0);
        let outcome = run_batch_loop(
            &cancel,
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                cancel.store(true, Ordering::Release);
                Ok(BatchChunk { done: false, lines: vec!["OK · a".into()], ..Default::default() })
            },
            || {
                cancel_calls.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"ok": true, "lines": ["Abgebrochen vor Vorgang 2 von 3."]}))
            },
            |_| {},
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(cancel_calls.load(Ordering::SeqCst), 1);
        assert!(outcome.cancelled && outcome.halted);
        assert_eq!(outcome.lines, ["OK · a", "Abgebrochen vor Vorgang 2 von 3."]);

        let outcome = run_batch_loop(
            &AtomicBool::new(false),
            || Ok(BatchChunk { done: true, halted: true, reason: Some("needs_login".into()), needs_login: true, lines: vec![], ..Default::default() }),
            || panic!("no cancel"),
            |_| {},
        );
        assert!(outcome.needs_login && outcome.reason.as_deref() == Some("needs_login"));

        // No active queue response maps to canonical message and stops.
        let outcome = run_batch_loop(
            &AtomicBool::new(false),
            || Err(RemoteError::Operation(OperationError { error: "Kein Stapel aktiv.".into(), needs_login: false, username: None, stale: false, uncertain: false, services: None })),
            || panic!("no cancel"),
            |_| {},
        );
        assert!(outcome.no_active);
        assert_eq!(outcome.error.as_deref(), Some("No active batch."));

        // Transport error on batch/run is never retried.
        let calls = AtomicUsize::new(0);
        let outcome = run_batch_loop(
            &AtomicBool::new(false),
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(RemoteError::Timeout)
            },
            || panic!("no cancel"),
            |_| {},
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(outcome.halted && outcome.transport_error);
        assert!(!outcome.is_success());
        assert_eq!(outcome.reason.as_deref(), Some("transport"));
        assert_eq!(server_batch_error("Kein Stapel vorbereitet."), Some("No batch prepared."));
        assert_eq!(server_batch_error("Keine Änderungen ausgewählt."), Some("No changes selected."));
    }

    #[test]
    fn parses_history_and_move_review_tolerantly() {
        let entries = parse_history(&json!({
            "ok": true,
            "entries": [
                {"timestamp": "2026-12-17T14:00:00+01:00", "user": "muster", "text": "OK · x", "extra": 1},
                {"timestamp": "2026-12-16T14:00:00Z", "text": "missing user"}
            ],
            "unknown_top": true
        })).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].user, "muster");
        assert_eq!(entries[1].user, "");
        let review = parse_move_review(&json!({
            "ok": true,
            "report": {
                "ip": {"name": "old", "ip": "10.0.0.2", "mac": "02:00:00:00:00:02"},
                "name": null, "mac": null, "exists": null,
                "free_ip": "10.0.0.3", "free_name": null,
                "target": {"name": "old", "ip": "10.0.0.2", "mac": "02:00:00:00:00:02"},
                "target_on_network": true, "lease_valid": true, "lease_error": "",
                "add": {"ok": false, "description": "", "error": "conflict"},
                "update": {"ok": true, "description": "Aktualisieren old", "error": ""},
                "unknown": 5
            }
        })).unwrap();
        assert_eq!(review.target.unwrap().name, "old");
        assert_eq!(review.free_ip.as_deref(), Some("10.0.0.3"));
        assert!(review.update.ok && !review.add.ok);
    }

    #[test]
    fn requests_use_the_servers_network_order() {
        let mut config = config_fixture();
        config.vlans.swap(0, 1);
        config.vlans[0].iface = "opt7".into();
        let draft = Draft {
            network: 0,
            name: "pc".into(),
            ip: "10.0.0.5".into(),
            mac: "AA:BB:CC:DD:EE:01".into(),
            update_ip: true,
            update_mac: true,
        };
        let body = address_network(move_payload(&draft), &config).unwrap();
        assert_eq!((&body["network"], &body["iface"]), (&json!(1), &json!("lan")));
        let input = crate::workspace::RemoteInput { source: "iserv".into(), text: None, text_b64: None, label: None };
        let body = address_network(input.body(1), &config).unwrap();
        assert_eq!((&body["network"], &body["iface"]), (&json!(0), &json!("opt7")));
        assert!(address_network(input.body(9), &config).is_err());
    }
    #[test]
    fn missing_networks_are_reported_by_the_server() {
        let config = parse_config(&json!({"opnsense_url": "", "vlans": [
            {"label": "Grünes Netz", "iface": "opt2", "aliases": ["opt2", "Gruen"], "available": true},
            {"label": "BYOD", "iface": "", "aliases": ["WLANBYOD"], "available": false},
            {"label": "Peripherie", "iface": "opt3", "aliases": ["opt3"]}
        ]})).unwrap();
        assert_eq!(vlan_map(&config).unwrap(), vec![0, 1, 2]);
        assert_eq!(config.vlans.iter().map(|v| v.available).collect::<Vec<_>>(), [true, false, true]);
    }
}
