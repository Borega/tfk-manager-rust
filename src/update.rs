use eframe::egui;
use minisign_verify::{PublicKey, Signature};
use reqwest::blocking::Client;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    path::Path,
    process::Command,
    sync::mpsc,
    time::Duration,
};
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

const KEY: &str = "RWQPW6gqyGvJcNjZRyIXnqoF3XP+L0VVWqK8ujo+fTwnDyjUIYbKb7h7";
const INSTALLER: &str = if cfg!(windows) {
    "TFK-Manager-Setup.exe"
} else {
    "TFK-Manager.pkg"
};
fn release_base() -> String {
    format!(
        "https://github.com/{}/releases/latest/download",
        option_env!("TFK_RELEASE_REPO").unwrap_or("Borega/tfk-manager-rust")
    )
}
fn fetch(file: &str, limit: u64) -> Result<Vec<u8>, String> {
    let client = Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(90))
        .build()
        .map_err(|e| e.to_string())?;
    let response = client
        .get(format!("{}/{file}", release_base()))
        .send()
        .and_then(|r| r.error_for_status())
        .map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    response
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err(tr("Update exceeded download limit").into());
    }
    Ok(bytes)
}
fn version(raw: &str) -> Option<[u32; 3]> {
    let parts: Vec<_> = raw
        .split('.')
        .map(str::parse::<u32>)
        .collect::<Result<_, _>>()
        .ok()?;
    parts.try_into().ok()
}
struct Offer {
    version: String,
    digest: String,
}
fn check() -> Result<Option<Offer>, String> {
    let manifest = fetch("native-update.json", 65536)?;
    let raw = fetch("native-update.minisig", 4096)?;
    verified_offer(&manifest, &raw, KEY)
}
fn verified_offer(manifest: &[u8], raw: &[u8], key: &str) -> Result<Option<Offer>, String> {
    let signature = Signature::decode(std::str::from_utf8(raw).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    PublicKey::from_base64(key)
        .and_then(|k| k.verify(manifest, &signature, true))
        .map_err(|_| tr("Update manifest signature verification failed"))?;
    let data: Value = serde_json::from_slice(manifest).map_err(|e| e.to_string())?;
    let name = data["version"].as_str().ok_or("Missing release version")?;
    if version(name).ok_or(tr("Invalid release version"))?
        <= version(env!("CARGO_PKG_VERSION")).ok_or(tr("Invalid installed version"))?
    {
        return Ok(None);
    }
    let digest = data[INSTALLER]
        .as_str()
        .ok_or(tr("Missing installer digest"))?
        .to_owned();
    Ok(Some(Offer {
        version: name.into(),
        digest,
    }))
}
#[cfg(any(target_os = "macos", test))]
fn pkg_signature_valid(output: &str, expected_team: Option<&str>) -> bool {
    let installer_lines: Vec<&str> = output
        .lines()
        .filter(|line| line.contains("Developer ID Installer:"))
        .collect();
    if !output.contains("signed by a developer certificate issued by Apple for distribution")
        || installer_lines.is_empty()
    {
        return false;
    }
    match expected_team.map(str::trim).filter(|s| !s.is_empty()) {
        Some(team) => installer_lines
            .iter()
            .any(|line| line.contains(&format!("({team})"))),
        None => true,
    }
}
#[cfg(any(target_os = "windows", test))]
fn parse_windows_signature_output(output: &str) -> (String, String) {
    let mut status = String::new();
    let mut thumbprint = String::new();
    for line in output.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("status=") {
            status = v.trim().to_owned();
        } else if let Some(v) = line.strip_prefix("thumbprint=") {
            thumbprint = v.trim().to_owned();
        }
    }
    (status, thumbprint)
}
#[cfg(any(target_os = "windows", test))]
fn win_signature_output_valid(output: &str, expected: Option<&str>) -> bool {
    let (status, thumbprint) = parse_windows_signature_output(output);
    if !status.eq_ignore_ascii_case("Valid") {
        return false;
    }
    let normalize = |s: &str| {
        s.chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_ascii_uppercase()
    };
    let actual = normalize(&thumbprint);
    if actual.is_empty() {
        return false;
    }
    match expected.map(str::trim).filter(|s| !s.is_empty()) {
        Some(want) => actual == normalize(want),
        None => true,
    }
}
#[cfg(target_os = "macos")]
fn verify_platform_installer(path: &Path) -> Result<(), String> {
    let pkgutil = Command::new("/usr/sbin/pkgutil")
        .args(["--check-signature"])
        .arg(path)
        .output()
        .map_err(|e| e.to_string())?;
    let mut text = String::from_utf8_lossy(&pkgutil.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&pkgutil.stderr));
    if !pkgutil.status.success()
        || !pkg_signature_valid(&text, option_env!("TFK_MACOS_TEAM_ID"))
    {
        return Err(tr("Installer is not signed by a trusted Developer ID Installer certificate.").into());
    }
    let stapler = Command::new("/usr/bin/stapler")
        .arg("validate")
        .arg(path)
        .output()
        .map_err(|e| e.to_string())?;
    if !stapler.status.success() {
        return Err(tr("Installer is not notarized.").into());
    }
    Ok(())
}
#[cfg(target_os = "windows")]
fn verify_platform_installer(path: &Path) -> Result<(), String> {
    let script = r#"$sig = Get-AuthenticodeSignature -LiteralPath $env:TFK_UPDATE_INSTALLER; Write-Output ("status=" + $sig.Status); if ($sig.SignerCertificate) { Write-Output ("thumbprint=" + $sig.SignerCertificate.Thumbprint) }"#;
    let output = Command::new("powershell")
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script])
        .env("TFK_UPDATE_INSTALLER", path)
        .output()
        .map_err(|e| e.to_string())?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    if !output.status.success()
        || !win_signature_output_valid(&text, option_env!("TFK_WINDOWS_SIGNER_THUMBPRINT"))
    {
        return Err(tr("Installer is not signed by a trusted publisher.").into());
    }
    Ok(())
}
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn verify_platform_installer(_path: &Path) -> Result<(), String> {
    Err(tr("Platform installer signature verification is not supported on this system.").into())
}
fn install(offer: Offer) -> Result<(), String> {
    let bytes = fetch(INSTALLER, 150 * 1024 * 1024)?;
    if format!("{:x}", Sha256::digest(&bytes)) != offer.digest {
        return Err(tr("Installer checksum verification failed").into());
    }
    let dir = tempfile::Builder::new()
        .prefix("tfk-update-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    let path = dir.path().join(INSTALLER);
    std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    verify_platform_installer(&path)?;
    #[cfg(target_os = "macos")]
    let command = Command::new("open").arg(&path).spawn();
    #[cfg(not(target_os = "macos"))]
    let command = Command::new(&path).spawn();
    command.map_err(|e| e.to_string())?;
    let _ = dir.keep();
    Ok(())
}
enum ResultState {
    Checked(Option<Offer>),
    Launched,
}
#[derive(Default)]
pub struct Update {
    pending: Option<mpsc::Receiver<Result<ResultState, String>>>,
    offer: Option<Offer>,
    message: String,
    installing: bool,
}
impl Update {
    fn run(
        &mut self,
        ctx: egui::Context,
        job: impl FnOnce() -> Result<ResultState, String> + Send + 'static,
    ) {
        let (tx, rx) = mpsc::channel();
        self.pending = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(job());
            ctx.request_repaint();
        });
    }
    pub fn poll(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.pending else { return };
        let result = match rx.try_recv() {
            Ok(r) => r,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(_) => Err(tr("Update task stopped").into()),
        };
        self.pending = None;
        self.installing = false;
        self.message = match result {
            Ok(ResultState::Checked(Some(offer))) => {
                let message = trf("Version {} is available.", &[&offer.version]);
                self.offer = Some(offer);
                message
            }
            Ok(ResultState::Checked(None)) => tr("This version is up to date.").into(),
            Ok(ResultState::Launched) => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                tr("Installer opened.").into()
            }
            Err(e) => e,
        };
    }
    pub fn check_on_startup(&mut self, ctx: egui::Context) {
        self.run(ctx, || check().map(ResultState::Checked));
    }
    pub fn available(&self) -> bool {
        self.offer.is_some()
    }
    pub fn installing(&self) -> bool {
        self.installing
    }
    pub fn show(&mut self, ui: &mut egui::Ui, idle: bool) {
        crate::style::section(ui, tr("Software updates"));
        ui.label(
            egui::RichText::new(trf("Installed version {}", &[&env!("CARGO_PKG_VERSION")]))
                .color(crate::style::MUTED),
        );
        ui.add_enabled_ui(idle && self.pending.is_none(), |ui| {
            if ui.button(tr("Check for updates")).clicked() {
                self.offer = None;
                self.message = tr("Checking release…").into();
                self.run(ui.ctx().clone(), || check().map(ResultState::Checked));
            }
            if self.offer.is_some()
                && ui
                    .add(crate::style::primary_button(
                        tr("Download update, close app and open installer"),
                    ))
                    .clicked()
            {
                let offer = self.offer.take().unwrap();
                self.installing = true;
                self.message = tr("Downloading and verifying installer…").into();
                self.run(ui.ctx().clone(), move || {
                    install(offer).map(|_| ResultState::Launched)
                });
            }
        });
        if !self.message.is_empty() {
            ui.label(&self.message);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_release_signature_and_rejects_tampering() {
        let manifest =
            br#"{"version":"999.0.0","TFK-Manager.pkg":"mac","TFK-Manager-Setup.exe":"win"}"#;
        let signature = br#"untrusted comment: signature from minisign secret key
RURn4SIaXEwjQB1DmGyPYvbaJ2gKza7Kj6oTO4XkMM6lKRaxMYXT0NqvzvXdu/Dzz/ZxIpxEQKxq/I+4u8S6ZZMmKx0JfLlUhQc=
trusted comment: timestamp:1796077571	file:native-update.json
aahD/ZwKlohTSFpU8ejU1H33TKjunHL0hLFIGa7JWv7Pa3l+/C8byd8lsw5R9hEHQPPIwKQXCdVtDuX8lCYvAw==
"#;
        let key = "RWRn4SIaXEwjQJbAUPeDC9YP6/CbtNDUh64TmIDjWHPT+i5SLUBvc1o1";
        assert_eq!(
            verified_offer(manifest, signature, key)
                .unwrap()
                .unwrap()
                .version,
            "999.0.0"
        );
        assert!(verified_offer(b"{}", signature, key).is_err());
        assert!(verified_offer(manifest, signature, KEY).is_err());
    }

    #[test]
    fn verifies_macos_pkg_signature_output_and_team() {
        let output = "Package \"TFK-Manager.pkg\":\n   Status: signed by a developer certificate issued by Apple for distribution\n   Certificate Chain:\n    1. Developer ID Installer: Stadtteilschule Rissen (ABCDE12345)\n";
        assert!(pkg_signature_valid(output, None));
        assert!(pkg_signature_valid(output, Some("ABCDE12345")));
        assert!(!pkg_signature_valid(output, Some("ZZZZZ99999")));
        assert!(!pkg_signature_valid("Status: no signature", None));
        assert!(!pkg_signature_valid(
            "Status: signed by a developer certificate issued by Apple for distribution\n 1. Developer ID Application: X (ABCDE12345)",
            None
        ));
    }

    #[test]
    fn verifies_windows_authenticode_output_and_thumbprint() {
        let output = "status=Valid\nthumbprint=AB:cd 01 ef\n";
        assert!(win_signature_output_valid(output, None));
        assert!(win_signature_output_valid(output, Some("ABCD01EF")));
        assert!(!win_signature_output_valid(output, Some("FFFFFFFF")));
        assert!(!win_signature_output_valid("status=NotSigned\n", None));
        assert!(!win_signature_output_valid("status=Valid\n", None));
    }
}
