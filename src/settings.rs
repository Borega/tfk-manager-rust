use crate::appliance::{Appliance, Reply};
use crate::backend::Backend;
use crate::i18n::{tr, trf};
use crate::opnsense::Session;
use crate::remote::{self, Status as RemoteStatus};
use crate::style::{self, Kind, card, field};
use eframe::egui::{self, RichText, Ui};

impl Appliance {
    pub fn settings(&mut self, ui: &mut Ui, update: &mut crate::update::Update) {
        let connected = if let Some(Backend::Remote(r)) = self.session() {
            if self.remote_status == RemoteStatus::Ready {
                trf("Connected through IServ as {}", &[&r.profile().iserv_user])
            } else {
                format!("{} · {}", tr("IServ (remote)"), self.remote_status.label())
            }
        } else if self.session.is_some() {
            trf(
                "Connected to {} as {}",
                &[&self.active_address, &self.active_user],
            )
        } else {
            tr("Connect directly to an OPNsense appliance or remotely through IServ.").into()
        };
        style::page_header(ui, tr("Settings"), &connected);
        egui::ScrollArea::vertical().show(ui, |ui| {
            card(ui, |ui| self.connection_form(ui, update.installing()));
            if !self.message.is_empty() {
                ui.label(&self.message);
                ui.add_space(style::SPACE_SM);
            }
            card(ui, |ui| {
                style::section(ui, tr("Lease refresh"));
                ui.checkbox(&mut self.auto_refresh, tr("Automatically refresh leases"));
                if let Some(Backend::Direct(session)) = &self.session {
                    ui.collapsing(tr("OPNsense API account"), |ui| {
                        style::form_grid("api-account").show(ui, |ui| {
                            for (i, label) in ["API username", "API key", "API secret"]
                                .iter()
                                .enumerate()
                            {
                                ui.label(tr(label));
                                field(
                                    ui,
                                    egui::TextEdit::singleline(&mut self.api_account[i])
                                        .password(i > 0),
                                );
                                ui.end_row();
                            }
                        });
                        ui.horizontal_wrapped(|ui| {
                            if ui.button(tr("Load saved account")).clicked() {
                                match session.api_account() {
                                    Ok(Some(data)) => self.api_account = data,
                                    Ok(None) => {
                                        self.message = tr("No saved API account.").into()
                                    }
                                    Err(error) => self.message = error,
                                }
                            }
                            if ui
                                .add_enabled(
                                    !self.api_account[1].is_empty()
                                        && !self.api_account[2].is_empty(),
                                    egui::Button::new(tr("Save API account")),
                                )
                                .clicked()
                            {
                                let [ref user, ref key, ref secret] = self.api_account;
                                self.message = session
                                    .save_api_account(user, key, secret)
                                    .err()
                                    .unwrap_or_else(|| tr("API account saved.").into());
                            }
                        });
                    });
                }
            });
            card(ui, |ui| {
                style::section(ui, tr("Language"));
                if let Err(e) = crate::setup::language_picker(ui) {
                    self.message = e;
                }
                ui.add_space(style::SPACE_SM);
                if ui.button(tr("Run setup wizard again")).clicked() {
                    self.open_setup = true;
                }
            });
            card(ui, |ui| update.show(ui, self.pending.is_none() && self.draft.is_none()));
        });
    }

    /// Connection fields, certificate trust and sign-in; shared by Settings and the setup wizard.
    pub fn connection_form(&mut self, ui: &mut Ui, installing: bool) {
        style::section(ui, tr("Connection"));
        let idle = self.pending.is_none() && self.draft.is_none() && !installing;
        ui.add_enabled_ui(idle, |ui| {
            ui.horizontal(|ui| {
                if ui
                    .selectable_label(!self.remote_mode, tr("Direct appliance"))
                    .clicked()
                    && self.remote_mode
                {
                    self.remote_mode = false;
                    self.password.clear();
                    self.cookie.clear();
                    self.remote_login_password.clear();
                    let saved = crate::profile::Saved::load();
                    self.address = saved
                        .as_ref()
                        .map(|s| s.address.clone())
                        .unwrap_or_default();
                    self.certificate = saved.as_ref().and_then(|s| s.certificate.clone());
                    self.user = saved.map(|s| s.username).unwrap_or_default();
                }
                if ui
                    .selectable_label(self.remote_mode, tr("IServ (remote)"))
                    .clicked()
                    && !self.remote_mode
                {
                    self.remote_mode = true;
                    self.password.clear();
                    self.cookie.clear();
                    self.certificate = None;
                    self.remote_login_password.clear();
                    if self.iserv_address.trim().is_empty()
                        && let Some(profile) = remote::Profile::load()
                    {
                        self.iserv_address = profile.iserv_url;
                        if self.device_name.trim().is_empty() {
                            self.device_name = profile.device_name;
                        }
                    }
                }
            });
            ui.add_space(style::SPACE_XS);
        });
        if self.remote_mode {
            self.remote_connection_ui(ui, idle);
            return;
        }
        self.direct_connection_ui(ui, installing);
    }

    fn direct_connection_ui(&mut self, ui: &mut Ui, installing: bool) {
        let idle = self.pending.is_none() && self.draft.is_none() && !installing;
        ui.add_enabled_ui(idle && self.draft.is_none(), |ui| {
            style::form_grid("opnsense-login").show(ui, |ui| {
                ui.label(tr("Appliance URL"));
                field(
                    ui,
                    egui::TextEdit::singleline(&mut self.address)
                        .hint_text(tr("https://tfk-router (port 81 unless given)")),
                );
                ui.end_row();
                ui.label(tr("Username"));
                field(ui, egui::TextEdit::singleline(&mut self.user));
                ui.end_row();
                ui.label(tr("Password"));
                field(
                    ui,
                    egui::TextEdit::singleline(&mut self.password).password(true),
                );
                ui.end_row();
                ui.label(tr("Session cookie (optional)"));
                field(
                    ui,
                    egui::TextEdit::singleline(&mut self.cookie).password(true),
                );
                ui.end_row();
                ui.label(tr("Certificate trust"));
                ui.horizontal(|ui| {
                    let title = self
                        .certificate
                        .as_ref()
                        .and_then(|p| p.file_name())
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or(tr("System trust").into());
                    if ui
                        .button(title)
                        .on_hover_text(tr(
                            "Select a trusted PEM CA, or the exact appliance certificate in DER form",
                        ))
                        .clicked()
                        && let Some(p) = rfd::FileDialog::new()
                            .add_filter(tr("Certificate"), &["pem", "crt", "cer", "der"])
                            .pick_file()
                    {
                        self.certificate = Some(p);
                    }
                    if self.certificate.is_some() && ui.button(tr("Reset")).clicked() {
                        self.certificate = None;
                    }
                    if let Some(pin) = crate::opnsense::normalize_origin(&self.address)
                        .ok()
                        .and_then(|url| crate::profile::pin_file(&url))
                        .filter(|p| p.exists())
                        && ui
                            .add(style::danger_button(tr("Forget trusted certificate")))
                            .clicked()
                    {
                        self.message = std::fs::remove_file(pin).map_or_else(
                            |e| trf("Could not forget certificate: {}", &[&e]),
                            |()| tr("Trusted certificate forgotten.").into(),
                        );
                    }
                });
                ui.end_row();
            });
            ui.checkbox(
                &mut self.remember,
                tr("Remember this connection in the OS credential store"),
            );
            let mut trusted = false;
            if let Some((origin, der)) = &self.untrusted {
                // A pin already on disk means the appliance now presents a different certificate.
                let changed = crate::profile::pin_file(origin).is_some_and(|p| p.exists());
                if changed {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        tr("The appliance certificate changed. Only trust it if you renewed the certificate."),
                    );
                }
                ui.label(trf(
                    if changed {
                        "New certificate, SHA-256 fingerprint {}"
                    } else {
                        "Untrusted certificate, SHA-256 fingerprint {}"
                    },
                    &[&crate::pin::fingerprint(der)],
                ));
                let trust = if changed {
                    style::danger_button(tr("Replace trusted certificate"))
                } else {
                    style::primary_button(tr("Trust this appliance"))
                };
                if ui
                    .add(trust)
                    .on_hover_text(tr(
                        "Compare the fingerprint with the appliance before trusting it",
                    ))
                    .clicked()
                {
                    let saved = crate::profile::pin_file(origin)
                        .ok_or_else(|| tr("No application data directory").to_owned())
                        .and_then(|path| {
                            std::fs::create_dir_all(path.parent().unwrap())
                                .and_then(|()| std::fs::write(&path, der))
                                .map_err(|e| trf("Could not save certificate: {}", &[&e]))
                        });
                    match saved {
                        Ok(()) => trusted = true,
                        Err(e) => self.message = e,
                    }
                }
            }
            if trusted
                || ui
                    .add_enabled(
                        !self.address.trim().is_empty()
                            && ((!self.user.trim().is_empty() && !self.password.is_empty())
                                || !self.cookie.is_empty()),
                        style::primary_button(tr("Sign in")),
                    )
                    .clicked()
            {
                // Show the port the sign-in will use; an explicit :443 stays as typed.
                if let Ok(url) = crate::opnsense::normalize_origin(&self.address)
                    && url.port().is_some()
                {
                    self.address = url.origin().ascii_serialization();
                }
                self.untrusted = None;
                let address = self.address.clone();
                let user = self.user.clone();
                let password = std::mem::take(&mut self.password);
                let ca = self.certificate.clone();
                let remember = self.remember && !password.is_empty();
                let cookie = std::mem::take(&mut self.cookie);
                self.run(ui.ctx().clone(), tr("Signing in…"), move || {
                    let session = match Session::authenticate(
                        &address,
                        &user,
                        &password,
                        ca.as_deref(),
                        &cookie,
                    ) {
                        Ok(session) => session,
                        Err(crate::opnsense::LoginError::Untrusted(origin, der)) => {
                            return Ok(Reply::Untrusted {
                                origin,
                                der,
                                password,
                                cookie,
                            });
                        }
                        Err(e) => return Err(e.to_string()),
                    };
                    if remember {
                        crate::profile::Saved::remember(&address, &user, &password, ca)?;
                    }
                    let _ = crate::profile::remove_own("server.json");
                    Ok(Self::connected(Backend::Direct(session)))
                });
            }
        });
        if let Some(Backend::Direct(session)) = self.session.clone() {
            ui.add_space(style::SPACE_SM);
            ui.add_enabled_ui(!self.busy() && !installing, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.button(tr("Discover API account")).clicked() {
                        self.run(ui.ctx().clone(), tr("Checking API account…"), move || {
                            session.discover_api_account().map(Reply::Notice)
                        });
                    }
                    if ui.add(style::danger_button(tr("Disconnect"))).clicked() {
                        self.disconnect();
                    }
                });
            });
        }
    }

    fn remote_connection_ui(&mut self, ui: &mut Ui, idle: bool) {
        ui.label(
            RichText::new(tr(
                "Use TFK Manager through an IServ instance. The app does not need direct access to the appliance.",
            ))
            .color(style::MUTED),
        );
        style::section(ui, tr("IServ connection"));
        ui.add_enabled_ui(idle, |ui| {
            style::form_grid("iserv-connection").show(ui, |ui| {
                ui.label(tr("IServ address"));
                field(
                    ui,
                    egui::TextEdit::singleline(&mut self.iserv_address).hint_text(tr(
                        "https://iserv.schule.de or https://iserv.schule.de/tfk-manager",
                    )),
                );
                ui.end_row();
                ui.label(tr("Device name"));
                field(
                    ui,
                    egui::TextEdit::singleline(&mut self.device_name).hint_text(tr("e.g. MacBook Air")),
                );
                ui.end_row();
            });
            ui.label(
                RichText::new(tr(
                    "Enter the IServ address with or without the /tfk-manager package path.",
                ))
                .small()
                .color(style::MUTED),
            );
            ui.label(
                RichText::new(tr("If no package path is given, /tfk-manager is added."))
                    .small()
                    .color(style::MUTED),
            );
            ui.label(
                RichText::new(tr(
                    "Optional name shown in IServ under Devices; leave empty to use Gerät.",
                ))
                .small()
                .color(style::MUTED),
            );
            ui.add_space(style::SPACE_XS);
            let paired_session = self.session.as_ref().is_some_and(Backend::is_remote);
            let has_profile = paired_session || remote::Profile::load().is_some();
            ui.horizontal_wrapped(|ui| {
                if ui.button(tr("Check IServ connection")).clicked() {
                    self.remote_check(ui.ctx().clone());
                }
                let pair_label = if has_profile {
                    tr("Pair again")
                } else {
                    tr("Pair")
                };
                if ui
                    .add_enabled(
                        !self.iserv_address.trim().is_empty(),
                        style::primary_button(pair_label),
                    )
                    .clicked()
                {
                    self.remote_pair(ui.ctx().clone());
                }
            });
        });
        if self.remote_status == RemoteStatus::Pairing && self.pending.is_some() {
            ui.horizontal_wrapped(|ui| {
                style::loading(ui, tr("Pairing…"));
                if self.pairing_cancel.is_some() && ui.button(tr("Cancel")).clicked() {
                    self.remote_cancel_pairing();
                }
                ui.label(
                    RichText::new(tr(
                        "The pairing page opens in the browser. Sign in to IServ there and choose “Pair”.",
                    ))
                    .small()
                    .color(style::MUTED),
                );
            });
        }
        ui.label(
            RichText::new(tr(
                "Pairing opens IServ in a secure browser session. After confirmation, this device can use TFK Manager remotely with your OPNsense account.",
            ))
            .small()
            .color(style::MUTED),
        );
        ui.label(
            RichText::new(tr(
                "Sign-in is handled by IServ; OPNsense credentials are only sent to IServ.",
            ))
            .small()
            .color(style::MUTED),
        );
        if self.remote_status == RemoteStatus::RemoteDisabled
            || self
                .remote_meta
                .as_ref()
                .is_some_and(|m| !m.remote_enabled)
        {
            ui.label(
                RichText::new(tr(
                    "The remote API is currently disabled. Devices can only be paired again once TfkmanagerRemoteEnabled = 1 is set and iservchk has been run.",
                ))
                .color(style::WARNING),
            );
            ui.label(
                RichText::new(tr(
                    "An administrator must enable TfkmanagerRemoteEnabled under Administration > Settings > Module: TFK Manager and run iservchk.",
                ))
                .small()
                .color(style::MUTED),
            );
        }
        let kind = match self.remote_status {
            RemoteStatus::Ready => Kind::Success,
            RemoteStatus::Pairing
            | RemoteStatus::Bootstrapping
            | RemoteStatus::OpnsenseLoginRequired
            | RemoteStatus::SessionChecking
            | RemoteStatus::Reconnecting
            | RemoteStatus::RefreshingSession => Kind::Warning,
            RemoteStatus::RemoteDisabled | RemoteStatus::AccessDenied | RemoteStatus::NetworkError => {
                Kind::Danger
            }
            _ => Kind::Neutral,
        };
        ui.horizontal_wrapped(|ui| {
            style::status_chip(
                ui,
                kind,
                &trf("IServ remote · {}", &[&self.remote_status.label()]),
            );
            if self.pending.is_some() && self.remote_status != RemoteStatus::Pairing {
                style::loading(ui, &self.message);
            }
        });
        let session_profile = self
            .session
            .as_ref()
            .and_then(Backend::remote)
            .map(|r| r.profile());
        let file_profile = if session_profile.is_none() {
            remote::Profile::load()
        } else {
            None
        };
        let profile = session_profile.or(file_profile);
        if let Some(profile) = &profile {
            style::form_grid("iserv-device").show(ui, |ui| {
                ui.label(tr("IServ instance"));
                ui.label(if profile.instance.is_empty() {
                    &profile.iserv_url
                } else {
                    &profile.instance
                });
                ui.end_row();
                if !profile.iserv_user.is_empty() {
                    ui.label(tr("IServ user"));
                    ui.label(&profile.iserv_user);
                    ui.end_row();
                }
                if !profile.device_name.is_empty() || !profile.device_id.is_empty() {
                    ui.label(tr("This device"));
                    ui.label(&profile.device_name);
                    ui.end_row();
                    if !profile.device_id.is_empty() {
                        ui.label("ID");
                        ui.monospace(&profile.device_id);
                        ui.end_row();
                    }
                }
            });
            ui.label(
                RichText::new(tr(
                    "Paired devices can also be revoked in the IServ web interface under Devices.",
                ))
                .small()
                .color(style::MUTED),
            );
            ui.label(
                RichText::new(tr(
                    "The device list is only available in the IServ web interface.",
                ))
                .small()
                .color(style::MUTED),
            );
            let paired_session = self.session.as_ref().is_some_and(Backend::is_remote);
            ui.add_enabled_ui(idle, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if paired_session && ui.button(tr("Revoke device")).clicked() {
                        self.remote_confirm_revoke = true;
                        self.remote_confirm_unpair = false;
                    }
                    if ui.button(tr("Unpair device")).clicked() {
                        self.remote_confirm_unpair = true;
                        self.remote_confirm_revoke = false;
                    }
                });
            });
            if self.remote_confirm_revoke {
                ui.label(
                    RichText::new(trf(
                        "Really revoke device “{}”? The app will have to be paired again.",
                        &[&profile.device_name],
                    ))
                    .color(style::WARNING),
                );
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            idle,
                            style::danger_button(tr("Revoke device")),
                        )
                        .clicked()
                    {
                        self.remote_confirm_revoke = false;
                        self.remote_revoke(ui.ctx().clone(), false);
                    }
                    if ui.button(tr("Cancel")).clicked() {
                        self.remote_confirm_revoke = false;
                    }
                });
            }
            if self.remote_confirm_unpair {
                ui.label(
                    RichText::new(tr(
                        "Unpair this device? It will no longer be able to access TFK Manager through IServ.",
                    ))
                    .color(style::WARNING),
                );
                ui.label(
                    RichText::new(tr(
                        "Unpairing revokes this device's access on IServ and deletes its tokens from the keychain.",
                    ))
                    .small()
                    .color(style::MUTED),
                );
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(idle, style::danger_button(tr("Unpair device")))
                        .clicked()
                    {
                        self.remote_confirm_unpair = false;
                        if self.session.as_ref().is_some_and(Backend::is_remote) {
                            self.remote_revoke(ui.ctx().clone(), true);
                        } else {
                            let _ = remote::Profile::remove();
                            self.remote_status = RemoteStatus::Unpaired;
                            self.message = tr("Device unpaired.").into();
                        }
                    }
                    if ui.button(tr("Cancel")).clicked() {
                        self.remote_confirm_unpair = false;
                    }
                });
            }
        }
        let Some(Backend::Remote(remote)) = self.session.clone() else {
            return;
        };
        let op = remote.opnsense();
        let prompt = remote.login_prompt();
        style::section(ui, tr("OPNsense sign-in"));
        let mut connected_view = false;
        if !op.connected || prompt.is_some() {
            if !op.connected {
                ui.label(RichText::new(tr("Not signed in to OPNsense.")).color(style::MUTED));
            }
            if self.remote_login_user.is_empty()
                && let Some(user) = prompt
                    .as_ref()
                    .and_then(|p| p.username.clone())
                    .or_else(|| op.username.clone())
            {
                self.remote_login_user = user;
            }
            if let Some(p) = &prompt {
                let message = p.reason.message();
                if !message.is_empty() {
                    style::error_banner(ui, &message);
                } else if !p.detail.is_empty() {
                    ui.label(RichText::new(&p.detail).color(style::WARNING));
                }
            }
            ui.add_enabled_ui(idle, |ui| {
                style::form_grid("remote-opnsense-login-form").show(ui, |ui| {
                    ui.label(tr("Username"));
                    field(ui, egui::TextEdit::singleline(&mut self.remote_login_user));
                    ui.end_row();
                    ui.label(tr("Password"));
                    field(
                        ui,
                        egui::TextEdit::singleline(&mut self.remote_login_password).password(true),
                    );
                    ui.end_row();
                });
                ui.label(
                    RichText::new(tr(
                        "The credentials are stored encrypted for this IServ account and used for automatic sign-in to OPNsense.",
                    ))
                    .small()
                    .color(style::MUTED),
                );
                ui.label(
                    RichText::new(tr(
                        "The password is only sent to IServ and is not stored on this device.",
                    ))
                    .small()
                    .color(style::MUTED),
                );
                ui.horizontal_wrapped(|ui| {
                    if ui.add(style::primary_button(tr("Sign in"))).clicked() {
                        self.remote_login_action(ui.ctx().clone());
                    }
                    if op.saved
                        && ui
                            .button(tr("Connect with saved credentials"))
                            .clicked()
                    {
                        self.remote_connect_saved(ui.ctx().clone());
                    }
                });
            });
        } else {
            connected_view = true;
            if let Some(user) = &op.username {
                ui.label(trf("Signed in as {}", &[user]));
            } else {
                ui.label(RichText::new(tr("Connected to OPNsense")).color(style::MUTED));
            }
            ui.add_enabled_ui(idle, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.button(tr("Disconnect")).clicked() {
                        self.remote_disconnect(ui.ctx().clone());
                    }
                });
            });
        }
        if op.saved {
            if connected_view {
                ui.label(
                    RichText::new(tr(
                        "Disconnecting ends only this device's OPNsense session; saved credentials are kept.",
                    ))
                    .small()
                    .color(style::MUTED),
                );
            }
            ui.label(
                RichText::new(tr(
                    "Saved credentials apply to this IServ account in the web interface and on other paired devices as well.",
                ))
                .small()
                .color(style::MUTED),
            );
            ui.add_enabled_ui(idle, |ui| {
                if ui
                    .add(style::danger_button(tr("Delete saved credentials")))
                    .clicked()
                {
                    self.remote_confirm_forget = true;
                }
            });
        }
        if self.remote_confirm_forget {
            ui.label(RichText::new(tr("Delete credentials")).strong());
            ui.label(
                RichText::new(tr(
                    "Really delete the saved OPNsense credentials for this IServ account? Automatic sign-in will no longer be possible, and other paired devices will be signed out.",
                ))
                .color(style::WARNING),
            );
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        idle,
                        style::danger_button(tr("Delete saved credentials")),
                    )
                    .clicked()
                {
                    self.remote_confirm_forget = false;
                    self.remote_forget(ui.ctx().clone());
                }
                if ui.button(tr("Cancel")).clicked() {
                    self.remote_confirm_forget = false;
                }
            });
        }
    }
}
