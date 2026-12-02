use crate::appliance::{Appliance, Reply};
use crate::backend::{Backend, Proxy};
use crate::opnsense::Session;
use crate::style::{self, card, field};
use eframe::egui::{self, Ui};
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

impl Appliance {
    pub fn settings(&mut self, ui: &mut Ui, update: &mut crate::update::Update) {
        let connected = if self.session.is_some() {
            trf(
                "Connected to {} as {}",
                &[&self.active_address, &self.active_user],
            )
        } else {
            tr("Connect to an OPNsense appliance or a delegated server.").into()
        };
        style::page_header(ui, tr("Settings"), &connected);
        egui::ScrollArea::vertical().show(ui,|ui|{
            card(ui,|ui|{
                style::section(ui, tr("Connection"));
                ui.add_enabled_ui(self.pending.is_none() && self.draft.is_none() && !update.installing(), |ui| {
                    ui.horizontal(|ui| {
                        if ui
                            .selectable_label(!self.delegated, tr("Direct appliance"))
                            .clicked()
                            && self.delegated
                        {
                            self.delegated = false;
                            self.password.clear();
                            self.proxy_secret.clear();self.cookie.clear();
                            let saved = crate::profile::Saved::load();
                            self.address = saved
                                .as_ref()
                                .map(|s| s.address.clone())
                                .unwrap_or_default();
                            self.certificate = saved.as_ref().and_then(|s| s.certificate.clone());
                            self.user = saved.map(|s| s.username).unwrap_or_default();
                        }
                        if ui
                            .selectable_label(self.delegated, tr("Delegated server"))
                            .clicked()
                            && !self.delegated
                        {
                            self.delegated = true;self.cookie.clear();self.certificate=None;
                            self.password.clear();
                            self.address.clear();
                            self.user.clear();
                            self.proxy_audience = crate::backend::DEFAULT_AUDIENCE.into();
                            if let Some((url, user, audience)) = crate::profile::server() {
                                self.address = url;
                                self.user = user;
                                self.proxy_audience = audience;
                            }
                        }
                    });
                    ui.add_space(style::SPACE_XS);
                    style::form_grid("opnsense-login")
                        .show(ui, |ui| {
                            ui.label(if self.delegated {
                                tr("Server URL")
                            } else {
                                tr("Appliance URL")
                            });
                            field(
                                ui,
                                egui::TextEdit::singleline(&mut self.address)
                                    .hint_text(if self.delegated {"https://server:port"} else {tr("https://firewall (port 81 unless given)")}),
                            );
                            ui.end_row();
                            ui.label(tr("Username"));
                            field(ui, egui::TextEdit::singleline(&mut self.user));
                            ui.end_row();
                            ui.label(tr("Password"));
                            field(ui, egui::TextEdit::singleline(&mut self.password).password(true));
                            ui.end_row();
                            if self.delegated {
                                ui.label(tr("Proxy shared secret"));
                                field(
                                    ui,
                                    egui::TextEdit::singleline(&mut self.proxy_secret).password(true),
                                );
                                ui.end_row();
                                ui.label(tr("Proxy request audience"));
                                field(
                                    ui,
                                    egui::TextEdit::singleline(&mut self.proxy_audience)
                                        .hint_text(crate::backend::DEFAULT_AUDIENCE),
                                );
                                ui.end_row();
                                return;
                            }
                            ui.label(tr("Session cookie (optional)"));field(ui, egui::TextEdit::singleline(&mut self.cookie).password(true));ui.end_row();                            ui.label(tr("Certificate trust"));
                            ui.horizontal(|ui| {
                                let title = self
                                    .certificate
                                    .as_ref()
                                    .and_then(|p| p.file_name())
                                    .map(|s| s.to_string_lossy().to_string())
                                    .unwrap_or(tr("System trust").into());
                                if ui
                                    .button(title)
                                    .on_hover_text(tr("Select a trusted PEM CA, or the exact appliance certificate in DER form"))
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
                                if let Some(pin) = crate::opnsense::normalize_origin(&self.address).ok().and_then(|url| crate::profile::pin_file(&url)).filter(|p| p.exists())
                                    && ui.add(style::danger_button(tr("Forget trusted certificate"))).clicked()
                                {
                                    self.message = std::fs::remove_file(pin).map_or_else(|e| trf("Could not forget certificate: {}", &[&e]), |()| tr("Trusted certificate forgotten.").into());
                                }
                            });
                            ui.end_row();
                        });
                    ui.checkbox(&mut self.remember,tr("Remember this connection in the OS credential store"));
                    let mut trusted = false;
                    if let Some((origin, der)) = &self.untrusted {
                        // A pin already on disk means the appliance now presents a different certificate.
                        let changed = crate::profile::pin_file(origin).is_some_and(|p| p.exists());
                        if changed {
                            ui.colored_label(ui.visuals().warn_fg_color, tr("The appliance certificate changed. Only trust it if you renewed the certificate."));
                        }
                        ui.label(trf(if changed { "New certificate, SHA-256 fingerprint {}" } else { "Untrusted certificate, SHA-256 fingerprint {}" }, &[&crate::pin::fingerprint(der)]));
                        let trust = if changed { style::danger_button(tr("Replace trusted certificate")) } else { style::primary_button(tr("Trust this appliance")) };
                        if ui.add(trust).on_hover_text(tr("Compare the fingerprint with the appliance before trusting it")).clicked() {
                            let saved = crate::profile::pin_file(origin).ok_or_else(|| tr("No application data directory").to_owned()).and_then(|path| {
                                std::fs::create_dir_all(path.parent().unwrap()).and_then(|()| std::fs::write(&path, der)).map_err(|e| trf("Could not save certificate: {}", &[&e]))
                            });
                            match saved {
                                Ok(()) => trusted = true,
                                Err(e) => self.message = e,
                            }
                        }
                    }
                    if trusted || ui
                        .add_enabled(
                            !self.address.trim().is_empty()
                                && ((!self.user.trim().is_empty() && !self.password.is_empty()) || (!self.delegated && !self.cookie.is_empty()))
                                && (!self.delegated || !self.proxy_secret.is_empty()),
                            style::primary_button(tr("Sign in")),
                        )
                        .clicked()
                    {
                        // Show the port the sign-in will use; an explicit :443 stays as typed.
                        if !self.delegated && let Ok(url) = crate::opnsense::normalize_origin(&self.address) && url.port().is_some() {
                            self.address = url.origin().ascii_serialization();
                        }
                        self.untrusted = None;
                        let address = self.address.clone();
                        let user = self.user.clone();
                        let password = std::mem::take(&mut self.password);
                        let ca = self.certificate.clone();
                        let delegated=self.delegated;let remember=self.remember && !password.is_empty();let cookie=std::mem::take(&mut self.cookie);
                        let secret = std::mem::take(&mut self.proxy_secret);
                        let audience = self.proxy_audience.clone();
                        self.run(ui.ctx().clone(), tr("Signing in…"), move || {
                            if delegated {
                                let mut proxy = Proxy::login(&address, &user, &password, secret, &audience)?;
                                if remember { proxy.remember(&user)?; }
                                return Ok(Self::connected(Backend::Delegated(proxy)));
                            }
                            let session = match Session::authenticate(&address,&user,&password,ca.as_deref(),&cookie) {
                                Ok(session) => session,
                                Err(crate::opnsense::LoginError::Untrusted(origin, der)) => return Ok(Reply::Untrusted { origin, der, password, cookie }),
                                Err(e) => return Err(e.to_string()),
                            };
                            if remember { crate::profile::Saved::remember(&address,&user,&password,ca)?; crate::profile::write("server.json", &serde_json::Value::Null)?; }
                            Ok(Self::connected(Backend::Direct(session)))
                        });
                    }
                });
                if let Some(session) = self.session.clone() {
                    ui.add_space(style::SPACE_SM);
                    ui.add_enabled_ui(!self.busy() && !update.installing(), |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if let Backend::Direct(s) = session
                                && ui.button(tr("Discover API account")).clicked()
                            {
                                self.run(ui.ctx().clone(), tr("Checking API account…"), move || {
                                    s.discover_api_account().map(Reply::Notice)
                                });
                            }
                            if ui.add(style::danger_button(tr("Disconnect"))).clicked() {
                                self.disconnect();
                            }
                        });
                    });
                }
            });
            if !self.message.is_empty(){ui.label(&self.message); ui.add_space(style::SPACE_SM);}
            card(ui, |ui| {
            style::section(ui, tr("Lease refresh"));
            ui.checkbox(&mut self.auto_refresh,tr("Automatically refresh leases"));
            if let Some(Backend::Direct(session)) = &self.session {
                ui.collapsing(tr("OPNsense API account"), |ui| {
                    style::form_grid("api-account").show(ui, |ui| {
                        for (i,label) in ["API username", "API key", "API secret"].iter().enumerate() {
                            ui.label(tr(label));
                            field(ui, egui::TextEdit::singleline(&mut self.api_account[i]).password(i > 0));
                            ui.end_row();
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(tr("Load saved account")).clicked() {
                            match session.api_account() {
                                Ok(Some(data)) => self.api_account = data,
                                Ok(None) => self.message = tr("No saved API account.").into(),
                                Err(error) => self.message = error,
                            }
                        }
                        if ui.add_enabled(!self.api_account[1].is_empty() && !self.api_account[2].is_empty(), egui::Button::new(tr("Save API account"))).clicked() {
                            let [ref user,ref key,ref secret] = self.api_account;
                            self.message = session.save_api_account(user,key,secret).err().unwrap_or_else(|| tr("API account saved.").into());
                        }
                    });
                });
            }
            });
            card(ui, |ui| {
                style::section(ui, crate::i18n::tr("Language"));
                let mut german = crate::i18n::german();
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut german, true, "Deutsch");
                    ui.selectable_value(&mut german, false, "English");
                });
                if german != crate::i18n::german() {
                    crate::i18n::set_german(german);
                    if let Err(e) = crate::i18n::save() {
                        self.message = e;
                    }
                }
            });
            card(ui, |ui| update.show(ui, self.pending.is_none() && self.draft.is_none()));
        });
    }
}
