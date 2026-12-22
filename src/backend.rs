use crate::{
    conversion::{Change, Snapshot},
    opnsense::{Dynamic, Session, WriteFailure},
    remote::Remote,
};
use serde_json::{Value, json};
#[allow(unused_imports)]
use crate::i18n::{tr, trf};

#[derive(Clone)]
pub enum Backend {
    Direct(Session),
    Remote(Remote),
}
impl Backend {
    pub fn is_remote(&self) -> bool {
        matches!(self, Self::Remote(_))
    }
    pub fn remote(&self) -> Option<&Remote> {
        match self {
            Self::Remote(remote) => Some(remote),
            Self::Direct(_) => None,
        }
    }
    /// Which networks this school's router has, in the order of `VLANS`.
    pub fn available(&self) -> [bool; crate::opnsense::VLANS.len()] {
        match self {
            Self::Direct(s) => s.networks().ifaces.map(|i| i.is_some()),
            Self::Remote(r) => r.available(),
        }
    }
    pub fn writable(&self) -> bool {
        match self {
            Self::Direct(_) => true,
            Self::Remote(remote) => remote.has_tokens(),
        }
    }
    pub fn reservation_snapshot(&self) -> Result<Snapshot, String> {
        match self {
            Self::Direct(s) => s.reservation_snapshot(),
            // Remote leases are fetched through leases/refresh and stored by the appliance.
            Self::Remote(_) => Err(tr("Unexpected IServ response. Check the IServ address.").into()),
        }
    }
    pub fn dynamic_leases(&self) -> Result<Vec<Dynamic>, String> {
        match self {
            Self::Direct(s) => s.dynamic_leases(),
            Self::Remote(_) => Err(tr("Unexpected IServ response. Check the IServ address.").into()),
        }
    }
    pub fn apply(&self, c: &Change, _from_dynamic: bool) -> Result<(), WriteFailure> {
        match self {
            Self::Direct(s) => s.apply_reservation(c),
            // Remote writes use batch/prepare + batch/run or leases/move/apply.
            Self::Remote(_) => Err(WriteFailure::Rejected(
                tr("Unexpected IServ response. Check the IServ address.").into(),
            )),
        }
    }

    pub fn services_list(&self) -> Result<Value, String> {
        match self {
            Self::Direct(s) => s.services(),
            Self::Remote(r) => r.services_list().map_err(|e| e.user_message()),
        }
    }
    pub fn syslog_probe(&self, log: &str) -> Result<Value, String> {
        match self {
            Self::Direct(s) => {
                let body = json!({"current": 1, "rowCount": 1, "severity": "", "searchPhrase": ""});
                s.system_log(log, &body)
            }
            Self::Remote(r) => r.syslog_probe(log).map_err(|e| e.user_message()),
        }
    }
    pub fn syslog_read(
        &self,
        log: &str,
        page: usize,
        count: usize,
        severity: &str,
        search: &str,
    ) -> Result<Value, String> {
        match self {
            Self::Direct(s) => {
                let phrase = if matches!(log, "filter" | "firewall") {
                    ""
                } else {
                    search.trim()
                };
                let body = json!({
                    "current": page.max(1),
                    "rowCount": count.clamp(1, 500),
                    "severity": severity,
                    "searchPhrase": phrase,
                });
                s.system_log(log, &body)
            }
            Self::Remote(r) => {
                let phrase = if matches!(log, "filter" | "firewall") {
                    ""
                } else {
                    search.trim()
                };
                r.syslog_read(&json!({
                    "log": log,
                    "page": page.max(1),
                    "count": count.clamp(1, 500),
                    "severity": severity,
                    "search": phrase,
                }))
                .map_err(|e| e.user_message())
            }
        }
    }
}
