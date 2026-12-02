//! UI translation. English literals are the keys; `de` holds the German text.
//! Only display text goes through here: VLAN labels, CSV headers, values compared in code
//! and text returned by OPNsense stay unchanged.
use std::fmt::Display;
use std::sync::atomic::{AtomicBool, Ordering};

// Tests assert English text, so they run untranslated.
static GERMAN: AtomicBool = AtomicBool::new(!cfg!(test));

pub fn german() -> bool {
    GERMAN.load(Ordering::Relaxed)
}
pub fn set_german(on: bool) {
    GERMAN.store(on, Ordering::Relaxed);
}
/// Restore the saved language; German unless the user picked English.
pub fn load() {
    let saved = crate::profile::read_own("language.json");
    set_german(saved.and_then(|v| v["german"].as_bool()).unwrap_or(true));
}
pub fn save() -> Result<(), String> {
    crate::profile::write("language.json", &serde_json::json!({"german": german()}))
}

/// Translate display text. Keys come from `de.txt`; unknown text is shown as given.
pub fn tr(en: &str) -> &str {
    if german() { de(en).unwrap_or(en) } else { en }
}

/// Translate a template, then fill each `{}` in order.
pub fn trf(en: &str, args: &[&dyn Display]) -> String {
    fill(tr(en), args)
}
fn fill(template: &str, args: &[&dyn Display]) -> String {
    let mut out = String::new();
    let mut parts = template.split("{}");
    out.push_str(parts.next().unwrap_or_default());
    for (i, part) in parts.enumerate() {
        if let Some(a) = args.get(i) {
            out.push_str(&a.to_string());
        }
        out.push_str(part);
    }
    out
}

/// `English<TAB>German` per line; `#` starts a comment line.
fn de(en: &str) -> Option<&'static str> {
    static TABLE: std::sync::OnceLock<std::collections::HashMap<&str, &str>> =
        std::sync::OnceLock::new();
    TABLE
        .get_or_init(|| {
            include_str!("de.txt")
                .lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| l.split_once('\t'))
                .collect()
        })
        .get(en)
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_translated_literal_has_german_text() {
        let calls = regex::Regex::new(r#"\btrf?\(\s*"((?:[^"\\]|\\.)*)""#).unwrap();
        let mut missing = Vec::new();
        for entry in std::fs::read_dir("src").unwrap() {
            let path = entry.unwrap().path();
            if path.ends_with("i18n.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for c in calls.captures_iter(&text) {
                let key = c[1].replace("\\\"", "\"").replace("\\n", "\n");
                if de(&key).is_none() {
                    missing.push(format!("{}: {key}", path.display()));
                }
            }
        }
        assert!(missing.is_empty(), "Missing German text:\n{}", missing.join("\n"));
    }
    #[test]
    fn templates_fill_in_order_and_fall_back_to_english() {
        let de = de("{} of {} addresses in use ({}%)").unwrap();
        assert_eq!(fill(de, &[&3, &10, &30]), "3 von 10 Adressen belegt (30 %)");
        assert_eq!(tr("not a key"), "not a key");
    }
}
