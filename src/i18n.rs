use std::collections::HashMap;
use std::fs;
use std::sync::{OnceLock, RwLock};

use crate::storage;

const BUILTIN_EN: &str = include_str!("../assets/locales/en.json");
const BUILTIN_RU: &str = include_str!("../assets/locales/ru.json");

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocaleInfo {
    pub code: String,
    pub name: String,
}

struct LocaleStore {
    locales: HashMap<String, HashMap<String, String>>,
    order: Vec<LocaleInfo>,
    active_code: String,
}

fn parse_locale_json(raw: &str) -> Option<(String, HashMap<String, String>)> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = val.as_object()?;
    let mut map = HashMap::with_capacity(obj.len());
    let mut name = String::new();
    for (k, v) in obj {
        if let Some(s) = v.as_str() {
            if k == "_name" {
                name = s.trim().to_string();
            } else {
                map.insert(k.clone(), s.to_string());
            }
        }
    }
    Some((name, map))
}

fn load_store() -> LocaleStore {
    let mut locales = HashMap::new();
    let mut order = Vec::new();

    for (code, raw) in [("en", BUILTIN_EN), ("ru", BUILTIN_RU)] {
        if let Some((name, map)) = parse_locale_json(raw) {
            let display = if name.is_empty() {
                code.to_string()
            } else {
                name
            };
            order.push(LocaleInfo {
                code: code.to_string(),
                name: display,
            });
            locales.insert(code.to_string(), map);
        }
    }

    // Load user/community custom locales from $XDG_CONFIG_HOME/animeshield/locales/*.json
    let custom_dir = storage::app_data_dir().join("locales");
    if let Ok(entries) = fs::read_dir(custom_dir) {
        let mut custom_paths: Vec<_> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
            .collect();
        custom_paths.sort();
        for path in custom_paths {
            let Some(code) = path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            if let Some((name, map)) = parse_locale_json(&raw) {
                let display = if name.is_empty() {
                    code.clone()
                } else {
                    name
                };
                if let Some(existing) = order.iter_mut().find(|l| l.code == code) {
                    existing.name = display;
                } else {
                    order.push(LocaleInfo {
                        code: code.clone(),
                        name: display,
                    });
                }
                locales.insert(code, map);
            }
        }
    }

    let detected = detect_system_locale();
    let active_code = if locales.contains_key(&detected) {
        detected
    } else {
        "en".to_string()
    };

    LocaleStore {
        locales,
        order,
        active_code,
    }
}

fn store() -> &'static RwLock<LocaleStore> {
    static STORE: OnceLock<RwLock<LocaleStore>> = OnceLock::new();
    STORE.get_or_init(|| RwLock::new(load_store()))
}

fn parse_lang_tag(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("c") || t.eq_ignore_ascii_case("posix") {
        return None;
    }
    let code = t
        .split(['_', '-', '.', '@', ':'])
        .next()?
        .trim()
        .to_ascii_lowercase();
    if code.is_empty() || code.eq("c") || code.eq("posix") {
        None
    } else {
        Some(code)
    }
}

pub fn detect_system_locale() -> String {
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(var)
            && let Some(code) = parse_lang_tag(&val)
        {
            return code;
        }
    }
    "en".to_string()
}

pub fn init(saved_lang: Option<&str>) {
    set_language(saved_lang);
}

pub fn set_language(saved_lang: Option<&str>) {
    let mut guard = store().write().unwrap_or_else(|e| e.into_inner());
    let target = match saved_lang.map(str::trim).filter(|s| !s.is_empty() && *s != "auto") {
        Some(code) => code.to_ascii_lowercase(),
        None => detect_system_locale(),
    };
    if guard.locales.contains_key(&target) {
        guard.active_code = target;
    } else {
        guard.active_code = "en".to_string();
    }
}

pub fn available_locales() -> Vec<LocaleInfo> {
    store()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .order
        .clone()
}

pub fn tr(key: &str) -> String {
    let guard = store().read().unwrap_or_else(|e| e.into_inner());
    if let Some(map) = guard.locales.get(&guard.active_code)
        && let Some(v) = map.get(key)
    {
        return v.clone();
    }
    if let Some(map) = guard.locales.get("en")
        && let Some(v) = map.get(key)
    {
        return v.clone();
    }
    if let Some(map) = guard.locales.get("ru")
        && let Some(v) = map.get(key)
    {
        return v.clone();
    }
    key.to_string()
}

pub fn tr_owned_fmt(key: &str, placeholder: &str, val: &str) -> String {
    tr(key).replace(placeholder, val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn builtin_locales_are_valid_and_have_matching_keys() {
        let (en_name, en_map) = parse_locale_json(BUILTIN_EN).expect("en.json invalid");
        let (ru_name, ru_map) = parse_locale_json(BUILTIN_RU).expect("ru.json invalid");
        assert_eq!(en_name, "English");
        assert_eq!(ru_name, "Русский");
        let en_keys: HashSet<&String> = en_map.keys().collect();
        let ru_keys: HashSet<&String> = ru_map.keys().collect();
        let missing_in_ru: Vec<_> = en_keys.difference(&ru_keys).collect();
        let missing_in_en: Vec<_> = ru_keys.difference(&en_keys).collect();
        assert!(missing_in_ru.is_empty(), "Missing in ru.json: {missing_in_ru:?}");
        assert!(missing_in_en.is_empty(), "Missing in en.json: {missing_in_en:?}");
    }

    #[test]
    fn parses_system_lang_tags() {
        assert_eq!(parse_lang_tag("ru_RU.UTF-8").as_deref(), Some("ru"));
        assert_eq!(parse_lang_tag("en-US").as_deref(), Some("en"));
        assert_eq!(parse_lang_tag("C"), None);
        assert_eq!(parse_lang_tag("POSIX"), None);
        assert_eq!(parse_lang_tag(""), None);
    }
}
