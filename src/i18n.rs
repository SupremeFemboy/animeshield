use std::collections::HashMap;
use std::fs;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{OnceLock, RwLock};

use crate::storage;

const BUILTIN_EN: &str = include_str!("../assets/locales/en.json");
const BUILTIN_RU: &str = include_str!("../assets/locales/ru.json");

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocaleInfo {
    pub code: String,
    pub name: String,
}

type LocaleMap = HashMap<String, &'static str>;

struct LocaleStore {
    locales: HashMap<String, &'static LocaleMap>,
    order: Vec<LocaleInfo>,
    active_code: String,
}

fn leak_str(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

fn parse_locale_json(raw: &str) -> Option<(String, LocaleMap)> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = val.as_object()?;
    let mut map = HashMap::with_capacity(obj.len());
    let mut name = String::new();
    for (k, v) in obj {
        if let Some(s) = v.as_str() {
            if k == "_name" {
                name = s.trim().to_string();
            } else {
                map.insert(k.clone(), leak_str(s.to_string()));
            }
        }
    }
    Some((name, map))
}

fn build_merged_map(
    raw_map: LocaleMap,
    fallback_en: Option<&LocaleMap>,
    fallback_ru: Option<&LocaleMap>,
) -> &'static LocaleMap {
    let mut merged = raw_map;
    if let Some(en) = fallback_en {
        for (k, &v) in en {
            merged.entry(k.clone()).or_insert(v);
        }
    }
    if let Some(ru) = fallback_ru {
        for (k, &v) in ru {
            merged.entry(k.clone()).or_insert(v);
        }
    }
    Box::leak(Box::new(merged))
}

static ACTIVE_MAP: AtomicPtr<LocaleMap> = AtomicPtr::new(std::ptr::null_mut());

fn load_store() -> LocaleStore {
    let mut raw_locales: HashMap<String, LocaleMap> = HashMap::new();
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
            raw_locales.insert(code.to_string(), map);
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
                raw_locales.insert(code, map);
            }
        }
    }

    // Merge fallback keys (en -> ru) once at startup so every lookup in tr() is a single
    // lock-free, allocation-free HashMap lookup returning &'static str.
    let en_clone = raw_locales.get("en").cloned();
    let ru_clone = raw_locales.get("ru").cloned();
    let mut locales: HashMap<String, &'static LocaleMap> =
        HashMap::with_capacity(raw_locales.len());
    for (code, map) in raw_locales {
        let merged = build_merged_map(map, en_clone.as_ref(), ru_clone.as_ref());
        locales.insert(code, merged);
    }

    let detected = detect_system_locale();
    let active_code = if locales.contains_key(&detected) {
        detected
    } else {
        "en".to_string()
    };

    if let Some(&ptr) = locales.get(&active_code) {
        ACTIVE_MAP.store(ptr as *const LocaleMap as *mut LocaleMap, Ordering::Release);
    }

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

fn ensure_active_map() -> &'static LocaleMap {
    let ptr = ACTIVE_MAP.load(Ordering::Acquire);
    if !ptr.is_null() {
        // Safety: ACTIVE_MAP only ever points to a &'static LocaleMap leaked once in load_store().
        return unsafe { &*ptr };
    }
    let guard = store().read().unwrap_or_else(|e| e.into_inner());
    let ptr = ACTIVE_MAP.load(Ordering::Acquire);
    if !ptr.is_null() {
        return unsafe { &*ptr };
    }
    guard
        .locales
        .get(&guard.active_code)
        .or_else(|| guard.locales.get("en"))
        .or_else(|| guard.locales.get("ru"))
        .copied()
        .expect("at least one built-in locale must exist")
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
    let target = match saved_lang
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "auto")
    {
        Some(code) => code.to_ascii_lowercase(),
        None => detect_system_locale(),
    };
    if guard.locales.contains_key(&target) {
        guard.active_code = target;
    } else {
        guard.active_code = "en".to_string();
    }
    if let Some(&ptr) = guard.locales.get(&guard.active_code) {
        ACTIVE_MAP.store(ptr as *const LocaleMap as *mut LocaleMap, Ordering::Release);
    }
}

pub fn available_locales() -> Vec<LocaleInfo> {
    store()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .order
        .clone()
}

/// Lock-free, zero-allocation localization lookup returning a `&'static str`.
#[inline]
pub fn tr(key: &'static str) -> &'static str {
    ensure_active_map().get(key).copied().unwrap_or(key)
}

pub fn tr_owned_fmt(key: &'static str, placeholder: &str, val: &str) -> String {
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
        assert!(
            missing_in_ru.is_empty(),
            "Missing in ru.json: {missing_in_ru:?}"
        );
        assert!(
            missing_in_en.is_empty(),
            "Missing in en.json: {missing_in_en:?}"
        );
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
