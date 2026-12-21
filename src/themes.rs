pub struct ThemePreset {
    pub id: &'static str,
    pub name: &'static str,
    pub bytes: &'static [u8],
    pub thumb_bytes: &'static [u8],
}

macro_rules! theme_preset {
    ($id:literal, $name:literal) => {
        ThemePreset {
            id: $id,
            name: $name,
            bytes: include_bytes!(concat!("../assets/themes/", $id, ".jpg")),
            thumb_bytes: include_bytes!(concat!("../assets/themes/thumbs/", $id, ".jpg")),
        }
    };
}

pub const THEMES: &[ThemePreset] = &[
    theme_preset!("neon_cocktail", "Неоновый коктейль"),
    theme_preset!("evening_rest", "Вечерний отдых"),
    theme_preset!("crimson_velvet", "Алый бархат"),
    theme_preset!("crimson_fox", "Алая лисица"),
    theme_preset!("snow_kitsune", "Снежная кицунэ"),
    theme_preset!("golden_sparks", "Золотые искры"),
    theme_preset!("night_alley", "Ночная улочка"),
    theme_preset!("violet_midnight", "Фиолетовая полночь"),
    theme_preset!("morning_coffee", "Утренний кофе"),
    theme_preset!("sunlit_studio", "Солнечная студия"),
    theme_preset!("autumn_forest", "Осенний лес"),
    theme_preset!("quiet_room", "Тихая комната"),
    theme_preset!("night_pool", "Ночной бассейн"),
    theme_preset!("golden_hour", "Золотой час"),
    theme_preset!("lunar_elf", "Лунная эльфийка"),
    theme_preset!("mountain_shrine", "Горное святилище"),
    theme_preset!("snowy_night", "Снежная ночь"),
    theme_preset!("cloud_temple", "Облачный храм"),
    theme_preset!("night_station", "Ночная станция"),
    theme_preset!("misty_mountains", "Туманные горы"),
    theme_preset!("blue_haze", "Синяя дымка"),
    theme_preset!("sea_breeze", "Морской бриз"),
    theme_preset!("temple_lanterns", "Фонари храма"),
    theme_preset!("northern_hills", "Северные холмы"),
    theme_preset!("moonlit_sakura", "Лунная сакура"),
    theme_preset!("snow_veil", "Снежная вуаль"),
    theme_preset!("rainy_morning", "Дождливое утро"),
];

pub fn find_theme(id: &str) -> Option<&'static ThemePreset> {
    THEMES.iter().find(|t| t.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn themes_has_27_unique_presets() {
        assert_eq!(THEMES.len(), 27);
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        for t in THEMES {
            assert!(!t.id.is_empty());
            assert!(!t.name.is_empty());
            assert!(ids.insert(t.id), "duplicate theme id: {}", t.id);
            assert!(names.insert(t.name), "duplicate theme name: {}", t.name);
            assert_eq!(find_theme(t.id).map(|x| x.name), Some(t.name));
        }
        assert!(find_theme("nonexistent").is_none());
    }

    #[test]
    fn embedded_theme_images_are_valid_jpegs() {
        for t in THEMES {
            assert!(!t.bytes.is_empty(), "empty image for {}", t.id);
            assert!(!t.thumb_bytes.is_empty(), "empty thumb for {}", t.id);
            assert_eq!(
                image::guess_format(t.bytes).ok(),
                Some(image::ImageFormat::Jpeg),
                "invalid image format for {}",
                t.id
            );
            assert_eq!(
                image::guess_format(t.thumb_bytes).ok(),
                Some(image::ImageFormat::Jpeg),
                "invalid thumb format for {}",
                t.id
            );
        }
    }
}
