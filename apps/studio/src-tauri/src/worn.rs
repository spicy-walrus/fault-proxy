//! What the window wears: a mood for all of it, an edition for the brand. Kept here and not by the page, as the menu bar is there without a window.

use std::path::PathBuf;

use tauri::{State, Theme};

/// As look.css and look.ts name them.
const DARK: [&str; 8] = ["dark", "navy", "terminal", "dusk", "contrast", "tokyo", "graphite", "rust"];
const LIGHT: [&str; 4] = ["cream", "citrus", "paper", "sunset"];
pub const EDITIONS: [(&str, [u8; 3]); 4] = [("orange", [255, 159, 28]), ("lemon", [255, 212, 59]), ("lime", [139, 209, 47]), ("grapefruit", [255, 98, 72])];

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
pub struct Look {
    mood: String,
    edition: String,
}

/// The file with its two words.
pub struct Worn(PathBuf);

impl Worn {
    pub fn open(folder: &std::path::Path) -> Self {
        Self(folder.join("look"))
    }

    /// None: nothing was chosen yet, or what is there is no look. Then the first of each is worn.
    fn kept(&self) -> Option<Look> {
        let text = std::fs::read_to_string(&self.0).ok()?;
        let (mood, edition) = text.trim().split_once(' ')?;
        let look = Look { mood: mood.into(), edition: edition.into() };
        look.known().then_some(look)
    }

    /// The edition's colour, for the menu bar.
    pub fn brand(&self) -> [u8; 3] {
        let edition = self.kept().map(|look| look.edition);
        EDITIONS.iter().find(|(name, _)| Some(*name) == edition.as_deref()).map_or(EDITIONS[0].1, |(_, colour)| *colour)
    }

    /// The title bar goes with the mood.
    pub fn theme(&self) -> Theme {
        if self.kept().is_some_and(|look| LIGHT.contains(&look.mood.as_str())) { Theme::Light } else { Theme::Dark }
    }

    fn keep(&self, look: &Look) -> bool {
        look.known() && self.0.parent().is_none_or(|folder| std::fs::create_dir_all(folder).is_ok()) && std::fs::write(&self.0, format!("{} {}\n", look.mood, look.edition)).is_ok()
    }
}

impl Look {
    fn known(&self) -> bool {
        DARK.iter().chain(&LIGHT).any(|m| *m == self.mood) && EDITIONS.iter().any(|(e, _)| *e == self.edition)
    }
}

#[tauri::command]
pub fn look_kept(worn: State<'_, Worn>) -> Option<Look> {
    worn.kept()
}

/// Whether the next start has it too.
#[tauri::command]
pub fn look_keep(look: Look, worn: State<'_, Worn>, window: tauri::Window) -> bool {
    let kept = worn.keep(&look);
    let _ = window.set_theme(Some(worn.theme()));
    kept
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_look_is_there_after_the_next_start_and_a_damaged_one_is_none() {
        let folder = std::env::temp_dir().join(format!("studio-look-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let look = |mood: &str, edition: &str| Look { mood: mood.into(), edition: edition.into() };
        assert_eq!((Worn::open(&folder).kept(), Worn::open(&folder).brand(), Worn::open(&folder).theme()), (None, [255, 159, 28], Theme::Dark), "at first");
        assert!(Worn::open(&folder).keep(&look("cream", "lime")));
        assert_eq!((Worn::open(&folder).kept(), Worn::open(&folder).brand(), Worn::open(&folder).theme()), (Some(look("cream", "lime")), [139, 209, 47], Theme::Light));
        assert!(!Worn::open(&folder).keep(&look("mint", "lime")) && !Worn::open(&folder).keep(&look("cream", "")), "one that nobody can wear isn't kept");
        assert_eq!(Worn::open(&folder).kept(), Some(look("cream", "lime")));
        for damaged in ["", "cream", "cream lime more", "\u{0}\u{1} x", "lime cream"] {
            std::fs::write(folder.join("look"), damaged).unwrap();
            assert_eq!(Worn::open(&folder).kept(), None, "{damaged:?}");
        }
        std::fs::remove_dir_all(&folder).unwrap();
        std::fs::write(&folder, "").unwrap(); // no folder can be made here
        assert!(!Worn::open(&folder).keep(&look("cream", "lime")));
        std::fs::remove_file(&folder).unwrap();
    }

    #[test]
    fn it_knows_those_that_the_page_has() {
        let css = include_str!("../../src/look.css");
        for (edition, [r, g, b]) in EDITIONS {
            assert!(css.contains(&format!("[data-edition=\"{edition}\"] {{ --brand: #{r:02x}{g:02x}{b:02x}; }}")), "{edition}");
        }
        let light = css.lines().find(|l| l.starts_with(":is(")).unwrap();
        assert!(LIGHT.iter().all(|m| light.contains(m)) && !DARK.iter().any(|m| light.contains(m)));
        for (what, names) in [("mood", [&DARK[..], &LIGHT[..]].concat()), ("edition", EDITIONS.map(|(e, _)| e).to_vec())] {
            for name in &names {
                assert!(css.contains(&format!("[data-{what}=\"{name}\"] {{")), "{name}");
            }
            assert_eq!(css.lines().filter(|l| l.contains(&format!("[data-{what}=\"")) && l.ends_with('}')).count(), names.len());
        }
    }
}
