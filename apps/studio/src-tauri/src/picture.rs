//! The icon in the menu bar, as a picture: the logo, simpler than the real one, which is too fine at this size. What is so is told by the shape,
//! never by colour alone, and what just happened is drawn into it, never over it.

use std::collections::BTreeSet;

use tauri::image::Image;

use crate::icon::Shows;

/// Armed: a meaning, in every edition.
const ORANGE: [u8; 3] = [255, 159, 28];
const RED: [u8; 3] = [255, 98, 72];
/// On the orange, whatever the menu bar is.
const DEEP: [u8; 3] = [29, 29, 31];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Event {
    Served,
    Blocked,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Picture {
    pub shows: Shows,
    pub event: Option<Event>,
    /// An agent, or a program with a label of its own, changed something, and nobody has looked since.
    pub agent: bool,
    /// The menu bar is dark. None: whoever draws it asks each bar.
    pub dark: Option<bool>,
    /// In one colour, as macOS's own icons, but for what is armed.
    pub plain: bool,
    /// The edition's colour, in the half of the orange.
    pub brand: [u8; 3],
}

/// The shape is in the menu bar's own black or white: that bar lets through the picture behind it, and no other colour is seen on all of them. Colour
/// only fills it.
enum Part {
    Line,
    Faint,
    Brand,
    Orange,
    Deep,
    Red,
}

impl Picture {
    /// Nothing covers up that zesty is gone, or can't be asked.
    fn certain(&self) -> bool {
        !matches!(self.shows, Shows::Off | Shows::Unknown)
    }

    /// macOS colours it, by its shape alone.
    pub fn templated(&self) -> bool {
        !self.certain() || self.plain && !matches!(self.shows, Shows::Armed(_))
    }

    /// What just happened, in words, for whoever doesn't see it.
    pub fn news(&self) -> String {
        let event = match self.event {
            Some(Event::Served) => "zesty just stepped in",
            Some(Event::Blocked) => "A write was just blocked",
            None => "",
        };
        let all = [if self.agent { "An agent, or another program, changed something" } else { "" }, event];
        if self.certain() { all.into_iter().filter(|w| !w.is_empty()).collect::<Vec<_>>().join(". ") } else { String::new() }
    }

    /// What is at this point, from the middle of the icon. It is 22 points high, so each edge here lies between two pixels, on any screen: the
    /// middle is that of a pixel (`sized`), and what is straight ends at a half.
    fn at(&self, x: f64, y: f64) -> Option<Part> {
        let (r, degrees) = (x.hypot(y), y.atan2(x).to_degrees());
        let (served, blocked) = (self.event == Some(Event::Served), self.event == Some(Event::Blocked));
        let line = |degrees: f64| (x * degrees.to_radians().cos() + y * degrees.to_radians().sin()).abs();
        let half = r < 6.5 && x < -0.5 && line(45.0) > 0.4 && y.abs() > 0.5 && line(135.0) > 0.4;
        let ends = [(4.0, -4.0), (5.0, 0.0), (4.0, 4.0)];
        let dot = ends.iter().any(|(ex, ey)| (x - ex).hypot(y - ey) < 1.5);
        let wire = ends.iter().any(|(ex, ey)| x > 0.5 && x < *ex && (y - ey).abs() < 0.5);
        let bar = (x - 2.5).hypot(y - y.clamp(-3.5, 3.5));
        let ring = (8.0..9.5).contains(&r);
        let point = (x - 6.5).hypot(y + 6.5);
        if self.certain() && self.agent && point < 4.2 {
            return (point < 3.0).then_some(if point < 2.0 { Part::Red } else { Part::Line });
        }
        match self.shows {
            Shows::Armed(_) if r > 9.5 => None,
            Shows::Armed(_) if r > 8.5 => Some(Part::Line),
            Shows::Armed(_) if half => Some(Part::Deep),
            // It stays full: its wires run out to the edge.
            Shows::Armed(_) if served => Some(if x > 0.5 && ends.iter().any(|(_, ey)| (y - ey).abs() < 0.5) { Part::Deep } else { Part::Orange }),
            Shows::Armed(_) if blocked => Some(if bar < 1.0 { Part::Red } else if bar < 2.0 { Part::Deep } else { Part::Orange }),
            Shows::Armed(_) => Some(if wire || dot { Part::Deep } else { Part::Orange }),
            Shows::Off => {
                let stroke = (x + y).abs() / std::f64::consts::SQRT_2;
                if stroke < 0.8 && r < 9.5 { Some(Part::Line) } else { (stroke > 1.6 && (ring || half || wire || dot)).then_some(Part::Faint) }
            }
            Shows::Unknown => (ring && degrees.rem_euclid(45.0) < 25.0 || half || wire || dot).then_some(Part::Line),
            Shows::Calm | Shows::Open(_) => {
                let ring = ring || served && (8.0..10.5).contains(&r);
                let gap = matches!(self.shows, Shows::Open(_)) && degrees > -46.0 && degrees < 62.0;
                match () {
                    () if ring && !gap => Some(Part::Line),
                    () if half => Some(Part::Brand),
                    () if blocked => if bar < 2.0 { Some(if bar < 1.0 { Part::Red } else { Part::Line }) } else { (x > 5.5 && x < 7.5 && y.abs() < 0.5).then_some(Part::Faint) },
                    () => (wire || dot).then_some(Part::Line),
                }
            }
        }
    }

    fn color(&self, part: &Part) -> [u8; 3] {
        match part {
            _ if self.templated() => [0; 3],
            Part::Brand => self.brand,
            Part::Orange => ORANGE,
            Part::Deep => DEEP,
            Part::Red => RED,
            // Without an answer: one that can be read on both.
            Part::Line | Part::Faint => match self.dark { Some(true) => [255; 3], Some(false) => [29, 29, 31], None => [128, 128, 132] },
        }
    }

    pub fn drawn(&self) -> Image<'static> {
        self.sized(44)
    }

    /// As a file, for macOS.
    #[cfg(target_os = "macos")]
    pub fn png(&self) -> Option<Vec<u8>> {
        let (picture, mut file) = (self.drawn(), Vec::new());
        let mut to = png::Encoder::new(&mut file, picture.width(), picture.height());
        to.set_color(png::ColorType::Rgba);
        to.write_header().and_then(|mut to| to.write_image_data(picture.rgba())).ok()?;
        Some(file)
    }

    fn sized(&self, size: u32) -> Image<'static> {
        let at = |n: u32| (f64::from(n) + 0.5) / f64::from(size * 4) * 22.0 - 10.5;
        let mut pixels = Vec::with_capacity((size * size * 4) as usize);
        for (y, x) in (0..size).flat_map(|y| (0..size).map(move |x| (y, x))) {
            let (mut sum, mut all) = ([0.0; 3], 0.0);
            for part in (0..16).filter_map(|n| self.at(at(x * 4 + n % 4), at(y * 4 + n / 4))) {
                let strength = if matches!(part, Part::Faint) { 0.45 } else { 1.0 };
                for (sum, c) in sum.iter_mut().zip(self.color(&part)) {
                    *sum += f64::from(c) * strength;
                }
                all += strength;
            }
            pixels.extend(sum.map(|c| if all > 0.0 { (c / all).round() as u8 } else { 0 }));
            pixels.push((all * 255.0 / 16.0).round() as u8);
        }
        Image::new_owned(pixels, size, size)
    }
}

/// How long an event is shown, and the shortest time from one picture to the next.
const SHOWN: u64 = 4000;

/// What to show of what happens: one picture at a time, however many requests there are.
pub struct Happens {
    /// When the newest known of each kind was. What was there before the first look is no news.
    known: [u64; 2],
    shown: Option<Event>,
    next: Option<Event>,
    since: u64,
    agents: Option<BTreeSet<String>>,
}

impl Happens {
    pub fn new(now: u64) -> Self {
        Self { known: [now; 2], shown: None, next: None, since: 0, agents: None }
    }

    /// `newest`: when zesty last served something, and last blocked something.
    pub fn event(&mut self, newest: [u64; 2], now: u64) -> Option<Event> {
        for ((known, at), event) in self.known.iter_mut().zip(newest).zip([Event::Served, Event::Blocked]) {
            if at > *known {
                *known = at;
                self.next = self.next.max(Some(event));
            }
        }
        if now.saturating_sub(self.since) >= SHOWN && (self.shown.is_some() || self.next.is_some()) {
            (self.shown, self.since) = (self.next.take(), now);
        }
        self.shown
    }

    /// Whether an agent armed something or let writes through since the last look. `all`: each session has said what it has.
    pub fn agent(&mut self, now: BTreeSet<String>, all: bool) -> bool {
        let new = self.agents.as_ref().is_some_and(|known| !now.is_subset(known));
        match &mut self.agents {
            Some(known) if !all => known.extend(now),
            known => *known = Some(now),
        }
        new
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const CALM: Picture = Picture { shows: Shows::Calm, event: None, agent: false, dark: Some(true), plain: false, brand: ORANGE };

    fn all() -> Vec<Picture> {
        let mut all = vec![Picture { shows: Shows::Off, ..CALM }, Picture { shows: Shows::Unknown, ..CALM }];
        for shows in [Shows::Calm, Shows::Armed(1), Shows::Open(0)] {
            for event in [None, Some(Event::Served), Some(Event::Blocked)] {
                all.extend([false, true].map(|agent| Picture { shows, event, agent, ..CALM }));
            }
        }
        all
    }

    /// How light each point is on a menu bar so light, as somebody sees it who sees no colours.
    fn seen(picture: Picture, size: u32, bar: f64) -> Vec<f64> {
        let line = if picture.dark == Some(true) { 1.0 } else { 0.11 };
        let grey = |p: &[u8]| if picture.templated() { line } else { (0.3 * f64::from(p[0]) + 0.59 * f64::from(p[1]) + 0.11 * f64::from(p[2])) / 255.0 };
        picture.sized(size).rgba().chunks(4).map(|p| { let a = f64::from(p[3]) / 255.0; grey(p) * a + bar * (1.0 - a) }).collect()
    }

    #[test]
    fn each_has_a_shape_of_its_own_without_its_colours_also_when_small() {
        // The menu bar lets the picture behind it through: the last two are as far from its black and white as it gets.
        let mut least = (1.0, String::new());
        for (dark, bar) in [(true, 0.12), (false, 1.0), (true, 0.45), (false, 0.55)] {
            for (size, plain) in [(44, false), (22, false), (22, true)] {
                let looks: Vec<_> = all().into_iter().map(|p| (p, seen(Picture { plain, dark: Some(dark), ..p }, size, bar))).collect();
                for (i, (a, one)) in looks.iter().enumerate() {
                    for (b, other) in &looks[i + 1..] {
                        let differ = one.iter().zip(other).map(|(x, y)| (x - y).abs()).sum::<f64>() / one.len() as f64;
                        if differ < least.0 {
                            least = (differ, format!("at {size} on {bar}, plain {plain}: {a:?} and {b:?}"));
                        }
                    }
                }
            }
        }
        // The closest are "armed" and "armed, and served just now": three dots, and three lines out to the ring.
        // That lasts four seconds, so it is seen to change, and the menu says it.
        assert!(least.0 > 0.015, "{least:?}");
    }

    #[test]
    fn an_edition_colours_the_half_and_nothing_else() {
        let lime = [139, 209, 47];
        for p in all() {
            let (one, other) = (p.drawn(), Picture { brand: lime, ..p }.drawn());
            let changed: Vec<_> = (0..44 * 44).filter(|i| one.rgba()[i * 4..i * 4 + 4] != other.rgba()[i * 4..i * 4 + 4]).map(|i| i % 44).collect();
            assert_eq!(changed.is_empty(), !matches!(p.shows, Shows::Calm | Shows::Open(_)), "{p:?}: what is armed stays orange, and what isn't certain has no colour");
            assert!(changed.iter().all(|x| *x < 22), "{p:?}");
        }
    }

    #[test]
    fn what_is_straight_has_its_full_colour_on_every_screen() {
        for scale in [1, 2] {
            let picture = CALM.sized(22 * scale);
            let at = |x: u32, y: u32| {
                let pixel = |dx, dy| -> [u8; 4] { let i = ((y * scale + dy) * 22 * scale + x * scale + dx) as usize * 4; picture.rgba()[i..i + 4].try_into().unwrap() };
                let all: BTreeSet<_> = (0..scale).flat_map(|dx| (0..scale).map(move |dy| (dx, dy))).map(|(dx, dy)| pixel(dx, dy)).collect();
                assert_eq!(all.len(), 1, "{x}, {y} at {scale}: {all:?}");
                all.into_iter().next().unwrap()
            };
            let full = |[r, g, b]: [u8; 3]| [r, g, b, 255];
            for (x, y) in [(12, 10), (13, 10), (12, 6), (12, 14)] {
                assert_eq!(at(x, y), full([255; 3]), "a wire at {x}, {y}, at {scale}");
            }
            assert_eq!((at(15, 10), at(9, 6)), (full([255; 3]), full(ORANGE)));
            assert_eq!(([5, 6, 7, 8, 9].map(|x| at(x, 10)[3]), at(10, 6)[3]), ([0; 5], 0), "the gaps in the middle, at {scale}");
        }
    }

    /// `PICTURES=folder cargo test pictures -- --ignored`: each as raw RGBA, `BAR-EDITION-SIZE-NUMBER`, to look at.
    #[test]
    #[ignore = "writes pictures"]
    fn pictures() {
        let folder = std::path::PathBuf::from(std::env::var("PICTURES").unwrap());
        for (n, p) in all().into_iter().enumerate() {
            for (bar, dark) in [("dark", true), ("light", false)] {
                for (edition, brand, plain) in crate::worn::EDITIONS.map(|(name, brand)| (name, brand, false)).into_iter().chain([("plain", ORANGE, true)]) {
                    let p = Picture { dark: Some(dark), plain, brand, ..p };
                    for size in [22, 44, 88] {
                        let mut rgba = p.sized(size).rgba().to_vec();
                        if p.templated() && dark {
                            rgba.chunks_mut(4).for_each(|p| p[..3].fill(255));
                        }
                        std::fs::write(folder.join(format!("{bar}-{edition}-{size}-{n:02}.rgba")), rgba).unwrap();
                    }
                }
            }
        }
    }

    #[test]
    fn nothing_covers_up_that_zesty_is_gone_or_cannot_be_asked() {
        for shows in [Shows::Off, Shows::Unknown] {
            let still = Picture { shows, ..CALM };
            for event in [Event::Served, Event::Blocked] {
                let busy = Picture { event: Some(event), agent: true, ..still };
                assert_eq!((busy.drawn().rgba(), busy.news(), busy.templated()), (still.drawn().rgba(), String::new(), true));
            }
        }
    }

    #[test]
    fn its_shape_has_the_bars_own_colour_and_only_that_where_one_is_wanted() {
        let colors = |p: Picture| p.sized(144).rgba().chunks(4).filter(|p| p[3] == 255).map(|p| [p[0], p[1], p[2]]).collect::<BTreeSet<_>>();
        let lime = Picture { brand: [139, 209, 47], ..CALM };
        for (dark, line) in [(true, [255; 3]), (false, [29, 29, 31])] {
            let on = Picture { dark: Some(dark), ..lime };
            assert_eq!(colors(on), BTreeSet::from([line, lime.brand]));
            // Where two meet they are mixed.
            assert!(colors(Picture { shows: Shows::Armed(1), ..on }).is_superset(&BTreeSet::from([line, ORANGE, DEEP])), "armed is orange in every edition");
        }
        assert!(!colors(Picture { dark: None, ..CALM }).contains(&[255; 3]), "white can't be read on a light bar");
        for p in all() {
            let plain = Picture { plain: true, ..p };
            if matches!(p.shows, Shows::Armed(_)) {
                assert_eq!((plain.drawn().rgba(), plain.templated()), (p.drawn().rgba(), false), "{p:?}");
            } else {
                assert_eq!((colors(plain), plain.templated()), (BTreeSet::from([[0; 3]]), true), "{p:?}");
            }
        }
    }

    #[test]
    fn an_event_is_shown_for_four_seconds_and_a_burst_does_not_flicker() {
        let mut h = Happens::new(10_000);
        assert_eq!(h.event([9_000, 9_500], 10_000), None, "what was there before");
        assert_eq!(h.event([11_000, 9_500], 11_000), Some(Event::Served));
        assert_eq!(h.event([11_000, 9_500], 14_900), Some(Event::Served));
        assert_eq!(h.event([11_000, 9_500], 15_000), None);
        assert_eq!(h.event([15_500, 15_600], 16_000), None, "not yet");
        assert_eq!(h.event([18_000, 15_600], 19_000), Some(Event::Blocked), "it isn't lost, and a block comes before a fault");
        let shown: Vec<_> = (20..60).map(|s| h.event([s * 1000, 15_600], s * 1000)).collect();
        assert_eq!((shown[2], shown[3], shown[39]), (Some(Event::Blocked), Some(Event::Served), Some(Event::Served)));
        assert_eq!(shown.windows(2).filter(|w| w[0] != w[1]).count(), 1, "{shown:?}");
        assert_eq!(h.event([1, 1], 70_000), None, "its session has ended");
    }

    #[test]
    fn an_agent_is_news_once_and_not_after_a_session_was_silent() {
        let set = |of: &[&str]| of.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let mut h = Happens::new(0);
        assert!(!h.agent(set(&["a"]), true), "it was there before");
        assert!(h.agent(set(&["a", "b"]), true));
        assert!(!h.agent(set(&["a", "b"]), true));
        assert!(!h.agent(set(&["a"]), false));
        assert!(!h.agent(set(&["a", "b"]), true), "b is back, it wasn't gone");
        assert!(!h.agent(set(&[]), true));
        assert!(h.agent(set(&["b"]), true));
    }
}
