//! Reads YAML so that an unquoted value arrives as it was written, or not at all. YAML has words and numbers of its own
//! (`NO`, `0x10`, `1_000`), and an answer that is quietly another one than the tester wrote tests nothing.

use serde::de::DeserializeOwned;
use serde_json::Value;
use serde_saphyr::granit_parser::{Event, Parser, ScalarStyle};

pub fn read<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    let refused: Vec<String> = changed(text).into_iter().filter(|(_, only_zeros)| !only_zeros).map(|(why, _)| why).collect();
    if refused.is_empty() { typed(text).map_err(|e| e.to_string()) } else { Err(refused.join("\n")) }
}

/// The numbers that lose their last zeros: the same number, unless it was meant as text, as in `version: 1.10`.
pub fn warnings(text: &str) -> Vec<String> {
    changed(text).into_iter().filter(|(_, only_zeros)| *only_zeros).map(|(why, _)| why).collect()
}

/// What to say of a JSON file whose numbers change when it is read and written again: `12.50` loses its zero, and a very long
/// id becomes another one.
pub fn json_numbers(json: &str) -> Option<String> {
    let mut changed = Vec::new();
    for (i, line) in json.lines().enumerate() {
        // Every other piece is a string: valid JSON has its line breaks outside them.
        for outside in line.replace("\\\\", "").replace("\\\"", "").split('"').step_by(2) {
            for written in outside.split(|c: char| !(c.is_ascii_alphanumeric() || "+-.".contains(c))) {
                if let Ok(n) = serde_json::from_str::<serde_json::Number>(written)
                    && n.to_string() != written
                {
                    changed.push(format!("line {}: {written} is sent as {n}", i + 1));
                }
            }
        }
    }
    let more = match changed.len() {
        0 => return None,
        1 => String::new(),
        2 => ", and 1 more number in it changes too".into(),
        n => format!(", and {} more numbers in it change too", n - 1),
    };
    Some(format!("{}{more}: only `serve --rules` sends them as written", changed[0]))
}

/// Only `true` and `false` are booleans, and `0123` is text.
fn typed<T: DeserializeOwned>(text: &str) -> Result<T, serde_saphyr::Error> {
    serde_saphyr::from_str_with_options(text, serde_saphyr::options! { strict_booleans: true, leading_zero_numbers_as_strings: true })
}

/// A list or map being read.
struct Open {
    map: bool,
    /// In a map: the next value is a key.
    key: bool,
    /// In a map: the key read last.
    name: String,
    /// Keys in double quotes: JSON, the whole file or an answer pasted into it. Its numbers mean what they mean in JSON.
    json: bool,
}

/// The unquoted values that arrive as something else, each with its line and what to write instead, and whether they
/// only lose zeros.
fn changed(text: &str) -> Vec<(String, bool)> {
    let (mut out, mut open) = (Vec::new(), Vec::<Open>::new());
    // Where the parser stops, `typed` says why.
    for (event, span) in Parser::new_from_str(text).map_while(Result::ok) {
        let (starts, map) = match event {
            Event::SequenceStart { .. } => (true, false),
            Event::MappingStart { .. } => (true, true),
            Event::Scalar { .. } | Event::Alias { .. } => (false, false),
            Event::SequenceEnd { .. } | Event::MappingEnd { .. } => {
                open.pop();
                continue;
            }
            _ => continue,
        };
        let within = open.last_mut();
        let json = within.as_ref().is_some_and(|w| w.json);
        let key = within.as_ref().is_some_and(|w| w.key);
        if let Event::Scalar { value, style, tag, .. } = &event {
            if key && let Some(within) = open.last_mut() {
                within.json |= matches!(style, ScalarStyle::DoubleQuoted { .. });
                within.name = value.to_string();
            } else if !key && tag.is_none() && matches!(style, ScalarStyle::Plain { .. }) {
                // Where we read the number ourselves, a zero can't matter.
                let ours = open.iter().filter(|o| o.map).map(|o| o.name.as_str()).eq(["rules", "limits", "probability"]);
                out.extend(problem(value, json).filter(|(_, only_zeros)| !(ours && *only_zeros)).map(|(p, only_zeros)| (format!("line {}: {p}", span.start.line()), only_zeros)));
            }
        }
        if let Some(within) = open.last_mut().filter(|w| w.map) {
            within.key = !within.key;
        }
        if starts {
            open.push(Open { map, key: map, name: String::new(), json });
        }
    }
    out
}

/// What is wrong with an unquoted value: asked of the parser itself, so that this can't differ from what `typed` does.
fn problem(written: &str, json: bool) -> Option<(String, bool)> {
    let plain = serde_json::from_str::<serde_json::Number>(written).is_ok();
    if json && plain {
        return None;
    }
    let becomes = match typed::<Value>(written) {
        Ok(Value::Null) if !written.eq_ignore_ascii_case("null") => return None, // `~` and nothing at all
        Ok(v @ (Value::Null | Value::Bool(_) | Value::Number(_))) => v.to_string(),
        Ok(_) => return None,
        // Too large, or `.inf`: other mistakes are `typed`'s to explain.
        Err(_) => return (written.parse::<f64>().is_ok() || written.trim_start_matches(['+', '-']).starts_with('.')).then(|| (format!("{written} is no number an answer can hold: put it in quotes"), false)),
    };
    if plain && written.contains('.') && written.trim_end_matches('0') == becomes.trim_end_matches('0') && becomes != written {
        return Some((format!("{written} is sent as {becomes}; for text, put it in quotes"), true));
    }
    (becomes != written).then(|| (format!("{written} would become {becomes}: write {becomes}, or \"{written}\" in quotes"), false))
}
