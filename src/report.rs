use serde_json::{Value, json};

pub fn report(hash: String, matches: Option<Vec<String>>) -> Value {
    let status = match &matches {
        None => "skipped",
        Some(ids) if ids.is_empty() => "no_match",
        Some(_) => "matched",
    };
    json!({"sha256":hash,"yara":{"status":status,"matches":matches}})
}
