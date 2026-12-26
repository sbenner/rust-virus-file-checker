use std::time::Duration;

/// Return rule identifiers, never a file safety verdict.
pub fn scan(source: &str, data: &[u8]) -> Result<Vec<String>, String> {
    let rules = yara_x::compile(source).map_err(|e| format!("YARA compilation failed: {e}"))?;
    let mut scanner = yara_x::Scanner::new(&rules);
    scanner.set_timeout(Duration::from_secs(10));
    let results = scanner
        .scan(data)
        .map_err(|e| format!("YARA scan failed: {e}"))?;
    Ok(results
        .matching_rules()
        .map(|rule| rule.identifier().to_owned())
        .collect())
}
