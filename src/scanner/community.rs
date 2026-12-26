use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use yara_x::{Compiler, Scanner};

fn discover(dir: &Path, files: &mut Vec<PathBuf>) -> std::io::Result<()> {

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_dir() {
            discover(&path, files)?;
        } else if kind.is_file()
            && matches!(
                path.extension().and_then(|s| s.to_str()),
                Some("yar" | "yara")
            )
        {
            files.push(path);
        }
    }
    Ok(())
}

// Isolate files to avoid duplicate identifiers and cross-file global conditions.
pub fn scan(dir: &Path, data: &[u8]) -> Result<(Vec<String>, Value), String> {
    let mut paths = Vec::new();
    discover(dir, &mut paths).map_err(|e| format!("{}: {e}", dir.display()))?;
    paths.sort();
    let mut skipped = Vec::new();
    let mut hits = Vec::new();
    let mut count = 0;
    for batch in paths.chunks(100) {
        let mut compiler = Compiler::new();
        compiler.enable_includes(false);
        for path in batch {
            let name = path.strip_prefix(dir).unwrap().to_string_lossy();
            let bytes = fs::read(path).map_err(|e| format!("{name}: {e}"))?;
            // A failed add_source can leave earlier rules in the compiler.
            let mut check = Compiler::new();
            check.enable_includes(false);
            if let Err(e) = check.add_source(bytes.as_slice()) {
                eprintln!("{name}: {e}");
                skipped.push(name.into_owned());
                continue;
            }
            compiler.new_namespace(&name);
            compiler
                .add_source(bytes.as_slice())
                .map_err(|e| format!("{name}: {e}"))?;
        }
        let rules = compiler.build();
        count += rules.iter().count();
        let mut scanner = Scanner::new(&rules);
        scanner.set_timeout(Duration::from_secs(10));
        let results = scanner
            .scan(data)
            .map_err(|e| format!("community scan failed: {e}"))?;
        for rule in results.matching_rules() {
            hits.push(format!("{}:{}", rule.namespace(), rule.identifier()));
        }
    }
    if count == 0 {
        return Err("No usable community rules".into());
    }
    Ok((
        hits,
        json!({"rules":count,"files_loaded":paths.len()-skipped.len(),"skipped":skipped}),
    ))
}
