mod cli;
mod config;
mod error;

use config::MAX_SCAN_BYTES;
use rust_virus_file_checker::{analysis::hashing::sha256, report::report, scanner::yara};
use std::{
    fs::{self, File},
    io::Read,
    process::ExitCode,
};

fn run(args: cli::Args) -> Result<(), String> {
    let fail = |e| format!("{}: {e}", args.file.display());
    let file = File::open(&args.file).map_err(fail)?;
    let mut coverage = None;
    let (hash, matches) = if args.community || args.rules.is_some() {
        let path = args.rules.unwrap_or_else(|| "rules/eicar.yar".into());
        let source = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut bytes = Vec::new();
        file.take(MAX_SCAN_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(fail)?;
        if bytes.len() as u64 > MAX_SCAN_BYTES {
            return Err(format!("YARA scan limit exceeded ({MAX_SCAN_BYTES} bytes)"));
        }
        let mut hits = yara::scan(&source, &bytes)?;
        if args.community {
            let (community_hits, stats) = rust_virus_file_checker::scanner::community::scan(
                std::path::Path::new("rules/community"),
                &bytes,
            )?;
            hits.extend(community_hits);
            coverage = Some(stats);
        }
        (sha256(bytes.as_slice()).map_err(fail)?, Some(hits))
    } else {
        (sha256(file).map_err(fail)?, None)
    };
    let mut result = report(hash, matches);
    if let Some(stats) = coverage {
        result["yara"]["community"] = stats;
    }
    println!("{result}");
    Ok(())
}

fn main() -> ExitCode {
    let Some(args) = cli::parse() else {
        eprintln!("{}", error::USAGE);
        return ExitCode::from(2);
    };
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
