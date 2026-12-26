use std::{env, path::PathBuf};

pub struct Args {
    pub file: PathBuf,
    pub rules: Option<PathBuf>,
    pub community: bool,
}

pub fn parse() -> Option<Args> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [file] if file != "--yara" && file != "--community" => Some(Args {
            file: file.into(),
            rules: None,
            community: false,
        }),
        [flag, rules, file] if flag == "--yara" => Some(Args {
            file: file.into(),
            rules: Some(rules.into()),
            community: false,
        }),
        [flag, file] if flag == "--community" => Some(Args {
            file: file.into(),
            rules: None,
            community: true,
        }),
        _ => None,
    }
}
