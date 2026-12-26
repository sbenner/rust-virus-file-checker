
use rust_virus_file_checker::updater::downloader::{concurrent_download, get_head, sequential_download};


use reqwest::blocking::Client;
//use log::error;

fn main() {

    let client = Client::new();
    let url = "https://raw.githubusercontent.com/elastic/protections-artifacts/refs/heads/main/yara/rules/Linux_Backdoor_Bash.yar";
    let  res = get_head(&client, &url);
    if res.is_ok() {
        let rs =    concurrent_download(&client,res.unwrap(),&url);
        println!("rs: {rs:?}");
    } else {
        let rs = sequential_download(&client,&url);
        println!("rs: {rs:?}");
    }


}
