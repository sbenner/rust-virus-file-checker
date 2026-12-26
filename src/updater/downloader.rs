use crate::config::CHUNK_SIZE;
use std::error;
use std::{

    time::Instant,
    fs::File,
    sync::{Arc, Mutex},
    thread,
    io::{SeekFrom, Seek, Write},
};
use reqwest::blocking::Client;
 // each chunk is 8 KB


pub fn sequential_download(
    client: &Client,
    url: &str
) -> Result<(), Box<dyn error::Error>> {
    let mut response = client
        .get(url)
        .send()?
        .error_for_status()?;
    let file_name = url.split('/').last().ok_or("File name missing")?;
    let mut file = File::create(file_name)?;

    let bytes = std::io::copy(&mut response, &mut file)?;

    println!("Downloaded {bytes} bytes");

    Ok(())
}

pub fn get_head(    client: &Client, download_url: &str) -> Result<u64, Box<dyn error::Error>> {

    let response = client.head(download_url).send()?;
    let total_size = response
        .headers()
        .get("content-length")
        .ok_or("Content-Length header missing")?
        .to_str()?
        .parse::<u64>()?;
    Ok(total_size)
}

pub fn concurrent_download(client: &Client, total_size: u64, download_url: &str) -> Result<(), Box<dyn error::Error>> {
    let now = Instant::now();

    let file_name = download_url.split('/').last().ok_or("File name missing")?;
    println!("file size: {total_size}");

    let file = File::create(file_name)?;
    file.set_len(total_size)?;

    let file = Arc::new(Mutex::new(file));

    let mut handles = vec![];
    for start in (0..total_size).step_by(CHUNK_SIZE as usize) {
        let end = (start + CHUNK_SIZE - 1).min(total_size - 1);
        let client = client.clone();
        let file = Arc::clone(&file);
        let url = download_url.to_string();

        let handle = thread::spawn(move || {
            let response = client
                .get(&url)
                .header("Range", format!("bytes={start}-{end}"))
                .send()
                .map_err(|e| format!("Request failed: {e}"))?
                .bytes()
                .map_err(|e| format!("Failed to read bytes because {e}"))?;

            let mut file = file.lock().map_err(|e| format!("Mutex lock failed: {e}"))?;
            file.seek(SeekFrom::Start(start))
                .map_err(|e| format!("Seek failed: {e}"))?;
            file.write_all(&response)
                .map_err(|e| format!("Write failed: {e}"))?;
            Ok::<(), String>(())
        });
        handles.push(handle);
    }
    let duration = now.elapsed();
    println!("Downloads in chunks took: {duration:?}");
    Ok(())
}