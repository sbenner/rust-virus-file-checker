// Keep the hash and scan on the same bytes without unbounded buffering.
pub const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;
pub const CHUNK_SIZE: u64 = 1024 * 8;