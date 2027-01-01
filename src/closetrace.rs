//! Throwaway: times each part of a close. Never merged.
#![allow(missing_docs)]
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

static EPOCH: OnceLock<Instant> = OnceLock::new();
static LINES: Mutex<Vec<(u64, u8, u64, u64)>> = Mutex::new(Vec::new());

pub fn epoch() -> Instant {
    *EPOCH.get_or_init(Instant::now)
}
pub fn ns() -> u64 {
    epoch().elapsed().as_nanos() as u64
}
pub fn mark(id: u64, ev: u8, extra: u64) {
    let t = ns();
    LINES.lock().unwrap().push((id, ev, t, extra));
}
pub fn take() -> Vec<(u64, u8, u64, u64)> {
    std::mem::take(&mut *LINES.lock().unwrap())
}
