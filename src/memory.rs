//! Returning the allocator's free memory to the system.

/// Asks the C allocator to give its free memory back to the system, and returns
/// `true` when it released any.
///
/// On Linux with glibc this is `malloc_trim(0)`: glibc keeps freed memory in its
/// arenas for reuse, so a process that was busy once can hold far more from the
/// system than it uses (the heap's in-use bytes flat while its system bytes
/// grow). The call releases the whole free pages inside every arena, and the
/// free top of the main heap. On musl, macOS, FreeBSD, and Windows it does nothing and
/// returns `false`, so a caller needs no `cfg` of its own. It acts on glibc's
/// allocator only: under another `#[global_allocator]` (jemalloc, mimalloc), or
/// a sanitizer that replaces `malloc`, it releases nothing of what Rust
/// allocated.
///
/// Call it from an idle tick (once a minute when the process had no work, say),
/// never from a hot path. It walks every arena under that arena's lock, so a
/// thread that allocates from the arena being trimmed waits for it, and its time
/// grows with the number of free chunks: from microseconds on a small heap to
/// milliseconds on one of hundreds of megabytes (estimates, not yet measured).
/// Memory it releases is faulted in again, zeroed, when the process next needs
/// it.
///
/// ```
/// // An idle tick: give back what the last burst left free.
/// let released = net_io::release_free_memory();
/// if cfg!(not(all(target_os = "linux", target_env = "gnu"))) {
///     assert!(!released);
/// }
/// ```
pub fn release_free_memory() -> bool {
    crate::sys::release_free_memory()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_release_free_memory_runs_on_every_target() {
        // Leave free memory behind: many blocks, every other one freed.
        let mut blocks: Vec<Vec<u8>> = (0..4_096).map(|_| vec![7_u8; 4_096]).collect();
        let mut i = 0;
        blocks.retain(|_| {
            i += 1;
            i % 2 == 0
        });
        let released = release_free_memory();
        if cfg!(not(all(target_os = "linux", target_env = "gnu"))) {
            assert!(!released);
        }
        // Repeated calls are harmless, and what is still live is untouched.
        let _ = release_free_memory();
        assert_eq!(blocks.len(), 2_048);
        assert!(blocks.iter().all(|b| b.len() == 4_096));
    }

    #[test]
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[cfg_attr(
        net_io_sanitizer,
        ignore = "a sanitizer replaces glibc's malloc, so the trim has nothing to release"
    )]
    fn test_release_free_memory_releases_a_freed_burst_on_glibc() {
        // Blocks of 16 KiB, each followed by a 2 KiB one that stays: freeing the
        // big ones leaves free pages in the middle of the arena, which free()
        // cannot return (only the top of an arena shrinks on its own) and a
        // trim does. Both sizes are above glibc's thread cache and fast bins and
        // under its mmap threshold, so they come from the arena.
        let mut big = Vec::with_capacity(2_048);
        let mut pins = Vec::with_capacity(2_048);
        for _ in 0..2_048 {
            big.push(vec![1_u8; 16_384]);
            pins.push(vec![2_u8; 2_048]);
        }
        drop(big);
        assert!(release_free_memory());
        assert!(pins.iter().all(|p| p.iter().all(|&b| b == 2)));
    }
}
