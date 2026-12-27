//! Gives memory back to the operating system.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// After this, whoever had the routes has let go of them, too.
const DELAY: Duration = Duration::from_secs(5);

static IS_PLANNED: AtomicBool = AtomicBool::new(false);

/// The allocator of the C library keeps most of what was freed for itself, which after the loss of
/// a full table is a lot. This tells it in a while to give that back.
pub(crate) fn release_soon() {
    if IS_PLANNED.swap(true, Ordering::Relaxed) {
        return;
    }
    tokio::spawn(async {
        tokio::time::sleep(DELAY).await;
        IS_PLANNED.store(false, Ordering::Relaxed);
        let _ = tokio::task::spawn_blocking(release).await;
    });
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn release() {
    unsafe extern "C" {
        fn malloc_trim(pad: usize) -> i32;
    }
    // SAFETY: it takes the locks of the allocator, and only gives back what is not in use.
    unsafe {
        malloc_trim(0);
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn release() {}
