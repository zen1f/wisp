//! Releases unused allocator pages back to the host OS when supported

/// Hints the system allocator to return unused heap memory pages
pub fn trim_memory() {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut libc::c_void, goal: libc::size_t) -> libc::size_t;
        }
        // SAFETY: Passing null zone and goal=0 is Apple's documented contract to relieve default malloc zone pressure.
        unsafe {
            let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // SAFETY: glibc `malloc_trim(0)` is thread-safe and valid at any time.
        unsafe {
            let _ = libc::malloc_trim(0);
        }
    }
}
