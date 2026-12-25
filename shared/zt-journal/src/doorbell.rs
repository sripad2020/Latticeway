//! Cross-process wake-up for tailers (a "doorbell").
//!
//! A reader that has caught up would otherwise poll: spinning costs a core,
//! sleeping costs a timer tick (~1 ms on Windows). With the doorbell it
//! sleeps in the kernel and the writer wakes it after an append. A shared
//! counter of sleeping readers (`.doorbell`, mapped by both sides) means an
//! append rings only when someone sleeps: otherwise it costs one load.
//!
//! No wake-up is lost: a reader announces itself, then checks for data, then
//! sleeps; the writer publishes the record, then checks for sleepers (both
//! with sequentially consistent ordering). Sleeps are bounded anyway.
//!
//! Windows: a named manual-reset event. Elsewhere: short sleeps (a futex
//! implementation can replace them).

use std::fs::OpenOptions;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use memmap2::{MmapOptions, MmapRaw};

pub struct Doorbell {
    map: MmapRaw,
    _file: std::fs::File,
    #[cfg(windows)]
    event: windows_sys::Win32::Foundation::HANDLE,
}

// SAFETY: the mapping is accessed through atomics only; the event handle is
// a kernel handle usable from any thread.
unsafe impl Send for Doorbell {}
unsafe impl Sync for Doorbell {}

impl std::fmt::Debug for Doorbell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Doorbell").finish_non_exhaustive()
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

impl Doorbell {
    pub fn open(dir: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(".doorbell"))?;
        if file.metadata()?.len() < 4096 {
            file.set_len(4096)?;
        }
        let map = MmapOptions::new().map_raw(&file)?;
        #[cfg(windows)]
        let event = {
            let canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
            let key = fnv1a(canon.to_string_lossy().to_lowercase().as_bytes());
            open_event(key)?
        };
        #[cfg(not(windows))]
        let _ = fnv1a;
        Ok(Self {
            map,
            _file: file,
            #[cfg(windows)]
            event,
        })
    }

    fn sleepers(&self) -> &AtomicU32 {
        // SAFETY: the mapping is a page; offset 0 is aligned.
        unsafe { &*(self.map.as_mut_ptr() as *const AtomicU32) }
    }

    /// Writer side, after publishing a record: wakes sleeping readers.
    #[inline]
    pub fn ring(&self) {
        if self.sleepers().load(Ordering::SeqCst) != 0 {
            self.signal();
        }
    }

    #[cold]
    fn signal(&self) {
        #[cfg(windows)]
        // SAFETY: a valid event handle owned by self.
        unsafe {
            windows_sys::Win32::System::Threading::SetEvent(self.event);
        }
    }

    /// Reader side: sleeps until a ring or `timeout`, unless `ready()` says
    /// there is data already (checked after announcing the sleep).
    pub fn sleep(&self, timeout: Duration, ready: impl FnOnce() -> bool) {
        self.sleepers().fetch_add(1, Ordering::SeqCst);
        if !ready() {
            self.wait(timeout);
        }
        self.sleepers().fetch_sub(1, Ordering::SeqCst);
    }

    #[cfg(windows)]
    fn wait(&self, timeout: Duration) {
        use windows_sys::Win32::System::Threading::{ResetEvent, WaitForSingleObject};
        let ms = timeout.as_millis().clamp(1, u32::MAX as u128 - 1) as u32;
        // SAFETY: a valid event handle owned by self.
        unsafe {
            if WaitForSingleObject(self.event, ms) == windows_sys::Win32::Foundation::WAIT_OBJECT_0 {
                ResetEvent(self.event);
            }
        }
    }

    #[cfg(not(windows))]
    fn wait(&self, timeout: Duration) {
        std::thread::sleep(timeout.min(Duration::from_micros(200)));
    }
}

#[cfg(windows)]
fn open_event(key: u64) -> io::Result<windows_sys::Win32::Foundation::HANDLE> {
    use windows_sys::Win32::System::Threading::CreateEventW;
    // Global (service and applications in other sessions), else this session
    for ns in ["Global", "Local"] {
        let name: Vec<u16> = format!("{ns}\\lw-journal-{key:016x}").encode_utf16().chain(Some(0)).collect();
        // SAFETY: null security attributes; a NUL-terminated name. A
        // manual-reset event, so every sleeper wakes.
        let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, name.as_ptr()) };
        if !h.is_null() {
            return Ok(h);
        }
    }
    Err(io::Error::last_os_error())
}

impl Drop for Doorbell {
    fn drop(&mut self) {
        #[cfg(windows)]
        // SAFETY: closed exactly once.
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.event);
        }
    }
}
