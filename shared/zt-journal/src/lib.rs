//! Latticeway journal: a persistent, memory-mapped, append-only queue.
//!
//! The design follows Chronicle Queue's:
//!
//! * **One writer per journal** (an exclusive OS lock on `.lock`), any number
//!   of readers ("tailers") in any process on the host.
//! * **Memory-mapped segments.** An append is a copy into shared memory plus
//!   one release store; a tailer sees it with one acquire load, with no
//!   system call on either side. Records survive a crash of the process
//!   that wrote them, because the pages belong to the OS page cache.
//! * **Durability without stalls.** With [`Durability::Disk`] a flusher
//!   thread copies new records into a write-ahead log (`NNNNNNNNNN.wal`) and
//!   syncs that file (group commit: one sync covers everything appended since
//!   the last), then publishes the durable index; callers acknowledge only
//!   what is durable. The mapped pages themselves are never flushed while the
//!   writer uses them, so an append never waits for the disk (flushing a
//!   mapped page that is being written makes the writer wait for the I/O).
//!   A finished segment is flushed in the background and its log deleted;
//!   after a power loss, opening the journal replays the logs.
//! * **Contiguous indexes** (0, 1, 2, ... for the journal's lifetime) for
//!   replay, de-duplication and gap detection; named tailers keep their
//!   position in a checkpoint file.
//! * **No allocation or page fault on the hot path.** The next segment is
//!   created and pre-touched by a background thread before it is needed.
//! * **Crash recovery.** Every record carries a CRC-32 of its index and
//!   payload; on open the writer validates the tail and discards a torn record.
//!
//! On disk, a journal is a directory:
//!
//! ```text
//! 0000000001.lwj  0000000002.lwj ...   segments (fixed size, pre-allocated)
//! 0000000002.wal                       write-ahead log of an unflushed segment (Disk)
//! .lock                                writer lock
//! tailers/<name>.pos                   named tailer checkpoints
//! ```
//!
//! Segment layout (all integers little-endian): a header page (magic `LWJ1`,
//! version, journal id, segment number, first index, segment size, creation
//! time), then records aligned to 8 bytes: `u32 state` (0 = not written yet,
//! `u32::MAX` = end of segment, otherwise payload length + 1), `u32 crc`,
//! `u64 index`, payload. The state word is written last. A log holds the
//! same records, after a 16-byte header (`LWJWAL01`, journal id).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use memmap2::{MmapOptions, MmapRaw};

pub mod doorbell;
pub mod envelope;

pub use doorbell::Doorbell;

const MAGIC: [u8; 4] = *b"LWJ1";
const VERSION: u32 = 1;
const FILE_HEADER: usize = 64;
/// Records start on the second page: the first holds only the header.
const FIRST: usize = PAGE;
const REC_HEADER: usize = 16;
const EOS: u32 = u32::MAX;
const UNSET: u64 = u64::MAX;
const PAGE: usize = 4096;
const CHECKPOINT_MAGIC: [u8; 8] = *b"LWJPOS01";
const WAL_MAGIC: [u8; 8] = *b"LWJWAL01";
const WAL_HEADER: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("journal I/O: {0}")]
    Io(#[from] io::Error),
    #[error("journal {0} is in use by another writer")]
    Locked(PathBuf),
    #[error("tailer {0} is in use by another reader")]
    TailerInUse(String),
    #[error("record of {0} bytes exceeds the maximum of {1}")]
    TooLarge(usize, usize),
    #[error("journal corrupt: {0}")]
    Corrupt(String),
    #[error("index {0} is no longer retained (first available: {1})")]
    Pruned(u64, u64),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// When an appended record counts as safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// In the OS page cache: survives a crash of the writing process, not a
    /// power loss or OS crash. Durable as soon as appended.
    Memory,
    /// On the storage device (write-ahead log, group-committed).
    Disk,
}

/// Writer settings.
#[derive(Debug, Clone)]
pub struct Options {
    /// Segment size in bytes (rounded up to a page). Records cannot be
    /// larger than a quarter of it.
    pub segment_bytes: usize,
    pub durability: Durability,
    /// Delete the oldest segments when the journal is larger than this (0 = never).
    pub max_bytes: u64,
    /// Delete segments whose newest record is older than this (None = never).
    pub max_age: Option<Duration>,
    /// Pre-touch new segments (no page faults on the hot path).
    pub pretouch: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            segment_bytes: 128 << 20,
            durability: Durability::Disk,
            max_bytes: 16 << 30,
            max_age: Some(Duration::from_secs(7 * 24 * 3600)),
            pretouch: true,
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn new_journal_id() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    h.write_u32(std::process::id());
    h.finish() | 1
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

fn segment_path(dir: &Path, segno: u64) -> PathBuf {
    dir.join(format!("{segno:010}.lwj"))
}

fn wal_path(dir: &Path, segno: u64) -> PathBuf {
    dir.join(format!("{segno:010}.wal"))
}

fn crc(index: u64, payload: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(&index.to_le_bytes());
    h.update(payload);
    h.finalize()
}

/// Numbers of the files with `ext` in `dir`, ascending.
fn list_numbered(dir: &Path, ext: &str) -> io::Result<Vec<u64>> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name();
        let name = name.to_string_lossy();
        if let Some(stem) = name.strip_suffix(ext) {
            if stem.len() == 10 {
                if let Ok(n) = stem.parse::<u64>() {
                    v.push(n);
                }
            }
        }
    }
    v.sort_unstable();
    Ok(v)
}

fn list_segments(dir: &Path) -> io::Result<Vec<u64>> {
    list_numbered(dir, ".lwj")
}

/// One mapped segment.
struct Seg {
    segno: u64,
    map: MmapRaw,
    _file: File,
}

// SAFETY: the mapping is plain shared memory; all cross-thread access to it
// goes through atomics (state words, header fields) with release/acquire
// ordering, or reads of bytes published by them.
unsafe impl Send for Seg {}
unsafe impl Sync for Seg {}

impl Seg {
    fn len(&self) -> usize {
        self.map.len()
    }
    fn base(&self) -> *mut u8 {
        self.map.as_mut_ptr()
    }
    fn u32_at(&self, off: usize) -> &AtomicU32 {
        debug_assert!(off.is_multiple_of(4) && off + 4 <= self.len());
        // SAFETY: in bounds, aligned (offsets are multiples of 8 from a page-aligned base).
        unsafe { &*(self.base().add(off) as *const AtomicU32) }
    }
    fn u64_at(&self, off: usize) -> &AtomicU64 {
        debug_assert!(off.is_multiple_of(8) && off + 8 <= self.len());
        // SAFETY: as above.
        unsafe { &*(self.base().add(off) as *const AtomicU64) }
    }
    fn journal_id(&self) -> u64 {
        self.u64_at(8).load(Ordering::Acquire)
    }
    fn first_index(&self) -> u64 {
        self.u64_at(24).load(Ordering::Acquire)
    }
    fn bytes(&self, off: usize, len: usize) -> &[u8] {
        debug_assert!(off + len <= self.len());
        // SAFETY: in bounds; the bytes were published before the state word
        // that the caller acquired.
        unsafe { std::slice::from_raw_parts(self.base().add(off), len) }
    }

    fn open_rw(path: &Path, segno: u64) -> Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let map = MmapOptions::new().map_raw(&file)?;
        let s = Seg { segno, map, _file: file };
        s.check_header()?;
        Ok(s)
    }

    fn open_ro(path: &Path, segno: u64) -> Result<Self> {
        let file = File::open(path)?;
        let map = MmapOptions::new().map_raw_read_only(&file)?;
        let s = Seg { segno, map, _file: file };
        s.check_header()?;
        Ok(s)
    }

    fn check_header(&self) -> Result<()> {
        if self.len() < FIRST + PAGE {
            return Err(Error::Corrupt(format!("segment {} is too small", self.segno)));
        }
        let h = self.bytes(0, 8);
        if h[0..4] != MAGIC || u32::from_le_bytes([h[4], h[5], h[6], h[7]]) != VERSION {
            return Err(Error::Corrupt(format!("segment {} has a bad header", self.segno)));
        }
        Ok(())
    }

    /// Creates a pre-allocated segment whose first index is not yet known.
    fn create(dir: &Path, segno: u64, journal_id: u64, bytes: usize) -> Result<()> {
        let path = segment_path(dir, segno);
        let tmp = path.with_extension("lwj.tmp");
        Self::create_at(&tmp, segno, journal_id, bytes)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Writes a new, empty segment file at `path`.
    fn create_at(tmp: &Path, segno: u64, journal_id: u64, bytes: usize) -> Result<()> {
        let file = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(tmp)?;
        file.set_len(bytes as u64)?;
        {
            let map = MmapOptions::new().map_raw(&file)?;
            let mut h = [0u8; FILE_HEADER];
            h[0..4].copy_from_slice(&MAGIC);
            h[4..8].copy_from_slice(&VERSION.to_le_bytes());
            h[8..16].copy_from_slice(&journal_id.to_le_bytes());
            h[16..24].copy_from_slice(&segno.to_le_bytes());
            h[24..32].copy_from_slice(&UNSET.to_le_bytes());
            h[32..40].copy_from_slice(&(bytes as u64).to_le_bytes());
            h[40..48].copy_from_slice(&now_ms().to_le_bytes());
            // SAFETY: header fits in the mapping.
            unsafe { std::ptr::copy_nonoverlapping(h.as_ptr(), map.as_mut_ptr(), FILE_HEADER) };
            map.flush_range(0, FILE_HEADER)?;
        }
        Ok(())
    }
}

/// Reads the first index stored in a segment header without mapping it.
fn read_first_index(path: &Path) -> io::Result<u64> {
    let mut f = File::open(path)?;
    let mut h = [0u8; 32];
    f.read_exact(&mut h)?;
    Ok(u64::from_le_bytes(h[24..32].try_into().unwrap_or([0xff; 8])))
}

fn read_created_ms(path: &Path) -> io::Result<u64> {
    let mut f = File::open(path)?;
    let mut h = [0u8; 48];
    f.read_exact(&mut h)?;
    Ok(u64::from_le_bytes(h[40..48].try_into().unwrap_or([0; 8])))
}

/// What a scan of a segment found.
struct ScanEnd {
    /// Offset of the first unwritten state word (or of the end marker).
    off: usize,
    /// Index of the next record.
    next_index: u64,
    eos: bool,
    /// Offset and index of the last valid record.
    last: Option<(usize, u64)>,
}

/// Walks a segment from its first record, validating each one; stops at
/// the first unwritten, torn or out-of-sequence record.
fn scan(seg: &Seg, first_index: u64) -> ScanEnd {
    let mut off = FIRST;
    let mut idx = first_index;
    let mut last = None;
    loop {
        // the end marker may sit in the last 8 bytes; a record needs 16
        if off + 8 > seg.len() {
            return ScanEnd {
                off,
                next_index: idx,
                eos: false,
                last,
            };
        }
        let w = seg.u32_at(off).load(Ordering::Acquire);
        if w == 0 {
            return ScanEnd {
                off,
                next_index: idx,
                eos: false,
                last,
            };
        }
        if w == EOS {
            return ScanEnd {
                off,
                next_index: idx,
                eos: true,
                last,
            };
        }
        if off + REC_HEADER > seg.len() {
            return ScanEnd {
                off,
                next_index: idx,
                eos: false,
                last,
            };
        }
        let len = (w - 1) as usize;
        let end = off + align8(REC_HEADER + len);
        if end > seg.len() {
            return ScanEnd {
                off,
                next_index: idx,
                eos: false,
                last,
            };
        }
        let rec_crc = seg.u32_at(off + 4).load(Ordering::Relaxed);
        let rec_idx = seg.u64_at(off + 8).load(Ordering::Relaxed);
        if rec_idx != idx || crc(idx, seg.bytes(off + REC_HEADER, len)) != rec_crc {
            return ScanEnd {
                off,
                next_index: idx,
                eos: false,
                last,
            };
        }
        last = Some((off, idx));
        off = end;
        idx += 1;
    }
}

/// Clears everything from `off` to the end of the segment (only words that
/// are not already zero are written). After a power loss, pages may reach
/// the device out of order, so data of later records can exist beyond the
/// last valid one; none of it may ever be read as a record.
fn zero_tail(seg: &Seg, off: usize) -> bool {
    let mut dirty = false;
    let mut o = off + 8;
    while o + 8 <= seg.len() {
        let w = seg.u64_at(o);
        if w.load(Ordering::Relaxed) != 0 {
            w.store(0, Ordering::Relaxed);
            dirty = true;
        }
        o += 8;
    }
    // the state word is reset last
    if seg.u64_at(off).load(Ordering::Relaxed) != 0 {
        seg.u64_at(off).store(0, Ordering::Release);
        dirty = true;
    }
    dirty
}

/// Records of one write-ahead log, in order, as (index, payload).
fn read_wal(path: &Path, journal_id: u64) -> Result<Vec<(u64, Vec<u8>)>> {
    let mut b = Vec::new();
    File::open(path)?.read_to_end(&mut b)?;
    if b.len() < WAL_HEADER || b[0..8] != WAL_MAGIC || u64::from_le_bytes(b[8..16].try_into().unwrap_or([0; 8])) != journal_id {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut off = WAL_HEADER;
    while off + REC_HEADER <= b.len() {
        let w = u32::from_le_bytes(b[off..off + 4].try_into().unwrap_or([0; 4]));
        if w == 0 || w == EOS {
            break;
        }
        let len = (w - 1) as usize;
        let end = off + align8(REC_HEADER + len);
        if end > b.len() {
            break;
        }
        let c = u32::from_le_bytes(b[off + 4..off + 8].try_into().unwrap_or([0; 4]));
        let idx = u64::from_le_bytes(b[off + 8..off + 16].try_into().unwrap_or([0; 8]));
        let payload = &b[off + REC_HEADER..off + REC_HEADER + len];
        if crc(idx, payload) != c {
            // torn tail of the log: everything before it is valid
            break;
        }
        out.push((idx, payload.to_vec()));
        off = end;
    }
    Ok(out)
}

struct FlushShared {
    current: Mutex<Arc<Seg>>,
    written_off: AtomicU64,
    written_index: AtomicU64,
    /// The flusher waits for new data and wants an unpark on the next append.
    flusher_idle: AtomicBool,
    durable_index: AtomicU64,
    stop: AtomicBool,
    error: Mutex<Option<String>>,
    hook: Mutex<Option<DurableHook>>,
}

/// Called by the flusher with the new durable index (records below it are durable).
pub type DurableHook = Arc<dyn Fn(u64) + Send + Sync>;

/// The single writer of a journal.
pub struct Appender {
    dir: PathBuf,
    opts: Options,
    journal_id: u64,
    seg: Arc<Seg>,
    off: usize,
    next_index: u64,
    max_record: usize,
    shared: Arc<FlushShared>,
    flusher: Option<std::thread::Thread>,
    threads: Vec<JoinHandle<()>>,
    bg: Arc<Background>,
    /// Offset of the last record in the current segment.
    last_off: Option<usize>,
    /// The last record found on open, when it is in the previous segment.
    recovered_last: Option<(Arc<Seg>, usize)>,
    bell: Option<Doorbell>,
    _lock: File,
}

impl std::fmt::Debug for Appender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Appender")
            .field("dir", &self.dir)
            .field("next_index", &self.next_index)
            .finish_non_exhaustive()
    }
}

struct Background {
    dir: PathBuf,
    journal_id: u64,
    segment_bytes: usize,
    pretouch: bool,
    max_bytes: u64,
    max_age: Option<Duration>,
    /// Highest segment number already prepared.
    prepared: AtomicU64,
    /// Segment number the writer is on.
    current: AtomicU64,
    request: Mutex<Option<u64>>,
    /// Serialises segment creation between the writer and this thread.
    creating: Mutex<()>,
    /// The next segment, mapped and pre-touched, ready for the writer.
    spare: Mutex<Option<Seg>>,
    /// Finished segments to flush, after which their logs are deleted.
    finish: Mutex<Vec<Arc<Seg>>>,
    /// The segment the log writer is on (Disk): retention never reaches it.
    logging: AtomicU64,
    stop: AtomicBool,
}

/// Writes every page from the first page boundary after `off` to the end of
/// the segment, through this mapping, so that later appends find the pages
/// resident and mapped (no soft or hard page faults on the hot path). Only
/// bytes beyond the last written record are touched; they are zero already.
fn touch_from(seg: &Seg, off: usize) {
    let start = (off / PAGE + 1) * PAGE;
    for p in (start..seg.len()).step_by(PAGE) {
        // SAFETY: in bounds; this region is unwritten and owned by the writer.
        unsafe { std::ptr::write_volatile(seg.base().add(p), 0) };
    }
}

impl Background {
    /// Prepares segment `segno` off the hot path: created and pre-touched
    /// under a temporary name, then renamed into place, unless the writer,
    /// which never waits for this, has created it meanwhile.
    fn prepare(&self, segno: u64) -> Result<()> {
        if self.prepared.load(Ordering::Acquire) >= segno || segment_path(&self.dir, segno).exists() {
            return Ok(());
        }
        let path = segment_path(&self.dir, segno);
        let prep = path.with_extension("lwj.prep");
        Seg::create_at(&prep, segno, self.journal_id, self.segment_bytes)?;
        let seg = Seg::open_rw(&prep, segno)?;
        if self.pretouch {
            touch_from(&seg, 0);
        }
        let _g = self
            .creating
            .lock()
            .map_err(|_| Error::Invalid("segment creation poisoned".into()))?;
        if path.exists() {
            // the writer got there first
            drop(seg);
            let _ = std::fs::remove_file(&prep);
            return Ok(());
        }
        // the mapping stays valid across the rename
        std::fs::rename(&prep, &path)?;
        if let Ok(mut sp) = self.spare.lock() {
            *sp = Some(seg);
        }
        self.prepared.fetch_max(segno, Ordering::AcqRel);
        Ok(())
    }

    /// The writer's segment for a roll: the prepared spare, or (if the
    /// background thread is behind) a new one at once, not pre-touched.
    fn take_or_create(&self, segno: u64) -> Result<Seg> {
        let _g = self
            .creating
            .lock()
            .map_err(|_| Error::Invalid("segment creation poisoned".into()))?;
        if let Some(s) = self.spare.lock().ok().and_then(|mut s| s.take()) {
            if s.segno == segno {
                return Ok(s);
            }
        }
        let path = segment_path(&self.dir, segno);
        if !path.exists() {
            Seg::create(&self.dir, segno, self.journal_id, self.segment_bytes)?;
        }
        self.prepared.fetch_max(segno, Ordering::AcqRel);
        Seg::open_rw(&path, segno)
    }

    /// Flushes finished segments and deletes their logs (they are no longer needed).
    fn finish_segments(&self) {
        let list = self.finish.lock().map(|mut l| std::mem::take(&mut *l)).unwrap_or_default();
        for seg in list {
            if seg.map.flush().is_ok() {
                let _ = std::fs::remove_file(wal_path(&self.dir, seg.segno));
            }
        }
    }

    fn prune(&self) {
        let Ok(segs) = list_segments(&self.dir) else { return };
        let current = self.current.load(Ordering::Acquire);
        let old: Vec<u64> = segs.into_iter().filter(|s| *s < current).collect();
        if old.is_empty() {
            return;
        }
        let size = |s: u64| std::fs::metadata(segment_path(&self.dir, s)).map(|m| m.len()).unwrap_or(0);
        let mut total: u64 = old.iter().map(|s| size(*s)).sum::<u64>() + self.segment_bytes as u64 * 2;
        for s in old {
            let p = segment_path(&self.dir, s);
            let too_big = self.max_bytes > 0 && total > self.max_bytes;
            // a segment is old once the segment after it was created more than max_age ago
            let too_old = self.max_age.is_some_and(|age| {
                read_created_ms(&segment_path(&self.dir, s + 1)).is_ok_and(|c| now_ms().saturating_sub(c) > age.as_millis() as u64)
            });
            // never while its log still exists (not yet flushed), nor ahead of the log writer
            if !(too_big || too_old) || wal_path(&self.dir, s).exists() || s >= self.logging.load(Ordering::Acquire) {
                break;
            }
            // fails while a reader still maps it on Windows; retried next time
            if std::fs::remove_file(&p).is_ok() {
                total = total.saturating_sub(size(s).max(self.segment_bytes as u64));
            } else {
                break;
            }
        }
    }

    fn run(self: Arc<Self>) {
        let mut next_prune = Instant::now();
        while !self.stop.load(Ordering::Acquire) {
            // the next segment first: the writer needs it soonest
            let req = self.request.lock().ok().and_then(|mut r| r.take());
            if let Some(segno) = req {
                let _ = self.prepare(segno);
            }
            self.finish_segments();
            if req.is_some() {
                self.prune();
            }
            if Instant::now() >= next_prune {
                self.prune();
                next_prune = Instant::now() + Duration::from_secs(30);
            }
            std::thread::park_timeout(Duration::from_millis(200));
        }
        self.finish_segments();
    }
}

impl Appender {
    /// Opens (or creates) the journal in `dir` for writing. Fails if another
    /// writer has it open.
    pub fn open(dir: impl AsRef<Path>, opts: Options) -> Result<Self> {
        Self::open_inner(dir.as_ref(), opts, false)
    }

    /// Like [`open`](Self::open) but waits for the writer lock.
    pub fn open_wait(dir: impl AsRef<Path>, opts: Options) -> Result<Self> {
        Self::open_inner(dir.as_ref(), opts, true)
    }

    fn open_inner(dir: &Path, mut opts: Options, wait: bool) -> Result<Self> {
        opts.segment_bytes = opts.segment_bytes.max(64 * 1024).div_ceil(PAGE) * PAGE;
        std::fs::create_dir_all(dir)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(".lock"))?;
        if wait {
            lock.lock()?;
        } else if lock.try_lock().is_err() {
            return Err(Error::Locked(dir.to_path_buf()));
        }
        // leftovers of an interrupted segment creation
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.ends_with(".lwj.tmp") || n.ends_with(".lwj.prep") {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        let segs = list_segments(dir)?;
        // current = the last segment that has started (first index set);
        // later ones are prepared spares
        let mut current = None;
        for s in segs.iter().rev() {
            if read_first_index(&segment_path(dir, *s))? != UNSET {
                current = Some(*s);
                break;
            }
        }
        let (seg, off, next_index, journal_id, last) = match current {
            None => {
                // a new journal (spares without a started segment are discarded)
                for s in &segs {
                    let _ = std::fs::remove_file(segment_path(dir, *s));
                }
                for w in list_numbered(dir, ".wal")? {
                    let _ = std::fs::remove_file(wal_path(dir, w));
                }
                let id = new_journal_id();
                let segno = segs.last().map(|s| s + 1).unwrap_or(1);
                Seg::create(dir, segno, id, opts.segment_bytes)?;
                let seg = Seg::open_rw(&segment_path(dir, segno), segno)?;
                seg.u64_at(24).store(0, Ordering::Release);
                seg.map.flush_range(0, FILE_HEADER)?;
                (seg, FIRST, 0, id, None)
            }
            Some(segno) => {
                let seg = Seg::open_rw(&segment_path(dir, segno), segno)?;
                let id = seg.journal_id();
                let first = seg.first_index();
                // a crash during a roll can leave the previous segment without its end marker
                if segno > 1 {
                    if let Ok(prev) = Seg::open_rw(&segment_path(dir, segno - 1), segno - 1) {
                        let pe = scan(&prev, prev.first_index());
                        if !pe.eos {
                            if pe.next_index != first {
                                return Err(Error::Corrupt(format!(
                                    "segment {} ends at index {} but segment {segno} starts at {first}",
                                    segno - 1,
                                    pe.next_index
                                )));
                            }
                            zero_tail(&prev, pe.off);
                            prev.u32_at(pe.off).store(EOS, Ordering::Release);
                            prev.map.flush()?;
                        }
                    }
                }
                let mut end = scan(&seg, first);
                let mut seg = seg;
                if end.eos {
                    // closed, but the next segment's header did not reach the
                    // disk (power loss right after a roll): start it now
                    let next = segno + 1;
                    let np = segment_path(dir, next);
                    if !np.exists() {
                        Seg::create(dir, next, id, opts.segment_bytes)?;
                    }
                    let n = Seg::open_rw(&np, next)?;
                    if n.journal_id() != id {
                        return Err(Error::Corrupt(format!("segment {next} belongs to another journal")));
                    }
                    n.u64_at(24).store(end.next_index, Ordering::Release);
                    n.map.flush_range(0, FILE_HEADER)?;
                    let first = end.next_index;
                    seg = n;
                    end = scan(&seg, first);
                }
                // discard a torn record and anything written beyond it
                if zero_tail(&seg, end.off) {
                    seg.map.flush()?;
                }
                // the last record may be in the previous segment
                let last = match end.last {
                    Some((o, _)) => Some((None, o)),
                    None if seg.segno > 1 => Seg::open_rw(&segment_path(dir, seg.segno - 1), seg.segno - 1)
                        .ok()
                        .and_then(|p| scan(&p, p.first_index()).last.map(|(o, _)| (Some(Arc::new(p)), o))),
                    None => None,
                };
                (seg, end.off, end.next_index, id, last)
            }
        };
        if opts.pretouch {
            touch_from(&seg, off);
        }
        let seg = Arc::new(seg);
        let max_record = (opts.segment_bytes / 4).min(u32::MAX as usize - 2) - REC_HEADER;
        let shared = Arc::new(FlushShared {
            current: Mutex::new(seg.clone()),
            written_off: AtomicU64::new(off as u64),
            written_index: AtomicU64::new(next_index),
            flusher_idle: AtomicBool::new(false),
            durable_index: AtomicU64::new(next_index),
            stop: AtomicBool::new(false),
            error: Mutex::new(None),
            hook: Mutex::new(None),
        });
        let bg = Arc::new(Background {
            dir: dir.to_path_buf(),
            journal_id,
            segment_bytes: opts.segment_bytes,
            pretouch: opts.pretouch,
            max_bytes: opts.max_bytes,
            max_age: opts.max_age,
            prepared: AtomicU64::new(seg.segno),
            current: AtomicU64::new(seg.segno),
            request: Mutex::new(Some(seg.segno + 1)),
            creating: Mutex::new(()),
            spare: Mutex::new(None),
            finish: Mutex::new(Vec::new()),
            logging: AtomicU64::new(u64::MAX),
            stop: AtomicBool::new(false),
        });
        let (last_off, recovered_last) = match last {
            Some((None, o)) => (Some(o), None),
            Some((Some(prev), o)) => (None, Some((prev, o))),
            None => (None, None),
        };
        let mut a = Self {
            dir: dir.to_path_buf(),
            opts,
            journal_id,
            seg,
            off,
            next_index,
            max_record,
            shared,
            flusher: None,
            threads: Vec::new(),
            bg,
            last_off,
            recovered_last,
            bell: Doorbell::open(dir).ok(),
            _lock: lock,
        };
        a.replay_logs()?;
        {
            let bg = a.bg.clone();
            a.threads
                .push(std::thread::Builder::new().name("lw-journal-bg".into()).spawn(move || bg.run())?);
        }
        if a.opts.durability == Durability::Disk {
            let (sh, dir) = (a.shared.clone(), a.dir.clone());
            let bg = a.bg.clone();
            // after the log replay, before any append by the caller
            let open_off = a.off;
            let t = std::thread::Builder::new()
                .name("lw-journal-flush".into())
                .spawn(move || flush_loop(sh, dir, journal_id, bg, open_off))?;
            a.flusher = Some(t.thread().clone());
            a.threads.push(t);
        }
        Ok(a)
    }

    /// After a power loss, the write-ahead logs hold durable records the
    /// segments may have lost: put them back, then retire the logs.
    fn replay_logs(&mut self) -> Result<()> {
        let wals = list_numbered(&self.dir, ".wal")?;
        if wals.is_empty() {
            return Ok(());
        }
        let mut restored = 0u64;
        for w in &wals {
            for (idx, payload) in read_wal(&wal_path(&self.dir, *w), self.journal_id)? {
                if idx == self.next_index {
                    self.append(&payload)?;
                    restored += 1;
                } else if idx > self.next_index {
                    return Err(Error::Corrupt(format!(
                        "write-ahead log {w} continues at index {idx}, the journal ends at {}",
                        self.next_index
                    )));
                }
            }
        }
        // the segments now hold everything: make that durable, then drop the logs
        self.flush()?;
        for s in list_segments(&self.dir)? {
            if let Ok(seg) = Seg::open_rw(&segment_path(&self.dir, s), s) {
                if seg.first_index() != UNSET {
                    seg.map.flush()?;
                }
            }
        }
        for w in wals {
            let _ = std::fs::remove_file(wal_path(&self.dir, w));
        }
        let _ = restored;
        Ok(())
    }

    /// Installs a hook the flusher calls whenever records become durable
    /// (Disk durability; with Memory every append is durable at once).
    pub fn on_durable(&self, hook: DurableHook) {
        if let Ok(mut h) = self.shared.hook.lock() {
            *h = Some(hook);
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn journal_id(&self) -> u64 {
        self.journal_id
    }

    /// The index the next append will get (= number of records ever written).
    pub fn next_index(&self) -> u64 {
        self.next_index
    }

    /// Records below this index are durable.
    pub fn durable_index(&self) -> u64 {
        if self.opts.durability == Durability::Memory {
            self.next_index
        } else {
            self.shared.durable_index.load(Ordering::Acquire)
        }
    }

    pub fn max_record(&self) -> usize {
        self.max_record
    }

    /// The last record written (after `open`, the last one recovered).
    pub fn last(&self) -> Option<(u64, &[u8])> {
        let (seg, off) = match self.last_off {
            Some(o) => (&self.seg, o),
            None => {
                let (s, o) = self.recovered_last.as_ref()?;
                (s, *o)
            }
        };
        let w = seg.u32_at(off).load(Ordering::Acquire);
        let len = (w - 1) as usize;
        let idx = seg.u64_at(off + 8).load(Ordering::Relaxed);
        Some((idx, seg.bytes(off + REC_HEADER, len)))
    }

    /// Appends one record; returns its index.
    #[inline]
    pub fn append(&mut self, payload: &[u8]) -> Result<u64> {
        self.append_with(payload.len(), |buf| buf.copy_from_slice(payload))
    }

    /// Appends a record of `len` bytes written in place by `fill` (no copy).
    #[inline]
    pub fn append_with(&mut self, len: usize, fill: impl FnOnce(&mut [u8])) -> Result<u64> {
        if len > self.max_record {
            return Err(Error::TooLarge(len, self.max_record));
        }
        let need = align8(REC_HEADER + len);
        // always keep room for the end-of-segment word
        if self.off + need + 8 > self.seg.len() {
            self.roll()?;
        }
        let off = self.off;
        let idx = self.next_index;
        let seg = &self.seg;
        // SAFETY: [off, off+need) is inside the mapping and owned by the
        // single writer until the state word publishes it.
        let buf = unsafe { std::slice::from_raw_parts_mut(seg.base().add(off + REC_HEADER), len) };
        fill(buf);
        let c = crc(idx, buf);
        seg.u64_at(off + 8).store(idx, Ordering::Relaxed);
        seg.u32_at(off + 4).store(c, Ordering::Relaxed);
        seg.u32_at(off).store(len as u32 + 1, Ordering::Release);
        self.last_off = Some(off);
        self.off = off + need;
        self.next_index = idx + 1;
        self.shared.written_off.store(self.off as u64, Ordering::Release);
        self.shared.written_index.store(self.next_index, Ordering::Release);
        if let Some(b) = &self.bell {
            b.ring();
        }
        if let Some(f) = &self.flusher {
            if self.shared.flusher_idle.load(Ordering::Relaxed) && self.shared.flusher_idle.swap(false, Ordering::AcqRel) {
                f.unpark();
            }
        }
        // half way through a segment, have the next one prepared
        if off < self.seg.len() / 2 && self.off >= self.seg.len() / 2 {
            if let Ok(mut r) = self.bg.request.lock() {
                *r = Some(self.seg.segno + 1);
            }
            if let Some(t) = self.threads.first() {
                t.thread().unpark();
            }
        }
        Ok(idx)
    }

    fn roll(&mut self) -> Result<()> {
        let next = self.seg.segno + 1;
        let new = Arc::new(self.bg.take_or_create(next)?);
        if new.journal_id() != self.journal_id {
            return Err(Error::Corrupt(format!("segment {next} belongs to another journal")));
        }
        // 1. the new segment's first index, 2. the old segment's end marker:
        // a crash in between is repaired on open
        // Not flushed here: on Windows that flushes the whole (pre-touched)
        // file, a stall of up to hundreds of ms. The records are in the
        // write-ahead log; a header lost to a power loss is rebuilt on open.
        new.u64_at(24).store(self.next_index, Ordering::Release);
        self.seg.u32_at(self.off).store(EOS, Ordering::Release);
        {
            let mut cur = self.shared.current.lock().map_err(|_| Error::Invalid("flusher poisoned".into()))?;
            *cur = new.clone();
        }
        if self.opts.durability == Durability::Memory {
            // nobody logs it: flush it in the background (best effort)
            if let Ok(mut f) = self.bg.finish.lock() {
                f.push(self.seg.clone());
            }
        }
        self.seg = new;
        self.off = FIRST;
        self.last_off = None;
        self.recovered_last = None;
        self.bg.current.store(next, Ordering::Release);
        // start preparing the one after at once
        if let Ok(mut r) = self.bg.request.lock() {
            *r = Some(next + 1);
        }
        if let Some(t) = self.threads.first() {
            t.thread().unpark();
        }
        Ok(())
    }

    /// Flushes the current segment's records to the device (blocking).
    pub fn flush(&self) -> Result<()> {
        self.seg.map.flush_range(0, self.off)?;
        self.shared.durable_index.fetch_max(self.next_index, Ordering::AcqRel);
        Ok(())
    }

    /// The flusher's last error, if it failed.
    pub fn flush_error(&self) -> Option<String> {
        self.shared.error.lock().ok().and_then(|e| e.clone())
    }
}

impl Drop for Appender {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        self.bg.stop.store(true, Ordering::Release);
        for t in self.threads.drain(..) {
            t.thread().unpark();
            let _ = t.join();
        }
        if self.opts.durability == Durability::Disk && self.flush().is_ok() {
            // the segments hold everything durably now: the logs can go
            if let Ok(wals) = list_numbered(&self.dir, ".wal") {
                for w in wals {
                    if w < self.seg.segno {
                        if let Ok(seg) = Seg::open_rw(&segment_path(&self.dir, w), w) {
                            if seg.map.flush().is_err() {
                                continue;
                            }
                        }
                    }
                    let _ = std::fs::remove_file(wal_path(&self.dir, w));
                }
            }
        }
    }
}

/// The log writer of one segment.
struct LogCursor {
    seg: Arc<Seg>,
    file: File,
    off: usize,
}

impl LogCursor {
    fn open(dir: &Path, seg: Arc<Seg>, journal_id: u64, from: usize) -> io::Result<Self> {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(wal_path(dir, seg.segno))?;
        let mut h = [0u8; WAL_HEADER];
        h[..8].copy_from_slice(&WAL_MAGIC);
        h[8..].copy_from_slice(&journal_id.to_le_bytes());
        file.write_all(&h)?;
        Ok(Self { seg, file, off: from })
    }

    /// Copies the records written since the last call into `buf`; returns
    /// the index after the last one copied and whether the segment ended.
    fn collect(&mut self, upto: usize, buf: &mut Vec<u8>) -> (Option<u64>, bool) {
        let seg = &self.seg;
        let mut next = None;
        while self.off + 8 <= seg.len() && self.off < upto.max(self.off + 1) {
            let w = seg.u32_at(self.off).load(Ordering::Acquire);
            if w == 0 {
                break;
            }
            if w == EOS {
                return (next, true);
            }
            let size = align8(REC_HEADER + (w - 1) as usize);
            if self.off + size > seg.len() {
                break;
            }
            buf.extend_from_slice(seg.bytes(self.off, size));
            next = Some(seg.u64_at(self.off + 8).load(Ordering::Relaxed) + 1);
            self.off += size;
        }
        (next, false)
    }
}

/// Group commit through the write-ahead log: copy what was appended, write
/// it, sync the log, publish the durable index. One sync covers everything
/// appended while the previous one ran, so throughput grows with load while
/// an isolated record waits only for its own sync. The writer is never
/// involved.
fn flush_loop(sh: Arc<FlushShared>, dir: PathBuf, journal_id: u64, bg: Arc<Background>, open_off: usize) {
    let mut cur: Option<LogCursor> = None;
    // the first log starts where the writer was at open (earlier records are
    // durable already; captured at open, not when this thread happens to
    // start); every later one at a segment's start
    let mut start_off = Some(open_off);
    // after a finished segment: the next one to log
    let mut want: Option<u64> = None;
    let mut buf = Vec::with_capacity(1 << 20);
    let fail = |e: &dyn std::fmt::Display| {
        if let Ok(mut err) = sh.error.lock() {
            *err = Some(e.to_string());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    loop {
        let stopping = sh.stop.load(Ordering::Acquire);
        let newest = match sh.current.lock() {
            Ok(c) => c.clone(),
            Err(_) => return,
        };
        // the writer may be several segments ahead: log them in order
        let c = match cur.as_mut() {
            Some(c) => c,
            None => {
                let opened = match want {
                    Some(no) if no != newest.segno => Seg::open_ro(&segment_path(&dir, no), no)
                        .map(Arc::new)
                        .map_err(|e| io::Error::other(e.to_string())),
                    _ => Ok(newest.clone()),
                }
                .and_then(|seg| LogCursor::open(&dir, seg, journal_id, start_off.unwrap_or(FIRST)));
                match opened {
                    Ok(c) => {
                        start_off = None;
                        want = None;
                        cur.insert(c)
                    }
                    Err(e) => {
                        fail(&e);
                        continue;
                    }
                }
            }
        };
        bg.logging.store(c.seg.segno, Ordering::Release);
        let upto = if c.seg.segno == newest.segno {
            sh.written_off.load(Ordering::Acquire) as usize
        } else {
            usize::MAX
        };
        buf.clear();
        let (next, ended) = c.collect(upto, &mut buf);
        if !buf.is_empty() {
            if let Err(e) = c.file.write_all(&buf).and_then(|_| c.file.sync_data()) {
                fail(&e);
                continue;
            }
        }
        if let Some(n) = next {
            let prev = sh.durable_index.fetch_max(n, Ordering::AcqRel);
            if n > prev {
                let hook = sh.hook.lock().ok().and_then(|h| h.clone());
                if let Some(h) = hook {
                    h(n);
                }
            }
        }
        if ended {
            // that segment is complete and logged: flush it in the background,
            // then its log goes; continue with the next segment
            if let Some(seg) = cur.take().map(|c| c.seg) {
                want = Some(seg.segno + 1);
                start_off = None;
                if let Ok(mut f) = bg.finish.lock() {
                    f.push(seg);
                }
            }
            continue;
        }
        if next.is_some() {
            continue;
        }
        if stopping {
            return;
        }
        // nothing new: sleep until the writer appends
        sh.flusher_idle.store(true, Ordering::Release);
        if sh.written_index.load(Ordering::Acquire) <= sh.durable_index.load(Ordering::Acquire) {
            std::thread::park_timeout(Duration::from_millis(50));
        }
        sh.flusher_idle.store(false, Ordering::Release);
    }
}

/// One record read by a tailer.
#[derive(Debug, Clone, Copy)]
pub struct Entry<'a> {
    pub index: u64,
    pub data: &'a [u8],
}

/// Summary of a journal on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub journal_id: u64,
    /// First index still retained.
    pub first_index: u64,
    /// Index the next record will get.
    pub next_index: u64,
    pub segments: usize,
    pub bytes: u64,
}

/// Inspects a journal without opening it for writing.
pub fn info(dir: impl AsRef<Path>) -> Result<Info> {
    let dir = dir.as_ref();
    let segs = list_segments(dir)?;
    let mut started = Vec::new();
    for s in &segs {
        let fi = read_first_index(&segment_path(dir, *s))?;
        if fi != UNSET {
            started.push((*s, fi));
        }
    }
    let bytes = segs
        .iter()
        .map(|s| std::fs::metadata(segment_path(dir, *s)).map(|m| m.len()).unwrap_or(0))
        .sum();
    let Some(&(last_seg, last_first)) = started.last() else {
        return Err(Error::Invalid(format!("no journal in {}", dir.display())));
    };
    let seg = Seg::open_ro(&segment_path(dir, last_seg), last_seg)?;
    let end = scan(&seg, last_first);
    Ok(Info {
        journal_id: seg.journal_id(),
        first_index: started[0].1,
        next_index: end.next_index,
        segments: segs.len(),
        bytes,
    })
}

struct Checkpoint {
    map: MmapRaw,
    _file: File,
}

impl Checkpoint {
    fn cell(&self, off: usize) -> &AtomicU64 {
        // SAFETY: the mapping is a page, offsets are 8-aligned.
        unsafe { &*(self.map.as_mut_ptr().add(off) as *const AtomicU64) }
    }
}

/// Reads a journal, from any process. A named tailer keeps its position in
/// `tailers/<name>.pos` (exclusive to one reader at a time).
pub struct Tailer {
    dir: PathBuf,
    seg: Option<Seg>,
    off: usize,
    next_index: u64,
    verify: bool,
    checkpoint: Option<Checkpoint>,
    journal_id: u64,
    bell: Option<Doorbell>,
}

impl std::fmt::Debug for Tailer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tailer")
            .field("dir", &self.dir)
            .field("next_index", &self.next_index)
            .finish_non_exhaustive()
    }
}

// SAFETY: see `Seg`; the tailer's own state is owned.
unsafe impl Send for Tailer {}

impl Tailer {
    /// An anonymous tailer at the first retained record.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let mut t = Self {
            dir: dir.as_ref().to_path_buf(),
            seg: None,
            off: FIRST,
            next_index: 0,
            verify: true,
            checkpoint: None,
            journal_id: 0,
            bell: None,
        };
        t.rewind()?;
        Ok(t)
    }

    /// A named tailer: resumes after the last [`commit`](Self::commit)ted
    /// record (or at the start of a new journal).
    pub fn named(dir: impl AsRef<Path>, name: &str) -> Result<Self> {
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') || name.len() > 64 {
            return Err(Error::Invalid(format!("tailer name {name:?}: use letters, digits, - _ .")));
        }
        let mut t = Self::open(&dir)?;
        let tdir = t.dir.join("tailers");
        std::fs::create_dir_all(&tdir)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(tdir.join(format!("{name}.pos")))?;
        if file.try_lock().is_err() {
            return Err(Error::TailerInUse(name.to_owned()));
        }
        if file.metadata()?.len() < PAGE as u64 {
            file.set_len(PAGE as u64)?;
        }
        let map = MmapOptions::new().map_raw(&file)?;
        let cp = Checkpoint { map, _file: file };
        let magic = cp.cell(0).load(Ordering::Acquire).to_le_bytes();
        let id = cp.cell(8).load(Ordering::Acquire);
        if magic == CHECKPOINT_MAGIC && id == t.journal_id {
            let pos = cp.cell(16).load(Ordering::Acquire);
            match t.seek(pos) {
                Ok(_) => {}
                Err(Error::Pruned(_, first)) => {
                    t.seek(first)?;
                }
                Err(e) => return Err(e),
            }
        } else {
            cp.cell(8).store(t.journal_id, Ordering::Release);
            cp.cell(16).store(t.next_index, Ordering::Release);
            cp.cell(0).store(u64::from_le_bytes(CHECKPOINT_MAGIC), Ordering::Release);
        }
        t.checkpoint = Some(cp);
        Ok(t)
    }

    /// True if [`read`](Self::read) would return a record (or cross into the
    /// next segment) now.
    #[inline]
    pub fn ready(&self) -> bool {
        self.seg
            .as_ref()
            .is_some_and(|s| self.off + 8 <= s.len() && s.u32_at(self.off).load(Ordering::Acquire) != 0)
    }

    /// Sleeps until the writer appends (woken at once, from any process on
    /// this host) or `timeout` passes. Returns immediately if a record is
    /// ready. Uses no CPU while sleeping.
    pub fn wait(&mut self, timeout: Duration) {
        if self.bell.is_none() {
            self.bell = Doorbell::open(&self.dir).ok();
        }
        match &self.bell {
            Some(b) => {
                let (seg, off) = (self.seg.as_ref(), self.off);
                b.sleep(timeout, || {
                    seg.is_some_and(|s| off + 8 <= s.len() && s.u32_at(off).load(Ordering::Acquire) != 0)
                });
            }
            None => std::thread::sleep(timeout.min(Duration::from_millis(1))),
        }
    }

    /// Skip CRC checks on read (the writer still writes them).
    pub fn set_verify(&mut self, verify: bool) {
        self.verify = verify;
    }

    pub fn journal_id(&self) -> u64 {
        self.journal_id
    }

    /// Index of the next record [`read`](Self::read) returns.
    pub fn index(&self) -> u64 {
        self.next_index
    }

    /// Saves the position (the next index to read) for a named tailer.
    #[inline]
    pub fn commit(&self) {
        if let Some(cp) = &self.checkpoint {
            cp.cell(16).store(self.next_index, Ordering::Release);
        }
    }

    /// Flushes the saved position to the device.
    pub fn commit_durable(&self) -> Result<()> {
        self.commit();
        if let Some(cp) = &self.checkpoint {
            cp.map.flush()?;
        }
        Ok(())
    }

    fn started_segments(&self) -> Result<Vec<(u64, u64)>> {
        let mut v = Vec::new();
        for s in list_segments(&self.dir)? {
            let fi = read_first_index(&segment_path(&self.dir, s))?;
            if fi != UNSET {
                v.push((s, fi));
            }
        }
        Ok(v)
    }

    fn rewind(&mut self) -> Result<()> {
        let segs = self.started_segments()?;
        let Some(&(s, first)) = segs.first() else {
            return Err(Error::Invalid(format!("no journal in {}", self.dir.display())));
        };
        let seg = Seg::open_ro(&segment_path(&self.dir, s), s)?;
        self.journal_id = seg.journal_id();
        self.seg = Some(seg);
        self.off = FIRST;
        self.next_index = first;
        Ok(())
    }

    /// Moves to `index` (or to the end, if it is beyond the last record).
    /// Returns the index actually reached.
    pub fn seek(&mut self, index: u64) -> Result<u64> {
        let segs = self.started_segments()?;
        let Some(&(first_seg, first)) = segs.first() else {
            return Err(Error::Invalid(format!("no journal in {}", self.dir.display())));
        };
        if index < first {
            return Err(Error::Pruned(index, first));
        }
        let &(s, fi) = segs.iter().rev().find(|(_, fi)| *fi <= index).unwrap_or(&(first_seg, first));
        let seg = Seg::open_ro(&segment_path(&self.dir, s), s)?;
        let mut off = FIRST;
        let mut idx = fi;
        while idx < index && off + 8 <= seg.len() {
            let w = seg.u32_at(off).load(Ordering::Acquire);
            if w == 0 || w == EOS {
                break;
            }
            off += align8(REC_HEADER + (w - 1) as usize);
            idx += 1;
        }
        self.seg = Some(seg);
        self.off = off;
        self.next_index = idx;
        Ok(idx)
    }

    /// Moves past the last record written so far.
    pub fn to_end(&mut self) -> Result<u64> {
        self.seek(u64::MAX - 1)?;
        // follow end markers into the newest segment
        while self.read()?.is_some() {}
        Ok(self.next_index)
    }

    /// The next record, or `None` if the writer has not written it yet.
    /// Never blocks.
    #[inline]
    pub fn read(&mut self) -> Result<Option<Entry<'_>>> {
        loop {
            let Some(seg) = self.seg.as_ref() else { return Ok(None) };
            if self.off + 8 > seg.len() {
                return Err(Error::Corrupt(format!("segment {} overran without an end marker", seg.segno)));
            }
            let w = seg.u32_at(self.off).load(Ordering::Acquire);
            if w == 0 {
                return Ok(None);
            }
            if w == EOS {
                let next = seg.segno + 1;
                let path = segment_path(&self.dir, next);
                let nseg = match Seg::open_ro(&path, next) {
                    Ok(s) => s,
                    Err(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                        return Err(Error::Corrupt(format!("segment {next} is missing after an end marker")));
                    }
                    Err(e) => return Err(e),
                };
                let fi = nseg.first_index();
                if fi != self.next_index {
                    return Err(Error::Corrupt(format!(
                        "segment {next} starts at index {fi}, expected {}",
                        self.next_index
                    )));
                }
                self.seg = Some(nseg);
                self.off = FIRST;
                continue;
            }
            let len = (w - 1) as usize;
            let off = self.off;
            if off + align8(REC_HEADER + len) > seg.len() {
                return Err(Error::Corrupt(format!(
                    "record at index {} overruns segment {}",
                    self.next_index, seg.segno
                )));
            }
            let idx = seg.u64_at(off + 8).load(Ordering::Relaxed);
            if idx != self.next_index {
                return Err(Error::Corrupt(format!("record at index {} carries index {idx}", self.next_index)));
            }
            let data = seg.bytes(off + REC_HEADER, len);
            if self.verify && crc(idx, data) != seg.u32_at(off + 4).load(Ordering::Relaxed) {
                return Err(Error::Corrupt(format!("checksum mismatch at index {idx}")));
            }
            self.off = off + align8(REC_HEADER + len);
            self.next_index = idx + 1;
            // re-borrow for the returned lifetime
            let seg = self.seg.as_ref().ok_or_else(|| Error::Invalid("no segment".into()))?;
            return Ok(Some(Entry {
                index: idx,
                data: seg.bytes(off + REC_HEADER, len),
            }));
        }
    }
}

/// Waiting for new records without a system call per poll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdleStrategy {
    /// Spin on the core (lowest latency, one core per waiter).
    Spin,
    /// Spin briefly, then yield, then sleep in short steps (little CPU).
    Backoff,
}

/// Progressive idle helper for polling loops.
#[derive(Debug, Clone)]
pub struct Idler {
    strategy: IdleStrategy,
    n: u32,
}

impl Idler {
    pub fn new(strategy: IdleStrategy) -> Self {
        Self { strategy, n: 0 }
    }

    /// Call after a poll that found work.
    #[inline]
    pub fn reset(&mut self) {
        self.n = 0;
    }

    /// Call after a poll that found nothing.
    #[inline]
    pub fn idle(&mut self) {
        self.n = self.n.saturating_add(1);
        match self.strategy {
            IdleStrategy::Spin => std::hint::spin_loop(),
            IdleStrategy::Backoff => {
                if self.n < 1_000 {
                    std::hint::spin_loop();
                } else if self.n < 20_000 {
                    std::thread::yield_now();
                } else {
                    std::thread::sleep(Duration::from_micros(500));
                }
            }
        }
    }
}
