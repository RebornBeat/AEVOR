//! Storage backends: a durable log file, and memory for tests.

use serde::{Deserialize, Serialize};
use aevor_core::storage::{StorageKey, StorageValue};
use crate::StorageResult;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackendConfig {
    pub path: std::path::PathBuf,
    pub cache_size_bytes: usize,
    pub write_buffer_size_bytes: usize,
    pub max_open_files: i32,
}

impl Default for BackendConfig {
    fn default() -> Self {
        Self {
            path: std::path::PathBuf::from("./aevor-data"),
            cache_size_bytes: 256 * 1024 * 1024,
            write_buffer_size_bytes: 64 * 1024 * 1024,
            max_open_files: 1000,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WriteOptions {
    pub sync: bool,
    pub disable_wal: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReadOptions {
    pub verify_checksums: bool,
    pub fill_cache: bool,
}

impl Default for ReadOptions {
    fn default() -> Self { Self { verify_checksums: true, fill_cache: true } }
}

/// Core trait for storage backends.
pub trait StorageBackend: Send + Sync {
    /// Retrieve the value for a key.
    ///
    /// # Errors
    /// Returns an error if the underlying storage read fails.
    fn get(&self, key: &StorageKey) -> StorageResult<Option<StorageValue>>;

    /// Write a key-value pair.
    ///
    /// # Errors
    /// Returns an error if the underlying storage write fails.
    fn put(&mut self, key: StorageKey, value: StorageValue) -> StorageResult<()>;

    /// Delete a key.
    ///
    /// # Errors
    /// Returns an error if the underlying storage delete fails.
    fn delete(&mut self, key: &StorageKey) -> StorageResult<()>;

    /// Write and delete all of these together: after a crash either all of it is
    /// there or none.
    ///
    /// # Errors
    /// Nothing was written.
    fn write_batch(&mut self, changes: Vec<(StorageKey, Option<StorageValue>)>) -> StorageResult<()>;

    /// Flush all pending writes to durable storage.
    ///
    /// # Errors
    /// Returns an error if the flush cannot be completed.
    fn flush(&mut self) -> StorageResult<()>;

    /// Enumerate all live key-value pairs.
    ///
    /// Used for authenticated-state reconstruction on startup and for state
    /// sync when a node joins.
    ///
    /// # Errors
    /// Returns an error if the underlying store cannot be read.
    fn scan(&self) -> StorageResult<Vec<(StorageKey, StorageValue)>>;

    /// Scan only the entries whose key starts with `prefix` (p14).
    ///
    /// The default filters [`Self::scan`], which is **correct but not
    /// fast** — it still reads everything, it just returns less. That is
    /// deliberate: it keeps this addition non-breaking for every existing
    /// implementor. A backend that can seek by prefix should override;
    /// `LogBackend`'s in-memory index is already keyed and could be
    /// range-scanned for a real efficiency win later without blocking this
    /// change.
    ///
    /// # Errors
    /// Returns an error if the underlying store cannot be read.
    fn scan_prefix(&self, prefix: &[u8]) -> StorageResult<Vec<(StorageKey, StorageValue)>> {
        Ok(self.scan()?.into_iter().filter(|(k, _)| k.as_bytes().starts_with(prefix)).collect())
    }
}

/// Append-only, log-structured backend — a pure-Rust durable key-value store
/// (no C/C++ dependency), tuned for AEVOR's access pattern: uniformly-hashed
/// keys, point lookups, write-heavy, atomic batch commit.
///
/// Design (Bitcask-family):
/// - **Writes** are sequential appends to a single log file — no write
///   amplification, no tree rebalancing, no compaction on the hot path.
/// - **Reads** are an in-memory index lookup (`key → (offset, len)`) plus one
///   positioned read of the value from disk (lock-free `read_at` on Unix), so
///   the value bytes never sit in RAM.
/// - **Crash recovery:** every write is one group with a checksum. Groups that
///   were being written when the machine stopped are cut off at the next start;
///   each applies completely or not at all.
/// - **Damage is never hidden:** a group that had already been forced to disk
///   and is unreadable stops the start with an error (`29` §4.2), and every
///   value is checked when it is read.
/// - **Compaction**: once most of the file is outdated, a thread of its own
///   copies the live values into a new file while reading and writing go on. The
///   next [`flush`](StorageBackend::flush) adds what changed meanwhile and
///   changes over.
///
/// Format (little-endian): the file starts with [`FILE_MARK`]. A group is
/// `[GROUP_MARK][synced: u64][length: u64][crc of these and the position: u32]
/// [records][crc of the records: u32]`, where `synced` is how much of the file
/// was known to be on disk when the group was written. Records:
/// - data:   `[1][key_len: u32][key][value_len: u32][value crc: u32][value]`
/// - delete: `[2][key_len: u32][key]`
pub struct LogBackend {
    path: std::path::PathBuf,
    writer: std::fs::File,
    reader: std::fs::File,
    index: std::collections::HashMap<Vec<u8>, ValueLoc>,
    write_offset: u64,
    /// How much of the file is known to be on disk.
    synced: u64,
    /// Where the file ended after the last [`flush`](StorageBackend::flush).
    marked: u64,
    /// Set when the file may hold something this node did not intend. Nothing
    /// more is written then.
    broken: bool,
    /// Bytes of keys and values that are not outdated.
    live: u64,
    /// A new file being written in the background.
    rewriting: Option<Rewriting>,
    /// No new file is begun before this one has grown to here.
    rewrite_from: u64,
}

struct Rewriting {
    thread: std::thread::JoinHandle<StorageResult<Rewritten>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Keys written or deleted since it began.
    changed: std::collections::HashSet<Vec<u8>>,
}

/// A new file with everything that was live when it was begun.
struct Rewritten {
    file: std::fs::File,
    index: std::collections::HashMap<Vec<u8>, ValueLoc>,
    end: u64,
}

#[derive(Clone, Copy)]
struct ValueLoc {
    offset: u64,
    len: u32,
    crc: u32,
}

/// A group of records as it goes into the file.
struct Group {
    bytes: Vec<u8>,
    /// Per key where its value lies, or that it was deleted.
    changes: Vec<(Vec<u8>, Option<ValueLoc>)>,
}

const TAG_DATA: u8 = 1;
const TAG_DELETE: u8 = 2;
const FILE_MARK: &[u8; 8] = b"AEVORLG2";
const GROUP_MARK: [u8; 4] = [0xAE, 0x47, 0x52, 0x50];
const GROUP_HEAD: usize = 4 + 8 + 8 + 4;
/// Live bytes per group when the log is rewritten.
const COMPACT_GROUP_BYTES: usize = 4 * 1024 * 1024;
/// Files below this size are not worth rewriting.
const REWRITE_FROM_BYTES: u64 = 64 * 1024 * 1024;

fn backend_err(e: &std::io::Error) -> crate::StorageError {
    crate::StorageError::BackendError(e.to_string())
}

/// What a byte does to the checksum, and in the further tables what it does with one to seven
/// bytes after it, so that eight can be taken at once.
const CRC_TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
    let mut n = 0;
    while n < 256 {
        #[allow(clippy::cast_possible_truncation)] // below 256
        let mut crc = n as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
            bit += 1;
        }
        tables[0][n] = crc;
        n += 1;
    }
    let mut after = 1;
    while after < 8 {
        let mut n = 0;
        while n < 256 {
            let before = tables[after - 1][n];
            tables[after][n] = (before >> 8) ^ tables[0][(before & 0xFF) as usize];
            n += 1;
        }
        after += 1;
    }
    tables
};

/// CRC-32/IEEE, to detect torn and damaged records.
pub(crate) fn crc32(data: &[u8]) -> u32 {
    let (eights, rest) = data.as_chunks::<8>();
    let crc = eights.iter().fold(u32::MAX, |crc, eight| {
        let [a, b, c, d] = crc.to_le_bytes();
        let [e, f, g, h, i, j, k, l] = *eight;
        let taken = [a ^ e, b ^ f, c ^ g, d ^ h, i, j, k, l];
        taken.iter().zip(CRC_TABLES.iter().rev()).fold(0, |sum, (byte, table)| sum ^ table[usize::from(*byte)])
    });
    !rest.iter().fold(crc, |crc, &b| (crc >> 8) ^ CRC_TABLES[0][usize::from(crc.to_le_bytes()[0] ^ b)])
}

/// Checksum of a group's head. It covers the position, so that a value that
/// happens to contain log bytes is never taken for a group.
fn head_crc(at: u64, synced: u64, len: u64) -> u32 {
    let mut head = [0u8; 24];
    head[..8].copy_from_slice(&at.to_le_bytes());
    head[8..16].copy_from_slice(&synced.to_le_bytes());
    head[16..].copy_from_slice(&len.to_le_bytes());
    crc32(&head)
}

fn length_of(bytes: &[u8]) -> StorageResult<u32> {
    u32::try_from(bytes.len()).map_err(|_| crate::StorageError::BackendError("record too large".into()))
}

/// Force the entries of a folder to disk, so that a new or renamed file is
/// still there after a power cut.
pub(crate) fn sync_folder_of(path: &std::path::Path) -> StorageResult<()> {
    #[cfg(unix)]
    {
        let folder = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
        std::fs::File::open(folder).and_then(|f| f.sync_all()).map_err(|e| backend_err(&e))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn take_u32(bytes: &[u8], i: &mut usize) -> Option<u32> {
    let slice = bytes.get(*i..*i + 4)?;
    *i += 4;
    let mut buf = [0u8; 4];
    buf.copy_from_slice(slice);
    Some(u32::from_le_bytes(buf))
}

fn take_slice<'a>(bytes: &'a [u8], i: &mut usize, len: usize) -> Option<&'a [u8]> {
    let slice = bytes.get(*i..i.checked_add(len)?)?;
    *i += len;
    Some(slice)
}

/// Read exactly `len` bytes at `offset` without disturbing any cursor.
/// Lock-free on Unix; portable elsewhere via a cloned handle.
pub(crate) fn read_at(reader: &std::fs::File, offset: u64, len: usize) -> StorageResult<Vec<u8>> {
    let mut buf = vec![0u8; len];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        reader.read_exact_at(&mut buf, offset).map_err(|e| backend_err(&e))?;
    }
    #[cfg(not(unix))]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut r = reader.try_clone().map_err(|e| backend_err(&e))?;
        r.seek(SeekFrom::Start(offset)).map_err(|e| backend_err(&e))?;
        r.read_exact(&mut buf).map_err(|e| backend_err(&e))?;
    }
    Ok(buf)
}

fn read_value(reader: &std::fs::File, loc: ValueLoc) -> StorageResult<Vec<u8>> {
    let value = read_at(reader, loc.offset, loc.len as usize)?;
    if crc32(&value) != loc.crc {
        return Err(crate::StorageError::BackendError(format!("damaged value at byte {} of the log", loc.offset)));
    }
    Ok(value)
}

impl Group {
    /// Build the group that starts at byte `at` of the file.
    fn new<'a>(at: u64, synced: u64, ops: impl Iterator<Item = (&'a [u8], Option<&'a [u8]>)>) -> StorageResult<Self> {
        let mut bytes = vec![0u8; GROUP_HEAD];
        let mut changes = Vec::new();
        for (key, value) in ops {
            bytes.push(if value.is_some() { TAG_DATA } else { TAG_DELETE });
            bytes.extend_from_slice(&length_of(key)?.to_le_bytes());
            bytes.extend_from_slice(key);
            let loc = if let Some(value) = value {
                let (len, crc) = (length_of(value)?, crc32(value));
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(&crc.to_le_bytes());
                let offset = at + bytes.len() as u64;
                bytes.extend_from_slice(value);
                Some(ValueLoc { offset, len, crc })
            } else {
                None
            };
            changes.push((key.to_vec(), loc));
        }
        let len = (bytes.len() - GROUP_HEAD) as u64;
        bytes[..4].copy_from_slice(&GROUP_MARK);
        bytes[4..12].copy_from_slice(&synced.to_le_bytes());
        bytes[12..20].copy_from_slice(&len.to_le_bytes());
        bytes[20..24].copy_from_slice(&head_crc(at, synced, len).to_le_bytes());
        let crc = crc32(&bytes[GROUP_HEAD..]);
        bytes.extend_from_slice(&crc.to_le_bytes());
        Ok(Self { bytes, changes })
    }

    /// The group at byte `at`, and how much of the file was on disk when it was
    /// written. `None` if there is no complete, undamaged one.
    fn read(file: &std::fs::File, at: u64, end: u64) -> StorageResult<Option<(Self, u64)>> {
        let room = end.saturating_sub(at);
        if room < (GROUP_HEAD + 4) as u64 {
            return Ok(None);
        }
        let head = read_at(file, at, GROUP_HEAD)?;
        let number = |from: usize| {
            let mut n = [0u8; 8];
            n.copy_from_slice(&head[from..from + 8]);
            u64::from_le_bytes(n)
        };
        let (synced, len) = (number(4), number(12));
        let mut i = 20;
        let good = head[..4] == GROUP_MARK
            && take_u32(&head, &mut i) == Some(head_crc(at, synced, len))
            && len <= room - (GROUP_HEAD + 4) as u64;
        let Some(len) = usize::try_from(len).ok().filter(|_| good) else { return Ok(None) };
        let mut bytes = head;
        bytes.extend(read_at(file, at + GROUP_HEAD as u64, len + 4)?);
        let body = GROUP_HEAD + len;
        let mut i = body;
        if take_u32(&bytes, &mut i) != Some(crc32(&bytes[GROUP_HEAD..body])) {
            return Ok(None);
        }
        let mut changes = Vec::new();
        let mut i = GROUP_HEAD;
        while i < body {
            let Some(change) = Self::record(&bytes[..body], &mut i, at) else { return Ok(None) };
            changes.push(change);
        }
        Ok(Some((Self { bytes, changes }, synced)))
    }

    fn record(bytes: &[u8], i: &mut usize, at: u64) -> Option<(Vec<u8>, Option<ValueLoc>)> {
        let tag = *bytes.get(*i)?;
        *i += 1;
        let key_len = take_u32(bytes, i)?;
        let key = take_slice(bytes, i, key_len as usize)?.to_vec();
        match tag {
            TAG_DATA => {
                let (len, crc) = (take_u32(bytes, i)?, take_u32(bytes, i)?);
                let offset = at + *i as u64;
                take_slice(bytes, i, len as usize)?;
                Some((key, Some(ValueLoc { offset, len, crc })))
            }
            TAG_DELETE => Some((key, None)),
            _ => None,
        }
    }
}

impl LogBackend {
    /// Open (or create) a log-backed database at the path in `config`.
    /// Whatever was still being written when the machine stopped is cut off.
    ///
    /// # Errors
    /// The file cannot be created or read, it was written by an older version,
    /// or data that had been saved is damaged. In the last two cases the file
    /// is left as it is.
    #[allow(clippy::needless_pass_by_value)] // a constructor taking owned config is idiomatic
    pub fn open(config: BackendConfig) -> StorageResult<Self> {
        use std::io::Write;
        let path = config.path.clone();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| backend_err(&e))?;
            }
        }
        let mut writer = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| backend_err(&e))?;
        let reader = std::fs::File::open(&path).map_err(|e| backend_err(&e))?;
        let end = reader.metadata().map_err(|e| backend_err(&e))?.len();

        let mark = FILE_MARK.len() as u64;
        let found = read_at(&reader, 0, usize::try_from(end.min(mark)).unwrap_or(0))?;
        let mut index = std::collections::HashMap::new();
        let good = if found == FILE_MARK {
            Self::replay(&reader, end, &mut index)?
        } else if FILE_MARK.starts_with(&found) {
            // New, or stopped while being created.
            writer.set_len(0).map_err(|e| backend_err(&e))?;
            writer.write_all(FILE_MARK).map_err(|e| backend_err(&e))?;
            mark
        } else {
            return Err(crate::StorageError::BackendError(format!(
                "{} is not a log of this version; it was not changed",
                path.display()
            )));
        };
        if good < end {
            writer.set_len(good).map_err(|e| backend_err(&e))?;
        }
        writer.sync_all().map_err(|e| backend_err(&e))?;
        sync_folder_of(&path)?;
        let live = index.iter().map(|(key, loc)| key.len() as u64 + u64::from(loc.len)).sum();
        Ok(Self {
            path,
            writer,
            reader,
            index,
            write_offset: good,
            synced: good,
            marked: good,
            broken: false,
            live,
            rewriting: None,
            rewrite_from: REWRITE_FROM_BYTES,
        })
    }

    /// Read all groups in order into `index`, one at a time. Returns where the
    /// good part ends.
    fn replay(
        file: &std::fs::File,
        end: u64,
        index: &mut std::collections::HashMap<Vec<u8>, ValueLoc>,
    ) -> StorageResult<u64> {
        let mut at = FILE_MARK.len() as u64;
        while at < end {
            let Some((group, _)) = Group::read(file, at, end)? else {
                if Self::was_saved(file, at, end)? {
                    return Err(crate::StorageError::BackendError(format!(
                        "the log is damaged at byte {at}, in data that was already saved; nothing was changed. \
                         Restore the file or rebuild this node's state from the network"
                    )));
                }
                return Ok(at);
            };
            at += group.bytes.len() as u64;
            Self::remember(index, group.changes);
        }
        Ok(at)
    }

    /// Whether an unreadable place at `at` had been forced to disk before: some
    /// later group says so. Without one, it was still being written.
    fn was_saved(file: &std::fs::File, at: u64, end: u64) -> StorageResult<bool> {
        const STEP: usize = 1 << 20;
        let mut from = at + 1;
        while from < end {
            let len = usize::try_from(end - from).unwrap_or(STEP).min(STEP);
            let part = read_at(file, from, len)?;
            for (i, window) in part.windows(GROUP_MARK.len()).enumerate() {
                if *window == GROUP_MARK
                    && Group::read(file, from + i as u64, end)?.is_some_and(|(_, synced)| synced > at)
                {
                    return Ok(true);
                }
            }
            if len < STEP {
                break;
            }
            // Overlap, for a mark that lies across two parts.
            from += (len - GROUP_MARK.len() + 1) as u64;
        }
        Ok(false)
    }

    fn remember(index: &mut std::collections::HashMap<Vec<u8>, ValueLoc>, changes: Vec<(Vec<u8>, Option<ValueLoc>)>) {
        for (key, loc) in changes {
            match loc {
                Some(loc) => index.insert(key, loc),
                None => index.remove(&key),
            };
        }
    }

    /// Append a batch of operations as one group. If that fails part way, the
    /// file is put back to where it was.
    fn append_batch(&mut self, ops: &[(Vec<u8>, Option<Vec<u8>>)]) -> StorageResult<()> {
        use std::io::Write;
        if self.broken {
            return Err(crate::StorageError::BackendError("an earlier write failed; the node must restart".into()));
        }
        let group =
            Group::new(self.write_offset, self.synced, ops.iter().map(|(k, v)| (k.as_slice(), v.as_deref())))?;
        if let Err(e) = self.writer.write_all(&group.bytes) {
            self.broken = self.writer.set_len(self.write_offset).is_err();
            return Err(backend_err(&e));
        }
        self.write_offset += group.bytes.len() as u64;
        for (key, new) in &group.changes {
            let size = |loc: &ValueLoc| key.len() as u64 + u64::from(loc.len);
            self.live = self.live.saturating_sub(self.index.get(key).map_or(0, size)) + new.as_ref().map_or(0, size);
        }
        if let Some(rewriting) = &mut self.rewriting {
            rewriting.changed.extend(group.changes.iter().map(|(key, _)| key.clone()));
        }
        Self::remember(&mut self.index, group.changes);
        Ok(())
    }

    /// Rewrite the log with only live values and wait for it. The node lets it
    /// happen in the background instead. The old file stays in use until the new
    /// one is complete and on disk.
    ///
    /// # Errors
    /// Returns a backend error if a live value cannot be read, or the new file
    /// cannot be written, renamed or opened.
    pub fn compact(&mut self) -> StorageResult<()> {
        if self.rewriting.is_none() {
            self.begin_rewrite()?;
        }
        self.change_over()
    }

    fn begin_rewrite(&mut self) -> StorageResult<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let live: Vec<(Vec<u8>, ValueLoc)> = self.index.iter().map(|(key, loc)| (key.clone(), *loc)).collect();
        let reader = self.reader.try_clone().map_err(|e| backend_err(&e))?;
        let path = self.path.with_extension("compact");
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let work = move || {
            let mut new = Rewritten::create(&path, live.len())?;
            let mut live = live.into_iter().peekable();
            while live.peek().is_some() {
                if stopped.load(Ordering::Relaxed) {
                    return Err(crate::StorageError::BackendError("stopped".into()));
                }
                let (mut part, mut bytes) = (Vec::new(), 0);
                while let Some((key, loc)) = live.next_if(|_| bytes < COMPACT_GROUP_BYTES) {
                    let value = read_value(&reader, loc)?;
                    bytes += key.len() + value.len();
                    part.push((key, Some(value)));
                }
                new.append(&part)?;
            }
            new.file.sync_all().map_err(|e| backend_err(&e))?;
            Ok(new)
        };
        let thread = std::thread::Builder::new().name("log-rewrite".into()).spawn(work).map_err(|e| backend_err(&e))?;
        self.rewriting = Some(Rewriting { thread, stop, changed: std::collections::HashSet::new() });
        Ok(())
    }

    /// Wait for the new file, add what has changed since it was begun, and use it
    /// from now on.
    fn change_over(&mut self) -> StorageResult<()> {
        let Some(Rewriting { thread, changed, .. }) = self.rewriting.take() else { return Ok(()) };
        // If anything goes wrong the old file goes on; a new attempt waits.
        self.rewrite_from = self.write_offset.saturating_mul(2);
        let mut new =
            thread.join().map_err(|_| crate::StorageError::BackendError("rewriting the log failed".into()))??;
        let mut changed = changed.into_iter().peekable();
        while changed.peek().is_some() {
            let (mut part, mut bytes) = (Vec::new(), 0);
            while let Some(key) = changed.next_if(|_| bytes < COMPACT_GROUP_BYTES) {
                let value = self.index.get(&key).map(|loc| read_value(&self.reader, *loc)).transpose()?;
                bytes += key.len() + value.as_ref().map_or(0, Vec::len);
                part.push((key, value));
            }
            new.append(&part)?;
        }
        new.file.sync_all().map_err(|e| backend_err(&e))?;
        std::fs::rename(self.path.with_extension("compact"), &self.path).map_err(|e| backend_err(&e))?;
        // From here on the old handles belong to the old, removed file.
        self.broken = true;
        sync_folder_of(&self.path)?;
        self.reader = std::fs::File::open(&self.path).map_err(|e| backend_err(&e))?;
        self.writer = new.file;
        self.index = new.index;
        (self.write_offset, self.synced) = (new.end, new.end);
        // Not marked yet: the next flush notes that all of this is on disk.
        self.marked = 0;
        self.rewrite_from = REWRITE_FROM_BYTES;
        self.broken = false;
        Ok(())
    }

    /// Number of live keys.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.index.len()
    }

    /// The filesystem path of this database's log.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Rewritten {
    fn create(path: &std::path::Path, keys: usize) -> StorageResult<Self> {
        use std::io::Write;
        // What an interrupted attempt left there is of no use.
        std::fs::File::create(path).map_err(|e| backend_err(&e))?;
        let mut file = std::fs::OpenOptions::new().append(true).open(path).map_err(|e| backend_err(&e))?;
        file.write_all(FILE_MARK).map_err(|e| backend_err(&e))?;
        Ok(Self { file, index: std::collections::HashMap::with_capacity(keys), end: FILE_MARK.len() as u64 })
    }

    fn append(&mut self, part: &[(Vec<u8>, Option<Vec<u8>>)]) -> StorageResult<()> {
        use std::io::Write;
        let group = Group::new(self.end, 0, part.iter().map(|(k, v)| (k.as_slice(), v.as_deref())))?;
        self.file.write_all(&group.bytes).map_err(|e| backend_err(&e))?;
        self.end += group.bytes.len() as u64;
        LogBackend::remember(&mut self.index, group.changes);
        Ok(())
    }
}

impl Drop for LogBackend {
    fn drop(&mut self) {
        if let Some(rewriting) = self.rewriting.take() {
            rewriting.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = rewriting.thread.join();
        }
    }
}

impl StorageBackend for LogBackend {
    fn get(&self, key: &StorageKey) -> StorageResult<Option<StorageValue>> {
        match self.index.get(key.as_bytes()) {
            Some(loc) => Ok(Some(StorageValue(read_value(&self.reader, *loc)?))),
            None => Ok(None),
        }
    }

    fn put(&mut self, key: StorageKey, value: StorageValue) -> StorageResult<()> {
        self.append_batch(&[(key.0, Some(value.0))])
    }

    fn delete(&mut self, key: &StorageKey) -> StorageResult<()> {
        self.append_batch(&[(key.as_bytes().to_vec(), None)])
    }

    fn write_batch(&mut self, changes: Vec<(StorageKey, Option<StorageValue>)>) -> StorageResult<()> {
        let changes: Vec<_> = changes.into_iter().map(|(key, value)| (key.0, value.map(|v| v.0))).collect();
        self.append_batch(&changes)
    }

    fn flush(&mut self) -> StorageResult<()> {
        if self.rewriting.as_ref().is_some_and(|r| r.thread.is_finished()) {
            // The old file is as good as before if this fails. Only when it was
            // already replaced is this node unable to go on.
            let result = self.change_over();
            if self.broken {
                return result;
            }
        } else if self.rewriting.is_none() && self.write_offset > self.rewrite_from.max(self.live.saturating_mul(2)) {
            let _ = self.begin_rewrite();
        }
        if self.marked == self.write_offset {
            return Ok(());
        }
        if let Err(e) = self.writer.sync_all() {
            // The system may have dropped what it could not write, and would
            // report success the next time.
            self.broken = true;
            return Err(backend_err(&e));
        }
        self.synced = self.write_offset;
        // An empty group that says so. Without it, damage to the last save
        // before a stop would look like an unfinished write.
        self.append_batch(&[])?;
        self.marked = self.write_offset;
        Ok(())
    }

    fn scan(&self) -> StorageResult<Vec<(StorageKey, StorageValue)>> {
        let mut out = Vec::with_capacity(self.index.len());
        for (key, loc) in &self.index {
            let value = read_value(&self.reader, *loc)?;
            out.push((StorageKey::from_bytes(key.clone()), StorageValue(value)));
        }
        Ok(out)
    }
}

/// In-memory backend for testing.
pub struct MemoryBackend {
    data: std::collections::HashMap<Vec<u8>, StorageValue>,
}

impl MemoryBackend {
    pub fn new() -> Self { Self { data: std::collections::HashMap::new() } }
    pub fn entry_count(&self) -> usize { self.data.len() }
}

impl Default for MemoryBackend {
    fn default() -> Self { Self::new() }
}

impl StorageBackend for MemoryBackend {
    fn get(&self, key: &StorageKey) -> StorageResult<Option<StorageValue>> {
        Ok(self.data.get(&key.0).cloned())
    }
    fn put(&mut self, key: StorageKey, value: StorageValue) -> StorageResult<()> {
        self.data.insert(key.0, value);
        Ok(())
    }
    fn delete(&mut self, key: &StorageKey) -> StorageResult<()> {
        self.data.remove(&key.0);
        Ok(())
    }

    fn write_batch(&mut self, changes: Vec<(StorageKey, Option<StorageValue>)>) -> StorageResult<()> {
        for (key, value) in changes {
            match value {
                Some(value) => self.data.insert(key.0, value),
                None => self.data.remove(&key.0),
            };
        }
        Ok(())
    }
    fn flush(&mut self) -> StorageResult<()> { Ok(()) }

    fn scan(&self) -> StorageResult<Vec<(StorageKey, StorageValue)>> {
        Ok(self
            .data
            .iter()
            .map(|(k, v)| (StorageKey::from_bytes(k.clone()), v.clone()))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aevor_core::storage::{StorageKey, StorageValue};

    fn key(n: u8) -> StorageKey { StorageKey(vec![n]) }
    fn val(n: u8) -> StorageValue { StorageValue(vec![n]) }

    // ── BackendConfig ──────────────────────────────────────────

    #[test]
    fn the_checksum_is_crc_32_at_every_length() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926, "the value every implementation gives");
        let slowly = |data: &[u8]| {
            !data.iter().fold(u32::MAX, |crc, byte| {
                (0..8).fold(crc ^ u32::from(*byte), |crc, _| (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg()))
            })
        };
        let data: Vec<u8> = (0..300u32).map(|n| (n.wrapping_mul(2_654_435_761) >> 24).to_le_bytes()[0]).collect();
        for (from, to) in (0..data.len()).map(|n| (n % 9, n)).filter(|(from, to)| from <= to) {
            assert_eq!(crc32(&data[from..to]), slowly(&data[from..to]), "{from} to {to}");
        }
    }

    #[test]
    fn backend_config_default_path_and_sizes() {
        let cfg = BackendConfig::default();
        assert!(cfg.path.to_string_lossy().contains("aevor-data"));
        assert!(cfg.cache_size_bytes > 0);
        assert!(cfg.write_buffer_size_bytes > 0);
        assert!(cfg.max_open_files > 0);
    }

    // ── WriteOptions / ReadOptions ─────────────────────────────

    #[test]
    fn write_options_default_no_sync_no_wal_disable() {
        let opts = WriteOptions::default();
        assert!(!opts.sync);
        assert!(!opts.disable_wal);
    }

    #[test]
    fn read_options_default_verify_checksums_and_fill_cache() {
        let opts = ReadOptions::default();
        assert!(opts.verify_checksums);
        assert!(opts.fill_cache);
    }

    // ── LogBackend (pure-Rust durable, log-structured) ─────────

    fn temp_cfg(name: &str) -> BackendConfig {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "aevor-logbackend-{}-{}-{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        BackendConfig { path: dir, ..BackendConfig::default() }
    }

    #[test]
    fn log_backend_put_get_delete() {
        let cfg = temp_cfg("crud");
        let mut b = LogBackend::open(cfg.clone()).unwrap();
        b.put(key(1), StorageValue(b"hello".to_vec())).unwrap();
        assert_eq!(b.get(&key(1)).unwrap().unwrap().as_bytes(), b"hello");
        // Overwrite.
        b.put(key(1), StorageValue(b"world".to_vec())).unwrap();
        assert_eq!(b.get(&key(1)).unwrap().unwrap().as_bytes(), b"world");
        // Delete.
        b.delete(&key(1)).unwrap();
        assert!(b.get(&key(1)).unwrap().is_none());
        let _ = std::fs::remove_file(&cfg.path);
    }

    #[test]
    fn log_backend_persists_across_reopen() {
        // The whole point: data survives a process restart via log replay.
        let cfg = temp_cfg("durable");
        {
            let mut b = LogBackend::open(cfg.clone()).unwrap();
            b.put(key(1), StorageValue(b"alpha".to_vec())).unwrap();
            b.put(key(2), StorageValue(b"beta".to_vec())).unwrap();
            b.delete(&key(1)).unwrap();
            b.flush().unwrap();
        }
        // Reopen — index is rebuilt from the log.
        let b = LogBackend::open(cfg.clone()).unwrap();
        assert!(b.get(&key(1)).unwrap().is_none()); // deleted
        assert_eq!(b.get(&key(2)).unwrap().unwrap().as_bytes(), b"beta");
        assert_eq!(b.entry_count(), 1);
        let _ = std::fs::remove_file(&cfg.path);
    }

    #[test]
    fn log_backend_atomic_batch_commit() {
        let cfg = temp_cfg("batch");
        {
            let mut b = LogBackend::open(cfg.clone()).unwrap();
            b.write_batch(vec![
                (key(1), Some(StorageValue(b"one".to_vec()))),
                (key(2), Some(StorageValue(b"two".to_vec()))),
                (key(3), Some(StorageValue(b"three".to_vec()))),
            ])
            .unwrap();
            b.flush().unwrap();
        }
        let b = LogBackend::open(cfg.clone()).unwrap();
        assert_eq!(b.get(&key(2)).unwrap().unwrap().as_bytes(), b"two");
        assert_eq!(b.entry_count(), 3);
        let _ = std::fs::remove_file(&cfg.path);
    }

    #[test]
    fn log_backend_recovers_from_torn_tail() {
        // Simulate a crash mid-write: append garbage after a valid commit.
        let cfg = temp_cfg("torn");
        {
            let mut b = LogBackend::open(cfg.clone()).unwrap();
            b.put(key(1), StorageValue(b"good".to_vec())).unwrap();
            b.flush().unwrap();
        }
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&cfg.path).unwrap();
            f.write_all(&[GROUP_MARK[0], 9, 9, 9, 9]).unwrap(); // truncated/garbage group
        }
        // Reopen must discard the torn tail and keep the committed value.
        let b = LogBackend::open(cfg.clone()).unwrap();
        assert_eq!(b.get(&key(1)).unwrap().unwrap().as_bytes(), b"good");
        assert_eq!(b.entry_count(), 1);
        let _ = std::fs::remove_file(&cfg.path);
    }

    #[test]
    fn log_backend_compaction_preserves_live_state() {
        let cfg = temp_cfg("compact");
        let mut b = LogBackend::open(cfg.clone()).unwrap();
        for i in 0..10u8 {
            b.put(key(i), StorageValue(vec![i; 100])).unwrap();
        }
        // Overwrite and delete some to create garbage.
        b.put(key(0), StorageValue(vec![0xEE; 50])).unwrap();
        b.delete(&key(5)).unwrap();
        b.compact().unwrap();
        assert_eq!(b.entry_count(), 9);
        assert_eq!(b.get(&key(0)).unwrap().unwrap().as_bytes(), &vec![0xEE; 50][..]);
        assert!(b.get(&key(5)).unwrap().is_none());
        assert_eq!(b.get(&key(9)).unwrap().unwrap().as_bytes(), &vec![9u8; 100][..]);
        let _ = std::fs::remove_file(&cfg.path);
    }

    /// Three saves, each forced to disk. Where the first begins, and where
    /// each ends in the file.
    fn three_saves(cfg: &BackendConfig) -> [u64; 4] {
        let mut b = LogBackend::open(cfg.clone()).unwrap();
        let mut at = [b.write_offset; 4];
        for n in 0..3u8 {
            b.put(key(n), StorageValue(vec![n; 50])).unwrap();
            at[usize::from(n) + 1] = b.write_offset;
            b.flush().unwrap();
        }
        at
    }

    fn damage(path: &std::path::Path, at: u64) {
        let mut bytes = std::fs::read(path).unwrap();
        bytes[usize::try_from(at).unwrap()] ^= 0xFF;
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn damage_to_saved_data_stops_the_start_and_deletes_nothing() {
        let cfg = temp_cfg("damaged");
        let at = three_saves(&cfg);
        let original = std::fs::read(&cfg.path).unwrap();
        // Any byte, up to the end of the very last save.
        for byte in at[0]..at[3] {
            std::fs::write(&cfg.path, &original).unwrap();
            damage(&cfg.path, byte);
            let error = LogBackend::open(cfg.clone()).err().unwrap_or_else(|| panic!("byte {byte} went unnoticed"));
            assert!(error.to_string().contains("damaged"), "{error}");
            assert_eq!(std::fs::metadata(&cfg.path).unwrap().len(), original.len() as u64);
        }
        let _ = std::fs::remove_file(&cfg.path);
    }

    #[test]
    fn what_was_never_forced_to_disk_may_be_lost_in_any_order() {
        // After a power cut a later write may be there while an earlier one is
        // not. Neither was reported as saved, so the node starts without them.
        let cfg = temp_cfg("unsynced");
        let (saved, end);
        {
            let mut b = LogBackend::open(cfg.clone()).unwrap();
            b.put(key(1), val(1)).unwrap();
            b.flush().unwrap();
            saved = b.write_offset;
            b.flush().unwrap();
            assert_eq!(b.write_offset, saved, "nothing new, nothing written");
            b.put(key(2), val(2)).unwrap();
            b.put(key(3), val(3)).unwrap();
            end = b.write_offset;
        }
        damage(&cfg.path, saved + 30);
        let mut b = LogBackend::open(cfg.clone()).unwrap();
        assert_eq!((b.entry_count(), b.write_offset), (1, saved));
        assert!(saved < end);
        // And it goes on from there.
        b.put(key(4), val(4)).unwrap();
        drop(b);
        assert_eq!(LogBackend::open(cfg.clone()).unwrap().get(&key(4)).unwrap(), Some(val(4)));
        let _ = std::fs::remove_file(&cfg.path);
    }

    #[test]
    fn a_log_cut_at_any_byte_keeps_every_complete_save() {
        let cfg = temp_cfg("cut");
        let at = three_saves(&cfg);
        let original = std::fs::read(&cfg.path).unwrap();
        for len in 0..=original.len() {
            std::fs::write(&cfg.path, &original[..len]).unwrap();
            let complete = at[1..].iter().filter(|end| **end <= len as u64).count();
            assert_eq!(LogBackend::open(cfg.clone()).unwrap().entry_count(), complete, "cut at {len}");
        }
        let _ = std::fs::remove_file(&cfg.path);
    }

    #[test]
    fn a_value_damaged_while_running_is_an_error_not_an_answer() {
        let cfg = temp_cfg("read");
        let mut b = LogBackend::open(cfg.clone()).unwrap();
        b.put(key(1), StorageValue(vec![7; 50])).unwrap();
        let offset = b.index[&vec![1]].offset;
        {
            use std::io::{Seek, Write};
            let mut f = std::fs::OpenOptions::new().write(true).open(&cfg.path).unwrap();
            f.seek(std::io::SeekFrom::Start(offset + 10)).unwrap();
            f.write_all(&[8]).unwrap();
        }
        assert!(b.get(&key(1)).is_err());
        assert!(b.scan().is_err());
        assert!(b.compact().is_err());
        // Cut short: also an error, not zeros.
        std::fs::OpenOptions::new().write(true).open(&cfg.path).unwrap().set_len(offset + 5).unwrap();
        assert!(b.get(&key(1)).is_err());
        let _ = std::fs::remove_file(&cfg.path);
    }

    /// `/dev/full` answers every write with "no space left on device".
    #[cfg(target_os = "linux")]
    #[test]
    fn after_a_failed_write_nothing_wrong_is_stored_or_read() {
        let cfg = temp_cfg("full");
        let mut b = LogBackend::open(cfg.clone()).unwrap();
        b.put(key(1), val(1)).unwrap();
        let before = b.write_offset;
        let file = std::mem::replace(&mut b.writer, std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap());
        assert!(b.put(key(2), val(2)).is_err());
        assert_eq!((b.write_offset, b.entry_count()), (before, 1));
        assert_eq!(b.get(&key(1)).unwrap(), Some(val(1)));
        // That file could not be put back either, so no more is written.
        b.writer = file;
        assert!(b.broken && b.put(key(3), val(3)).is_err());
        drop(b);
        assert_eq!(LogBackend::open(cfg.clone()).unwrap().entry_count(), 1);
        let _ = std::fs::remove_file(&cfg.path);
    }

    #[test]
    fn a_file_of_another_kind_is_refused_and_left_alone() {
        let cfg = temp_cfg("other");
        std::fs::write(&cfg.path, b"\x01\x01\0\0\0older log").unwrap();
        assert!(LogBackend::open(cfg.clone()).is_err());
        assert_eq!(std::fs::read(&cfg.path).unwrap(), b"\x01\x01\0\0\0older log");
        let _ = std::fs::remove_file(&cfg.path);
    }

    #[test]
    fn a_log_larger_than_one_group_is_rewritten_completely() {
        let cfg = temp_cfg("compact-large");
        let mut b = LogBackend::open(cfg.clone()).unwrap();
        for round in 0..2u8 {
            for n in 0..10u8 {
                b.put(key(n), StorageValue(vec![n + round; 1 << 20])).unwrap();
            }
        }
        let before = std::fs::metadata(&cfg.path).unwrap().len();
        b.compact().unwrap();
        assert!(std::fs::metadata(&cfg.path).unwrap().len() < before * 6 / 10);
        // Writing goes on in the new file.
        b.put(key(99), val(9)).unwrap();
        drop(b);
        let b = LogBackend::open(cfg.clone()).unwrap();
        assert_eq!(b.entry_count(), 11);
        assert!((0..10u8).all(|n| b.get(&key(n)).unwrap().unwrap().0 == vec![n + 1; 1 << 20]));
        let _ = std::fs::remove_file(&cfg.path);
    }

    // ── MemoryBackend (fully functional) ──────────────────────

    #[test]
    fn memory_backend_put_and_get() {
        let mut b = MemoryBackend::new();
        b.put(key(1), val(42)).unwrap();
        assert_eq!(b.get(&key(1)).unwrap(), Some(val(42)));
        assert_eq!(b.entry_count(), 1);
    }

    #[test]
    fn memory_backend_get_missing_returns_none() {
        let b = MemoryBackend::default();
        assert_eq!(b.get(&key(99)).unwrap(), None);
    }

    #[test]
    fn memory_backend_delete_removes_key() {
        let mut b = MemoryBackend::new();
        b.put(key(1), val(1)).unwrap();
        b.delete(&key(1)).unwrap();
        assert_eq!(b.get(&key(1)).unwrap(), None);
        assert_eq!(b.entry_count(), 0);
    }

    #[test]
    fn memory_backend_delete_missing_key_is_noop() {
        let mut b = MemoryBackend::new();
        // delete of missing key must not error
        b.delete(&key(99)).unwrap();
    }

    #[test]
    fn memory_backend_overwrite_existing_key() {
        let mut b = MemoryBackend::new();
        b.put(key(1), val(10)).unwrap();
        b.put(key(1), val(20)).unwrap();
        assert_eq!(b.get(&key(1)).unwrap(), Some(val(20)));
        assert_eq!(b.entry_count(), 1);
    }

    #[test]
    fn memory_backend_flush_is_noop_ok() {
        let mut b = MemoryBackend::new();
        b.put(key(1), val(1)).unwrap();
        b.flush().unwrap();
        // data still accessible after flush
        assert_eq!(b.get(&key(1)).unwrap(), Some(val(1)));
    }

    /// Writing goes on while the file is rewritten, and nothing of it is lost.
    #[test]
    fn the_file_is_rewritten_in_the_background() {
        let cfg = temp_cfg("background");
        let key = |n: u32| StorageKey(n.to_le_bytes().to_vec());
        let mut b = LogBackend::open(cfg.clone()).unwrap();
        b.rewrite_from = 200_000;
        let mut model = std::collections::BTreeMap::new();
        let size = |b: &LogBackend| std::fs::metadata(b.path()).unwrap().len();
        let (mut largest, mut rewritten) = (0, 0);
        for round in 0..4_000u32 {
            let mut batch = Vec::new();
            for i in 0..10 {
                let n = (round * 7 + i * 13) % 500;
                let value = (i != 3).then(|| vec![round.to_le_bytes()[0]; 40 + (n % 9) as usize]);
                match &value {
                    Some(value) => drop(model.insert(n, value.clone())),
                    None => drop(model.remove(&n)),
                }
                batch.push((key(n), value.map(StorageValue)));
            }
            b.write_batch(batch).unwrap();
            let before = size(&b);
            b.flush().unwrap();
            if size(&b) < before {
                rewritten += 1;
                b.rewrite_from = 200_000;
            }
            largest = largest.max(size(&b));
        }
        assert!(rewritten >= 2, "{rewritten}");
        assert!(largest < 4_000 * 600 / 2, "{largest} bytes for {} live", b.live);
        let real: u64 = b.index.iter().map(|(k, loc)| k.len() as u64 + u64::from(loc.len)).sum();
        assert_eq!(b.live, real);
        // Stopped in the middle of another attempt, it opens with everything.
        b.begin_rewrite().unwrap();
        b.put(key(9_999), StorageValue(vec![1])).unwrap();
        model.insert(9_999, vec![1]);
        b.flush().unwrap();
        drop(b);
        let b = LogBackend::open(cfg).unwrap();
        assert_eq!(b.entry_count(), model.len());
        for (n, value) in model {
            assert_eq!(b.get(&key(n)).unwrap(), Some(StorageValue(value)), "{n}");
        }
    }
}
