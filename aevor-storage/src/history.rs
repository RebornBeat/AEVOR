//! What happened: blocks, results, events and decided rounds (`29` §4.2).
//!
//! They are written once and read rarely, and there is no end of them, so they do not
//! belong into the state's store, which holds every key in memory. Here only the keys of the
//! newest file are in memory; every full file has a sorted index beside it on disk.
//!
//! - **One with the state.** [`crate::objects::ObjectStore`] writes the history of a height
//!   first, then the state with a [`Mark`] of how far the history goes. What lies behind the
//!   mark was never confirmed and is cut off at the next start. History that is missing before
//!   the mark, or damaged, is an error and never passed over.
//! - **Each node decides how long it keeps it.** Entries marked as permanent stay
//!   when old files are thinned out: every node must be able to answer them alike.
//!
//! A log is `[mark][group]...`, a group `[length: u32][crc: u32][entries]`, an entry
//! `[key: 36][length: u32][crc: u32][value]`, all little-endian. An index is `[mark][number and
//! length of its log: u64 each][crc of the rest: u32]` and, sorted, `[first 16 bytes of the hashed key][offset of the entry: u64]`.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use aevor_core::primitives::{Address, Hash256, ObjectId};
use serde::{Deserialize, Serialize};

use crate::backend::{crc32, read_at, sync_folder_of};
use crate::{StorageError, StorageResult};

/// A key as [`aevor_core::storage::StorageKey::in_domain`] makes them.
pub type Key = [u8; KEY];
const KEY: usize = 36;
/// `[key][length][crc]`.
const ENTRY_HEAD: usize = KEY + 8;
const GROUP_HEAD: usize = 8;
const INDEX_ENTRY: usize = 24;
const MARK_LEN: usize = 8;
/// `[mark][number][length][crc]`.
const INDEX_HEAD: usize = MARK_LEN + 8 + 8 + 4;
const FULL_LOG: &[u8; MARK_LEN] = b"AEVORHI1";
/// A log from which everything but the permanent entries has been removed.
const THINNED_LOG: &[u8; MARK_LEN] = b"AEVORHT1";
const INDEX: &[u8; MARK_LEN] = b"AEVORHX1";
/// A new file is begun when the newest has this many bytes or entries. That bounds the
/// memory and how much is read at a start.
const FILE_BYTES: u64 = 256 * 1024 * 1024;
const FILE_ENTRIES: usize = 1_000_000;
/// The shortest time history may be kept for.
pub const LEAST_DAYS: u32 = 30;

/// How far the history goes that belongs to a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Mark {
    pub file: u64,
    pub end: u64,
}

/// One thing to be remembered.
pub struct Entry<'a> {
    pub key: Key,
    pub value: &'a [u8],
}

#[allow(clippy::needless_pass_by_value)] // for `map_err`
fn io(error: std::io::Error) -> StorageError {
    StorageError::BackendError(format!("history: {error}"))
}

fn damaged(path: &Path) -> StorageError {
    StorageError::BackendError(format!("the history in {} is damaged", path.display()))
}

/// Where a key stands in an index.
fn place_of(key: &[u8]) -> u128 {
    let hashed: [u8; 16] = key[4..20].try_into().unwrap_or_default();
    u128::from_be_bytes(hashed)
}

fn number(bytes: &[u8]) -> u64 {
    bytes.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b))
}

/// A full file. Its keys are on disk.
struct Closed {
    number: u64,
    log: File,
    index: File,
    entries: u64,
    /// Whether the index is as it was written, once somebody has needed it.
    sound: std::sync::OnceLock<bool>,
}

struct Files {
    folder: PathBuf,
    closed: Vec<Closed>,
    /// The newest file.
    log: File,
    mark: Mark,
    keys: HashMap<Key, u64>,
    /// Which keys stay when a file is thinned out.
    permanent: [u8; 4],
    days: Option<u32>,
    full_at: (u64, usize),
}

enum Kept {
    Memory(HashMap<Key, Vec<u8>>),
    Files(Box<Files>),
}

/// See the [module](self).
pub struct History(Kept);

impl History {
    /// History in memory, for tests and single executions.
    #[must_use]
    pub fn memory() -> Self {
        Self(Kept::Memory(HashMap::new()))
    }

    /// Open the history in `folder` that belongs to a state with `mark`. Keys that begin with
    /// `permanent` are kept for ever, the others for `days`, or for ever too.
    ///
    /// # Errors
    /// Something is missing or damaged, or the disk refuses.
    pub fn open(folder: PathBuf, mark: Option<Mark>, permanent: [u8; 4], days: Option<u32>) -> StorageResult<Self> {
        if days.is_some_and(|days| days < LEAST_DAYS) {
            return Err(StorageError::BackendError(format!("history must be kept for at least {LEAST_DAYS} days")));
        }
        Files::open(folder, mark, permanent, days).map(|files| Self(Kept::Files(Box::new(files))))
    }

    /// Append `entries` and force them to disk. They count once the state names the mark
    /// returned here.
    ///
    /// # Errors
    /// The disk refuses.
    pub fn append(&mut self, entries: &[Entry<'_>]) -> StorageResult<Option<Mark>> {
        match &mut self.0 {
            Kept::Memory(all) => {
                all.extend(entries.iter().map(|e| (e.key, e.value.to_vec())));
                Ok(None)
            }
            Kept::Files(files) => files.append(entries).map(Some),
        }
    }

    /// How far it goes now; `None` in memory.
    #[must_use]
    pub fn mark(&self) -> Option<Mark> {
        match &self.0 {
            Kept::Memory(_) => None,
            Kept::Files(files) => Some(files.mark),
        }
    }

    /// Forget what was appended after `mark`, because the state was not stored.
    ///
    /// # Errors
    /// The disk refuses.
    pub fn cut_back(&mut self, mark: Mark) -> StorageResult<()> {
        match &mut self.0 {
            Kept::Memory(_) => Ok(()),
            Kept::Files(files) => {
                let (folder, permanent, days, full_at) = (files.folder.clone(), files.permanent, files.days, files.full_at);
                **files = Files::open(folder, Some(mark), permanent, days)?;
                files.full_at = full_at;
                Ok(())
            }
        }
    }

    /// What was remembered under `key`.
    ///
    /// # Errors
    /// It is damaged or cannot be read.
    pub fn get(&self, key: &Key) -> StorageResult<Option<Vec<u8>>> {
        match &self.0 {
            Kept::Memory(all) => Ok(all.get(key).cloned()),
            Kept::Files(files) => files.get(key),
        }
    }

    /// Keep what is not permanent for `days` from now on, or for ever.
    ///
    /// # Errors
    /// Fewer than [`LEAST_DAYS`].
    pub fn keep_for(&mut self, days: Option<u32>) -> StorageResult<()> {
        if days.is_some_and(|days| days < LEAST_DAYS) {
            return Err(StorageError::BackendError(format!("history must be kept for at least {LEAST_DAYS} days")));
        }
        if let Kept::Files(files) = &mut self.0 {
            files.days = days;
        }
        Ok(())
    }

    /// Thin out full files whose newest entry is older than the days to keep. Returns
    /// how many.
    ///
    /// # Errors
    /// A file is damaged or the disk refuses. Nothing is lost that was to be kept.
    pub fn thin_out(&mut self, now: SystemTime) -> StorageResult<usize> {
        match &mut self.0 {
            Kept::Memory(_) => Ok(0),
            Kept::Files(files) => files.thin_out(now),
        }
    }
}

impl Files {
    fn path(folder: &Path, number: u64, kind: &str) -> PathBuf {
        folder.join(format!("{number:08}.{kind}"))
    }

    fn open(folder: PathBuf, mark: Option<Mark>, permanent: [u8; 4], days: Option<u32>) -> StorageResult<Self> {
        std::fs::create_dir_all(&folder).map_err(io)?;
        let mut logs: Vec<u64> = std::fs::read_dir(&folder)
            .map_err(io)?
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok()?.strip_suffix(".log")?.parse().ok())
            .collect();
        logs.sort_unstable();
        // Without a mark nothing was ever confirmed: at most a first file may be there.
        if mark.is_none() && logs.last().is_some_and(|last| *last > 0) {
            return Err(StorageError::BackendError(format!("{} holds the history of another state", folder.display())));
        }
        let mark = mark.unwrap_or(Mark { file: 0, end: 0 });
        for unconfirmed in logs.iter().filter(|n| **n > mark.file) {
            std::fs::remove_file(Self::path(&folder, *unconfirmed, "log")).map_err(io)?;
        }
        let path = Self::path(&folder, mark.file, "log");
        let log = std::fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(&path).map_err(io)?;
        let length = log.metadata().map_err(io)?.len();
        let end = mark.end.max(MARK_LEN as u64);
        if mark.end == 0 {
            log.set_len(0).map_err(io)?;
            write_at(&log, 0, FULL_LOG)?;
        } else if length < end {
            return Err(damaged(&path));
        } else {
            log.set_len(end).map_err(io)?;
        }
        log.sync_all().map_err(io)?;
        sync_folder_of(&path)?;
        let mut keys = HashMap::new();
        scan(&log, end, &path, |key, offset, _| {
            keys.insert(*key, offset);
        })?;
        let mut closed = Vec::new();
        for number in 0..mark.file {
            closed.push(Self::open_closed(&folder, number)?);
        }
        Ok(Self { folder, closed, log, mark: Mark { file: mark.file, end }, keys, permanent, days, full_at: (FILE_BYTES, FILE_ENTRIES) })
    }

    /// Open a full file. Its index is made again if it does not belong to the log.
    fn open_closed(folder: &Path, file: u64) -> StorageResult<Closed> {
        let path = Self::path(folder, file, "log");
        let log = File::open(&path).map_err(io)?;
        let length = log.metadata().map_err(io)?.len();
        let index_path = Self::path(folder, file, "idx");
        let fits = File::open(&index_path).ok().filter(|index| {
            let head = read_at(index, 0, INDEX_HEAD).unwrap_or_default();
            head.starts_with(INDEX) && head[MARK_LEN..INDEX_HEAD - 4] == [file.to_le_bytes(), length.to_le_bytes()].concat()
        });
        let index = if let Some(index) = fits { index } else {
            let mut places = Vec::new();
            scan(&log, length, &path, |key, offset, _| places.push((place_of(key), offset)))?;
            Self::write_index(&index_path, file, length, places)?
        };
        let entries = (index.metadata().map_err(io)?.len() - INDEX_HEAD as u64) / INDEX_ENTRY as u64;
        Ok(Closed { number: file, log, index, entries, sound: std::sync::OnceLock::new() })
    }

    fn write_index(path: &Path, file: u64, log_length: u64, mut places: Vec<(u128, u64)>) -> StorageResult<File> {
        places.sort_unstable();
        let mut bytes = Vec::with_capacity(INDEX_HEAD + places.len() * INDEX_ENTRY);
        bytes.extend_from_slice(INDEX);
        bytes.extend_from_slice(&file.to_le_bytes());
        bytes.extend_from_slice(&log_length.to_le_bytes());
        bytes.extend_from_slice(&[0; 4]);
        for (place, offset) in places {
            bytes.extend_from_slice(&place.to_be_bytes());
            bytes.extend_from_slice(&offset.to_le_bytes());
        }
        let crc = crc32(&bytes[INDEX_HEAD..]);
        bytes[INDEX_HEAD - 4..INDEX_HEAD].copy_from_slice(&crc.to_le_bytes());
        replace(path, &bytes)?;
        File::open(path).map_err(io)
    }

    fn append(&mut self, entries: &[Entry<'_>]) -> StorageResult<Mark> {
        if self.mark.end >= self.full_at.0 || self.keys.len() >= self.full_at.1 {
            self.begin_a_new_file()?;
        }
        let size: usize = entries.iter().map(|e| ENTRY_HEAD + e.value.len()).sum();
        let mut group = Vec::with_capacity(GROUP_HEAD + size);
        group.extend_from_slice(&length_of(size)?.to_le_bytes());
        group.extend_from_slice(&[0; 4]);
        let mut offsets = Vec::with_capacity(entries.len());
        for entry in entries {
            offsets.push((entry.key, self.mark.end + group.len() as u64));
            group.extend_from_slice(&entry.key);
            group.extend_from_slice(&length_of(entry.value.len())?.to_le_bytes());
            group.extend_from_slice(&crc32(entry.value).to_le_bytes());
            group.extend_from_slice(entry.value);
        }
        let crc = crc32(&group[GROUP_HEAD..]);
        group[4..GROUP_HEAD].copy_from_slice(&crc.to_le_bytes());
        write_at(&self.log, self.mark.end, &group)?;
        self.log.sync_data().map_err(io)?;
        self.mark.end += group.len() as u64;
        self.keys.extend(offsets);
        Ok(self.mark)
    }

    fn begin_a_new_file(&mut self) -> StorageResult<()> {
        let places = self.keys.iter().map(|(key, offset)| (place_of(key), *offset)).collect();
        let index = Self::write_index(&Self::path(&self.folder, self.mark.file, "idx"), self.mark.file, self.mark.end, places)?;
        let next = self.mark.file + 1;
        let path = Self::path(&self.folder, next, "log");
        let log = std::fs::OpenOptions::new().create(true).truncate(true).read(true).write(true).open(&path).map_err(io)?;
        write_at(&log, 0, FULL_LOG)?;
        log.sync_all().map_err(io)?;
        sync_folder_of(&path)?;
        let full = std::mem::replace(&mut self.log, log);
        let entries = self.keys.len() as u64;
        self.closed.push(Closed { number: self.mark.file, log: full, index, entries, sound: std::sync::OnceLock::new() });
        self.keys.clear();
        self.mark = Mark { file: next, end: MARK_LEN as u64 };
        if let Err(error) = self.thin_out(SystemTime::now()) {
            // The height that is being stored does not depend on it.
            tracing::error!(%error, "could not thin out old history");
        }
        Ok(())
    }

    fn get(&self, key: &Key) -> StorageResult<Option<Vec<u8>>> {
        if let Some(offset) = self.keys.get(key) {
            return self.entry(&self.log, self.mark.file, *offset, key);
        }
        for full in self.closed.iter().rev() {
            if !full.is_sound() {
                return Err(damaged(&Self::path(&self.folder, full.number, "idx")));
            }
            if let Some(offset) = full.find(place_of(key))? {
                return self.entry(&full.log, full.number, offset, key);
            }
        }
        Ok(None)
    }

    fn entry(&self, log: &File, file: u64, offset: u64, key: &Key) -> StorageResult<Option<Vec<u8>>> {
        let bad = || damaged(&Self::path(&self.folder, file, "log"));
        let head = read_at(log, offset, ENTRY_HEAD)?;
        let (length, value_at) = (number(&head[KEY..KEY + 4]), offset + ENTRY_HEAD as u64);
        if head[..KEY] != key[..] || value_at + length > log.metadata().map_err(io)?.len() {
            return Err(bad());
        }
        let value = read_at(log, value_at, usize::try_from(length).map_err(|_| bad())?)?;
        if u64::from(crc32(&value)) != number(&head[KEY + 4..]) {
            return Err(bad());
        }
        Ok(Some(value))
    }

    fn thin_out(&mut self, now: SystemTime) -> StorageResult<usize> {
        let Some(days) = self.days else { return Ok(0) };
        let keep = Duration::from_secs(u64::from(days) * 86_400);
        let mut done = 0;
        for file in &mut self.closed {
            let written = file.log.metadata().and_then(|m| m.modified()).map_err(io)?;
            let old = now.duration_since(written).is_ok_and(|age| age > keep);
            if !old || read_at(&file.log, 0, MARK_LEN)? == THINNED_LOG {
                continue;
            }
            let path = Self::path(&self.folder, file.number, "log");
            let (mut stay, length) = (Vec::new(), file.log.metadata().map_err(io)?.len());
            scan(&file.log, length, &path, |key, _, value| {
                if key.starts_with(&self.permanent) {
                    stay.push((*key, value.to_vec()));
                }
            })?;
            let mut bytes = THINNED_LOG.to_vec();
            for (key, value) in stay {
                let mut body = Vec::with_capacity(ENTRY_HEAD + value.len());
                body.extend_from_slice(&key);
                body.extend_from_slice(&length_of(value.len())?.to_le_bytes());
                body.extend_from_slice(&crc32(&value).to_le_bytes());
                body.extend_from_slice(&value);
                bytes.extend_from_slice(&length_of(body.len())?.to_le_bytes());
                bytes.extend_from_slice(&crc32(&body).to_le_bytes());
                bytes.extend_from_slice(&body);
            }
            // The old index names another length, so it is made again.
            replace(&path, &bytes)?;
            *file = Self::open_closed(&self.folder, file.number)?;
            done += 1;
        }
        Ok(done)
    }
}

impl Closed {
    /// Whether the index is as it was written. Damage there would deny what the log holds.
    fn is_sound(&self) -> bool {
        *self.sound.get_or_init(|| {
            let length = usize::try_from(self.entries).unwrap_or(0) * INDEX_ENTRY;
            let read = |at, length| read_at(&self.index, at, length).unwrap_or_default();
            let (head, body) = (read(0, INDEX_HEAD), read(INDEX_HEAD as u64, length));
            head.len() == INDEX_HEAD && body.len() == length && number(&head[INDEX_HEAD - 4..]) == u64::from(crc32(&body))
        })
    }

    /// The offset stored for `place`. Keys are hashes, so where one stands can be
    /// estimated: two or three small reads, however large the file.
    fn find(&self, place: u128) -> StorageResult<Option<u64>> {
        const TOGETHER: u64 = 64;
        let read = |from: u64, n: u64| -> StorageResult<Vec<(u128, u64)>> {
            let start = INDEX_HEAD as u64 + from * INDEX_ENTRY as u64;
            let bytes = read_at(&self.index, start, usize::try_from(n).unwrap_or(0) * INDEX_ENTRY)?;
            let split = |e: &[u8; INDEX_ENTRY]| (u128::from_be_bytes(e[..16].try_into().unwrap_or_default()), number(&e[16..]));
            Ok(bytes.as_chunks::<INDEX_ENTRY>().0.iter().map(split).collect())
        };
        let (mut low, mut high) = (0, self.entries);
        let (mut least, mut most) = (0u128, u128::MAX);
        let mut tries = 0;
        while high - low > TOGETHER {
            tries += 1;
            // Should the estimates ever fail, halving does not.
            let share = if tries > 6 || most == least { 0.5 } else { ratio(place - least, most - least) };
            #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)] // an estimate
            let guess = low + ((high - low) as f64 * share) as u64;
            let at = guess.saturating_sub(TOGETHER / 2).clamp(low, high - TOGETHER);
            let part = read(at, TOGETHER)?;
            let (Some(begins), Some(ends)) = (part.first(), part.last()) else { return Ok(None) };
            if place < begins.0 {
                (high, most) = (at, begins.0);
            } else if place > ends.0 {
                (low, least) = (at + TOGETHER, ends.0);
            } else {
                return Ok(part.iter().find(|(p, _)| *p == place).map(|(_, offset)| *offset));
            }
        }
        Ok(read(low, high - low)?.iter().find(|(p, _)| *p == place).map(|(_, offset)| *offset))
    }
}

#[allow(clippy::cast_precision_loss)] // an estimate
fn ratio(part: u128, whole: u128) -> f64 {
    (part as f64 / whole as f64).clamp(0.0, 1.0)
}

fn length_of(n: usize) -> StorageResult<u32> {
    u32::try_from(n).map_err(|_| StorageError::BackendError("too much history at once".to_string()))
}

fn write_at(file: &File, offset: u64, bytes: &[u8]) -> StorageResult<()> {
    use std::io::{Seek, SeekFrom, Write};
    let mut file = file;
    file.seek(SeekFrom::Start(offset)).and_then(|_| file.write_all(bytes)).map_err(io)
}

/// Put `bytes` in the place of the file at `path`: the old or the new is there, never a mix,
/// and the new one is on disk when this returns.
///
/// # Errors
/// The disk refuses.
pub fn replace(path: &Path, bytes: &[u8]) -> StorageResult<()> {
    use std::io::Write;
    let new = path.with_extension("new");
    let mut file = File::create(&new).map_err(io)?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(io)?;
    std::fs::rename(&new, path).map_err(io)?;
    sync_folder_of(path)
}

/// Show every entry of a log up to `end`: key, offset, value.
fn scan(log: &File, end: u64, path: &Path, mut show: impl FnMut(&Key, u64, &[u8])) -> StorageResult<()> {
    let mark = read_at(log, 0, MARK_LEN)?;
    if mark != FULL_LOG && mark != THINNED_LOG {
        return Err(damaged(path));
    }
    let mut at = MARK_LEN as u64;
    while at < end {
        if end - at < GROUP_HEAD as u64 {
            return Err(damaged(path));
        }
        let head = read_at(log, at, GROUP_HEAD)?;
        let (length, crc) = (number(&head[..4]), number(&head[4..]));
        let body_at = at + GROUP_HEAD as u64;
        if length > end - body_at {
            return Err(damaged(path));
        }
        let body = read_at(log, body_at, usize::try_from(length).map_err(|_| damaged(path))?)?;
        if u64::from(crc32(&body)) != crc {
            return Err(damaged(path));
        }
        let mut i = 0;
        while i < body.len() {
            let head = body.get(i..i + ENTRY_HEAD).ok_or_else(|| damaged(path))?;
            let key: &Key = head[..KEY].try_into().map_err(|_| damaged(path))?;
            let value_at = i + ENTRY_HEAD;
            let length = usize::try_from(number(&head[KEY..KEY + 4])).map_err(|_| damaged(path))?;
            show(key, body_at + i as u64, body.get(value_at..value_at + length).ok_or_else(|| damaged(path))?);
            i = value_at + length;
        }
        at = body_at + length;
    }
    Ok(())
}

/// The objects of each owner. Kept in memory like the state itself, and changed only
/// when a unit of work is stored.
#[derive(Default)]
pub struct Owners(HashMap<Address, BTreeSet<[u8; 32]>>);

impl Owners {
    /// Note that `id` belongs to `now` and no longer to `before`.
    pub fn change(&mut self, id: ObjectId, before: Option<Address>, now: Option<Address>) {
        if before == now {
            return;
        }
        if let Some(owner) = before {
            if let Some(theirs) = self.0.get_mut(&owner) {
                theirs.remove(&id.as_hash().0);
                if theirs.is_empty() {
                    self.0.remove(&owner);
                }
            }
        }
        if let Some(owner) = now {
            self.0.entry(owner).or_default().insert(id.as_hash().0);
        }
    }

    /// Up to `most` objects of `owner`, in the order of their ids, after `after`.
    #[must_use]
    pub fn of(&self, owner: &Address, after: Option<ObjectId>, most: usize) -> Vec<ObjectId> {
        use std::ops::Bound::{Excluded, Unbounded};
        let from = after.map_or(Unbounded, |id| Excluded(id.as_hash().0));
        let Some(theirs) = self.0.get(owner) else { return Vec::new() };
        theirs.range((from, Unbounded)).take(most).map(|id| ObjectId(Hash256(*id))).collect()
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)] // small numbers
mod tests {
    use super::*;
    use aevor_core::storage::StorageKey;

    fn key(domain: &[u8], n: u32) -> Key {
        StorageKey::in_domain(domain, &n.to_le_bytes()).0.try_into().unwrap()
    }

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("aevor-history-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        folder
    }

    fn open(folder: &Path, mark: Option<Mark>) -> StorageResult<History> {
        let mut history = History::open(folder.to_path_buf(), mark, StorageKey::domain_tag(b"kept"), Some(30))?;
        if let Kept::Files(files) = &mut history.0 {
            files.full_at = (u64::MAX, 100);
        }
        Ok(history)
    }

    /// Entry `n` in both domains.
    fn add(history: &mut History, range: std::ops::Range<u32>) -> Mark {
        let mut last = history.mark().unwrap();
        for n in range {
            let value = vec![n as u8; n as usize % 50];
            let entries = [Entry { key: key(b"old", n), value: &value }, Entry { key: key(b"kept", n), value: &n.to_le_bytes() }];
            last = history.append(&entries).unwrap().unwrap();
        }
        last
    }

    fn all_there(history: &History, range: std::ops::Range<u32>) -> bool {
        range.clone().all(|n| history.get(&key(b"old", n)).unwrap() == Some(vec![n as u8; n as usize % 50]))
            && range.into_iter().all(|n| history.get(&key(b"kept", n)).unwrap() == Some(n.to_le_bytes().to_vec()))
    }

    #[test]
    fn everything_is_found_again_in_every_file_and_after_a_restart() {
        let folder = folder("found");
        let mut history = open(&folder, None).unwrap();
        let mark = add(&mut history, 0..1_030);
        assert_eq!(mark.file, 20, "50 pairs a file");
        assert!(all_there(&history, 0..1_030));
        assert_eq!(history.get(&key(b"old", 5_000)).unwrap(), None);
        drop(history);
        // An index that is missing or belongs to another log is made again.
        std::fs::remove_file(folder.join("00000003.idx")).unwrap();
        std::fs::copy(folder.join("00000005.idx"), folder.join("00000004.idx")).unwrap();
        let mut history = open(&folder, Some(mark)).unwrap();
        assert!(all_there(&history, 0..1_030));
        add(&mut history, 1_030..1_200);
        assert!(all_there(&history, 0..1_200));
    }

    #[test]
    fn what_the_state_never_confirmed_is_gone_after_a_crash() {
        let folder = folder("crash");
        let mut history = open(&folder, None).unwrap();
        // The very first height was written, its state not.
        add(&mut history, 0..1);
        drop(history);
        let mut history = open(&folder, None).unwrap();
        assert_eq!(history.get(&key(b"old", 0)).unwrap(), None);

        let mark = add(&mut history, 0..70);
        // Two files more, and half a group.
        add(&mut history, 70..180);
        drop(history);
        let mut history = open(&folder, Some(mark)).unwrap();
        assert!(all_there(&history, 0..70));
        assert_eq!(history.get(&key(b"old", 70)).unwrap(), None);
        assert_eq!(history.mark(), Some(mark));
        add(&mut history, 70..90);
        history.cut_back(mark).unwrap();
        assert_eq!(history.get(&key(b"old", 71)).unwrap(), None, "the state could not be stored");
        add(&mut history, 70..200);
        assert!(all_there(&history, 0..200));
    }

    #[test]
    fn damage_and_loss_are_never_passed_over() {
        let folder = folder("damage");
        let mut history = open(&folder, None).unwrap();
        let mark = add(&mut history, 0..70);
        drop(history);
        let newest = folder.join("00000001.log");
        let good = std::fs::read(&newest).unwrap();
        std::fs::write(&newest, &good[..good.len() - 1]).unwrap();
        assert!(open(&folder, Some(mark)).is_err(), "shorter than the state says");
        for at in (0..good.len()).step_by(37) {
            let mut bad = good.clone();
            bad[at] ^= 1;
            std::fs::write(&newest, bad).unwrap();
            assert!(open(&folder, Some(mark)).is_err(), "byte {at}");
        }
        std::fs::write(&newest, &good).unwrap();
        // In a full file it shows when it is read.
        let full = folder.join("00000000.log");
        let mut bad = std::fs::read(&full).unwrap();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        std::fs::write(&full, bad).unwrap();
        assert!(open(&folder, Some(mark)).unwrap().get(&key(b"kept", 49)).is_err());
        // And damage in an index is not taken for "there is no such thing".
        let index = folder.join("00000000.idx");
        let mut bad = std::fs::read(&index).unwrap();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        std::fs::write(&index, bad).unwrap();
        assert!(open(&folder, Some(mark)).unwrap().get(&key(b"old", 3)).is_err());
        std::fs::remove_file(&full).unwrap();
        assert!(open(&folder, Some(mark)).is_err(), "a file is missing");
        assert!(open(&folder, None).is_err(), "a history without its state");
    }

    #[test]
    fn old_files_are_thinned_out_and_what_all_nodes_need_stays() {
        let folder = folder("thin");
        let mut history = open(&folder, None).unwrap();
        let mark = add(&mut history, 0..220);
        assert_eq!(history.thin_out(SystemTime::now()).unwrap(), 0);
        let later = SystemTime::now() + Duration::from_hours(31 * 24);
        assert_eq!((history.thin_out(later).unwrap(), history.thin_out(later).unwrap()), (4, 0), "once each");
        let check = |history: &History| {
            assert!((0..200).all(|n| history.get(&key(b"old", n)).unwrap().is_none()));
            assert!(all_there(history, 200..220), "the newest file is not touched");
            assert!((0..200).all(|n| history.get(&key(b"kept", n)).unwrap() == Some(n.to_le_bytes().to_vec())));
        };
        check(&history);
        drop(history);
        check(&open(&folder, Some(mark)).unwrap());
        assert!(History::open(folder, Some(mark), [0; 4], Some(29)).is_err(), "too short");
    }

    #[test]
    fn owners_are_found_page_by_page() {
        let (id, who) = (|n: u8| ObjectId(Hash256([n; 32])), |n: u8| Address([n; 32]));
        let mut owners = Owners::default();
        (1..8).for_each(|n| owners.change(id(n), None, Some(who(1))));
        assert_eq!(owners.of(&who(1), None, 3), [id(1), id(2), id(3)]);
        assert_eq!(owners.of(&who(1), Some(id(3)), 9), [id(4), id(5), id(6), id(7)]);
        owners.change(id(4), Some(who(1)), Some(who(2)));
        owners.change(id(5), Some(who(1)), None);
        assert_eq!((owners.of(&who(2), None, 9), owners.of(&who(1), Some(id(3)), 9)), (vec![id(4)], vec![id(6), id(7)]));
        owners.change(id(4), Some(who(2)), None);
        assert!(owners.of(&who(2), None, 9).is_empty());
    }
}
