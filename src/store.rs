//! Immutable SQLite images, pinned by a per-worktree receipt outside project control.
use crate::files::{MAX_DB, Root, Scan, digest};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, MAIN_DB, params};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, env, fs, path::PathBuf};

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Symbol {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub signature: String,
    pub file: String,
    pub start_line: u32,
    pub end_line: u32,
    pub start_byte: usize,
    pub end_byte: usize,
    pub parent: String,
    pub test: bool,
    pub entry: bool,
    pub summary: String,
    /// The signature a syntax-only analysis gives this declaration. Only
    /// attributed analyses set it, and only where it differs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syntax: Option<String>,
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Site {
    pub owner: String,
    pub target: Option<String>,
    pub name: String,
    pub op: String,
    pub resolution: String,
    pub line: u32,
    pub start_byte: usize,
    pub end_byte: usize,
    pub dispatch: String,
    pub condition: String,
    pub candidates: Vec<String>,
}
#[derive(Serialize, Deserialize, Debug)]
pub struct Relation {
    pub from: String,
    pub to: String,
    pub kind: String,
}
#[derive(Serialize, Deserialize, Debug)]
pub struct Analysis {
    pub symbols: Vec<Symbol>,
    pub sites: Vec<Site>,
    pub relations: Vec<Relation>,
    pub limitations: Vec<String>,
}
#[derive(Serialize, Deserialize, Debug)]
pub struct Snapshot {
    pub id: String,
    pub hashes: BTreeMap<String, String>,
    pub analysis: Analysis,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scip: Option<serde_json::Value>,
    #[serde(default)]
    pub descriptions: BTreeMap<String, crate::enrich::Description>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Receipt {
    pub db: String,
    // An optional hint. Old receipts and malformed hints still use the full graph.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_cache: Option<serde_json::Value>,
    /// The private description backup this receipt pins.
    #[serde(rename = "backup_v2", default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupState>,
    pub policy: String,
    /// Earlier policies approved for this checkout, the most recent first.
    /// Returning to one of them needs no new approval.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approved: Vec<String>,
    /// What Git had checked out at the last publication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    pub snapshot: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_snapshot: Option<String>,
    // Older writers must fail closed before dropping semantic state.
    #[serde(default)]
    pub map_format: u8,
    #[serde(rename = "watch_v3", alias = "watch_v2", alias = "watch")]
    pub watch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Box<Receipt>>,
    pub outputs: BTreeMap<String, String>,
    /// Shared cards this checkout could not import, by card path. Neither the
    /// card nor its evidence is rewritten or removed while both keep these
    /// digests, and neither is in `outputs`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub held: BTreeMap<String, Held>,
}

/// A shared card that failed to import, and why.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Held {
    /// SHA-256 of the card as found.
    pub card: String,
    /// SHA-256 of its evidence, or empty when missing or unreadable.
    pub evidence: String,
    /// `newer_layout`, `unsupported_layout` or `unverified`.
    pub reason: String,
    /// The import error, without control characters and at most 200 bytes.
    pub detail: String,
}

/// The description backup a receipt pins: a full copy in descriptions.json
/// and the records that group saves appended to descriptions.log since.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
pub struct BackupState {
    /// SHA-256 of descriptions.json.
    pub base: String,
    /// How much of descriptions.log belongs to this backup.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub log_len: u64,
    /// SHA-256 of the last record, newline included. `None` without records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// How a publication saves the description backup.
pub enum BackupWrite {
    /// A new full copy, written after the database. The log starts over.
    Replace(Vec<u8>),
    /// A record at the end of the pinned log, written before the database.
    Append { offset: u64, record: Vec<u8> },
}

const BACKUP_LOG: &str = "descriptions.log";

/// A description backup that its pinned digests refuse.
#[derive(Debug)]
struct UnverifiedBackup;

impl std::fmt::Display for UnverifiedBackup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Unverified description backup. Inspect it or explicitly rebuild")
    }
}

impl std::error::Error for UnverifiedBackup {}
const MAX_RECEIPT: usize = 16 * 1024 * 1024;
/// Approved policies remembered per checkout, the current one included.
pub const MAX_POLICIES: usize = 16;
impl Receipt {
    pub fn source(&self) -> &str {
        self.source_snapshot.as_deref().unwrap_or(&self.snapshot)
    }

    /// Every policy approved for this checkout, the current one first.
    pub fn policies(&self) -> Vec<String> {
        let mut all: Vec<String> = Vec::new();
        for policy in std::iter::once(&self.policy).chain(&self.approved) {
            if !policy.is_empty() && !all.contains(policy) && all.len() < MAX_POLICIES {
                all.push(policy.clone());
            }
        }
        all
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let data = serde_json::to_vec(self)?;
        ensure!(
            data.len()
                <= if self.pending.is_some() {
                    MAX_RECEIPT * 2 + 128
                } else {
                    MAX_RECEIPT
                },
            "Too many map paths. Select a smaller module"
        );
        Ok(data)
    }
}

/// The receipt never stores file contents. A checkout cannot opt itself into watching or
/// supply a new SQLite database to the reader by changing files inside .grai.
pub struct Trust {
    dir: PathBuf,
    name: String,
    key: String,
    legacy: PathBuf,
}
impl Trust {
    pub fn for_root(root: &Root) -> Result<Self> {
        let key = root.identity()?;
        let name = format!("{key}.json");
        let home = PathBuf::from(env::var_os("HOME").context("Missing HOME")?).canonicalize()?;
        let dir = home.join(".grai");
        let legacy = home.join(".local/state/grai");
        ensure!(
            !root.path.starts_with(&dir) || root.path.starts_with(dir.join("staged")),
            "Choose a project outside private state"
        );
        ensure!(
            dir.is_absolute() && !dir.starts_with(&root.path),
            "Private state must be outside the project"
        );
        Ok(Self {
            dir,
            name,
            key,
            legacy,
        })
    }

    /// Private state below `home` instead of the user's home directory.
    #[cfg(test)]
    pub(crate) fn in_home(root: &Root, home: &std::path::Path) -> Result<Self> {
        let home = home.canonicalize()?;
        let key = root.identity()?;
        Ok(Self {
            dir: home.join(".grai"),
            name: format!("{key}.json"),
            key,
            legacy: home.join(".local/state/grai"),
        })
    }

    pub fn database_path(&self) -> PathBuf {
        self.dir.join("db").join(&self.key).join("index.db")
    }

    pub(crate) fn open_private(path: &std::path::Path) -> Result<Root> {
        use std::os::unix::fs::MetadataExt;
        let m = path.symlink_metadata()?;
        ensure!(
            m.is_dir() && m.uid() == rustix::process::getuid().as_raw() && m.mode() & 0o077 == 0,
            "GRAI state directory must be private (0700)"
        );
        let root = Root::new(path)?;
        ensure!(root.path == path, "Redirected GRAI state directory");
        Ok(root)
    }

    fn open(&self) -> Result<Root> {
        Self::open_private(&self.dir)
    }

    fn area(&self, create: bool) -> Result<Option<Root>> {
        self.private(&["db", self.key.as_str()], create)
    }

    /// The content-keyed analysis cache that this user's checkouts share.
    /// Without `create`, a missing cache is `None`.
    pub fn graphs(&self, create: bool) -> Result<Option<crate::cache::Graphs>> {
        Ok(self
            .private(&["cache", "graphs"], create)?
            .map(|root| crate::cache::Graphs::new(root.path)))
    }

    /// A private directory below the state directory, verified at each level.
    fn private(&self, parts: &[&str], create: bool) -> Result<Option<Root>> {
        use std::os::unix::fs::DirBuilderExt;
        let mut path = self.dir.clone();
        for part in std::iter::once("").chain(parts.iter().copied()) {
            if !part.is_empty() {
                path.push(part);
            }
            if !path.try_exists()? {
                if !create {
                    return Ok(None);
                }
                match fs::DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => (),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                    Err(e) => return Err(e.into()),
                }
            }
            Self::open_private(&path)?;
        }
        Ok(Some(Self::open_private(&path)?))
    }

    pub fn has_progress(&self) -> Result<bool> {
        let Some(area) = self.area(false)? else {
            return Ok(false);
        };
        Ok(area
            .read("progress.html", 128 * 1024)?
            .is_some_and(|b| b.starts_with(b"<!doctype html><!-- GRAI progress -->")))
    }

    pub fn progress_dir(&self) -> Result<Root> {
        let area = self
            .area(true)?
            .context("Missing private database directory")?;
        if let Some(bytes) = area.read("progress.html", 128 * 1024)? {
            // The page is written without a flush, so a crash can empty it.
            ensure!(
                bytes.is_empty() || bytes.starts_with(b"<!doctype html><!-- GRAI progress -->"),
                "Unknown local progress file"
            );
        }
        Ok(area)
    }

    pub fn database(&self) -> Result<Option<Vec<u8>>> {
        Ok(self.stamped_database()?.map(|(_, bytes)| bytes))
    }

    /// The whole image and the stamp of the read that returned it.
    pub(crate) fn stamped_database(&self) -> Result<Option<(crate::files::Stamp, Vec<u8>)>> {
        match self.area(false)? {
            Some(area) => match area.query_database(None) {
                Ok((stamp, bytes)) => Ok(bytes.map(|bytes| (stamp, bytes))),
                Err(e)
                    if e.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT) =>
                {
                    Ok(None)
                }
                Err(e) => Err(e),
            },
            None => Ok(None),
        }
    }

    pub(crate) fn query_database(
        &self,
        cached: Option<crate::files::Stamp>,
    ) -> Result<(crate::files::Stamp, Option<Vec<u8>>)> {
        self.area(false)?
            .context("Missing private database directory")?
            .query_database(cached)
    }

    /// Refuses an unsafe destination of `backup` before the pending receipt.
    /// Only a group save writes into the description log in place, so only an
    /// append checks it. Every other publication unlinks it.
    pub fn check_destinations(&self, backup: &BackupWrite) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let area = self
            .area(true)?
            .context("Missing private database directory")?;
        let append = matches!(backup, BackupWrite::Append { .. });
        let names: &[&str] = if append {
            &["index.db", "descriptions.json", BACKUP_LOG]
        } else {
            &["index.db", "descriptions.json"]
        };
        for &name in names {
            let m = match area.path.join(name).symlink_metadata() {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let private =
                m.is_file() && m.nlink() == 1 && m.uid() == rustix::process::getuid().as_raw();
            if name == BACKUP_LOG {
                ensure!(
                    private && m.mode() & 0o7777 == 0o600,
                    "Expected a private single-link description log (0600) at \
                     ~/.grai/db/{}/{BACKUP_LOG}. Run chmod 600 on it or remove it",
                    self.key
                );
            } else {
                ensure!(private, "Unsafe private database destination");
            }
        }
        Ok(())
    }

    /// A batch save passes the verified image it changed and the stamp of its
    /// read as `base`. Other publications replace the whole file.
    pub fn publish_data(
        &self,
        bytes: &[u8],
        backup: &BackupWrite,
        base: Option<(&[u8], crate::files::Stamp)>,
    ) -> Result<()> {
        let area = self
            .area(true)?
            .context("Missing private database directory")?;
        // A record past the pinned length counts only once a receipt pins it.
        if let BackupWrite::Append { offset, record } = backup {
            area.append(BACKUP_LOG, *offset, record)?;
        }
        if base.is_some() {
            area.write_database(bytes, base)?;
        } else {
            area.commit("index.db", bytes)?;
        }
        match backup {
            BackupWrite::Replace(full) => {
                area.write("descriptions.json", full)?;
                // The new receipt pins no log bytes. A log that cannot be
                // unlinked stays unread, and a group save checks it first.
                let _ = area.discard(BACKUP_LOG);
                Ok(())
            }
            BackupWrite::Append { .. } => Ok(()),
        }
    }

    /// A group save appends its descriptions to the log while the receipt
    /// pins a backup, the log holds at least the pinned bytes and the result
    /// stays within the size limit. Otherwise, and for every other
    /// publication, a new full copy replaces the backup.
    pub fn plan_backup(
        &self,
        receipt: &Receipt,
        current: &Snapshot,
        ids: Option<&[&str]>,
    ) -> Result<(BackupWrite, BackupState)> {
        if let (Some(ids), Some(state), Some(area)) = (ids, &receipt.backup, self.area(false)?) {
            let len = match area.path.join(BACKUP_LOG).symlink_metadata() {
                Ok(m) => m.len(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
                Err(e) => return Err(e.into()),
            };
            let prev = state.head.as_deref().unwrap_or(&state.base);
            let record = crate::enrich::backup_record(current, ids, prev)?;
            let log_len = state.log_len + record.len() as u64;
            if len >= state.log_len && log_len <= MAX_DB as u64 {
                let next = BackupState {
                    base: state.base.clone(),
                    log_len,
                    head: Some(digest(&record)),
                };
                let offset = state.log_len;
                return Ok((BackupWrite::Append { offset, record }, next));
            }
        }
        let full = crate::enrich::backup(current)?;
        let next = BackupState {
            base: digest(&full),
            ..BackupState::default()
        };
        Ok((BackupWrite::Replace(full), next))
    }

    /// The full copy and the log bytes that a backup state pins, checked
    /// against its digests. A missing file is `None`.
    fn read_backup(&self, state: &BackupState) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let Some(area) = self.area(false)? else {
            return Ok(None);
        };
        let Some(base) = area.read("descriptions.json", MAX_DB)? else {
            return Ok(None);
        };
        ensure!(digest(&base) == state.base, UnverifiedBackup);
        let mut log = Vec::new();
        if state.log_len > 0 {
            let Some(bytes) = area.read(BACKUP_LOG, MAX_DB)? else {
                return Ok(None);
            };
            log = bytes;
        }
        // Bytes past the pinned length belong to no finished publication.
        ensure!(log.len() as u64 >= state.log_len, UnverifiedBackup);
        log.truncate(state.log_len as usize);
        let pinned = match (&state.head, log.is_empty()) {
            (None, true) => Some(&state.base),
            (Some(head), false) => Some(head),
            _ => None,
        };
        ensure!(
            pinned.is_some() && crate::enrich::log_head(&log, &state.base).as_ref() == pinned,
            UnverifiedBackup
        );
        Ok(Some((base, log)))
    }

    pub fn backup(&self, receipt: &Receipt) -> Result<Option<crate::enrich::Backup>> {
        let Some(state) = &receipt.backup else {
            return Ok(None);
        };
        let Some((base, log)) = self.read_backup(state)? else {
            return Ok(None);
        };
        let mut backup: crate::enrich::Backup =
            serde_json::from_slice(&base).context("Invalid description backup")?;
        let records = (log.split_inclusive(|&b| b == b'\n'))
            .map(serde_json::from_slice)
            .collect::<Result<_, _>>()
            .context("Invalid description backup")?;
        backup.merge(records);
        Ok(Some(backup))
    }

    /// Descriptions kept for code that left the current snapshot. The pool is
    /// a cache: a missing or unreadable one is empty.
    pub fn pool(&self) -> crate::enrich::Pool {
        self.area(false)
            .ok()
            .flatten()
            .and_then(|area| area.read("pool.json", MAX_DB).ok().flatten())
            .map(|bytes| crate::enrich::Pool::parse(&bytes))
            .unwrap_or_default()
    }

    pub fn save_pool(&self, pool: &crate::enrich::Pool) -> Result<()> {
        let area = self
            .area(true)?
            .context("Missing private database directory")?;
        area.write("pool.json", &pool.bytes()?)
    }

    /// Compacts a missing or unverifiable description backup into a new full
    /// copy from the verified database. Returns the state to save when it
    /// changed. Before it writes a copy with another digest, it saves the
    /// receipt without a backup, so a crash until the caller saves the new
    /// state leaves a lost database to the cards, not to an unpinned copy.
    pub fn refresh_backup(
        &self,
        receipt: &Receipt,
        current: &Snapshot,
    ) -> Result<Option<BackupState>> {
        let Some(state) = &receipt.backup else {
            return Ok(None);
        };
        match self.read_backup(state) {
            Ok(Some(_)) => return Ok(None),
            Ok(None) => {}
            Err(e) if e.is::<UnverifiedBackup>() => {}
            Err(e) => return Err(e),
        }
        let area = self
            .area(true)?
            .context("Missing private database directory")?;
        let bytes = crate::enrich::backup(current)?;
        let next = BackupState {
            base: digest(&bytes),
            ..BackupState::default()
        };
        let changed = next != *state;
        if changed {
            let unpinned = Receipt {
                backup: None,
                ..receipt.clone()
            };
            self.save_with(&unpinned, crate::files::Durability::Ordered)?;
        }
        area.write("descriptions.json", &bytes)?;
        Ok(changed.then_some(next))
    }

    /// Whether an error interrupted the last publication after it saved its
    /// pending receipt.
    pub fn interrupted(&self) -> Result<bool> {
        Ok(self.read_record()?.is_some_and(|r| r.pending.is_some()))
    }

    pub fn load(&self) -> Result<Option<Receipt>> {
        let saved = self.read_record()?;
        ensure!(
            !saved.as_ref().is_some_and(|r| r.pending.is_some()),
            "Publication in progress or interrupted. Retry or run grai sync"
        );
        Ok(saved)
    }

    /// Called only while holding the project writer lock. Accept exactly the
    /// two images prepared by this account, preserving any other map as an edit.
    pub fn recover(&self, root: &Root, force: bool) -> Result<Receipt> {
        let mut prior = self.read_record()?.unwrap_or_default();
        let Some(pending) = prior.pending.take() else {
            return Ok(prior);
        };
        let db = self.database()?.map(digest).unwrap_or_default();
        ensure!(
            force || db.is_empty() || db == pending.db || db == prior.db,
            "Unverified database during interrupted publication. Review and rebuild"
        );
        let (mut base, other) = if db == pending.db {
            (*pending, prior)
        } else {
            (prior, *pending)
        };
        for (path, hash) in other.outputs {
            if base.outputs.get(&path) != Some(&hash)
                && root
                    .read(&path, crate::markdown::MAX_CARD)?
                    .map(digest)
                    .as_ref()
                    == Some(&hash)
            {
                base.outputs.insert(path, hash);
            }
        }
        // A held card and its evidence never count as published.
        for path in crate::markdown::held_paths(&base) {
            base.outputs.remove(&path);
        }
        if !db.is_empty() && !force && db == base.db {
            let image = Store::read(self, &base)?;
            if let Some(state) = self.refresh_backup(&base, &image.current)? {
                base.backup = Some(state);
            }
        }
        self.save(&base)?;
        Ok(base)
    }

    fn read_record(&self) -> Result<Option<Receipt>> {
        if self.dir.try_exists()?
            && let Some(s) = self.open()?.read(&self.name, MAX_RECEIPT * 2 + 128)?
        {
            return Ok(Some(serde_json::from_slice(&s).context("Invalid receipt")?));
        }
        // The earlier installation kept its receipt outside Git too. Import only
        // the owner's map hashes. Never open a database supplied by a checkout.
        if self.legacy.join(&self.name).try_exists()?
            && let Some(s) = Self::open_private(&self.legacy)?.read(&self.name, MAX_RECEIPT)?
        {
            let previous: Receipt = serde_json::from_slice(&s).context("Invalid legacy receipt")?;
            return Ok(Some(Receipt {
                outputs: previous.outputs,
                ..Receipt::default()
            }));
        }
        Ok(None)
    }
    pub fn prepare(&self) -> Result<Root> {
        use std::os::unix::fs::DirBuilderExt;
        if !self.dir.try_exists()? {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.dir)?;
        }
        self.open()
    }
    /// Saves a receipt and flushes it through the drive cache.
    pub fn save(&self, r: &Receipt) -> Result<()> {
        self.save_with(r, crate::files::Durability::Commit)
    }

    /// Saves the receipt of a publication in progress, ordered before its
    /// writes. The final receipt, saved with `save`, is flushed.
    pub fn save_pending(&self, r: &Receipt) -> Result<()> {
        self.save_with(r, crate::files::Durability::Ordered)
    }

    fn save_with(&self, r: &Receipt, durability: crate::files::Durability) -> Result<()> {
        let area = self.prepare()?;
        if !self.dir.join(&self.name).try_exists()? && self.legacy.join(&self.name).try_exists()? {
            // Prevent an older watcher from republishing stale maps after migration.
            let old = Self::open_private(&self.legacy)?;
            if let Some(bytes) = old.read(&self.name, MAX_RECEIPT)? {
                let mut receipt: Receipt = serde_json::from_slice(&bytes)?;
                receipt.watch = false;
                old.write(&self.name, &receipt.encode()?)?;
            }
        }
        area.replace(&self.name, &r.encode()?, durability)
    }
}

pub struct Store {
    pub digest: String,
    pub current: Snapshot,
    pub previous: Option<Snapshot>,
    packed: bool,
    pub(crate) conn: Connection,
}

/// A saved batch image, borrowed from the in-memory database without a copy.
pub struct Published<'a> {
    pub bytes: rusqlite::serialize::Data<'a>,
    pub current: &'a Snapshot,
    pub previous: Option<&'a Snapshot>,
    /// The store's digest, for the caller to set once it hashed the bytes.
    pub digest: &'a mut String,
}

// Match QuerySearch.SEPARATOR. FTS5 itself separates punctuation. Keep the
// original lower→upper rule for contentless deletes on pre-upgrade indexes.
fn split_identifiers(s: &str, legacy: bool) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut prev = ' ';
    while let Some(ch) = chars.next() {
        if (prev.is_lowercase() && ch.is_uppercase())
            || (!legacy
                && ((prev.is_numeric() && ch.is_alphabetic())
                    || (prev.is_alphabetic() && ch.is_numeric())
                    || (prev.is_uppercase()
                        && ch.is_uppercase()
                        && chars.peek().is_some_and(|next| next.is_lowercase()))))
        {
            out.push(' ');
        }
        prev = ch;
        out.push(ch);
    }
    out
}

// Keep whole tokens (e.g. lowercase "httpclient") alongside their parts. Only
// append split compounds, so unrelated words do not gain extra BM25 weight.
fn indexed_text(text: &str) -> String {
    let mut indexed = text.to_owned();
    for word in text.split(|ch: char| !ch.is_alphanumeric()) {
        if word.chars().any(|ch| ch.is_uppercase() || ch.is_numeric()) {
            let parts = split_identifiers(word, false);
            if parts != word {
                indexed.push(' ');
                indexed.push_str(&parts);
            }
        }
    }
    indexed
}

#[derive(Clone, Copy, PartialEq)]
enum DocumentMode {
    Insert,
    Replace,
    LegacyReplace,
}

// Keep old JSON snapshots readable. Compress large graphs independently so
// carrying history does not require two uncompressed copies in SQLite.
const PACKED: &[u8] = b"GRAI-LZ4-1\0";

/// The image layout in `PRAGMA user_version`. Formats 0 and 1 also carried
/// lookup tables that nothing read. Format 1 and later share one search layout.
const IMAGE_FORMAT: i64 = 2;

/// The layout of an image. A newer GRAI's format is refused, never read.
fn format_of(conn: &Connection) -> Result<i64> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    ensure!(
        (0..=IMAGE_FORMAT).contains(&version),
        "Unknown index format. Upgrade GRAI or run grai rebuild"
    );
    Ok(version)
}

#[cfg(test)]
thread_local! {
    /// Whether each decode on this thread freed the caller's image before it
    /// decoded the graphs, for tests of peak memory.
    pub(crate) static DECODES: std::cell::RefCell<Vec<bool>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn pack_graph(bytes: Vec<u8>) -> Result<Vec<u8>> {
    ensure!(
        bytes.len() <= crate::files::MAX_GRAPH,
        "Graph exceeds local limit, select one module"
    );
    if bytes.len() < 1024 * 1024 {
        return Ok(bytes);
    }
    let mut packed = PACKED.to_vec();
    packed.extend(lz4_flex::block::compress_prepend_size(&bytes));
    Ok(packed)
}

fn unpack_graph(bytes: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>> {
    let Some(block) = bytes.strip_prefix(PACKED) else {
        return Ok(std::borrow::Cow::Borrowed(bytes));
    };
    let (len, compressed) = lz4_flex::block::uncompressed_size(block)?;
    ensure!(len <= crate::files::MAX_GRAPH, "Graph exceeds local limit");
    let result = lz4_flex::block::decompress(compressed, len)?;
    ensure!(result.len() == len, "Truncated graph");
    Ok(std::borrow::Cow::Owned(result))
}

impl Store {
    pub fn read(trust: &Trust, receipt: &Receipt) -> Result<Self> {
        let data = trust
            .database()?
            .context("Missing private index.db. Analyze the project to recreate it")?;
        Self::decode(data, receipt)
    }
    /// Bytes passed by value are freed once SQLite holds its copy, before the
    /// graphs are decoded. Only a save borrows them, to diff its pages later.
    pub fn decode<D: AsRef<[u8]>>(data: D, receipt: &Receipt) -> Result<Self> {
        let bytes = data.as_ref();
        ensure!(
            digest(bytes) == receipt.db,
            "Unverified index.db. Restore the local index or rebuild with the CLI"
        );
        let mut conn = Connection::open_in_memory()?;
        // A verified copy stays query-only except during a private batch transaction.
        conn.deserialize_read_exact(MAIN_DB, bytes, bytes.len(), false)?;
        drop(data);
        #[cfg(test)]
        DECODES.with(|freed| freed.borrow_mut().push(std::mem::needs_drop::<D>()));
        conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
        // Before its graphs: every read, sync and save that reuses an image
        // refuses one a newer GRAI wrote, so none republishes it in this
        // format. A rebuild never decodes the old image.
        format_of(&conn)?;
        let get = |slot: i64| -> Result<Option<(Snapshot, bool)>> {
            use rusqlite::OptionalExtension;
            let bytes: Option<Vec<u8>> = conn
                .query_row("SELECT graph FROM snapshots WHERE slot=?1", [slot], |r| {
                    r.get(0)
                })
                .optional()?;
            bytes
                .map(|b| {
                    Ok((
                        serde_json::from_slice(&unpack_graph(&b)?).context("Invalid graph")?,
                        b.starts_with(PACKED),
                    ))
                })
                .transpose()
        };
        let (mut current, packed) = get(0)?.context("Missing current graph")?;
        if packed {
            // Packed graph bytes stay immutable during enrichment. Rows in the
            // same verified database own all current descriptions and links.
            let mut stmt = conn.prepare(
                "SELECT owner,fingerprint,host,model,summary,evidence,cache_key FROM descriptions",
            )?;
            let mut rows = stmt.query([])?;
            current.descriptions.clear();
            while let Some(row) = rows.next()? {
                let owner: String = row.get(0)?;
                current.descriptions.insert(
                    owner.clone(),
                    crate::enrich::Description {
                        owner,
                        fingerprint: row.get(1)?,
                        host: row.get(2)?,
                        model: row.get(3)?,
                        summary: row.get(4)?,
                        evidence: serde_json::from_str(&row.get::<_, String>(5)?)?,
                        cache_key: row.get(6)?,
                        links: Default::default(),
                    },
                );
            }
            let mut stmt =
                conn.prepare("SELECT owner,start_byte,summary FROM link_descriptions")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                current
                    .descriptions
                    .get_mut(&row.get::<_, String>(0)?)
                    .context("Missing description owner")?
                    .links
                    .insert(usize::try_from(row.get::<_, i64>(1)?)?, row.get(2)?);
            }
        }
        ensure!(current.id == receipt.snapshot, "Wrong graph version");
        let previous = get(1)?.map(|(snapshot, _)| snapshot);
        Ok(Self {
            digest: receipt.db.clone(),
            current,
            previous,
            packed,
            conn,
        })
    }

    pub fn image(
        scan: &Scan,
        current: &Snapshot,
        previous: Option<&Snapshot>,
        prior: Option<&Connection>,
        pool: &rayon::ThreadPool,
        progress: Option<&mut crate::progress::Progress>,
    ) -> Result<Vec<u8>> {
        let mut conn = Connection::open_in_memory()?;
        let tx = conn.transaction()?;
        // Queries and the Java worker read the serialized graphs. Pending
        // descriptions follow from the graph and the description rows.
        tx.pragma_update(None, "user_version", IMAGE_FORMAT)?;
        tx.execute_batch("CREATE TABLE snapshots(slot INTEGER PRIMARY KEY, id TEXT NOT NULL, graph BLOB NOT NULL);
            CREATE TABLE symbols(id TEXT PRIMARY KEY, file TEXT NOT NULL, signature TEXT NOT NULL, kind TEXT NOT NULL, start_byte INTEGER, end_byte INTEGER, test INTEGER NOT NULL);
            CREATE TABLE descriptions(owner TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
                host TEXT NOT NULL, model TEXT NOT NULL, summary TEXT NOT NULL,
                evidence TEXT NOT NULL, cache_key TEXT NOT NULL);
            CREATE TABLE link_descriptions(owner TEXT NOT NULL, start_byte INTEGER NOT NULL,
                summary TEXT NOT NULL, PRIMARY KEY(owner,start_byte));
            CREATE VIRTUAL TABLE documents USING fts5(name,signature,path,summary,body,content='',contentless_delete=1,tokenize='porter unicode61');")?;
        for (slot, s) in std::iter::once(current).chain(previous).enumerate() {
            tx.execute(
                "INSERT INTO snapshots VALUES(?,?,?)",
                params![slot as i64, &s.id, pack_graph(serde_json::to_vec(s)?)?],
            )?;
        }
        let files: BTreeMap<_, _> = scan.files.iter().map(|s| (&s.path, &s.text)).collect();
        for s in &current.analysis.symbols {
            tx.prepare_cached("INSERT INTO symbols VALUES(?,?,?,?,?,?,?)")?
                .execute(params![
                    s.id,
                    s.file,
                    s.signature,
                    s.kind,
                    s.start_byte as i64,
                    s.end_byte as i64,
                    s.test
                ])?;
            let row = tx.last_insert_rowid();
            Self::document(
                &tx,
                row,
                s,
                files[&s.file],
                current.descriptions.get(&s.id),
                DocumentMode::Insert,
            )?;
        }
        crate::behavior::publish(&tx, scan, current, None, prior, pool, progress)?;
        tx.commit()?;
        Self::serialize(&mut conn)
    }

    fn document(
        tx: &Connection,
        row: i64,
        s: &Symbol,
        source: &str,
        description: Option<&crate::enrich::Description>,
        mode: DocumentMode,
    ) -> Result<()> {
        let body = source
            .get(s.start_byte..s.end_byte)
            .context("Invalid declaration span")?;
        let legacy = mode == DocumentMode::LegacyReplace;
        let window = match s.kind.as_str() {
            "type" => 180, // avoid crediting classes for matches in every method
            "method" if !legacy => 8192,
            _ => 1800,
        };
        let prefix = body.chars().take(window).collect::<String>();
        let body = if legacy {
            split_identifiers(&prefix, true)
        } else {
            indexed_text(&prefix)
        };
        let name = if legacy {
            format!("{} {}", s.name, split_identifiers(&s.name, true))
        } else {
            indexed_text(&s.name)
        };
        let mut text = s.summary.clone();
        if legacy {
            // These tables require the exact old tokens until the next sync.
            tx.prepare_cached("INSERT INTO documents(documents,rowid,name,signature,path,summary,body) VALUES('delete',?,?,?,?,?,?)")?
                .execute(params![row, name, s.signature, s.file, text, body])?;
        } else if mode == DocumentMode::Replace {
            ensure!(
                tx.execute("DELETE FROM documents WHERE rowid=?", [row])? == 1,
                "Missing search document"
            );
        }
        if let Some(d) = description {
            tx.prepare_cached("INSERT INTO descriptions VALUES(?,?,?,?,?,?,?)")?
                .execute(params![
                    s.id,
                    d.fingerprint,
                    d.host,
                    d.model,
                    d.summary,
                    serde_json::to_string(&d.evidence)?,
                    d.cache_key
                ])?;
            text.push(' ');
            text.push_str(&d.summary);
            for (start, reason) in &d.links {
                tx.prepare_cached("INSERT INTO link_descriptions VALUES(?,?,?)")?
                    .execute(params![s.id, *start as i64, reason])?;
                text.push(' ');
                text.push_str(reason);
            }
        }
        let column = |value: &str| {
            if legacy {
                value.to_owned()
            } else {
                indexed_text(value)
            }
        };
        tx.prepare_cached(
            "INSERT INTO documents(rowid,name,signature,path,summary,body) VALUES(?,?,?,?,?,?)",
        )?
        .execute(params![
            row,
            name,
            column(&s.signature),
            column(&s.file),
            column(&text),
            body
        ])?;
        Ok(())
    }

    pub fn batch_image(
        &mut self,
        scan: &Scan,
        ids: &[&str],
        pool: &rayon::ThreadPool,
        progress: Option<&mut crate::progress::Progress>,
    ) -> Result<()> {
        // This connection is an in-memory copy of the receipt-verified image.
        // No SQLite handle ever opens a path or mutates a reader's live store.
        let mode = if self.current_search_format()? {
            DocumentMode::Replace
        } else {
            DocumentMode::LegacyReplace
        };
        self.conn.execute_batch("PRAGMA query_only=OFF;")?;
        let tx = self.conn.transaction()?;
        let ids: std::collections::BTreeSet<_> = ids.iter().copied().collect();
        let files: BTreeMap<_, _> = scan.files.iter().map(|s| (&s.path, &s.text)).collect();
        let mut count = 0;
        for s in &self.current.analysis.symbols {
            if !ids.contains(s.id.as_str()) {
                continue;
            }
            let d = self
                .current
                .descriptions
                .get(&s.id)
                .context("Missing reviewed description")?;
            let row: i64 = tx.query_row("SELECT rowid FROM symbols WHERE id=?", [&s.id], |r| {
                r.get(0)
            })?;
            // Submission admits only new descriptions, and the description
            // rows refuse a second one for the same declaration.
            ensure!(crate::enrich::eligible(s), "Description job changed");
            Self::document(&tx, row, s, files[&s.file], Some(d), mode)?;
            count += 1;
        }
        ensure!(count == ids.len(), "Missing description jobs");
        if !self.packed {
            // Legacy JSON readers expect descriptions inside their graph as well.
            tx.execute(
                "UPDATE snapshots SET graph=? WHERE slot=0",
                [pack_graph(serde_json::to_vec(&self.current)?)?],
            )?;
        }
        crate::behavior::publish(&tx, scan, &self.current, Some(&ids), None, pool, progress)?;
        tx.commit()?;
        self.conn.execute_batch("PRAGMA query_only=ON;")?;
        Ok(())
    }

    /// The image after `batch_image`. A deserialized database serializes
    /// without a copy, so the bytes stay valid while nothing changes it.
    pub fn published(&mut self) -> Result<Published<'_>> {
        let Self {
            conn,
            current,
            previous,
            digest,
            ..
        } = self;
        let bytes = conn.serialize(MAIN_DB)?;
        ensure!(
            bytes.len() <= MAX_DB,
            "Index exceeds local limit, select one module"
        );
        Ok(Published {
            bytes,
            current,
            previous: previous.as_ref(),
            digest,
        })
    }

    fn serialize(conn: &mut Connection) -> Result<Vec<u8>> {
        let bytes = conn.serialize(MAIN_DB)?.to_vec();
        ensure!(
            bytes.len() <= MAX_DB,
            "Index exceeds local limit, select one module"
        );
        Ok(bytes)
    }

    fn image_format(&self) -> Result<i64> {
        format_of(&self.conn)
    }

    pub fn current_search_format(&self) -> Result<bool> {
        Ok(self.image_format()? >= 1)
    }

    /// Whether this image has the current layout. Sync republishes an older
    /// one from its decoded graph, without a Java analysis.
    pub fn current_image(&self) -> Result<bool> {
        Ok(self.image_format()? == IMAGE_FORMAT)
    }

    pub fn search(&self, q: &str, args: &serde_json::Value) -> Result<Vec<String>> {
        let legacy = !self.current_search_format()?;
        let mut seen = std::collections::HashSet::new();
        let terms = split_identifiers(q, legacy)
            .split(|ch: char| !ch.is_alphanumeric())
            .filter(|s| !s.is_empty() && seen.insert(s.to_lowercase()))
            .take(24)
            .map(|s| format!("\"{s}\"*"))
            .collect::<Vec<_>>();
        if terms.is_empty() {
            return Ok(vec![]);
        }
        // Restrict BM25 candidates before LIMIT. Path components are literal and
        // case-sensitive, including '%' and '_', as in QuerySearch.under.
        let prefix = args["path_prefix"]
            .as_str()
            .unwrap_or("")
            .trim()
            .trim_end_matches('/');
        let kinds = args["kinds"]
            .as_array()
            .map(serde_json::to_string)
            .transpose()?;
        let mut sql = String::from(
            "SELECT s.id FROM documents JOIN symbols s ON s.rowid=documents.rowid
            WHERE documents MATCH ?1
            AND (?2='' OR s.file=?2 OR instr(s.file, ?2 || '/')=1)
            AND (?3 IS NULL OR s.kind IN (SELECT value FROM json_each(?3)))",
        );
        let mut excluded = None;
        if args["include_tests"] == false {
            if legacy {
                // Old symbols tables lack the per-declaration test flag.
                let tests: Vec<_> = self
                    .current
                    .analysis
                    .symbols
                    .iter()
                    .filter(|s| s.test)
                    .map(|s| &s.id)
                    .collect();
                excluded = Some(serde_json::to_string(&tests)?);
                sql.push_str(" AND s.id NOT IN (SELECT value FROM json_each(?4))");
            } else {
                sql.push_str(" AND s.test=0");
            }
        }
        sql.push_str(" ORDER BY bm25(documents,8,5,2,3,1),s.id LIMIT 5000");
        let mut stmt = self.conn.prepare(&sql)?;
        let mut fetch = |expr: &str| -> Result<Vec<String>> {
            let mut binds = vec![Some(expr), Some(prefix), kinds.as_deref()];
            if excluded.is_some() {
                binds.push(excluded.as_deref());
            }
            Ok(stmt
                .query_map(rusqlite::params_from_iter(binds), |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        };
        let all = terms.join(" AND ");
        let mut hits = fetch(&all)?;
        if terms.len() > 1 && hits.len() < 200 {
            let any = terms.join(" OR ");
            let partial = fetch(&format!("({any}) NOT ({all})"))?;
            hits.extend(partial.into_iter().take(5000 - hits.len()));
        }
        Ok(hits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn search_fixture() -> Result<(Store, String)> {
        let source = format!("{}reserve HTTPClient sha256Hash", " ".repeat(2000));
        let path = "src/%_/XMLParser.java";
        let scan = Scan {
            files: vec![crate::files::Source {
                path: path.into(),
                text: source.clone(),
                test: false,
                sha256: digest(&source),
            }],
            hashes: Default::default(),
            id: "snapshot".into(),
            skipped: 0,
            skipped_by_reason: Default::default(),
            policy: "test".into(),
            language: "en".into(),
            vectors: false,
            skipped_files: vec![],
            drafting: Default::default(),
        };
        let graph: Snapshot = serde_json::from_value(json!({
            "id":scan.id,"hashes":{},"analysis":{"sites":[],"relations":[],"limitations":[],
            "symbols":[{"id":"target","kind":"method","name":"readCSV","signature":"p.XMLParser#readCSV(HTTPResponse)",
                "file":path,"startLine":1,"endLine":1,"startByte":0,"endByte":source.len(),
                "parent":"","test":false,"entry":false,"summary":"Returns JSONValue."}]}
        }))?;
        let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
        let image = Store::image(&scan, &graph, None, None, &pool, None)?;
        let receipt = Receipt {
            db: digest(&image),
            snapshot: graph.id,
            ..Receipt::default()
        };
        let store = Store::decode(image, &receipt)?;
        store.conn.execute_batch("PRAGMA query_only=OFF;")?;
        Ok((store, source))
    }

    #[test]
    fn ranks_all_terms_before_partials_and_filters_before_the_candidate_cap() -> Result<()> {
        let (store, _) = search_fixture()?;
        store.conn.execute_batch("WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<5001)
            INSERT INTO symbols(id,file,signature,kind,test)
            SELECT 'decoy'||n, CASE n%3 WHEN 0 THEN 'src/a/A.java' ELSE 'src/%_/A.java' END,'',
                CASE n%3 WHEN 1 THEN 'field' ELSE 'method' END, n%3=2 FROM seq;
            INSERT INTO documents(rowid,name) SELECT rowid,'reserve' FROM symbols WHERE id!='target';")?;
        let all = store.search("reserve", &json!({}))?;
        assert_eq!(all.len(), 5000);
        assert!(!all.iter().any(|id| id == "target"));
        let mixed = store.search("reserve sha", &json!({}))?;
        assert_eq!(mixed.len(), 5000);
        assert_eq!(mixed[0], "target");
        assert_eq!(mixed.iter().filter(|&id| id == "target").count(), 1);
        let mut filters = json!({"path_prefix":"src/%_/","kinds":["method"],"include_tests":false});
        assert_eq!(store.search("reserve", &filters)?, ["target"]);
        filters["path_prefix"] = json!("src/%_/XMLParser.java");
        assert_eq!(store.search("reserving", &filters)?, ["target"]);
        filters["path_prefix"] = json!("src/%_/XML");
        assert!(store.search("reserve", &filters)?.is_empty());
        Ok(())
    }

    #[test]
    fn indexes_acronyms_numbers_and_deep_method_text_across_replacements() -> Result<()> {
        let (store, source) = search_fixture()?;
        assert_eq!(
            split_identifiers("HTTPClient_sha256Hash_v2Api", false),
            "HTTP Client_sha 256 Hash_v 2 Api"
        );
        let sym = &store.current.analysis.symbols[0];
        for term in [
            "parser",
            "response",
            "value",
            "client",
            "httpclient",
            "256",
            "hash",
            "reserving",
            "readcsv",
        ] {
            assert_eq!(store.search(term, &json!({}))?, ["target"], "{term}");
        }
        Store::document(&store.conn, 1, sym, &source, None, DocumentMode::Replace)?;
        assert_eq!(store.search("hash", &json!({}))?, ["target"]);
        store
            .conn
            .execute_batch("INSERT INTO documents(documents) VALUES('integrity-check')")?;
        Ok(())
    }

    #[test]
    fn legacy_search_and_contentless_deletes_work_before_the_next_sync() -> Result<()> {
        let (store, source) = search_fixture()?;
        store.conn.execute_batch("PRAGMA user_version=0; ALTER TABLE symbols DROP COLUMN test;
            DROP TABLE documents;
            CREATE VIRTUAL TABLE documents USING fts5(name,signature,path,summary,body,content='',tokenize='unicode61');
            INSERT INTO documents(rowid,name,signature,path,summary,body) VALUES
            (1,'readCSV read CSV','p.XMLParser#readCSV(HTTPResponse)','src/%_/XMLParser.java','Returns JSONValue.','');")?;
        assert!(!store.current_search_format()?);
        let sym = &store.current.analysis.symbols[0];
        Store::document(
            &store.conn,
            1,
            sym,
            &source,
            None,
            DocumentMode::LegacyReplace,
        )?;
        store
            .conn
            .execute_batch("INSERT INTO documents(documents) VALUES('integrity-check')")?;
        assert_eq!(
            store.search("readCSV", &json!({"include_tests":false}))?,
            ["target"]
        );
        assert!(store.search("reserve", &json!({}))?.is_empty());
        Ok(())
    }

    #[test]
    fn reads_legacy_snapshots_and_bounds_compressed_graphs() {
        assert_eq!(&*unpack_graph(b"{}").unwrap(), b"{}");
        let graph = b"{\"graph\":true}".repeat(100_000);
        let packed = pack_graph(graph.clone()).unwrap();
        assert!(packed.len() < graph.len() / 4);
        assert_eq!(&*unpack_graph(&packed).unwrap(), &graph);
        assert!(unpack_graph(&packed[..packed.len() - 1]).is_err());
        assert!(unpack_graph(&[PACKED, &u32::MAX.to_le_bytes()].concat()).is_err());
    }

    #[test]
    fn receipts_keep_held_cards_only_when_present() -> Result<()> {
        let empty = serde_json::to_value(Receipt::default())?;
        assert!(empty.get("held").is_none());
        let old: Receipt = serde_json::from_value(
            json!({"db":"","policy":"","snapshot":"","watch_v3":false,"outputs":{}}),
        )?;
        assert!(old.held.is_empty());
        let mut receipt = Receipt::default();
        receipt.held.insert(
            ".grai/src/A.java.grai".into(),
            Held {
                card: "c".into(),
                evidence: String::new(),
                reason: "unverified".into(),
                detail: "Missing map footer".into(),
            },
        );
        let again: Receipt = serde_json::from_slice(&receipt.encode()?)?;
        assert_eq!(again.held, receipt.held);
        Ok(())
    }

    /// One file with a type, a field and a method, sites of every operation,
    /// a relation and a description with a call explanation.
    fn graph_fixture() -> Result<(Scan, Snapshot, crate::enrich::Description)> {
        let source = "class A { int f; void m() { f = f + 1; m(); } }\n".to_owned();
        let path = "src/A.java";
        let scan = Scan {
            files: vec![crate::files::Source {
                path: path.into(),
                text: source.clone(),
                test: false,
                sha256: digest(&source),
            }],
            hashes: Default::default(),
            id: "graph".into(),
            skipped: 0,
            skipped_by_reason: Default::default(),
            policy: "test".into(),
            language: "en".into(),
            vectors: false,
            skipped_files: vec![],
            drafting: Default::default(),
        };
        let at = |text: &str| source.find(text).context("Missing fixture text");
        let (field, method, call) = (at("int f")?, at("void")?, at("m();")?);
        let symbol = |id: &str, kind: &str, start: usize, end: usize| {
            json!({"id":id,"kind":kind,"name":id,"signature":id,"file":path,"startLine":1,"endLine":1,
                "startByte":start,"endByte":end,"parent":"","test":false,"entry":false,"summary":""})
        };
        let site = |op: &str, target: &str, start: usize| {
            json!({"owner":"A#m()","target":target,"name":"x","op":op,"resolution":"resolved","line":1,
                "startByte":start,"endByte":start + 1,"dispatch":"","condition":"","candidates":[]})
        };
        let graph = serde_json::from_value(json!({
            "id":scan.id,"hashes":{path: digest(&source)},
            "analysis":{"limitations":[],"relations":[{"from":"A#m()","to":"A","kind":"MEMBER"}],
                "symbols":[symbol("A", "type", 0, source.len() - 1), symbol("A#f", "field", field, field + 6),
                    symbol("A#m()", "method", method, source.len() - 3)],
                "sites":[site("READ", "A#f", at("f +")?), site("WRITE", "A#f", at("f =")?),
                    site("USES_TYPE", "A", 0), site("CALL", "A#m()", call)]}
        }))?;
        let description = serde_json::from_value(json!({
            "owner":"A#m()","fingerprint":"f","summary":"Counts calls.","model":"m","host":"codex",
            "links":{(call - method).to_string(): "Repeats itself."},"cache_key":"k",
            "evidence":{"schema":"java-v2","language":"en","purpose":null,"unknown":[],
                "facts":[{"text":"Counts calls.","lines":[1],"sites":[]}]}
        }))?;
        Ok((scan, graph, description))
    }

    #[test]
    fn images_keep_every_graph_and_drop_unread_lookup_tables() -> Result<()> {
        let (scan, mut graph, description) = graph_fixture()?;
        let mut previous: Snapshot = serde_json::from_value(serde_json::to_value(&graph)?)?;
        previous.id = "older".into();
        graph
            .descriptions
            .insert(description.owner.clone(), description.clone());
        let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
        let image = Store::image(&scan, &graph, Some(&previous), None, &pool, None)?;
        let receipt = Receipt {
            db: digest(&image),
            snapshot: graph.id.clone(),
            ..Receipt::default()
        };
        let store = Store::decode(&image, &receipt)?;
        let names = store
            .conn
            .prepare("SELECT name FROM sqlite_master")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for dropped in [
            "files",
            "sites",
            "candidates",
            "relations",
            "description_jobs",
            "callers",
            "callees",
        ] {
            assert!(!names.iter().any(|n| n == dropped), "{dropped}");
        }
        for kept in [
            "snapshots",
            "symbols",
            "descriptions",
            "link_descriptions",
            "documents",
        ] {
            assert!(names.iter().any(|n| n == kept), "{kept}");
        }
        assert_eq!(store.image_format()?, 2);
        assert!(store.current_image()? && store.current_search_format()?);
        // The Java worker still receives both complete graphs.
        let ops = |s: &Snapshot| {
            s.analysis
                .sites
                .iter()
                .map(|p| p.op.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(ops(&store.current), ["READ", "WRITE", "USES_TYPE", "CALL"]);
        assert_eq!(store.previous.as_ref().map(ops), Some(ops(&store.current)));
        assert_eq!(store.current.analysis.relations.len(), 1);
        assert_eq!(store.current.descriptions["A#m()"], description);
        let links: i64 =
            store
                .conn
                .query_row("SELECT count(*) FROM link_descriptions", [], |r| r.get(0))?;
        assert_eq!(links, 1);
        store
            .conn
            .execute_batch("PRAGMA query_only=OFF; PRAGMA user_version=3;")?;
        assert_eq!(
            store.current_image().unwrap_err().to_string(),
            "Unknown index format. Upgrade GRAI or run grai rebuild"
        );
        assert!(store.search("calls", &json!({})).is_err());
        // An image that a newer GRAI wrote and pinned is refused before its
        // graphs are read, so no sync or save reuses it.
        let mut newer = image.clone();
        newer[60..64].copy_from_slice(&3u32.to_be_bytes());
        let pinned = Receipt {
            db: digest(&newer),
            ..receipt
        };
        let error = Store::decode(&newer, &pinned)
            .err()
            .context("Decoded a newer format")?;
        assert_eq!(
            error.to_string(),
            "Unknown index format. Upgrade GRAI or run grai rebuild"
        );
        Ok(())
    }

    #[test]
    fn batch_saves_update_format_one_images_and_refuse_other_declarations() -> Result<()> {
        let (scan, graph, description) = graph_fixture()?;
        let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
        let image = Store::image(&scan, &graph, None, None, &pool, None)?;
        let receipt = Receipt {
            db: digest(&image),
            snapshot: graph.id.clone(),
            ..Receipt::default()
        };
        let mut store = Store::decode(&image, &receipt)?;
        let mut kind = description.clone();
        kind.owner = "A".into();
        kind.summary = "Holds a counter.".into();
        kind.links.clear();
        store.current.descriptions.insert("A".into(), kind);
        store.batch_image(&scan, &["A"], &pool, None)?;
        assert_eq!(store.search("counter", &json!({}))?, ["A"]);
        // A format 1 image still lists its jobs. Saves no longer touch them.
        store.conn.execute_batch(
            "PRAGMA query_only=OFF; PRAGMA user_version=1;
            CREATE TABLE description_jobs(owner TEXT PRIMARY KEY, snapshot TEXT NOT NULL, state TEXT NOT NULL);
            INSERT INTO description_jobs VALUES('A','graph','completed'),('A#m()','graph','pending');
            PRAGMA query_only=ON;",
        )?;
        assert!(!store.current_image()? && store.current_search_format()?);
        store
            .current
            .descriptions
            .insert(description.owner.clone(), description.clone());
        store.batch_image(&scan, &["A#m()"], &pool, None)?;
        let saved: String = store.conn.query_row(
            "SELECT summary FROM descriptions WHERE owner='A#m()'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(saved, description.summary);
        assert_eq!(store.search("calls", &json!({}))?, ["A#m()"]);
        // A declaration without a job or outside the graph refuses the save.
        let mut field = description;
        field.owner = "A#f".into();
        store.current.descriptions.insert("A#f".into(), field);
        let error = store.batch_image(&scan, &["A#f"], &pool, None).unwrap_err();
        assert_eq!(error.to_string(), "Description job changed");
        let error = store.batch_image(&scan, &["B"], &pool, None).unwrap_err();
        assert_eq!(error.to_string(), "Missing description jobs");
        Ok(())
    }

    #[test]
    fn published_batches_borrow_the_saved_image_without_a_copy() -> Result<()> {
        let (scan, graph, description) = graph_fixture()?;
        let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
        let image = Store::image(&scan, &graph, None, None, &pool, None)?;
        let receipt = Receipt {
            db: digest(&image),
            snapshot: graph.id.clone(),
            ..Receipt::default()
        };
        let mut store = Store::decode(&image, &receipt)?;
        store
            .current
            .descriptions
            .insert(description.owner.clone(), description.clone());
        store.batch_image(&scan, &["A#m()"], &pool, None)?;
        let Published {
            bytes,
            current,
            previous,
            digest: slot,
        } = store.published()?;
        assert!(matches!(bytes, rusqlite::serialize::Data::Shared(_)));
        assert!(previous.is_none() && current.descriptions.contains_key("A#m()"));
        let hash = digest(&*bytes);
        let copy = bytes.to_vec();
        slot.clone_from(&hash);
        assert_eq!(store.digest, hash);
        let saved = Store::decode(
            &copy,
            &Receipt {
                db: hash,
                snapshot: graph.id,
                ..Receipt::default()
            },
        )?;
        assert_eq!(saved.current.descriptions["A#m()"], description);
        Ok(())
    }

    #[test]
    fn a_batch_publication_flushes_only_its_database_and_final_receipt() -> Result<()> {
        use crate::files::{Durability, FLUSHES};
        let project = tempfile::tempdir()?;
        let home = tempfile::tempdir()?;
        let root = Root::new(project.path())?;
        let trust = Trust::in_home(&root, home.path())?;
        trust.publish_data(&[1; 70_000], &BackupWrite::Replace(b"{}".to_vec()), None)?;
        trust.save(&Receipt::default())?;
        let (stamp, read) = trust.stamped_database()?.context("Missing image")?;
        let mut next = read.clone();
        next[40_000] = 2;
        FLUSHES.with(|flushes| flushes.borrow_mut().clear());
        trust.save_pending(&Receipt {
            pending: Some(Box::default()),
            ..Receipt::default()
        })?;
        for card in [".grai/src/A.java.grai", ".grai/_index.grai"] {
            root.write(card, b"card")?;
        }
        let record = b"{}\n".to_vec();
        let append = BackupWrite::Append { offset: 0, record };
        trust.publish_data(&next, &append, Some((&read, stamp)))?;
        trust.save(&Receipt::default())?;
        use Durability::{Commit, Ordered};
        assert_eq!(
            FLUSHES.with(|flushes| flushes.take()),
            [Ordered, Ordered, Ordered, Ordered, Commit, Commit]
        );
        assert_eq!(trust.database()?, Some(next));
        Ok(())
    }

    #[test]
    fn group_saves_chain_backup_records_that_merge_and_compact() -> Result<()> {
        let project = tempfile::tempdir()?;
        let home = tempfile::tempdir()?;
        let root = Root::new(project.path())?;
        let trust = Trust::in_home(&root, home.path())?;
        let (_, mut graph, description) = graph_fixture()?;
        let described = |summary: &str| crate::enrich::Description {
            summary: summary.into(),
            ..description.clone()
        };
        let mut receipt = Receipt::default();
        let save = |receipt: &mut Receipt, graph: &Snapshot, ids: Option<&[&str]>| {
            let (write, state) = trust.plan_backup(receipt, graph, ids)?;
            trust.publish_data(b"db", &write, None)?;
            receipt.backup = Some(state);
            anyhow::Ok(write)
        };
        graph.descriptions.insert("A".into(), described("Type."));
        assert!(matches!(
            save(&mut receipt, &graph, Some(&["A"]))?,
            BackupWrite::Replace(_)
        ));
        let base = std::fs::read(
            home.path()
                .join(".grai/db")
                .join(&trust.key)
                .join("descriptions.json"),
        )?;
        graph.descriptions.insert("A#f".into(), described("Field."));
        let write = save(&mut receipt, &graph, Some(&["A#f"]))?;
        assert!(matches!(write, BackupWrite::Append { offset: 0, .. }));
        graph
            .descriptions
            .insert("A#f".into(), described("Counter."));
        graph
            .descriptions
            .insert("A#m()".into(), described("Counts."));
        let write = save(&mut receipt, &graph, Some(&["A#m()", "A#f"]))?;
        let state = receipt.backup.clone().context("Missing backup")?;
        assert!(matches!(write, BackupWrite::Append { offset, .. } if offset > 0));
        let full = serde_json::from_slice::<serde_json::Value>(&crate::enrich::backup(&graph)?)?;
        let merged = |receipt: &Receipt| -> Result<Option<serde_json::Value>> {
            Ok(match trust.backup(receipt)? {
                Some(backup) => Some(serde_json::to_value(backup)?),
                None => None,
            })
        };
        assert_eq!(merged(&receipt)?.as_ref(), Some(&full));
        let dir = home.path().join(".grai/db").join(&trust.key);
        let path = dir.join(BACKUP_LOG);
        let log = std::fs::read(&path)?;
        assert_eq!(std::fs::read(dir.join("descriptions.json"))?, base);
        let (first, second) =
            log.split_at(log.iter().position(|&b| b == b'\n').context("Torn log")? + 1);
        assert_eq!(state.log_len, log.len() as u64);
        assert_eq!(state.head.as_deref(), Some(digest(second).as_str()));
        assert!(second.starts_with(format!("{{\"prev\":\"{}\"", digest(first)).as_bytes()));
        // Bytes past the pinned length belong to no publication.
        std::fs::write(&path, [&log[..], b"{\"prev\":"].concat())?;
        assert_eq!(merged(&receipt)?.as_ref(), Some(&full));
        let refused = |log: &[u8], state: BackupState| -> Result<()> {
            std::fs::write(&path, log)?;
            let receipt = Receipt {
                backup: Some(state),
                ..Receipt::default()
            };
            let error = trust
                .backup(&receipt)
                .err()
                .context("Accepted a broken backup")?;
            assert_eq!(
                error.to_string(),
                "Unverified description backup. Inspect it or explicitly rebuild"
            );
            Ok(())
        };
        let pinned = |log: &[u8]| BackupState {
            log_len: log.len() as u64,
            head: Some(digest(&log[first.len()..])),
            ..state.clone()
        };
        let text = |record: &[u8]| String::from_utf8(record.to_vec());
        let edited = [text(first)?.replace("Field.", "Fixed.").as_bytes(), second].concat();
        refused(&edited, state.clone())?;
        // The first hex digit of the second record's link, changed.
        let mut broken = log.clone();
        broken[first.len() + 9] = if broken[first.len() + 9] == b'0' {
            b'1'
        } else {
            b'0'
        };
        refused(&broken, pinned(&broken))?;
        let unended = &log[..log.len() - 1];
        refused(unended, pinned(unended))?;
        refused(&log[..log.len() - 1], state.clone())?;
        let wrong = BackupState {
            head: Some(digest(first)),
            ..state.clone()
        };
        refused(&log, wrong)?;
        // A missing log restores from cards instead.
        std::fs::remove_file(&path)?;
        assert_eq!(merged(&receipt)?, None);
        // A verified backup stays. Any other is compacted from the database.
        std::fs::write(&path, &log)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(trust.refresh_backup(&receipt, &graph)?, None);
        std::fs::write(&path, &edited)?;
        let compacted = trust
            .refresh_backup(&receipt, &graph)?
            .context("Not compacted")?;
        assert_eq!(compacted.log_len, 0);
        assert_eq!(compacted.head, None);
        receipt.backup = Some(compacted);
        assert_eq!(merged(&receipt)?.as_ref(), Some(&full));
        assert_eq!(trust.refresh_backup(&receipt, &graph)?, None);
        // The next group save starts the log over.
        let write = save(&mut receipt, &graph, Some(&["A#m()"]))?;
        assert!(matches!(write, BackupWrite::Append { offset: 0, .. }));
        assert_eq!(merged(&receipt)?.as_ref(), Some(&full));
        // A log shorter than the pinned length starts a full copy.
        std::fs::write(&path, b"")?;
        assert!(matches!(
            save(&mut receipt, &graph, Some(&["A"]))?,
            BackupWrite::Replace(_)
        ));
        assert_eq!(merged(&receipt)?.as_ref(), Some(&full));
        Ok(())
    }

    #[test]
    fn destinations_refuse_a_widened_description_log_before_any_write() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let project = tempfile::tempdir()?;
        let home = tempfile::tempdir()?;
        let root = Root::new(project.path())?;
        let trust = Trust::in_home(&root, home.path())?;
        let record = b"{}\n".to_vec();
        let append = BackupWrite::Append { offset: 0, record };
        trust.publish_data(b"db", &append, None)?;
        trust.check_destinations(&append)?;
        // Group saves append in place, so the publication check refuses the
        // modes that the append refuses, before the pending receipt.
        let log = home
            .path()
            .join(".grai/db")
            .join(&trust.key)
            .join(BACKUP_LOG);
        let full = BackupWrite::Replace(b"{}".to_vec());
        for mode in [0o640, 0o644, 0o400] {
            std::fs::set_permissions(&log, std::fs::Permissions::from_mode(mode))?;
            let error = trust
                .check_destinations(&append)
                .err()
                .context("Accepted")?;
            assert_eq!(
                error.to_string(),
                format!(
                    "Expected a private single-link description log (0600) at \
                     ~/.grai/db/{}/descriptions.log. Run chmod 600 on it or remove it",
                    trust.key
                )
            );
            // A full copy never writes the log.
            trust.check_destinations(&full)?;
        }
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600))?;
        trust.check_destinations(&append)?;
        // A full publication unlinks the log that its receipt no longer pins,
        // whatever its mode.
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o644))?;
        trust.publish_data(b"db", &full, None)?;
        assert!(!log.exists());
        trust.check_destinations(&append)?;
        trust.publish_data(b"db", &full, None)
    }

    #[test]
    fn compaction_unpins_the_backup_before_writing_another_copy() -> Result<()> {
        let project = tempfile::tempdir()?;
        let home = tempfile::tempdir()?;
        let root = Root::new(project.path())?;
        let trust = Trust::in_home(&root, home.path())?;
        let (_, mut graph, description) = graph_fixture()?;
        graph
            .descriptions
            .insert(description.owner.clone(), description);
        // A full copy and one group record, pinned by the saved receipt.
        let mut receipt = Receipt::default();
        for ids in [None, Some(&["A#m()"][..])] {
            let (write, state) = trust.plan_backup(&receipt, &graph, ids)?;
            trust.publish_data(b"db", &write, None)?;
            receipt.backup = Some(state);
        }
        trust.save(&receipt)?;
        let dir = home.path().join(".grai/db").join(&trust.key);
        std::fs::remove_file(dir.join(BACKUP_LOG))?;
        assert!(trust.backup(&receipt)?.is_none());
        let next = trust
            .refresh_backup(&receipt, &graph)?
            .context("Not compacted")?;
        // Until the caller saves the new state, the saved receipt pins no
        // backup, so a lost database still restores from the cards.
        let saved = trust.load()?.context("Missing receipt")?;
        assert_eq!(saved.backup, None);
        assert!(trust.backup(&saved)?.is_none());
        receipt.backup = Some(next);
        let restored = trust.backup(&receipt)?.context("Missing backup")?;
        assert_eq!(
            serde_json::to_value(restored)?,
            serde_json::from_slice::<serde_json::Value>(&crate::enrich::backup(&graph)?)?
        );
        // A copy with the pinned digest leaves the saved receipt alone.
        trust.save(&receipt)?;
        std::fs::remove_file(dir.join("descriptions.json"))?;
        assert_eq!(trust.refresh_backup(&receipt, &graph)?, None);
        assert_eq!(trust.load()?.and_then(|r| r.backup), receipt.backup);
        assert!(trust.backup(&receipt)?.is_some());
        Ok(())
    }
}
