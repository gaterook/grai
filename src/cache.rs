//! A private cache of Java analyses keyed by content, never by checkout,
//! branch or time. The key digests the scan ID, which covers the analysis
//! profile, the policy and the hash of every indexed file, together with the
//! analyzer: this build, its Java worker, the JDK and the heap. An entry can be
//! missing but never belongs to another tree, so returning to a tree analyzed
//! before, on any branch or in any checkout of this user, needs no Java
//! analysis. Entries hold the worker's response only: no descriptions, cards
//! or receipts. Deleting the cache at any time is safe.
use crate::files::{MAX_GRAPH, digest};
use anyhow::{Context, Result, ensure};
use rustix::fs::{Mode, OFlags};
use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime},
};

/// Disk budget of the whole cache. The least recently used entries go first.
pub(crate) const LIMIT: u64 = 10_000_000_000;
const MAGIC: &[u8] = b"grai-graph-v1\n";
const SUFFIX: &str = ".graph";
const TEMP: &str = ".tmp-";
/// Key and payload digest, each a line of 64 hex digits.
const HEAD: usize = 2 * 65;
static NEXT: AtomicU64 = AtomicU64::new(1);

pub(crate) struct Graphs {
    dir: PathBuf,
    limit: u64,
}

/// What the last analysis took from the cache, for reports.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Outcome {
    /// The analysis came from the cache, without Java.
    Hit,
    /// Java analyzed the tree, and the cache keeps the result.
    Stored,
    /// Java analyzed the tree. The result was not kept.
    Missed,
    /// No cache: a dry run, a rebuild or an unknown JDK.
    Off,
}

impl Outcome {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Stored => "stored",
            Self::Missed => "miss",
            Self::Off => "off",
        }
    }
}

impl Graphs {
    /// `dir` must be a verified private directory.
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self { dir, limit: LIMIT }
    }

    /// The entry key for an analyzer identity and a scan ID.
    pub(crate) fn key(analyzer: &str, scan: &str) -> String {
        digest(format!("graph-v1\0{analyzer}\0{scan}"))
    }

    fn path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}{SUFFIX}"))
    }

    /// The worker's response kept for this key. A damaged, foreign or
    /// unreadable entry is removed and counts as missing.
    pub(crate) fn load(&self, key: &str) -> Option<Vec<u8>> {
        let path = self.path(key);
        match Self::read(&path, key) {
            Ok(found) => found,
            Err(_) => {
                let _ = fs::remove_file(&path);
                None
            }
        }
    }

    fn read(path: &Path, key: &str) -> Result<Option<Vec<u8>>> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = match rustix::fs::open(path, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let m = file.metadata()?;
        ensure!(
            m.is_file()
                && m.uid() == rustix::process::getuid().as_raw()
                && m.nlink() == 1
                && m.mode() & 0o077 == 0
                && m.len() <= MAX_GRAPH as u64,
            "Unexpected cache entry"
        );
        let mut bytes = Vec::with_capacity(m.len() as usize);
        (&file).take(MAX_GRAPH as u64 + 1).read_to_end(&mut bytes)?;
        let rest = bytes.strip_prefix(MAGIC).context("Unknown cache entry")?;
        let (head, block) = rest
            .split_at_checked(HEAD)
            .context("Truncated cache entry")?;
        ensure!(
            &head[..64] == key.as_bytes() && head[64] == b'\n' && head[HEAD - 1] == b'\n',
            "Foreign cache entry"
        );
        ensure!(
            digest(block).as_bytes() == &head[65..HEAD - 1],
            "Damaged cache entry"
        );
        let (len, compressed) = lz4_flex::block::uncompressed_size(block)?;
        ensure!(len <= MAX_GRAPH, "Cache entry exceeds local limit");
        let json = lz4_flex::block::decompress(compressed, len)?;
        ensure!(json.len() == len, "Truncated cache entry");
        // Use order decides what the budget removes first.
        let _ = file.set_modified(SystemTime::now());
        Ok(Some(json))
    }

    /// Keep the worker's response for this key, then trim the cache to its
    /// budget. An entry larger than the whole budget is not kept.
    pub(crate) fn store(&self, key: &str, json: &[u8]) -> Result<bool> {
        let block = lz4_flex::block::compress_prepend_size(json);
        if (MAGIC.len() + HEAD + block.len()) as u64 > self.limit {
            return Ok(false);
        }
        let tmp = self.dir.join(format!(
            "{TEMP}{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let flags =
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut file = File::from(rustix::fs::open(&tmp, flags, Mode::from_raw_mode(0o600))?);
        let written = (|| -> Result<()> {
            file.write_all(MAGIC)?;
            file.write_all(format!("{key}\n{}\n", digest(&block)).as_bytes())?;
            file.write_all(&block)?;
            fs::rename(&tmp, self.path(key))?;
            Ok(())
        })();
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        written?;
        self.trim(key)?;
        Ok(true)
    }

    /// Remove the least recently used entries until the cache fits its
    /// budget, keeping `keep`. Temporary files of stopped writers go too.
    fn trim(&self, keep: &str) -> Result<()> {
        let keep = format!("{keep}{SUFFIX}");
        let mut entries = Vec::new();
        let mut total = 0;
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            // Directory entries never follow links.
            let m = entry.metadata()?;
            let name = entry.file_name().into_string().unwrap_or_default();
            if !m.is_file() {
                continue;
            }
            if name.starts_with(TEMP) {
                if m.modified()?
                    .elapsed()
                    .is_ok_and(|age| age > Duration::from_secs(3600))
                {
                    let _ = fs::remove_file(entry.path());
                }
                continue;
            }
            if name.ends_with(SUFFIX) {
                total += m.len();
                entries.push((m.modified()?, m.len(), name));
            }
        }
        entries.sort();
        for (_, len, name) in entries {
            if total <= self.limit {
                break;
            }
            if name == keep {
                continue;
            }
            match fs::remove_file(self.dir.join(&name)) {
                Ok(()) => total -= len,
                Err(e) if e.kind() == ErrorKind::NotFound => total -= len,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Entry count and bytes on disk.
    pub(crate) fn usage(&self) -> Result<(usize, u64)> {
        let mut count = 0;
        let mut bytes = 0;
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let m = entry.metadata()?;
            if m.is_file() && entry.file_name().to_string_lossy().ends_with(SUFFIX) {
                count += 1;
                bytes += m.len();
            }
        }
        Ok((count, bytes))
    }
}

/// This user's cache for reports: its entry count, bytes and budget. It
/// needs no repository and creates nothing.
pub(crate) fn report() -> serde_json::Value {
    let usage = (|| -> Option<(usize, u64)> {
        let home = PathBuf::from(std::env::var_os("HOME")?)
            .canonicalize()
            .ok()?;
        let dir = home.join(".grai/cache/graphs");
        let m = dir.symlink_metadata().ok()?;
        (m.is_dir() && m.uid() == rustix::process::getuid().as_raw() && m.mode() & 0o077 == 0)
            .then_some(())?;
        Graphs::new(dir).usage().ok()
    })();
    let (entries, bytes) = usage.unwrap_or_default();
    serde_json::json!({"entries": entries, "bytes": bytes, "limit_bytes": LIMIT})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn cache(limit: u64) -> Result<(tempfile::TempDir, Graphs)> {
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let graphs = Graphs {
            dir: dir.path().to_path_buf(),
            limit,
        };
        Ok((dir, graphs))
    }

    fn age(graphs: &Graphs, key: &str, seconds: u64) -> Result<()> {
        let file = File::options().write(true).open(graphs.path(key))?;
        file.set_modified(SystemTime::now() - Duration::from_secs(seconds))?;
        Ok(())
    }

    #[test]
    fn entries_round_trip_and_refuse_damage_or_another_key() -> Result<()> {
        let (_dir, graphs) = cache(LIMIT)?;
        let (one, two) = (Graphs::key("jdk", "a"), Graphs::key("jdk", "b"));
        assert_ne!(one, Graphs::key("other jdk", "a"));
        assert_eq!(graphs.load(&one), None);
        assert!(graphs.store(&one, b"{\"symbols\":[]}")?);
        assert_eq!(graphs.load(&one).as_deref(), Some(&b"{\"symbols\":[]}"[..]));
        let mode = graphs.path(&one).metadata()?.mode();
        assert_eq!(mode & 0o777, 0o600);
        // A renamed entry names another key.
        fs::copy(graphs.path(&one), graphs.path(&two))?;
        fs::set_permissions(graphs.path(&two), fs::Permissions::from_mode(0o600))?;
        assert_eq!(graphs.load(&two), None);
        assert!(!graphs.path(&two).exists());
        let mut bytes = fs::read(graphs.path(&one))?;
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(graphs.path(&one), bytes)?;
        assert_eq!(graphs.load(&one), None);
        assert!(!graphs.path(&one).exists());
        Ok(())
    }

    #[test]
    fn the_budget_removes_least_recently_used_entries() -> Result<()> {
        let payload = vec![b'x'; 64];
        let (_dir, sizing) = cache(LIMIT)?;
        sizing.store(&Graphs::key("jdk", "size"), &payload)?;
        let size = sizing.usage()?.1;
        let (_dir, graphs) = cache(3 * size)?;
        let keys = ["a", "b", "c", "d"].map(|k| Graphs::key("jdk", k));
        for (n, key) in keys[..3].iter().enumerate() {
            graphs.store(key, &payload)?;
            age(&graphs, key, 300 - 100 * n as u64)?;
        }
        // Reading the oldest entry makes it the most recently used.
        assert!(graphs.load(&keys[0]).is_some());
        graphs.store(&keys[3], &payload)?;
        assert_eq!(graphs.usage()?, (3, 3 * size));
        assert!(graphs.load(&keys[1]).is_none());
        assert!([0, 2, 3].iter().all(|&n| graphs.path(&keys[n]).exists()));
        // An entry larger than the budget is never kept. Noise does not compress.
        let mut x = 0x2545_f491_4f6c_dd1d_u64;
        let noise: Vec<u8> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        assert!(!graphs.store(&Graphs::key("jdk", "e"), &noise)?);
        let stale = graphs.dir.join(format!("{TEMP}1-1"));
        fs::write(&stale, b"partial")?;
        File::options()
            .write(true)
            .open(&stale)?
            .set_modified(SystemTime::now() - Duration::from_secs(7200))?;
        graphs.store(&keys[1], &payload)?;
        assert!(!stale.exists());
        Ok(())
    }
}
