//! All repository access is relative to an already-open directory. No project code runs.
use anyhow::{Context, Result, bail, ensure};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use rayon::prelude::*;
use rustix::fs::{self as sys, AtFlags, Mode, OFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Write},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub const MAX_GRAPH: usize = 768 * 1024 * 1024;
pub const MAX_DB: usize = 768 * 1024 * 1024;
pub const MAX_FILE: usize = 2 * 1024 * 1024;
pub(crate) const MAX_TOTAL: u64 = 128 * 1024 * 1024;
const PRIVATE: Mode = Mode::from_raw_mode(0o700);
const DIRECTORY: OFlags = OFlags::DIRECTORY
    .union(OFlags::RDONLY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
static NEXT: AtomicU64 = AtomicU64::new(1);

// A last-resort filter for high-signal literals. Project exclusions are still essential.
pub(crate) static SENSITIVE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r#"(?i)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|\b(?:password|passwd|api_?key|access_?token|client_?secret|secret_?key)\s*=\s*"[^"\r\n]{6,}"|\b(?:gh[pousr]_|github_pat_|sk-proj-)[A-Za-z0-9_-]{24,}"#)
        .expect("constant credential pattern")
});

pub fn digest(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes.as_ref()))
}

pub(crate) fn typescript(path: &str) -> bool {
    matches!(
        path.rsplit_once('.'),
        Some((_, "ts" | "tsx" | "mts" | "cts"))
    )
}

pub(crate) fn source_path(path: &str) -> bool {
    path.ends_with(".java") || typescript(path)
}

pub(crate) fn tsconfig(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.starts_with("tsconfig.") && name.ends_with(".json")
}

// TypeScript adds single-quoted and template strings, typed variable
// declarations and object literals. Check the same key names in configs.
pub(crate) static TS_SECRET: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r#"(?i)\b(?:password|passwd|api_?key|access_?token|client_?secret|secret_?key)\b["']?\s*(?::\s*string\s*)?[:=]\s*(?:"[^"\r\n]{6,}"|'[^'\r\n]{6,}'|\x60[^\x60]{6,}\x60)"#)
        .expect("constant TypeScript credential pattern")
});

pub(crate) fn sensitive(path: &str, text: &str) -> bool {
    SENSITIVE.is_match(text) || ((typescript(path) || tsconfig(path)) && TS_SECRET.is_match(text))
}

fn test_path(path: &str) -> bool {
    let ts = typescript(path);
    path.split('/').any(|part| {
        matches!(
            part,
            "test" | "tests" | "testFixtures" | "integrationTest" | "androidTest"
        ) || ts && part == "__tests__"
    }) || path.ends_with("Test.java")
        || path.ends_with("Tests.java")
        || ts
            && path
                .rsplit('/')
                .next()
                .and_then(|name| name.rsplit_once('.'))
                .is_some_and(|(stem, _)| matches!(stem.rsplit('.').next(), Some("spec" | "test")))
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Languages {
    #[default]
    Both,
    Java,
    TypeScript,
}

impl Languages {
    pub(crate) fn accepts(self, path: &str) -> bool {
        (self != Self::TypeScript && path.ends_with(".java"))
            || (self != Self::Java && (typescript(path) || tsconfig(path)))
    }
}

#[derive(Serialize)]
pub struct Source {
    pub path: String,
    pub sha256: String,
    pub text: String,
    pub test: bool,
}
/// How far a replaced file reaches stable storage before its rename.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Durability {
    /// No flush. A crash may lose it, as it may lose the progress page.
    View,
    /// Ordered before every later write, without a flush through the drive
    /// cache: F_BARRIERFSYNC on macOS and fsync elsewhere.
    Ordered,
    /// Flushed through the drive cache: F_FULLFSYNC on macOS. Only the
    /// database image and the final receipt of a publication need it.
    Commit,
}

#[cfg(test)]
thread_local! {
    /// The flushes of this thread, for tests that count them.
    pub(crate) static FLUSHES: std::cell::RefCell<Vec<Durability>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn flush(file: &File, durability: Durability) -> Result<()> {
    #[cfg(test)]
    FLUSHES.with(|flushes| flushes.borrow_mut().push(durability));
    match durability {
        Durability::View => {}
        Durability::Ordered => {
            #[cfg(target_os = "macos")]
            {
                use std::os::fd::AsRawFd;
                // SAFETY: the descriptor stays open during the call, and
                // F_BARRIERFSYNC takes no argument.
                if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_BARRIERFSYNC) } != -1 {
                    return Ok(());
                }
            }
            // Filesystems without barriers get a full flush.
            file.sync_all()?;
        }
        Durability::Commit => file.sync_all()?,
    }
    Ok(())
}

// Only read-only graph queries may reuse a scan. Rewalk the directory and
// re-evaluate the entire policy on every request. Never persist this cache.
pub(crate) const RECHECK: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Stamp {
    device: u64,
    inode: u64,
    len: i64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Stamp {
    // rustix uses different widths for device and time fields on macOS and Linux.
    #[allow(clippy::unnecessary_cast)]
    fn of(m: &sys::Stat) -> Self {
        Self {
            device: m.st_dev as u64,
            inode: m.st_ino as u64,
            len: m.st_size as i64,
            modified: (m.st_mtime as i64, m.st_mtime_nsec as i64),
            changed: (m.st_ctime as i64, m.st_ctime_nsec as i64),
        }
    }
    pub(crate) fn precise(self) -> bool {
        self.changed.1 != 0
    }
}

/// Stamps and the identity of the last verified read. Source text stays only
/// after a query read it: a watcher's poll keeps the stamps and the id alone.
pub(crate) struct ScanCache {
    checked: Instant,
    paths: Vec<(String, Stamp)>,
    skipped: usize,
    policy: String,
    vectors: bool,
    id: String,
    scan: Option<Arc<Scan>>,
    drafting: crate::enrich::Drafting,
}

impl ScanCache {
    /// Drops the source text and keeps the stamps and the source identity.
    pub(crate) fn release(&mut self) {
        self.scan = None;
    }

    fn reusable(&self, listing: &Listing, profile: &Profile, policy: &str) -> bool {
        self.checked.elapsed() < RECHECK
            && self.policy == policy
            && self.vectors != profile.disable_vectors
            && self.drafting == profile.drafting
            && self.skipped == listing.skipped
            && self.paths == listing.paths
    }
}

/// The policy and listing of one walk, before any source is read.
pub(crate) struct Inputs(Listing, Profile, String);

impl Inputs {
    /// Changes with every policy, skip count, path or file stamp.
    pub(crate) fn digest(&self) -> Result<String> {
        Ok(digest(serde_json::to_vec(&(
            &self.2,
            self.0.skipped,
            &self.0.paths,
        ))?))
    }
    /// The description switches, which stay outside the policy and the digest.
    pub(crate) fn drafting(&self) -> crate::enrich::Drafting {
        self.1.drafting
    }
}

#[derive(Default, Serialize)]
pub(crate) struct Skipped {
    links_or_special: usize,
    oversized: usize,
    sensitive: usize,
    encoding: usize,
    unsafe_name: usize,
}

/// A skipped file the user can fix. `reason` is its skipped_by_reason key.
#[derive(Clone, Serialize)]
pub(crate) struct SkippedFile {
    path: String,
    reason: &'static str,
}

/// Index results and status name at most this many skipped files.
const MAX_NAMED: usize = 10;

/// One source read by a scan.
enum Loaded {
    Source(Source),
    Config(String, String),
    Sensitive,
    Encoding(String),
}

pub struct Scan {
    pub files: Vec<Source>,
    pub hashes: BTreeMap<String, String>,
    /// Screened compiler settings. Bind these to the scan, never to a source
    /// card, source excerpt, full-text index or description task.
    pub configs: BTreeMap<String, String>,
    pub id: String,
    pub skipped: usize,
    pub(crate) skipped_by_reason: Skipped,
    pub policy: String,
    pub language: String,
    pub vectors: bool,
    /// Files skipped for their encoding or name, sorted and capped.
    pub(crate) skipped_files: Vec<SkippedFile>,
    pub drafting: crate::enrich::Drafting,
}
const CONFIG: &str = ".grai/config.yaml";
// Migrate only byte-for-byte defaults. Repository-specific rules take priority.
const LEGACY_RULES: &[u8] = b"/*\n!/.gitignore\n!/.gitattributes\n!/config.yaml\n!/src/\n/src/**\n!/src/**/\n!/src/**/*.java.grai\n.grai-tmp-*\n";
const LEGACY_ATTRIBUTES: &[u8] = b"src/**/*.java.grai text eol=lf\n";
const JAVA_RULES: &[u8] = b"/*\n!/.gitignore\n!/.gitattributes\n!/config.yaml\n\
    !/src/\n/src/**\n!/src/**/\n!/src/**/*.java.grai\n\
    !/evidence/\n/evidence/**\n!/evidence/**/\n!/evidence/**/*.java.json\n.grai-tmp-*\n";
const MAP_RULES: &[u8] = b"/*\n!/.gitignore\n!/.gitattributes\n!/config.yaml\n\
    !/src/\n/src/**\n!/src/**/\n!/src/**/*.java.grai\n\
    !/src/**/*.ts.grai\n!/src/**/*.tsx.grai\n!/src/**/*.mts.grai\n!/src/**/*.cts.grai\n\
    !/evidence/\n/evidence/**\n!/evidence/**/\n!/evidence/**/*.java.json\n\
    !/evidence/**/*.ts.json\n!/evidence/**/*.tsx.json\n!/evidence/**/*.mts.json\n!/evidence/**/*.cts.json\n.grai-tmp-*\n";
/// Git's built-in union driver keeps both sides of a conflicting hunk without
/// markers, the current branch's lines first, so merges, rebases,
/// cherry-picks and stash pops never stop on a card or its evidence. Readers
/// accept the result, and sync rewrites canonical files. A custom driver would
/// need `.git/config` and `grai` on `PATH` and could not compute the merged
/// source's trailer. `merge=binary` would still stop the merge.
const JAVA_ATTRIBUTES: &[u8] = b"src/**/*.java.grai text eol=lf merge=union\n\
    evidence/**/*.java.json text eol=lf merge=union\n";
const MAP_ATTRIBUTES: &[u8] = b"src/**/*.java.grai text eol=lf merge=union\n\
    evidence/**/*.java.json text eol=lf merge=union\n\
    src/**/*.ts.grai text eol=lf merge=union\n\
    evidence/**/*.ts.json text eol=lf merge=union\n\
    src/**/*.tsx.grai text eol=lf merge=union\n\
    evidence/**/*.tsx.json text eol=lf merge=union\n\
    src/**/*.mts.grai text eol=lf merge=union\n\
    evidence/**/*.mts.json text eol=lf merge=union\n\
    src/**/*.cts.grai text eol=lf merge=union\n\
    evidence/**/*.cts.json text eol=lf merge=union\n";
/// The exact default of 0.3.7, which merged maps with conflict markers.
const UNION_FREE_ATTRIBUTES: &[u8] =
    b"src/**/*.java.grai text eol=lf\nevidence/**/*.java.json text eol=lf\n";
const DEFAULT_PROFILE: &[u8] = b"{\"version\":1,\"exclude\":[]}\n";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Profile {
    pub version: u8,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    // Stored separately in the policy to preserve Java-only approvals.
    #[serde(skip)]
    pub(crate) languages: Languages,
    // Output preference, independent of source eligibility and snapshot IDs.
    #[serde(skip)]
    local_maps: bool,
    #[serde(skip)]
    disable_vectors: bool,
    // Which pending declarations are offered. Outside the policy digest, so a
    // change needs no new approval and keeps the graph cache.
    #[serde(skip)]
    drafting: crate::enrich::Drafting,
}

// Project configuration can narrow the scan. All authority remains outside it.
// Accept explicit defaults for fixed capabilities without treating them as switches.
pub(crate) fn profile(data: &[u8]) -> Result<Profile> {
    use serde_json::{Value, json};
    let raw: serde_yaml_ng::Value = serde_yaml_ng::from_slice(data)
        .map_err(|_| anyhow::anyhow!("Invalid YAML configuration"))?;
    let mut config = serde_json::to_value(raw).context("Invalid configuration structure")?;
    let fields = config
        .as_object_mut()
        .context("Expected a mapping in .grai/config.yaml")?;
    ensure!(
        !fields.contains_key("language"),
        "Use descriptions.language"
    );
    let languages = match fields.remove("languages") {
        None => Languages::Both,
        Some(v) if v == json!(["java"]) => Languages::Java,
        Some(v) if v == json!(["typescript"]) => Languages::TypeScript,
        Some(v) if v == json!(["java", "typescript"]) || v == json!(["typescript", "java"]) => {
            Languages::Both
        }
        _ => bail!("Unsupported languages. Use java, typescript or both"),
    };
    let mut local_maps = false;
    let mut disable_vectors = false;
    let mut drafting = crate::enrich::Drafting::default();
    let fixed = json!({
        "analysis":{"default":"syntax","build_execution":false,"annotation_processors":false,"semantic_import":"verified_only"},
        "markdown":{"naming":"full","notes":".grai/notes"},
        "descriptions":{"generator":"off_by_default","call_policy":"evidence_first","max_spend_usd":0},
        "search":{"lexical":true,"max_results":10},
        "mcp":{"transport":"stdio","refresh_on_read":false,"max_tokens_default":1500,"max_tokens_cap":8000},
        "privacy":{"remote_requests":false,"query_log":false,"secret_scan":true}
    });
    for section in [
        "analysis",
        "markdown",
        "descriptions",
        "search",
        "mcp",
        "privacy",
    ] {
        if let Some(mut group) = fields.remove(section) {
            let opts = group.as_object_mut().context("Invalid profile section")?;
            if section == "search"
                && let Some(value) = opts.remove("vectors")
            {
                disable_vectors = !value
                    .as_bool()
                    .context("Expected search.vectors to be boolean")?;
            }
            if section == "markdown" {
                if let Some(format) = opts.remove("format") {
                    ensure!(
                        format.as_str() == Some(crate::markdown::compact::FORMAT),
                        "Unsupported Markdown format. GRAI writes grai-md/3"
                    );
                }
                if let Some(tracking) = opts.remove("tracking") {
                    ensure!(
                        matches!(tracking.as_str(), Some("git" | "local")),
                        "Unsupported tracking mode"
                    );
                    local_maps = tracking == "local";
                }
            }
            if section == "descriptions"
                && let Some(value) = opts.remove("language")
            {
                let lang = value.as_str().context("Expected a language code")?;
                ensure!(
                    (2..=3).contains(&lang.len()) && lang.bytes().all(|b| b.is_ascii_lowercase()),
                    "Use a lowercase language code"
                );
                if lang != "en" {
                    fields.insert("language".into(), Value::String(lang.to_owned()));
                }
            }
            if section == "descriptions" {
                for (key, value) in [
                    ("tests", &mut drafting.tests),
                    ("bodyless", &mut drafting.bodyless),
                ] {
                    if let Some(switch) = opts.remove(key) {
                        *value = switch.as_bool().with_context(|| {
                            format!("Expected descriptions.{key} to be boolean")
                        })?;
                    }
                }
            }
            ensure!(
                opts.iter()
                    .all(|(key, val)| fixed[section].get(key) == Some(val)),
                "Unsupported or unsafe profile option in {section}"
            );
        }
    }
    let mut profile: Profile = serde_json::from_value(config)
        .map_err(|_| anyhow::anyhow!("Invalid or unsupported GRAI profile"))?;
    ensure!(profile.version == 1, "Unsupported GRAI profile");
    profile.languages = languages;
    profile.local_maps = local_maps;
    profile.disable_vectors = disable_vectors;
    profile.drafting = drafting;
    Ok(profile)
}

#[derive(Debug)]
pub struct PolicyChanged;
impl std::fmt::Display for PolicyChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Exclusions changed. Explicit indexing approval required")
    }
}
impl std::error::Error for PolicyChanged {}

pub struct Root {
    pub path: PathBuf,
    dir: File,
}

impl Root {
    pub fn new(path: &Path) -> Result<Self> {
        ensure!(!path.is_symlink(), "Choose the real project directory");
        let path = path
            .canonicalize()
            .context("Project directory unavailable")?;
        ensure!(
            path.parent().is_some()
                && Some(&path) != std::env::var_os("HOME").map(PathBuf::from).as_ref(),
            "Select one project, not a home or filesystem root"
        );
        let dir = File::from(sys::open(&path, DIRECTORY, Mode::empty())?);
        Ok(Self { path, dir })
    }
    pub fn identity(&self) -> Result<String> {
        let meta = self.dir.metadata()?;
        Ok(digest(serde_json::to_vec(&(
            self.path.as_os_str().as_encoded_bytes(),
            meta.dev(),
            meta.ino(),
        ))?))
    }

    pub fn verify(&self) -> Result<()> {
        let now = self.path.symlink_metadata()?;
        let original = self.dir.metadata()?;
        ensure!(
            now.is_dir() && now.dev() == original.dev() && now.ino() == original.ino(),
            "Project root changed. Reconnect the server"
        );
        Ok(())
    }

    fn parent(&self, path: &str, create: bool) -> Result<(File, String)> {
        validate(path)?;
        let mut dir = self.dir.try_clone()?;
        let mut parts = path.split('/').peekable();
        while let Some(p) = parts.next() {
            if parts.peek().is_none() {
                return Ok((dir, p.to_owned()));
            }
            if create {
                match sys::mkdirat(&dir, p, PRIVATE) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            dir = File::from(sys::openat(&dir, p, DIRECTORY, Mode::empty())?);
        }
        bail!("Missing path component")
    }

    pub fn read(&self, path: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        match self.try_read(path, limit) {
            Ok(data) => Ok(Some(data)),
            Err(e) if e.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT) => {
                Ok(None)
            }
            Err(e) => Err(e.context("Refused unsafe or unreadable project file")),
        }
    }

    fn try_read(&self, path: &str, limit: usize) -> Result<Vec<u8>> {
        self.read_file(path, limit, None)
    }

    fn read_file(&self, path: &str, limit: usize, expected: Option<Stamp>) -> Result<Vec<u8>> {
        let (dir, name) = self.parent(path, false)?;
        let file = File::from(sys::openat(
            dir,
            name.as_str(),
            OFlags::NOFOLLOW | OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.len() <= limit as u64 && meta.nlink() == 1,
            "Expected a regular single-link file within size limits"
        );
        let mut data = Vec::with_capacity(meta.len() as usize);
        (&file).take(limit as u64 + 1).read_to_end(&mut data)?;
        ensure!(data.len() <= limit, "File exceeds size limit");
        if let Some(stamp) = expected {
            ensure!(
                stamp == Stamp::of(&sys::fstat(&file)?) && data.len() == meta.len() as usize,
                "Source changed during scan"
            );
        }
        Ok(data)
    }

    pub fn lock(&self) -> Result<File> {
        self.verify()?;
        let (parent, name) = self.parent(".grai/write.lock", true)?;
        let file = File::from(sys::openat(
            &parent,
            name.as_str(),
            OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::from_raw_mode(0o600),
        )?);
        let m = file.metadata()?;
        ensure!(m.is_file() && m.nlink() == 1, "Unsafe lock file");
        file.try_lock().context("Indexing already in progress")?;
        Ok(file)
    }
    /// Writes missing ignore rules, attributes and profile for the maps. Only
    /// an explicitly approved command replaces a private `*` policy with the
    /// sharing rules, and the result says so. A watcher or session never does.
    pub fn prepare_maps(&self, scan: &Scan, share: bool) -> Result<bool> {
        let path = ".grai/.gitignore";
        if let Some(config) = self.read(CONFIG, 256 * 1024)?
            && profile(&config)?.local_maps
        {
            // Respect an explicit private project without modifying custom rules.
            match self.read(path, 256 * 1024)?.as_deref() {
                Some(LEGACY_RULES | JAVA_RULES | MAP_RULES) => self.write(path, b"*\n")?,
                None => self.create_default(path, b"*\n")?,
                _ => {}
            }
            return Ok(false);
        }
        // Leave Java-only checkouts untouched. Once a project has indexed
        // TypeScript, keep the extended defaults across branch switches.
        let (rules, attributes) = if scan.hashes.keys().any(|p| typescript(p)) {
            (MAP_RULES, MAP_ATTRIBUTES)
        } else {
            (JAVA_RULES, JAVA_ATTRIBUTES)
        };
        let shared = match self.read(path, 256 * 1024)?.as_deref() {
            None => {
                self.create_default(path, rules)?;
                false
            }
            Some(b"*\n") if share => {
                self.write(path, rules)?;
                true
            }
            // Replace only the exact sharing policy of earlier versions.
            Some(old @ (LEGACY_RULES | JAVA_RULES)) if old != rules => {
                self.write(path, rules)?;
                false
            }
            _ => false,
        };
        let attrs = ".grai/.gitattributes";
        match self.read(attrs, 256 * 1024)?.as_deref() {
            None => self.create_default(attrs, attributes)?,
            Some(old @ (LEGACY_ATTRIBUTES | UNION_FREE_ATTRIBUTES | JAVA_ATTRIBUTES))
                if old != attributes =>
            {
                self.write(attrs, attributes)?
            }
            _ => {}
        }
        self.create_default(CONFIG, DEFAULT_PROFILE)?;
        Ok(shared)
    }
    pub(crate) fn create_default(&self, path: &str, bytes: &[u8]) -> Result<()> {
        let (dir, name) = self.parent(path, true)?;
        match sys::openat(
            &dir,
            name.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => File::from(fd).write_all(bytes)?,
            Err(rustix::io::Errno::EXIST) => {
                let existing = self.read(path, bytes.len().max(256 * 1024))?;
                if path.starts_with(".grai/conflicts/") {
                    ensure!(
                        existing.as_deref() == Some(bytes),
                        "Conflict copy already exists with different content"
                    );
                }
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    fn temp_name() -> String {
        format!(
            ".grai-tmp-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    // Call only after exclusive creation. A colliding name must never be unlinked.
    fn publish_temp(
        &self,
        parent: &File,
        tmp: &str,
        name: &str,
        durability: Durability,
        prepare: impl FnOnce() -> Result<File>,
    ) -> Result<()> {
        let result = (|| -> Result<()> {
            let file = prepare()?;
            flush(&file, durability)?;
            self.verify()?;
            sys::renameat(parent, tmp, parent, name)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = sys::unlinkat(parent, tmp, AtFlags::empty());
        }
        result
    }

    /// Replaces a file atomically, ordered before every later write.
    pub fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
        self.replace(path, bytes, Durability::Ordered)
    }

    /// Replaces a file atomically without flushing it to stable storage. Use
    /// it only for a view that a crash may lose, such as the progress page.
    pub fn write_view(&self, path: &str, bytes: &[u8]) -> Result<()> {
        self.replace(path, bytes, Durability::View)
    }

    /// Replaces a file atomically and flushes it through the drive cache.
    pub fn commit(&self, path: &str, bytes: &[u8]) -> Result<()> {
        self.replace(path, bytes, Durability::Commit)
    }

    pub(crate) fn replace(&self, path: &str, bytes: &[u8], durability: Durability) -> Result<()> {
        self.verify()?;
        let (parent, name) = self.parent(path, true)?;
        let tmp = Self::temp_name();
        let mut file = File::from(sys::openat(
            &parent,
            tmp.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o600),
        )?);
        self.publish_temp(&parent, &tmp, &name, durability, || {
            file.write_all(bytes)?;
            Ok(file)
        })
    }

    /// Writes `bytes` at `offset` of a private log after dropping whatever
    /// follows `offset`, such as a record of a failed publication. The write
    /// is ordered before every later one.
    pub fn append(&self, path: &str, offset: u64, bytes: &[u8]) -> Result<()> {
        use std::os::unix::fs::FileExt;
        const UNSAFE: &str = "Expected a private single-link description log (0600)";
        self.verify()?;
        let (parent, name) = self.parent(path, true)?;
        let file = match sys::openat(
            &parent,
            name.as_str(),
            OFlags::CREATE | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::LOOP) => bail!(UNSAFE),
            Err(e) => return Err(e.into()),
        };
        let m = sys::fstat(&file)?;
        ensure!(
            sys::FileType::from_raw_mode(m.st_mode) == sys::FileType::RegularFile
                && m.st_uid == rustix::process::getuid().as_raw()
                && m.st_nlink == 1
                && m.st_mode & 0o7777 == 0o600
                && u64::try_from(m.st_size).is_ok_and(|len| len >= offset),
            UNSAFE
        );
        file.set_len(offset)?;
        file.write_all_at(bytes, offset)?;
        flush(&file, Durability::Ordered)
    }

    fn check_database_file(file: &File) -> Result<Stamp> {
        let m = sys::fstat(file)?;
        ensure!(
            sys::FileType::from_raw_mode(m.st_mode) == sys::FileType::RegularFile
                && m.st_uid == rustix::process::getuid().as_raw()
                && m.st_nlink == 1
                && m.st_mode & 0o7777 == 0o600
                && (0..=MAX_DB as i64).contains(&m.st_size),
            "Expected a private single-link database (0600) within size limits"
        );
        Ok(Stamp::of(&m))
    }

    /// Reopen via the verified private directory even when reusing an in-memory image.
    pub(crate) fn query_database(&self, cached: Option<Stamp>) -> Result<(Stamp, Option<Vec<u8>>)> {
        self.verify()?;
        let file = File::from(sys::openat(
            &self.dir,
            "index.db",
            OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::RDONLY,
            Mode::empty(),
        )?);
        let stamp = Self::check_database_file(&file)?;
        if stamp.precise() && Some(stamp) == cached {
            return Ok((stamp, None));
        }
        let mut bytes = Vec::with_capacity(stamp.len as usize);
        (&file).take(MAX_DB as u64 + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= MAX_DB
                && bytes.len() == stamp.len as usize
                && stamp == Stamp::of(&sys::fstat(&file)?),
            "Database changed during read. Retry"
        );
        Ok((stamp, Some(bytes)))
    }

    /// Replace a complete SQLite image. Never patch the database visible to readers.
    /// `base` holds the verified bytes of the current image and the stamp of
    /// the read that returned them.
    pub fn write_database(&self, bytes: &[u8], base: Option<(&[u8], Stamp)>) -> Result<()> {
        const DB: &str = "index.db";
        const FLAGS: OFlags = OFlags::NOFOLLOW
            .union(OFlags::NONBLOCK)
            .union(OFlags::CLOEXEC);
        use rustix::io::Errno;

        self.verify()?;
        ensure!(bytes.len() <= MAX_DB, "Database exceeds size limit");
        let dir = self.dir.metadata()?;
        ensure!(
            dir.uid() == rustix::process::getuid().as_raw() && dir.mode() & 0o077 == 0,
            "Expected a private database directory (0700)"
        );
        let source = match sys::openat(&self.dir, DB, FLAGS | OFlags::RDONLY, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return self.commit(DB, bytes),
            Err(e) => return Err(e.into()),
        };
        let stamp = Self::check_database_file(&source)?;
        #[cfg(not(target_os = "macos"))]
        let _ = (stamp, base);
        #[cfg(target_os = "macos")]
        {
            let tmp = Self::temp_name();
            match sys::fclonefileat(
                &source,
                &self.dir,
                tmp.as_str(),
                sys::CloneFlags::NOOWNERCOPY,
            ) {
                Ok(()) => {
                    // The verified bytes stand for the clone only while a
                    // precise stamp shows the source unchanged since their
                    // read, before and after cloning. Otherwise read it back.
                    let verified = base
                        .filter(|(_, read)| stamp.precise() && *read == stamp)
                        .map(|(before, _)| before)
                        .filter(|_| sys::fstat(&source).is_ok_and(|m| Stamp::of(&m) == stamp));
                    return self.publish_temp(&self.dir, &tmp, DB, Durability::Commit, || {
                        let clone = File::from(sys::openat(
                            &self.dir,
                            tmp.as_str(),
                            FLAGS | OFlags::RDWR,
                            Mode::empty(),
                        )?);
                        Self::check_database_file(&clone)?;
                        ensure!(
                            clone.metadata()?.ino() != source.metadata()?.ino(),
                            "Invalid database clone"
                        );
                        match verified {
                            Some(before) => Self::update_pages_from(&clone, before, bytes)?,
                            None => Self::update_pages(&clone, bytes)?,
                        };
                        Ok(clone)
                    });
                }
                Err(Errno::NOTSUP | Errno::OPNOTSUPP | Errno::NOSYS | Errno::XDEV) => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.commit(DB, bytes)
    }

    #[cfg(any(target_os = "macos", test))]
    fn update_pages(file: &File, bytes: &[u8]) -> Result<usize> {
        use std::os::unix::fs::FileExt;

        const PAGE: usize = 16 * 1024;
        let mut buffer = [0; PAGE];
        let mut changed = 0;
        if file.metadata()?.len() != bytes.len() as u64 {
            file.set_len(bytes.len() as u64)?;
        }
        // Compare the actual clone to the full desired image, including its last partial page.
        for (i, page) in bytes.chunks(PAGE).enumerate() {
            let offset = (i * PAGE) as u64;
            let before = &mut buffer[..page.len()];
            file.read_exact_at(before, offset)?;
            if before != page {
                file.write_all_at(page, offset)?;
                changed += 1;
            }
        }
        Ok(changed)
    }

    /// Writes the pages of `after` that differ from `before`, the known
    /// content of `file`, without reading the file back.
    #[cfg(any(target_os = "macos", test))]
    fn update_pages_from(file: &File, before: &[u8], after: &[u8]) -> Result<usize> {
        use std::os::unix::fs::FileExt;

        const PAGE: usize = 16 * 1024;
        let mut changed = 0;
        if before.len() != after.len() {
            file.set_len(after.len() as u64)?;
        }
        for (i, page) in after.chunks(PAGE).enumerate() {
            let offset = i * PAGE;
            // Bytes past the old end, a grown last page included, always differ.
            let old = before.get(offset..before.len().min(offset + page.len()));
            if old != Some(page) {
                file.write_all_at(page, offset as u64)?;
                changed += 1;
            }
        }
        Ok(changed)
    }

    pub fn remove_card(&self, path: &str) -> Result<()> {
        ensure!(
            path == ".grai/_index.grai"
                || (path.starts_with(".grai/index/") && path.ends_with("/_index.grai"))
                || (path.starts_with(".grai/src/")
                    && path.strip_suffix(".grai").is_some_and(source_path))
                || (path.starts_with(".grai/evidence/")
                    && path.strip_suffix(".json").is_some_and(source_path)),
            "Unexpected output path"
        );
        let (parent, name) = self.parent(path, false)?;
        sys::unlinkat(parent, name.as_str(), AtFlags::empty())?;
        Ok(())
    }

    pub fn scan(&self, pool: &rayon::ThreadPool) -> Result<Scan> {
        self.scan_with_policy(pool, None)
    }
    /// Scan, refusing any policy outside `expected` when it is given.
    pub fn scan_with_policy(
        &self,
        pool: &rayon::ThreadPool,
        expected: Option<&[String]>,
    ) -> Result<Scan> {
        let (listing, profile, policy) = self.discover(expected)?;
        self.read_sources(pool, &listing, profile, policy)
    }

    pub(crate) fn query_scan(
        &self,
        pool: &rayon::ThreadPool,
        expected: &[String],
        cache: &mut Option<ScanCache>,
    ) -> Result<Arc<Scan>> {
        let (listing, profile, policy) = self.discover(Some(expected))?;
        if let Some(last) = cache
            && last.reusable(&listing, &profile, &policy)
            && let Some(scan) = &last.scan
        {
            return Ok(scan.clone());
        }
        self.cached_read(pool, listing, profile, policy, cache, true)
    }

    /// Walks the tree under the policies in `expected` without reading sources.
    pub(crate) fn inputs(&self, expected: &[String]) -> Result<Inputs> {
        let (listing, profile, policy) = self.discover(Some(expected))?;
        Ok(Inputs(listing, profile, policy))
    }

    /// The scan ID of `inputs`. A cache with matching stamps answers without
    /// reading, even after its text was released. A fresh read keeps text only
    /// if the cache had it, so a watcher's poll never adds source text.
    pub(crate) fn source_id(
        &self,
        pool: &rayon::ThreadPool,
        inputs: Inputs,
        cache: &mut Option<ScanCache>,
    ) -> Result<String> {
        let Inputs(listing, profile, policy) = inputs;
        if let Some(last) = cache
            && last.reusable(&listing, &profile, &policy)
        {
            return Ok(last.id.clone());
        }
        let keep_text = cache.as_ref().is_some_and(|c| c.scan.is_some());
        let scan = self.cached_read(pool, listing, profile, policy, cache, keep_text)?;
        Ok(scan.id.clone())
    }

    fn cached_read(
        &self,
        pool: &rayon::ThreadPool,
        listing: Listing,
        profile: Profile,
        policy: String,
        cache: &mut Option<ScanCache>,
        keep_text: bool,
    ) -> Result<Arc<Scan>> {
        *cache = None;
        let scan = Arc::new(self.read_sources(pool, &listing, profile, policy)?);
        if listing.paths.iter().all(|(_, stamp)| stamp.precise()) {
            *cache = Some(ScanCache {
                checked: Instant::now(),
                paths: listing.paths,
                skipped: listing.skipped,
                policy: scan.policy.clone(),
                vectors: scan.vectors,
                id: scan.id.clone(),
                scan: keep_text.then(|| scan.clone()),
                drafting: scan.drafting,
            });
        }
        Ok(scan)
    }

    /// Stamps of project files without reading them. Each parent directory is
    /// opened once for consecutive paths in it. A missing file gives `None`.
    pub(crate) fn stamps<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a str>,
    ) -> Result<Vec<Option<Stamp>>> {
        use rustix::io::Errno;
        let mut stamps = Vec::new();
        let mut open: Option<(&str, Option<File>)> = None;
        for path in paths {
            validate(path)?;
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
            if open.as_ref().is_none_or(|(last, _)| *last != dir) {
                let handle = match self.parent(path, false) {
                    Ok((handle, _)) => Some(handle),
                    Err(e) if e.downcast_ref::<Errno>() == Some(&Errno::NOENT) => None,
                    Err(e) => return Err(e),
                };
                open = Some((dir, handle));
            }
            let stamp = match open.as_ref().and_then(|(_, handle)| handle.as_ref()) {
                Some(handle) => match sys::statat(handle, name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(m) => Some(Stamp::of(&m)),
                    Err(Errno::NOENT) => None,
                    Err(e) => return Err(e.into()),
                },
                None => None,
            };
            stamps.push(stamp);
        }
        Ok(stamps)
    }

    fn discover(&self, expected: Option<&[String]>) -> Result<(Listing, Profile, String)> {
        self.verify()?;
        let mut listing = Listing::default();
        let config = self.read(CONFIG, 64 * 1024)?;
        let profile = profile(config.as_deref().unwrap_or(DEFAULT_PROFILE))?;
        let mut include = GitignoreBuilder::new(&self.path);
        for pattern in &profile.include {
            ensure!(
                !pattern.is_empty()
                    && !pattern.starts_with(['!', '#'])
                    && !pattern.chars().any(char::is_control),
                "Invalid include pattern"
            );
            include
                .add_line(None, pattern)
                .context("Invalid include pattern")?;
        }
        let include = include.build()?;
        let mut excludes = GitignoreBuilder::new(&self.path);
        for line in &profile.exclude {
            ensure!(
                !line.is_empty()
                    && !line.starts_with(['!', '#'])
                    && !line.chars().any(char::is_control),
                "Invalid exclude pattern"
            );
            excludes
                .add_line(None, line)
                .context("Invalid GRAI exclude pattern")?;
        }
        listing
            .policy
            .insert(CONFIG.to_string(), digest(serde_json::to_vec(&profile)?));
        self.walk(
            "",
            &mut vec![excludes.build()?],
            &mut listing,
            profile.languages,
        )?;
        if !profile.include.is_empty() {
            listing
                .paths
                .retain(|(p, _)| include.matched(self.path.join(p), false).is_ignore());
        }
        let has_typescript = listing.paths.iter().any(|(p, _)| typescript(p));
        if !has_typescript {
            listing.paths.retain(|(p, _)| !tsconfig(p));
        }
        // Never let an older Java-only approval grant access to TypeScript.
        // Keep existing policy IDs when no TypeScript input is admitted.
        if has_typescript || profile.languages == Languages::TypeScript {
            let mode = if profile.languages == Languages::TypeScript {
                "typescript"
            } else {
                "java+typescript"
            };
            listing.policy.insert("languages".into(), mode.into());
        }
        let policy = digest(serde_json::to_vec(&listing.policy)?);
        ensure!(
            expected.is_none_or(|ids| ids.contains(&policy)),
            PolicyChanged
        );
        listing.paths.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Ok((listing, profile, policy))
    }

    fn read_sources(
        &self,
        pool: &rayon::ThreadPool,
        listing: &Listing,
        profile: Profile,
        policy: String,
    ) -> Result<Scan> {
        let total = AtomicU64::new(0);
        // Decode and screen each file inside the parallel read. Neither a
        // credential nor content that is not UTF-8 stops the scan.
        let reads: Vec<Loaded> = pool.install(|| {
            listing
                .paths
                .par_iter()
                .map(|(path, stamp)| -> Result<Loaded> {
                    let bytes = self
                        .read_file(path, MAX_FILE, Some(*stamp))
                        .context("Source changed during scan")?;
                    let size = bytes.len() as u64;
                    ensure!(
                        total.fetch_add(size, Ordering::Relaxed) + size <= MAX_TOTAL,
                        "Source size budget exceeded"
                    );
                    let Ok(text) = String::from_utf8(bytes) else {
                        return Ok(Loaded::Encoding(path.clone()));
                    };
                    if sensitive(path, &text) {
                        return Ok(Loaded::Sensitive);
                    }
                    if tsconfig(path) {
                        return Ok(Loaded::Config(path.clone(), text));
                    }
                    let sha256 = digest(text.as_bytes());
                    let test = test_path(path);
                    Ok(Loaded::Source(Source {
                        path: path.clone(),
                        sha256,
                        text,
                        test,
                    }))
                })
                .collect::<Result<Vec<_>>>()
        })?;
        let mut files = Vec::with_capacity(reads.len());
        let mut configs = BTreeMap::new();
        let mut sensitive = 0;
        let mut encoding = Vec::new();
        for read in reads {
            match read {
                Loaded::Source(source) => files.push(source),
                Loaded::Config(path, text) => {
                    configs.insert(path, text);
                }
                Loaded::Sensitive => sensitive += 1,
                Loaded::Encoding(path) => encoding.push(path),
            }
        }
        let skipped = listing.skipped + sensitive + encoding.len();
        let hashes: BTreeMap<_, _> = files
            .iter()
            .map(|s| (s.path.clone(), s.sha256.clone()))
            .collect();
        // A larger compiler budget can change bindings for the same bytes,
        // invalidating cursors and outstanding batches. A change to the analysis
        // also needs new IDs: since 0.3.7 calls in a lambda belong to the
        // enclosing declaration, so unchanged sources are analyzed again.
        // Since 0.3.8 recovered bindings and the syntax-mode signatures of
        // attributed declarations change analysis output; CONTAINS edges are
        // derived when queried and need no new IDs.
        let bytes = files.iter().map(|f| f.text.len()).sum::<usize>();
        let profile_id = if (bytes > 44_000_000 || files.len() > 6000)
            && crate::worker::heap_mib() >= 8192
        {
            "0.3.8-xl"
        } else if (bytes > 20_000_000 || files.len() > 3000) && crate::worker::heap_mib() >= 4096 {
            "0.3.8-large"
        } else {
            "0.3.8"
        };
        let mut id = digest(serde_json::to_vec(&(
            profile_id, &policy, skipped, &hashes,
        ))?);
        if hashes.keys().any(|p| typescript(p)) {
            let settings: BTreeMap<_, _> = configs
                .iter()
                .map(|(name, text)| (name, digest(text)))
                .collect();
            id = digest(serde_json::to_vec(&(
                crate::typescript::identity(),
                id,
                settings,
            ))?);
        } else {
            configs.clear();
        }
        Ok(Scan {
            files,
            hashes,
            configs,
            id,
            skipped,
            skipped_by_reason: Skipped {
                sensitive,
                oversized: listing.oversized,
                links_or_special: listing.skipped - listing.oversized - listing.unsafe_names.len(),
                encoding: encoding.len(),
                unsafe_name: listing.unsafe_names.len(),
            },
            vectors: !profile.disable_vectors,
            language: profile.language.unwrap_or_else(|| "en".into()),
            policy,
            skipped_files: named(listing, encoding),
            drafting: profile.drafting,
        })
    }

    fn walk(
        &self,
        dir: &str,
        filters: &mut Vec<Gitignore>,
        listing: &mut Listing,
        languages: Languages,
    ) -> Result<()> {
        ensure!(
            dir.matches('/').count() < 80,
            "Directory nesting limit exceeded"
        );
        let join = |name: &str| {
            if dir.is_empty() {
                name.to_string()
            } else {
                format!("{dir}/{name}")
            }
        };
        let base = filters.len();
        for name in [".gitignore", ".graiignore"] {
            let file = join(name);
            if let Some(data) = self.read(&file, 256 * 1024)? {
                listing.policy.insert(file.clone(), digest(&data));
                let mut builder = GitignoreBuilder::new(self.path.join(dir));
                // Exclusions protect privacy: rules that cannot be read stop the scan.
                let rules = std::str::from_utf8(&data).map_err(|_| {
                    anyhow::anyhow!("Invalid ignore rules in {file}. Save the file as UTF-8")
                })?;
                for line in rules.lines() {
                    builder
                        .add_line(None, line)
                        .with_context(|| format!("Invalid ignore pattern in {file}"))?;
                }
                filters.push(builder.build()?);
            }
        }
        let (dir_handle, _) = self.parent(&join("_"), false)?;
        let parent = if dir.is_empty() {
            self.path.clone()
        } else {
            self.path.join(dir)
        };
        for entry in sys::Dir::read_from(&dir_handle)? {
            let entry = entry?;
            let raw = entry.file_name();
            let name = raw.to_bytes();
            // Check a name only for an entry the scan uses: after hidden and
            // generated names, the type check and the ignore rules.
            let display = String::from_utf8_lossy(name);
            if excluded(&display) {
                continue;
            }
            let m = sys::statat(&dir_handle, raw, AtFlags::SYMLINK_NOFOLLOW)?;
            let kind = sys::FileType::from_raw_mode(m.st_mode);
            let is_dir = kind == sys::FileType::Directory;
            if !is_dir && !languages.accepts(&display) {
                continue;
            }
            if filters.iter().any(|ig| {
                ig.matched(parent.join(std::ffi::OsStr::from_bytes(name)), is_dir)
                    .is_ignore()
            }) {
                continue;
            }
            let path = match entry_path(dir, name) {
                Ok(path) => path,
                Err(shown) => {
                    // A directory counts once. Its contents stay unknown.
                    listing.skipped += 1;
                    listing
                        .unsafe_names
                        .push(if is_dir { shown + "/" } else { shown });
                    continue;
                }
            };
            if is_dir {
                self.walk(&path, filters, listing, languages)?;
            } else {
                if kind != sys::FileType::RegularFile
                    || m.st_size < 0
                    || m.st_size as usize > MAX_FILE
                    || m.st_nlink != 1
                {
                    listing.skipped += 1;
                    if kind == sys::FileType::RegularFile
                        && m.st_nlink == 1
                        && m.st_size > MAX_FILE as i64
                    {
                        listing.oversized += 1;
                    }
                    continue;
                }
                listing.size += m.st_size as u64;
                ensure!(
                    listing.size <= MAX_TOTAL && listing.paths.len() < 50_000,
                    "Project exceeds the local safety budget. Narrow .graiignore or select a module"
                );
                listing.paths.push((path, Stamp::of(&m)));
            }
        }
        filters.truncate(base);
        Ok(())
    }
}

#[derive(Default)]
struct Listing {
    paths: Vec<(String, Stamp)>,
    oversized: usize,
    size: u64,
    skipped: usize,
    policy: BTreeMap<String, String>,
    /// Escaped paths of source files and directories with unusable names.
    unsafe_names: Vec<String>,
}

/// The first skipped files a user can fix, by path: unusable names and
/// sources that are not UTF-8. Sensitive, linked and oversized files stay counts.
fn named(listing: &Listing, encoding: Vec<String>) -> Vec<SkippedFile> {
    let unsafe_names = listing.unsafe_names.iter().map(|path| SkippedFile {
        path: path.clone(),
        reason: "unsafe_name",
    });
    let encodings = encoding.into_iter().map(|path| SkippedFile {
        path,
        reason: "encoding",
    });
    let mut files: Vec<_> = unsafe_names.chain(encodings).collect();
    files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    files.truncate(MAX_NAMED);
    files
}

/// The project-relative path of a directory entry, or its escaped form when
/// the name is not UTF-8 or the path is unsafe. `dir` is already validated.
fn entry_path(dir: &str, name: &[u8]) -> Result<String, String> {
    let join = |name: &str| {
        if dir.is_empty() {
            name.to_owned()
        } else {
            format!("{dir}/{name}")
        }
    };
    if let Ok(name) = std::str::from_utf8(name) {
        let path = join(name);
        if validate(&path).is_ok() {
            return Ok(path);
        }
    }
    Err(join(&printable(name)))
}

/// A name that cannot hide or fake text in a terminal: control characters,
/// backslashes and bidirectional controls are escaped, and each byte that is
/// not UTF-8 becomes `\xNN`.
pub(crate) fn printable(name: &[u8]) -> String {
    let mut shown = String::new();
    for chunk in name.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c.is_control()
                || c == '\\'
                || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                shown.extend(c.escape_default());
            } else {
                shown.push(c);
            }
        }
        for byte in chunk.invalid() {
            shown.push_str(&format!("\\x{byte:02x}"));
        }
    }
    shown
}
pub(crate) fn excluded(name: &str) -> bool {
    name.starts_with('.')
        || matches!(
            name,
            "node_modules"
                | "build"
                | "target"
                | "out"
                | "dist"
                | "vendor"
                | "generated"
                | "generated-sources"
                | "keys"
                | "secrets"
                | "__pycache__"
        )
}

pub(crate) fn validate(path: &str) -> Result<()> {
    ensure!(
        !path.is_empty()
            && path.len() <= 4096
            && !path.contains(['\\', '\0'])
            && !path.chars().any(char::is_control)
            && !path.split('/').any(|s| s == "." || s.is_empty())
            && Path::new(path)
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
        "Unsafe path"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    fn private_directory() -> Result<tempfile::TempDir> {
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        Ok(dir)
    }

    #[test]
    fn database_replacement_keeps_existing_readers_and_replaces_stale_bytes() -> Result<()> {
        let dir = private_directory()?;
        let root = Root::new(dir.path())?;
        let original = vec![1; 70_000];
        root.write_database(&original, None)?;
        let path = dir.path().join("index.db");
        let mut reader = File::open(&path)?;
        let mut next = original.clone();
        next[35_000] = 42;
        next.resize(91_003, 2);
        root.write_database(&next, None)?;
        let mut old = Vec::new();
        reader.read_to_end(&mut old)?;
        assert_eq!(old, original);
        assert_eq!(fs::read(&path)?, next);
        root.write_database(&next[..27_001], None)?;
        assert_eq!(fs::read(&path)?, &next[..27_001]);
        assert_eq!(path.metadata()?.mode() & 0o777, 0o600);
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn database_rejects_unsafe_files_and_redirected_roots() -> Result<()> {
        let dir = private_directory()?;
        let root = Root::new(dir.path())?;
        let db = dir.path().join("index.db");
        let original = dir.path().join("other");
        root.write("other", b"untouched")?;
        std::os::unix::fs::symlink(&original, &db)?;
        assert!(root.write_database(b"x", None).is_err());
        fs::remove_file(&db)?;
        fs::hard_link(&original, &db)?;
        assert!(root.write_database(b"x", None).is_err());
        assert_eq!(fs::read(&original)?, b"untouched");
        fs::remove_file(&db)?;
        fs::create_dir(&db)?;
        assert!(root.write_database(b"x", None).is_err());
        fs::remove_dir(&db)?;
        root.write_database(b"private", None)?;
        fs::set_permissions(&db, fs::Permissions::from_mode(0o644))?;
        assert!(root.write_database(b"x", None).is_err());
        assert_eq!(fs::read(&db)?, b"private");
        fs::remove_file(&db)?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755))?;
        assert!(root.write_database(b"x", None).is_err());
        let nested = dir.path().join("nested");
        fs::create_dir(&nested)?;
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o700))?;
        let stale = Root::new(&nested)?;
        fs::rename(&nested, dir.path().join("moved"))?;
        fs::create_dir(&nested)?;
        assert!(stale.write_database(b"x", None).is_err());
        Ok(())
    }

    #[test]
    fn failed_preparation_preserves_database_and_cleans_temporary_file() -> Result<()> {
        let dir = private_directory()?;
        let root = Root::new(dir.path())?;
        root.write_database(b"original", None)?;
        let temp = Root::temp_name();
        root.write(&temp, b"incomplete")?;
        assert!(
            root.publish_temp(&root.dir, &temp, "index.db", Durability::Commit, || {
                bail!("interrupted")
            })
            .is_err()
        );
        assert_eq!(fs::read(dir.path().join("index.db"))?, b"original");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn page_updates_skip_unchanged_data_and_handle_partial_boundaries() -> Result<()> {
        let file = tempfile::tempfile()?;
        let mut data = vec![1; 32_777];
        assert_eq!(Root::update_pages(&file, &data)?, 3);
        assert_eq!(Root::update_pages(&file, &data)?, 0);
        data[16_384] = 7;
        assert_eq!(Root::update_pages(&file, &data)?, 1);
        data[32_776] = 8;
        assert_eq!(Root::update_pages(&file, &data)?, 1);
        assert_eq!(Root::update_pages(&file, &data[..32_000])?, 0);
        assert_eq!(file.metadata()?.len(), 32_000);
        assert_eq!(Root::update_pages(&file, &[])?, 0);
        assert_eq!(file.metadata()?.len(), 0);
        Ok(())
    }

    #[test]
    fn no_traversal_or_redirected_output() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = Root::new(dir.path())?;
        assert!(root.write("../test", b"x").is_err());
        std::os::unix::fs::symlink(dir.path(), dir.path().join(".grai"))?;
        assert!(root.write(".grai/escape", b"x").is_err());
        assert!(!dir.path().join("escape").exists());
        Ok(())
    }

    #[test]
    fn remove_only_generated_outputs() -> Result<()> {
        let dir = private_directory()?;
        let root = Root::new(dir.path())?;
        for path in [
            ".grai/_index.grai",
            ".grai/index/src/_index.grai",
            ".grai/src/src/Example.java.grai",
            ".grai/evidence/Top.java.json",
            ".grai/evidence/src/Example.java.json",
            ".grai/src/components/Example.tsx.grai",
            ".grai/src/index.d.ts.grai",
            ".grai/evidence/Top.mts.json",
            ".grai/evidence/src/Example.cts.json",
        ] {
            root.write(path, b"generated")?;
            root.remove_card(path)?;
            assert!(root.read(path, 16)?.is_none());
        }
        for path in [
            ".grai/notes/personal.grai",
            ".grai/src/Top.java.json",
            ".grai/evidence/src/Example.java.grai",
            ".grai/evidence/other.json",
            ".grai/evidence/src/Top.java.json.bak",
            ".grai/src/notes.tsx.json",
            ".grai/evidence/src/Top.ts.json.bak",
            ".grai/Top.java.json",
        ] {
            root.write(path, b"private")?;
            assert!(root.remove_card(path).is_err());
            assert_eq!(root.read(path, 16)?.unwrap(), b"private");
        }
        assert!(root.remove_card(".grai/evidence/../Top.java.json").is_err());
        assert_eq!(root.read(".grai/Top.java.json", 16)?.unwrap(), b"private");
        Ok(())
    }

    #[test]
    fn typescript_sources_use_the_same_exclusions_and_test_inventory() -> Result<()> {
        let dir = private_directory()?;
        let root = Root::new(dir.path())?;
        let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
        root.write("src/A.java", b"class A {}")?;
        root.write("tsconfig.json", br#"{"compilerOptions":{}}"#)?;
        let java = root.scan(&pool)?;
        assert!(java.configs.is_empty());
        root.write("src/index.d.ts", b"export interface Invoice {}")?;
        for path in [
            "src/app.tsx",
            "src/lib.ts",
            "src/tests.mts",
            "src/standalone.cts",
            "src/app.spec.tsx",
            "src/feature.test.ts",
            "src/__tests__/api.mts",
            "src/test/demo.cts",
            "src/note.js",
            "src/notats",
            "node_modules/dep/index.ts",
            "src/out/lib.ts",
            "src/private/nested.ts",
            "src/.cache/ignored.ts",
            "src/hidden.ts",
        ] {
            root.write(path, b"export const n = 1;")?;
        }
        root.write(".graiignore", b"**/private/\n")?;
        root.write("src/.gitignore", b"hidden.ts\n")?;
        root.write("src/utf8.ts", b"\xff")?;
        root.write(
            "src/secret.ts",
            b"const password: string = 'NOT_FOR_INDEXING';",
        )?;
        root.write(
            "src/secret.tsx",
            b"const settings = {accessToken: \x60DON'T_INDEX_THIS\x60};",
        )?;
        root.write(
            "tsconfig.private.json",
            br#"{"api_key":"NOT_FOR_INDEXING"}"#,
        )?;
        root.write("src/private/tsconfig.json", b"{}")?;
        let scan = root.scan(&pool)?;
        assert_eq!(scan.skipped_by_reason.encoding, 1);
        assert_eq!(scan.skipped_by_reason.sensitive, 3);
        assert_eq!(scan.configs.len(), 1);
        assert!(scan.configs.contains_key("tsconfig.json"));
        assert_eq!(scan.files.len(), 10);
        assert_eq!(scan.hashes.len(), 10);
        assert!(scan.hashes.contains_key("src/A.java"));
        assert!(scan.hashes.contains_key("src/index.d.ts"));
        assert_eq!(
            scan.files
                .iter()
                .filter(|s| s.test)
                .map(|s| s.path.as_str())
                .collect::<Vec<_>>(),
            [
                "src/__tests__/api.mts",
                "src/app.spec.tsx",
                "src/feature.test.ts",
                "src/test/demo.cts"
            ]
        );
        root.write(CONFIG, b"version: 1\nlanguages: [typescript, java]\n")?;
        assert_eq!(root.scan(&pool)?.id, scan.id);
        root.write(
            CONFIG,
            b"version: 1\nlanguages: [typescript]\ninclude: ['src/**']\n",
        )?;
        let ts = root.scan(&pool)?;
        assert_eq!(ts.hashes.len(), 9);
        assert!(!ts.hashes.contains_key("src/A.java"));
        assert!(ts.configs.is_empty());
        for languages in ["[javascript]", "[java, java]", "[]", "typescript"] {
            assert!(profile(format!("version: 1\nlanguages: {languages}\n").as_bytes()).is_err());
        }
        Ok(())
    }

    #[test]
    fn typescript_configs_invalidate_cached_reads_without_becoming_sources() -> Result<()> {
        let dir = private_directory()?;
        let root = Root::new(dir.path())?;
        let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
        root.write("A.java", b"class A {}")?;
        let java = root.scan(&pool)?;
        root.write("entry.ts", b"export const value = 1;")?;
        root.write("tsconfig.json", b"{}")?;
        // A Java-only approval does not expose newly supported source files.
        assert!(root.inputs(std::slice::from_ref(&java.policy)).is_err());
        root.write(CONFIG, b"version: 1\nlanguages: [java]\n")?;
        assert_eq!(root.scan(&pool)?.id, java.id);
        root.write(CONFIG, DEFAULT_PROFILE)?;
        let base = root.scan(&pool)?;
        let policy = std::slice::from_ref(&base.policy);
        let mut cache = None;
        let first = root.query_scan(&pool, policy, &mut cache)?;
        assert_eq!(first.id, base.id);
        let mut older = base.id.clone();
        for value in ["a", "b", "c"] {
            root.write(
                "lib/tsconfig.base.json",
                format!(r#"{{"extends":"./{value}"}}"#).as_bytes(),
            )?;
            let id = root.source_id(&pool, root.inputs(policy)?, &mut cache)?;
            assert_ne!(older, id);
            older = id.clone();
            let current = root.query_scan(&pool, policy, &mut cache)?;
            assert_eq!(current.id, id);
            assert_eq!(current.hashes, base.hashes);
            assert_eq!(current.files.len(), 2);
            assert_eq!(current.configs.len(), 2);
        }
        fs::remove_file(dir.path().join("lib/tsconfig.base.json"))?;
        assert_eq!(
            root.source_id(&pool, root.inputs(policy)?, &mut cache)?,
            base.id
        );
        Ok(())
    }

    #[test]
    fn typescript_maps_upgrade_only_exact_git_rules() -> Result<()> {
        let dir = private_directory()?;
        let root = Root::new(dir.path())?;
        let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
        let rules = ".grai/.gitignore";
        let attributes = ".grai/.gitattributes";
        root.write("A.java", b"class A {}")?;
        root.write("tsconfig.json", b"{}")?;
        root.prepare_maps(&root.scan(&pool)?, true)?;
        assert_eq!(root.read(rules, 4096)?.as_deref(), Some(JAVA_RULES));
        assert_eq!(
            root.read(attributes, 4096)?.as_deref(),
            Some(JAVA_ATTRIBUTES)
        );
        let initial = root.stamps([rules, attributes])?;
        root.prepare_maps(&root.scan(&pool)?, true)?;
        assert_eq!(root.stamps([rules, attributes])?, initial);
        root.write("entry.ts", b"export const value = 1;")?;
        let mixed = root.scan(&pool)?;
        root.prepare_maps(&mixed, true)?;
        assert_eq!(root.read(rules, 4096)?.as_deref(), Some(MAP_RULES));
        assert_eq!(
            root.read(attributes, 4096)?.as_deref(),
            Some(MAP_ATTRIBUTES)
        );
        let extended = root.stamps([rules, attributes])?;
        fs::remove_file(dir.path().join("entry.ts"))?;
        root.prepare_maps(&root.scan(&pool)?, false)?;
        assert_eq!(root.stamps([rules, attributes])?, extended);
        root.write(rules, b"# custom policy\n*\n")?;
        root.write(attributes, b"# custom merge driver\n")?;
        root.prepare_maps(&mixed, true)?;
        assert_eq!(root.read(rules, 4096)?.unwrap(), b"# custom policy\n*\n");
        assert_eq!(
            root.read(attributes, 4096)?.unwrap(),
            b"# custom merge driver\n"
        );
        Ok(())
    }

    #[test]
    fn watcher_reuses_the_source_id_without_text() -> Result<()> {
        let dir = private_directory()?;
        let root = Root::new(dir.path())?;
        let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
        root.write("src/A.java", b"class A {}")?;
        root.write("src/B.java", b"class B { String password = \"hunter22\"; }")?;
        let scan = root.scan(&pool)?;
        assert_eq!(scan.files.len(), 1);
        assert_eq!(scan.skipped, 1);
        assert_eq!(scan.skipped_by_reason.sensitive, 1);
        let policy = [scan.policy.clone()];
        let mut cache = None;
        assert_eq!(
            root.source_id(&pool, root.inputs(&policy)?, &mut cache)?,
            scan.id
        );
        assert!(cache.as_ref().is_some_and(|c| c.scan.is_none()));
        cache.as_mut().context("cache")?.release();
        assert_eq!(
            root.source_id(&pool, root.inputs(&policy)?, &mut cache)?,
            scan.id
        );
        let query = root.query_scan(&pool, &policy, &mut cache)?;
        assert_eq!(
            (query.id.as_str(), query.files.len()),
            (scan.id.as_str(), 1)
        );
        assert!(cache.as_ref().is_some_and(|c| c.scan.is_some()));
        root.write("src/A.java", b"class A { int a; }")?;
        let changed = root.source_id(&pool, root.inputs(&policy)?, &mut cache)?;
        assert_ne!(changed, scan.id);
        let before = root.inputs(&policy)?.digest()?;
        root.write("src/A.java", b"class A { int a; }")?;
        assert_ne!(root.inputs(&policy)?.digest()?, before);
        assert_eq!(
            root.source_id(&pool, root.inputs(&policy)?, &mut cache)?,
            changed
        );
        Ok(())
    }

    #[test]
    fn printable_and_entry_path_escape_unusable_names() {
        assert_eq!(printable(b"Icon\r"), "Icon\\r");
        assert_eq!(printable(b"a\\b.java"), "a\\\\b.java");
        assert_eq!(printable(b"caf\xe9.java"), "caf\\xe9.java");
        assert_eq!(printable("x\u{202e}y".as_bytes()), "x\\u{202e}y");
        assert_eq!(printable("Größe.java".as_bytes()), "Größe.java");
        assert_eq!(entry_path("", b"A.java"), Ok("A.java".into()));
        assert_eq!(entry_path("src", b"A.java"), Ok("src/A.java".into()));
        assert_eq!(
            entry_path("src", b"a\\b.java"),
            Err("src/a\\\\b.java".into())
        );
        assert_eq!(entry_path("", b"caf\xe9.java"), Err("caf\\xe9.java".into()));
    }

    #[test]
    fn scan_skips_and_names_unusable_files() -> Result<()> {
        let dir = private_directory()?;
        let path = dir.path();
        let root = Root::new(path)?;
        let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
        fs::write(path.join("Icon\r"), b"")?;
        fs::write(path.join(".gitignore"), "Ignored?.java\n")?;
        fs::write(path.join("Ignored\r.java"), b"class Ignored {}")?;
        fs::create_dir(path.join("Bad\rDir"))?;
        fs::write(path.join("Bad\rDir/X.java"), b"class X {}")?;
        fs::write(path.join("Back\\slash.java"), b"class Slash {}")?;
        fs::write(
            path.join("Latin.java"),
            b"class Latin { String s = \"caf\xe9\"; }",
        )?;
        fs::write(path.join("Valid.java"), b"class Valid {}")?;
        let scan = root.scan(&pool)?;
        let paths: Vec<_> = scan.files.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(paths, ["Valid.java"]);
        assert_eq!(scan.skipped, 3);
        assert_eq!(
            serde_json::to_value(&scan.skipped_by_reason)?,
            serde_json::json!({"links_or_special":0,"oversized":0,"sensitive":0,"encoding":1,"unsafe_name":2})
        );
        assert_eq!(
            serde_json::to_value(&scan.skipped_files)?,
            serde_json::json!([
                {"path":"Back\\\\slash.java","reason":"unsafe_name"},
                {"path":"Bad\\rDir/","reason":"unsafe_name"},
                {"path":"Latin.java","reason":"encoding"}
            ])
        );
        let many = private_directory()?;
        for i in 0..12 {
            fs::write(
                many.path().join(format!("L{i:02}.java")),
                b"class L { char c = '\xe9'; }",
            )?;
        }
        fs::write(many.path().join("Valid.java"), b"class Valid {}")?;
        let scan = Root::new(many.path())?.scan(&pool)?;
        assert_eq!((scan.files.len(), scan.skipped), (1, 12));
        assert_eq!(scan.skipped_by_reason.encoding, 12);
        let named: Vec<_> = scan.skipped_files.iter().map(|f| f.path.as_str()).collect();
        let expected: Vec<_> = (0..10).map(|i| format!("L{i:02}.java")).collect();
        assert_eq!(named, expected);
        assert!(scan.skipped_files.iter().all(|f| f.reason == "encoding"));
        Ok(())
    }

    #[test]
    fn profile_reads_description_switches_outside_the_policy() -> Result<()> {
        use crate::enrich::Drafting;
        let plain = profile(b"version: 1\ndescriptions: {language: en}\n")?;
        assert_eq!(plain.drafting, Drafting::default());
        assert_eq!(
            profile(DEFAULT_PROFILE)?.drafting,
            Drafting {
                tests: true,
                bodyless: false
            }
        );
        let switched =
            profile(b"version: 1\ndescriptions: {language: en, tests: false, bodyless: true}\n")?;
        assert_eq!(
            switched.drafting,
            Drafting {
                tests: false,
                bodyless: true
            }
        );
        // The policy digest and the scan ID hash the serialized profile.
        assert_eq!(serde_json::to_vec(&plain)?, serde_json::to_vec(&switched)?);
        for (setting, message) in [
            (
                "{tests: \"no\"}",
                "Expected descriptions.tests to be boolean",
            ),
            (
                "{bodyless: 1}",
                "Expected descriptions.bodyless to be boolean",
            ),
            (
                "{drafts: true}",
                "Unsupported or unsafe profile option in descriptions",
            ),
        ] {
            let config = format!("version: 1\ndescriptions: {setting}\n");
            let error = profile(config.as_bytes())
                .err()
                .context("Accepted an invalid switch")?;
            assert_eq!(error.to_string(), message);
        }
        Ok(())
    }

    #[test]
    fn page_diffs_write_only_changed_pages_without_reading_the_file() -> Result<()> {
        let dir = private_directory()?;
        let path = dir.path().join("image");
        let mut before = vec![1; 40_000];
        fs::write(&path, &before)?;
        // A write-only handle proves that the file is never read.
        let file = fs::OpenOptions::new().write(true).open(&path)?;
        let mut after = before.clone();
        after[20_000] = 2;
        assert_eq!(Root::update_pages_from(&file, &before, &after)?, 1);
        assert_eq!(fs::read(&path)?, after);
        // Growth rewrites the old partial page and adds the new pages.
        before.clone_from(&after);
        after.resize(70_000, 3);
        assert_eq!(Root::update_pages_from(&file, &before, &after)?, 3);
        assert_eq!(fs::read(&path)?, after);
        // A shrink truncates and leaves an unchanged last partial page alone.
        before.clone_from(&after);
        after.truncate(50_000);
        assert_eq!(Root::update_pages_from(&file, &before, &after)?, 0);
        assert_eq!(fs::read(&path)?, after);
        before.clone_from(&after);
        after[49_999] = 4;
        assert_eq!(Root::update_pages_from(&file, &before, &after)?, 1);
        assert_eq!(fs::read(&path)?, after);
        assert_eq!(Root::update_pages_from(&file, &after, &[])?, 0);
        assert_eq!(file.metadata()?.len(), 0);
        Ok(())
    }

    #[test]
    fn database_writes_trust_verified_bytes_only_under_their_stamp() -> Result<()> {
        use std::os::unix::fs::FileExt;
        let dir = private_directory()?;
        let root = Root::new(dir.path())?;
        let path = dir.path().join("index.db");
        root.write_database(&[1; 70_000], None)?;
        let (stamp, read) = root.query_database(None)?;
        let read = read.context("Missing image")?;
        assert!(stamp.precise());
        let mut next = read.clone();
        next[40_000] = 2;
        root.write_database(&next, Some((&read, stamp)))?;
        assert_eq!(fs::read(&path)?, next);
        // An edit in place after the read changes the stamp. The clone is then
        // read back, so the stale page is replaced too.
        let (stamp, read) = root.query_database(None)?;
        let read = read.context("Missing image")?;
        fs::OpenOptions::new()
            .write(true)
            .open(&path)?
            .write_all_at(&[9], 20_000)?;
        root.write_database(&read, Some((&read, stamp)))?;
        assert_eq!(fs::read(&path)?, read);
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn cloning_a_database_keeps_its_stamp() -> Result<()> {
        let dir = private_directory()?;
        let root = Root::new(dir.path())?;
        root.write_database(&[1; 70_000], None)?;
        let (stamp, _) = root.query_database(None)?;
        let source = File::open(dir.path().join("index.db"))?;
        match sys::fclonefileat(&source, &root.dir, "clone", sys::CloneFlags::NOOWNERCOPY) {
            Err(rustix::io::Errno::NOTSUP | rustix::io::Errno::OPNOTSUPP) => return Ok(()),
            result => result?,
        }
        // Saves rely on this to reuse the verified bytes.
        assert_eq!(Stamp::of(&sys::fstat(&source)?), stamp);
        Ok(())
    }

    #[test]
    fn every_durability_replaces_a_file_atomically() -> Result<()> {
        let dir = private_directory()?;
        let root = Root::new(dir.path())?;
        let path = dir.path().join("state");
        root.write("state", b"first")?;
        FLUSHES.with(|flushes| flushes.borrow_mut().clear());
        let mut expected = b"first".to_vec();
        for durability in [Durability::View, Durability::Ordered, Durability::Commit] {
            let mut reader = File::open(&path)?;
            let next = format!("{durability:?}").into_bytes();
            root.replace("state", &next, durability)?;
            let mut old = Vec::new();
            reader.read_to_end(&mut old)?;
            assert_eq!(old, expected);
            assert_eq!(fs::read(&path)?, next);
            assert_eq!(path.metadata()?.mode() & 0o777, 0o600);
            expected = next;
        }
        assert_eq!(
            FLUSHES.with(|flushes| flushes.take()),
            [Durability::View, Durability::Ordered, Durability::Commit]
        );
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        // Ordered writes use a barrier on this filesystem instead of a full flush.
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            let file = File::open(&path)?;
            // SAFETY: the descriptor stays open during the call.
            assert_ne!(
                unsafe { libc::fcntl(file.as_raw_fd(), libc::F_BARRIERFSYNC) },
                -1
            );
        }
        Ok(())
    }

    #[test]
    fn appends_drop_a_torn_tail_and_refuse_unsafe_logs() -> Result<()> {
        let dir = private_directory()?;
        let root = Root::new(dir.path())?;
        let log = dir.path().join("log");
        root.append("log", 0, b"one\n")?;
        assert_eq!(fs::read(&log)?, b"one\n");
        assert_eq!(log.metadata()?.mode() & 0o777, 0o600);
        // A record of a failed publication past the offset is dropped.
        fs::write(&log, b"one\ntorn")?;
        root.append("log", 4, b"two\n")?;
        assert_eq!(fs::read(&log)?, b"one\ntwo\n");
        let refused = |offset| {
            let error = root.append("log", offset, b"x\n").err();
            assert_eq!(
                error.map(|e| e.to_string()).as_deref(),
                Some("Expected a private single-link description log (0600)")
            );
        };
        refused(9);
        let other = dir.path().join("other");
        fs::hard_link(&log, &other)?;
        refused(8);
        fs::remove_file(&other)?;
        fs::set_permissions(&log, fs::Permissions::from_mode(0o644))?;
        refused(8);
        fs::set_permissions(&log, fs::Permissions::from_mode(0o600))?;
        fs::rename(&log, &other)?;
        std::os::unix::fs::symlink(&other, &log)?;
        refused(8);
        assert_eq!(fs::read(&other)?, b"one\ntwo\n");
        Ok(())
    }
}
