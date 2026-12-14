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
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
};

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

#[derive(Serialize)]
pub struct Source {
    pub path: String,
    pub sha256: String,
    pub text: String,
    pub test: bool,
}
pub struct Scan {
    pub files: Vec<Source>,
    pub hashes: BTreeMap<String, String>,
    pub id: String,
    pub skipped: usize,
    pub policy: String,
    pub language: String,
}
const CONFIG: &str = ".grai/config.yaml";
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
    if let Some(languages) = fields.remove("languages") {
        ensure!(languages == json!(["java"]), "Only Java is supported");
    }
    let fixed = json!({
        "analysis":{"default":"syntax","build_execution":false,"annotation_processors":false,"semantic_import":"verified_only"},
        "markdown":{"format":"grai-md/1","naming":"full","tracking":"local","notes":".grai/notes"},
        "descriptions":{"generator":"off_by_default","call_policy":"evidence_first","max_spend_usd":0},
        "search":{"lexical":true,"vectors":false,"max_results":10},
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
            ensure!(
                opts.iter()
                    .all(|(key, val)| fixed[section].get(key) == Some(val)),
                "Unsupported or unsafe profile option in {section}"
            );
        }
    }
    let profile: Profile = serde_json::from_value(config)
        .map_err(|_| anyhow::anyhow!("Invalid or unsupported GRAI profile"))?;
    ensure!(profile.version == 1, "Unsupported GRAI profile");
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
        let mut data = Vec::new();
        file.take(limit as u64 + 1).read_to_end(&mut data)?;
        ensure!(data.len() <= limit, "File exceeds size limit");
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
    pub fn ignore_outputs(&self) -> Result<()> {
        self.create_default(".grai/.gitignore", b"*\n")?;
        self.create_default(CONFIG, DEFAULT_PROFILE)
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

    pub fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
        self.verify()?;
        let (parent, name) = self.parent(path, true)?;
        let tmp = format!(
            ".grai-tmp-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let mut file = File::from(sys::openat(
            &parent,
            tmp.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o600),
        )?);
        let result = (|| -> Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            sys::renameat(&parent, tmp.as_str(), &parent, name.as_str())?;
            Ok(())
        })();
        if result.is_err() {
            let _ = sys::unlinkat(&parent, tmp.as_str(), AtFlags::empty());
        }
        result
    }

    pub fn remove_card(&self, path: &str) -> Result<()> {
        ensure!(
            path.starts_with(".grai/") && path.ends_with(".grai"),
            "Unexpected output path"
        );
        let (parent, name) = self.parent(path, false)?;
        sys::unlinkat(parent, name.as_str(), AtFlags::empty())?;
        Ok(())
    }

    pub fn scan(&self, pool: &rayon::ThreadPool) -> Result<Scan> {
        self.scan_with_policy(pool, None)
    }
    pub fn scan_with_policy(
        &self,
        pool: &rayon::ThreadPool,
        expected: Option<&str>,
    ) -> Result<Scan> {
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
        self.walk("", &mut vec![excludes.build()?], &mut listing)?;
        let policy = digest(serde_json::to_vec(&listing.policy)?);
        ensure!(expected.is_none_or(|id| id == policy), PolicyChanged);
        if !profile.include.is_empty() {
            listing
                .paths
                .retain(|p| include.matched(self.path.join(p), false).is_ignore());
        }
        listing.paths.sort();
        let total = AtomicU64::new(0);
        let mut files: Vec<Source> = pool.install(|| {
            listing
                .paths
                .into_par_iter()
                .map(|path| -> Result<Source> {
                    let bytes = self
                        .read(&path, MAX_FILE)?
                        .context("Source changed during scan")?;
                    let size = bytes.len() as u64;
                    ensure!(
                        total.fetch_add(size, Ordering::Relaxed) + size <= MAX_TOTAL,
                        "Source size budget exceeded"
                    );
                    let sha256 = digest(&bytes);
                    let test = path.split('/').any(|p| {
                        matches!(
                            p,
                            "test" | "tests" | "testFixtures" | "integrationTest" | "androidTest"
                        )
                    }) || path.ends_with("Test.java")
                        || path.ends_with("Tests.java");
                    let text = String::from_utf8(bytes).context("Java sources must be UTF-8")?;
                    Ok(Source {
                        path,
                        sha256,
                        text,
                        test,
                    })
                })
                .collect::<Result<Vec<_>>>()
        })?;
        let count = files.len();
        files.retain(|s| !SENSITIVE.is_match(&s.text));
        listing.skipped += count - files.len();
        let hashes: BTreeMap<_, _> = files
            .iter()
            .map(|s| (s.path.clone(), s.sha256.clone()))
            .collect();
        let id = digest(serde_json::to_vec(&(
            // Change this salt when source discovery or Java binding semantics change.
            // Descriptions are independently versioned and never change source identity.
            "0.2.1",
            &policy,
            listing.skipped,
            &hashes,
        ))?);
        Ok(Scan {
            files,
            hashes,
            id,
            skipped: listing.skipped,
            language: profile.language.unwrap_or_else(|| "en".into()),
            policy,
        })
    }

    fn walk(&self, dir: &str, filters: &mut Vec<Gitignore>, listing: &mut Listing) -> Result<()> {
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
                listing.policy.insert(file, digest(&data));
                let mut builder = GitignoreBuilder::new(self.path.join(dir));
                for line in std::str::from_utf8(&data)?.lines() {
                    builder
                        .add_line(None, line)
                        .context("Invalid ignore pattern")?;
                }
                filters.push(builder.build()?);
            }
        }
        let (dir_handle, _) = self.parent(&join("_"), false)?;
        for entry in sys::Dir::read_from(&dir_handle)? {
            let entry = entry?;
            let name = entry.file_name().to_str().context("Expected UTF-8 path")?;
            if excluded(name) {
                continue;
            }
            let path = join(name);
            validate(&path)?;
            let m = sys::statat(&dir_handle, name, AtFlags::SYMLINK_NOFOLLOW)?;
            let kind = sys::FileType::from_raw_mode(m.st_mode);
            let is_dir = kind == sys::FileType::Directory;
            if filters
                .iter()
                .any(|ig| ig.matched(self.path.join(&path), is_dir).is_ignore())
            {
                continue;
            }
            if is_dir {
                self.walk(&path, filters, listing)?;
            } else if name.ends_with(".java") {
                if kind != sys::FileType::RegularFile
                    || m.st_size < 0
                    || m.st_size as usize > MAX_FILE
                    || m.st_nlink != 1
                {
                    listing.skipped += 1;
                    continue;
                }
                listing.size += m.st_size as u64;
                ensure!(
                    listing.size <= MAX_TOTAL && listing.paths.len() < 50_000,
                    "Project exceeds the local safety budget. Narrow .graiignore or select a module"
                );
                listing.paths.push(path);
            }
        }
        filters.truncate(base);
        Ok(())
    }
}

#[derive(Default)]
struct Listing {
    paths: Vec<String>,
    size: u64,
    skipped: usize,
    policy: BTreeMap<String, String>,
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
}
