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
const MAX_TOTAL: u64 = 128 * 1024 * 1024;
const PRIVATE: Mode = Mode::from_raw_mode(0o700);
const DIRECTORY: OFlags = OFlags::DIRECTORY
    .union(OFlags::RDONLY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
static NEXT: AtomicU64 = AtomicU64::new(1);

// A last-resort filter for high-signal literals. Project exclusions are still essential.
static SENSITIVE: LazyLock<regex::Regex> = LazyLock::new(|| {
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
}
const CONFIG: &str = ".grai/config.yaml";
const DEFAULT_PROFILE: &[u8] = b"{\"version\":1,\"exclude\":[]}\n";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    version: u8,
    exclude: Vec<String>,
}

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
    fn create_default(&self, path: &str, bytes: &[u8]) -> Result<()> {
        let (dir, name) = self.parent(path, true)?;
        match sys::openat(
            &dir,
            name.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => File::from(fd).write_all(bytes)?,
            Err(rustix::io::Errno::EXIST) => {
                self.read(path, 256 * 1024)?;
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
        let profile: Profile = serde_json::from_slice(config.as_deref().unwrap_or(DEFAULT_PROFILE))
            .context("Expected a version 1 JSON-style .grai/config.yaml with an exclude array")?;
        ensure!(profile.version == 1, "Unsupported GRAI profile");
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
        ensure!(
            expected.is_none_or(|id| id == policy),
            "Exclusions changed. Explicit indexing approval required"
        );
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
            env!("CARGO_PKG_VERSION"),
            &policy,
            listing.skipped,
            &hashes,
        ))?);
        Ok(Scan {
            files,
            hashes,
            id,
            skipped: listing.skipped,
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
            if name.starts_with('.')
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
            {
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
fn validate(path: &str) -> Result<()> {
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
