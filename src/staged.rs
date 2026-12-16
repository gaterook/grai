//! Build a separate queryable project from Git index blobs. Neither Git nor GRAI
//! opens the checkout as a working tree for this operation.
use crate::{
    engine::Engine,
    files::{self, MAX_FILE, MAX_TOTAL, Root, digest},
    store::Trust,
};
use anyhow::{Context, Result, ensure};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
};
use unicode_normalization::UnicodeNormalization;

const INDEX_LIMIT: usize = 64 * 1024 * 1024;
const POLICY_LIMIT: usize = 256 * 1024;
const CONFIG: &str = ".grai/config.yaml";

fn pointer(root: &Root, name: &str, prefix: &str) -> Result<PathBuf> {
    let data = root.read(name, 8192)?.context("Missing Git metadata")?;
    let path = std::str::from_utf8(&data)?
        .trim_end_matches(['\n', '\r'])
        .strip_prefix(prefix)
        .context("Invalid Git metadata")?;
    ensure!(
        !path.is_empty() && !path.chars().any(char::is_control),
        "Invalid Git pointer"
    );
    Ok(root.path.join(path))
}

// Never let a checkout's .git file select an arbitrary second repository.
fn metadata(root: &Root) -> Result<(Root, PathBuf)> {
    root.verify()?;
    let marker = root.path.join(".git");
    let kind = marker
        .symlink_metadata()
        .context("Select the Git working tree root")?;
    let (admin, common) = if kind.is_dir() {
        (Root::new(&marker)?, marker)
    } else {
        ensure!(kind.is_file(), "Unsafe Git marker");
        let admin = Root::new(&pointer(root, ".git", "gitdir: ")?)?;
        let common = pointer(&admin, "commondir", "")?.canonicalize()?;
        ensure!(
            admin.path.parent() == Some(common.join("worktrees").as_path())
                && pointer(&admin, "gitdir", "")? == marker,
            "Expected reciprocal Git worktree metadata"
        );
        (admin, common)
    };
    let objects = common.join("objects");
    ensure!(
        objects.symlink_metadata()?.is_dir(),
        "Invalid Git object directory"
    );
    for child in fs::read_dir(&objects)? {
        let child = child?;
        ensure!(
            !child.file_type()?.is_symlink(),
            "Refusing linked object storage"
        );
    }
    ensure!(
        matches!(objects.join("info/alternates").symlink_metadata(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound),
        "Git object alternates are unsupported"
    );
    Ok((admin, objects))
}

struct Blobs {
    child: Child,
    output: BufReader<ChildStdout>,
    entries: BTreeMap<String, String>,
    /// Staged source files skipped for an unusable name.
    unsafe_names: usize,
}
impl Drop for Blobs {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Blobs {
    fn open(scratch: &Path, objects: &Path, index: &[u8]) -> Result<Self> {
        ensure!(
            index.len() >= 32 && index.starts_with(b"DIRC"),
            "Invalid Git index"
        );
        let sha256 = Sha256::digest(&index[..index.len() - 32])[..] == index[index.len() - 32..];
        ensure!(
            sha256
                || sha1::Sha1::digest(&index[..index.len() - 20])[..] == index[index.len() - 20..],
            "Git index checksum mismatch"
        );
        // Supply Git with only our private metadata. In particular no local
        // config, includeIf, attributes filters, hooks, promisor remote or refs.
        fs::create_dir(scratch.join("refs"))?;
        fs::write(scratch.join("HEAD"), b"ref: refs/heads/staged\n")?;
        fs::write(scratch.join("index"), index)?;
        if sha256 {
            fs::write(
                scratch.join("config"),
                b"[core]\nrepositoryFormatVersion = 1\n[extensions]\nobjectFormat = sha256\n",
            )?;
        }
        let git = || {
            let mut cmd = Command::new("/usr/bin/git");
            cmd.env_clear()
                .current_dir(scratch)
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", scratch)
                .env("GIT_DIR", scratch)
                .env("GIT_WORK_TREE", scratch)
                .env("GIT_OBJECT_DIRECTORY", objects)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_NO_LAZY_FETCH", "1")
                .env("GIT_TERMINAL_PROMPT", "0")
                .env("GIT_ALLOW_PROTOCOL", "")
                .args([
                    "--no-optional-locks",
                    "--no-replace-objects",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            cmd
        };
        // The private HEAD is unborn, so the diff lists the entire index.
        // Unlike ls-files --stage it distinguishes git add -N placeholders
        // from real empty files. Never run an external diff or textconv.
        let mut child = git()
            .args([
                "diff",
                "--cached",
                "--ita-invisible-in-index",
                "--raw",
                "--no-abbrev",
                "--no-renames",
                "--no-ext-diff",
                "--no-textconv",
                "-z",
            ])
            .stdin(Stdio::null())
            .spawn()?;
        let mut listing = Vec::new();
        let read = child
            .stdout
            .take()
            .context("Missing Git output")?
            .take(INDEX_LIMIT as u64 + 1)
            .read_to_end(&mut listing);
        let status = child.wait()?;
        read?;
        ensure!(
            listing.len() <= INDEX_LIMIT && status.success(),
            "Cannot enumerate the staged Git index"
        );
        let mut entries = BTreeMap::new();
        let mut unsafe_names = 0;
        // Paths are raw bytes. Only an entry the analysis uses must be UTF-8.
        let mut records = listing
            .split_inclusive(|b| *b == 0)
            .map(|r| r.strip_suffix(b"\0").unwrap_or(r));
        while let Some(info) = records.next() {
            let info = std::str::from_utf8(info)?;
            let raw = records.next().context("Malformed Git entry")?;
            let mut fields = info.split(' ');
            let mode = fields.nth(1).context("Missing Git mode")?;
            let oid = fields.nth(1).context("Missing Git blob")?;
            ensure!(
                fields.next() == Some("A"),
                "Resolve Git conflicts before staged analysis"
            );
            let name = String::from_utf8_lossy(raw);
            if !files::source_path(&name)
                && !files::tsconfig(&name)
                && name != CONFIG
                && !matches!(name.rsplit('/').next(), Some(".gitignore" | ".graiignore"))
            {
                continue;
            }
            // Like the working-tree scan, skip and count a source file with an
            // unusable name unless an excluded directory holds it.
            let path = match std::str::from_utf8(raw) {
                Ok(path) if files::validate(path).is_ok() => path,
                _ => {
                    unsafe_names += usize::from(
                        files::source_path(&name) && !name.split('/').any(files::excluded),
                    );
                    continue;
                }
            };
            ensure!(
                matches!(mode, "100644" | "100755"),
                "Refusing staged links or special files"
            );
            ensure!(
                oid.len() == if sha256 { 64 } else { 40 }
                    && oid.bytes().all(|c| c.is_ascii_hexdigit()),
                "Invalid blob ID"
            );
            ensure!(
                entries.insert(path.to_owned(), oid.to_owned()).is_none(),
                "Duplicate staged path"
            );
        }
        let mut child = git()
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .spawn()?;
        let output = BufReader::new(child.stdout.take().context("Missing blob stream")?);
        Ok(Self {
            child,
            output,
            entries,
            unsafe_names,
        })
    }

    fn read(&mut self, path: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        let Some(oid) = self.entries.get(path) else {
            return Ok(None);
        };
        writeln!(
            self.child.stdin.as_mut().context("Closed Git input")?,
            "{oid}"
        )?;
        let mut header = String::new();
        self.output.by_ref().take(128).read_line(&mut header)?;
        let len: usize = header
            .strip_prefix(&format!("{oid} blob "))
            .and_then(|s| s.strip_suffix('\n'))
            .context("Missing or invalid staged blob")?
            .parse()?;
        ensure!(len <= limit, "Staged blob exceeds size limit");
        let mut data = vec![0; len + 1];
        self.output.read_exact(&mut data)?;
        ensure!(data.pop() == Some(b'\n'), "Invalid Git batch response");
        let prefix = format!("blob {len}\0");
        let actual = if oid.len() == 40 {
            format!(
                "{:x}",
                sha1::Sha1::new()
                    .chain_update(prefix)
                    .chain_update(&data)
                    .finalize()
            )
        } else {
            format!(
                "{:x}",
                Sha256::new()
                    .chain_update(prefix)
                    .chain_update(&data)
                    .finalize()
            )
        };
        ensure!(actual == *oid, "Staged blob checksum mismatch");
        Ok(Some(data))
    }
}

#[derive(Default)]
struct Rules {
    live: BTreeMap<String, Option<String>>,
    directories: HashMap<String, Vec<Gitignore>>,
    includes: Vec<Gitignore>,
    languages: Vec<files::Languages>,
    bytes: usize,
}

fn patterns(base: &Path, lines: &[String]) -> Result<Gitignore> {
    let mut builder = GitignoreBuilder::new(base);
    for line in lines {
        ensure!(
            !line.is_empty()
                && !line.starts_with(['!', '#'])
                && !line.chars().any(char::is_control),
            "Invalid staged profile pattern"
        );
        builder.add_line(None, line)?;
    }
    Ok(builder.build()?)
}

impl Rules {
    fn versions(&mut self, root: &Root, git: &mut Blobs, path: &str) -> Result<Vec<Vec<u8>>> {
        let limit = if path == CONFIG {
            64 * 1024
        } else {
            POLICY_LIMIT
        };
        let live = root.read(path, limit)?;
        self.live.insert(path.to_owned(), live.as_ref().map(digest));
        let mut versions = Vec::new();
        for data in [live, git.read(path, limit)?].into_iter().flatten() {
            self.bytes += data.len();
            ensure!(self.bytes <= 16 * 1024 * 1024, "Too many exclusion rules");
            versions.push(data);
        }
        Ok(versions)
    }

    fn allows(&mut self, root: &Root, git: &mut Blobs, path: &str) -> Result<bool> {
        let mut dir = String::new();
        let mut parts = path.split('/').peekable();
        let mut ancestors = Vec::new();
        while let Some(part) = parts.next() {
            if files::excluded(part) {
                return Ok(false);
            }
            if !self.directories.contains_key(&dir) {
                let mut filters = Vec::new();
                if dir.is_empty() {
                    for data in self.versions(root, git, CONFIG)? {
                        let profile = files::profile(&data)?;
                        self.languages.push(profile.languages);
                        filters.push(patterns(&root.path, &profile.exclude)?);
                        if !profile.include.is_empty() {
                            self.includes.push(patterns(&root.path, &profile.include)?);
                        }
                    }
                }
                let base = root.path.join(&dir);
                for name in [".gitignore", ".graiignore"] {
                    let file = if dir.is_empty() {
                        name.to_string()
                    } else {
                        format!("{dir}/{name}")
                    };
                    for data in self.versions(root, git, &file)? {
                        // Exclusions protect privacy: unreadable rules stop the analysis.
                        let rules = std::str::from_utf8(&data).map_err(|_| {
                            anyhow::anyhow!(
                                "Invalid ignore rules in {file}. Save the file as UTF-8"
                            )
                        })?;
                        let mut builder = GitignoreBuilder::new(&base);
                        for line in rules.lines() {
                            builder
                                .add_line(None, line)
                                .with_context(|| format!("Invalid ignore pattern in {file}"))?;
                        }
                        filters.push(builder.build()?);
                    }
                }
                self.directories.insert(dir.clone(), filters);
            }
            ancestors.push(dir.clone());
            if !dir.is_empty() {
                dir.push('/');
            }
            dir.push_str(part);
            let full = root.path.join(&dir);
            if ancestors
                .iter()
                .flat_map(|d| &self.directories[d])
                .any(|ig| ig.matched(&full, parts.peek().is_some()).is_ignore())
            {
                return Ok(false);
            }
        }
        Ok(self.languages.iter().all(|lang| lang.accepts(path))
            && self
                .includes
                .iter()
                .all(|ig| ig.matched(root.path.join(path), false).is_ignore()))
    }
}

fn private_dir(path: &Path) -> Result<()> {
    if !path.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_dir()
            && meta.uid() == rustix::process::getuid().as_raw()
            && meta.mode() & 0o077 == 0,
        "Staged state must be private"
    );
    Ok(())
}

pub fn sync(root: &Path, threads: usize, paths: &[PathBuf], dry_run: bool) -> Result<Value> {
    let root = Root::new(root)?;
    ensure!((1..=32).contains(&threads), "Use 1 to 32 workers");
    for path in paths {
        files::validate(path.to_str().context("Expected UTF-8 path")?)?;
    }
    let (admin, objects) = metadata(&root)?;
    let index = admin
        .read("index", INDEX_LIMIT)?
        .context("Missing Git index")?;
    let scratch = tempfile::Builder::new()
        .prefix("grai-git-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let mut git = Blobs::open(scratch.path(), &objects, &index)?;
    let mut rules = Rules::default();
    let mut total = 0u64;
    let mut skipped = git.unsafe_names;
    let mut sources = BTreeMap::new();
    let mut hashes = BTreeMap::new();
    let mut configs = BTreeMap::new();
    let mut has_typescript = false;
    let mut names = std::collections::HashSet::new();
    let mut files: Vec<_> = git
        .entries
        .keys()
        .filter(|p| files::source_path(p) || files::tsconfig(p))
        .cloned()
        .collect();
    // Only read compiler settings for accepted TypeScript sources, and
    // only from the same Git index. Never consult a live tsconfig.json.
    files.sort_by_key(|path| files::tsconfig(path));
    for path in files {
        if !has_typescript && files::tsconfig(&path) {
            break;
        }
        ensure!(
            path.matches('/').count() < 80,
            "Directory nesting limit exceeded"
        );
        if !rules.allows(&root, &mut git, &path)? {
            continue;
        }
        let data = git
            .read(&path, MAX_FILE)?
            .context("Missing staged source")?;
        total += data.len() as u64;
        ensure!(
            total <= MAX_TOTAL && sources.len() < 50_000,
            "Staged source budget exceeded"
        );
        let Ok(text) = std::str::from_utf8(&data) else {
            skipped += 1;
            continue;
        };
        if files::sensitive(&path, text) {
            skipped += 1;
            continue;
        }
        ensure!(
            names.insert(path.nfc().collect::<String>().to_lowercase()),
            "Staged path collision"
        );
        if files::tsconfig(&path) {
            configs.insert(path.clone(), digest(&data));
        } else {
            has_typescript |= files::typescript(&path);
            hashes.insert(path.clone(), digest(&data));
        }
        sources.insert(path, data);
    }
    drop(git);
    let verify = || -> Result<()> {
        let (current, _) = metadata(&root)?;
        ensure!(
            current.identity()? == admin.identity()?
                && current.read("index", INDEX_LIMIT)?.as_ref() == Some(&index),
            "Git index changed during staged analysis. Retry"
        );
        for (path, expected) in &rules.live {
            ensure!(
                root.read(path, POLICY_LIMIT)?.map(digest) == *expected,
                "Live exclusions changed. Retry"
            );
        }
        Ok(())
    };
    verify()?;
    let mut id = digest(serde_json::to_vec(&(
        "staged-v1",
        root.identity()?,
        &hashes,
    ))?);
    if has_typescript {
        id = digest(serde_json::to_vec(&("staged-ts-v1", id, &configs))?);
    }
    let scope = if !has_typescript {
        "all_staged_java"
    } else if hashes.keys().any(|path| path.ends_with(".java")) {
        "all_staged_sources"
    } else {
        "all_staged_typescript"
    };
    let mut result = json!({"staged":true,"dry_run":dry_run,"requested_paths":paths.len(),
        "scope":scope,"staged_id":id,"files":hashes.len(),"skipped":skipped,
        "source_bytes":hashes.keys().map(|p| sources[p].len()).sum::<usize>(),"indexed":false});
    if dry_run {
        return Ok(result);
    }
    ensure!(
        !hashes.is_empty(),
        "No eligible staged Java or TypeScript sources"
    );
    let parent = Trust::for_root(&root)?.prepare()?.path.join("staged");
    private_dir(&parent)?;
    let lock = File::open(&parent)?;
    lock.try_lock()
        .context("Staged publication already in progress")?;
    let path = parent.join(id);
    if !path.try_exists()? {
        let pending = tempfile::Builder::new()
            .prefix(".pending-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&parent)?;
        let tree = Root::new(pending.path())?;
        for (name, data) in &sources {
            tree.write(name, data)?
        }
        verify()?;
        fs::rename(pending.path(), &path)?;
    }
    drop(sources);
    private_dir(&path)?;
    let tree = Root::new(&path)?;
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()?;
    let scan = tree.scan(&pool)?;
    ensure!(
        scan.hashes == hashes
            && scan.configs.len() == configs.len()
            && scan
                .configs
                .iter()
                .all(|(file, text)| configs.get(file) == Some(&digest(text))),
        "Staged snapshot changed. Refusing reuse"
    );
    drop(scan);
    let mut engine = Engine::from_root(tree, threads, false, false)?;
    let indexed = engine.index(false, true)?;
    verify()?;
    result
        .as_object_mut()
        .context("Invalid staged report")?
        .extend(indexed.as_object().context("Invalid index result")?.clone());
    result["skipped"] = json!(skipped);
    result["staged_root"] = json!(path);
    Ok(result)
}
