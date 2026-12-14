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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
    pub policy: String,
    pub snapshot: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_snapshot: Option<String>,
    // Older writers must fail closed before dropping semantic state.
    #[serde(rename = "watch_v2", alias = "watch")]
    pub watch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Box<Receipt>>,
    pub outputs: BTreeMap<String, String>,
}
const MAX_RECEIPT: usize = 16 * 1024 * 1024;
impl Receipt {
    pub fn source(&self) -> &str {
        self.source_snapshot.as_deref().unwrap_or(&self.snapshot)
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

    pub fn database_path(&self) -> PathBuf {
        self.dir.join("db").join(&self.key).join("index.db")
    }

    fn open_private(path: &std::path::Path) -> Result<Root> {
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
        use std::os::unix::fs::DirBuilderExt;
        let mut path = self.dir.clone();
        for part in ["", "db", self.key.as_str()] {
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

    pub fn database(&self) -> Result<Option<Vec<u8>>> {
        match self.area(false)? {
            Some(area) => area.read("index.db", MAX_DB),
            None => Ok(None),
        }
    }

    pub fn check_destinations(&self) -> Result<()> {
        let area = self
            .area(true)?
            .context("Missing private database directory")?;
        for name in ["index.db", "descriptions.json"] {
            match area.path.join(name).symlink_metadata() {
                Ok(m) => {
                    use std::os::unix::fs::MetadataExt;
                    ensure!(
                        m.is_file()
                            && m.nlink() == 1
                            && m.uid() == rustix::process::getuid().as_raw(),
                        "Unsafe private database destination"
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    pub fn publish_data(&self, bytes: &[u8], backup: &[u8]) -> Result<()> {
        let area = self
            .area(true)?
            .context("Missing private database directory")?;
        area.write("index.db", bytes)?;
        area.write("descriptions.json", backup)
    }

    pub fn backup(&self, receipt: &Receipt) -> Result<Option<crate::enrich::Backup>> {
        let Some(hash) = &receipt.backup else {
            return Ok(None);
        };
        let Some(area) = self.area(false)? else {
            return Ok(None);
        };
        let Some(bytes) = area.read("descriptions.json", MAX_DB)? else {
            return Ok(None);
        };
        ensure!(
            digest(&bytes) == *hash,
            "Unverified description backup. Inspect it or explicitly rebuild"
        );
        Ok(Some(
            serde_json::from_slice(&bytes).context("Invalid description backup")?,
        ))
    }

    pub fn refresh_backup(&self, receipt: &Receipt, current: &Snapshot) -> Result<()> {
        if let Some(expected) = &receipt.backup {
            let area = self
                .area(true)?
                .context("Missing private database directory")?;
            if area.read("descriptions.json", MAX_DB)?.map(digest).as_ref() != Some(expected) {
                let bytes = crate::enrich::backup(current)?;
                ensure!(digest(&bytes) == *expected, "Description backup mismatch");
                area.write("descriptions.json", &bytes)?;
            }
        }
        Ok(())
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
        if !db.is_empty() && !force && db == base.db {
            let image = Store::read(self, &base)?;
            self.refresh_backup(&base, &image.current)?;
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
    pub fn save(&self, r: &Receipt) -> Result<()> {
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
        area.write(&self.name, &r.encode()?)
    }
}

pub struct Store {
    pub digest: String,
    pub current: Snapshot,
    pub previous: Option<Snapshot>,
    conn: Connection,
}
fn split_identifiers(s: &str) -> String {
    let mut out = String::new();
    let mut lower = false;
    for ch in s.chars() {
        if lower && ch.is_uppercase() {
            out.push(' ')
        }
        lower = ch.is_lowercase();
        out.push(ch);
    }
    out
}

impl Store {
    pub fn read(trust: &Trust, receipt: &Receipt) -> Result<Self> {
        let data = trust
            .database()?
            .context("Missing private index.db. Analyze the project to recreate it")?;
        Self::decode(data, receipt)
    }
    pub fn decode(data: Vec<u8>, receipt: &Receipt) -> Result<Self> {
        ensure!(
            digest(&data) == receipt.db,
            "Unverified index.db. Restore the local index or rebuild with the CLI"
        );
        let mut conn = Connection::open_in_memory()?;
        conn.deserialize_read_exact(MAIN_DB, data.as_slice(), data.len(), true)?;
        drop(data);
        conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
        let get = |slot: i64| -> Result<Option<Snapshot>> {
            use rusqlite::OptionalExtension;
            let bytes: Option<Vec<u8>> = conn
                .query_row("SELECT graph FROM snapshots WHERE slot=?1", [slot], |r| {
                    r.get(0)
                })
                .optional()?;
            bytes
                .map(|b| serde_json::from_slice(&b).context("Invalid graph"))
                .transpose()
        };
        let current = get(0)?.context("Missing current graph")?;
        ensure!(current.id == receipt.snapshot, "Wrong graph version");
        let previous = get(1)?;
        Ok(Self {
            digest: receipt.db.clone(),
            current,
            previous,
            conn,
        })
    }

    pub fn image(scan: &Scan, current: &Snapshot, previous: Option<&Snapshot>) -> Result<Vec<u8>> {
        let mut conn = Connection::open_in_memory()?;
        let tx = conn.transaction()?;
        tx.execute_batch("CREATE TABLE snapshots(slot INTEGER PRIMARY KEY, id TEXT NOT NULL, graph BLOB NOT NULL);
            CREATE TABLE files(path TEXT PRIMARY KEY, sha256 TEXT NOT NULL);
            CREATE TABLE symbols(id TEXT PRIMARY KEY, file TEXT NOT NULL, signature TEXT NOT NULL, kind TEXT NOT NULL, start_byte INTEGER, end_byte INTEGER);
            CREATE TABLE sites(owner TEXT NOT NULL, target TEXT, op TEXT NOT NULL, status TEXT NOT NULL, start_byte INTEGER, end_byte INTEGER);
            CREATE TABLE candidates(site_row INTEGER NOT NULL, target TEXT NOT NULL, PRIMARY KEY(site_row,target));
            CREATE INDEX callers ON sites(target,op);
            CREATE INDEX callees ON sites(owner);
            CREATE TABLE relations(src TEXT, dst TEXT, kind TEXT);
            CREATE TABLE descriptions(owner TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
                host TEXT NOT NULL, model TEXT NOT NULL, summary TEXT NOT NULL,
                evidence TEXT NOT NULL, cache_key TEXT NOT NULL);
            CREATE TABLE description_jobs(owner TEXT PRIMARY KEY, snapshot TEXT NOT NULL, state TEXT NOT NULL);
            CREATE TABLE link_descriptions(owner TEXT NOT NULL, start_byte INTEGER NOT NULL,
                summary TEXT NOT NULL, PRIMARY KEY(owner,start_byte));
            CREATE VIRTUAL TABLE documents USING fts5(name,signature,path,summary,body,content='',tokenize='unicode61');")?;
        for (slot, s) in std::iter::once(current).chain(previous).enumerate() {
            tx.execute(
                "INSERT INTO snapshots VALUES(?,?,?)",
                params![slot as i64, &s.id, serde_json::to_vec(s)?],
            )?;
        }
        let files: BTreeMap<_, _> = scan.files.iter().map(|s| (&s.path, &s.text)).collect();
        for (path, hash) in &current.hashes {
            tx.prepare_cached("INSERT INTO files VALUES(?,?)")?
                .execute(params![path, hash])?;
        }
        for s in &current.analysis.symbols {
            tx.prepare_cached("INSERT INTO symbols VALUES(?,?,?,?,?,?)")?
                .execute(params![
                    s.id,
                    s.file,
                    s.signature,
                    s.kind,
                    s.start_byte as i64,
                    s.end_byte as i64
                ])?;
            let body = files[&s.file]
                .get(s.start_byte..s.end_byte)
                .context("Invalid declaration span")?;
            let body = body
                .chars()
                .take(if s.kind == "type" { 180 } else { 1800 })
                .collect::<String>();
            let row = tx.last_insert_rowid();
            let mut text = s.summary.clone();
            if crate::enrich::eligible(s) {
                let state = if current.descriptions.contains_key(&s.id) {
                    "completed"
                } else {
                    "pending"
                };
                tx.prepare_cached("INSERT INTO description_jobs VALUES(?,?,?)")?
                    .execute(params![s.id, current.id, state])?;
            }
            if let Some(d) = current.descriptions.get(&s.id) {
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
            tx.prepare_cached(
                "INSERT INTO documents(rowid,name,signature,path,summary,body) VALUES(?,?,?,?,?,?)",
            )?
            .execute(params![
                row,
                format!("{} {}", s.name, split_identifiers(&s.name)),
                s.signature,
                s.file,
                text,
                split_identifiers(&body)
            ])?;
        }
        for p in &current.analysis.sites {
            tx.prepare_cached("INSERT INTO sites VALUES(?,?,?,?,?,?)")?
                .execute(params![
                    p.owner,
                    p.target,
                    p.op,
                    p.resolution,
                    p.start_byte as i64,
                    p.end_byte as i64
                ])?;
            let site_row = tx.last_insert_rowid();
            for candidate in &p.candidates {
                tx.prepare_cached("INSERT INTO candidates VALUES(?,?)")?
                    .execute(params![site_row, candidate])?;
            }
        }
        for rel in &current.analysis.relations {
            tx.prepare_cached("INSERT INTO relations VALUES(?,?,?)")?
                .execute(params![rel.from, rel.to, rel.kind])?;
        }
        tx.commit()?;
        let bytes = conn.serialize(MAIN_DB)?.to_vec();
        ensure!(
            bytes.len() <= MAX_DB,
            "Index exceeds local limit, select one module"
        );
        Ok(bytes)
    }

    pub fn search(&self, q: &str) -> Result<Vec<String>> {
        let expr = split_identifiers(q)
            .split(|ch: char| !ch.is_alphanumeric())
            .filter(|s| !s.is_empty())
            .take(24)
            .map(|s| format!("\"{s}\"*"))
            .collect::<Vec<_>>()
            .join(" OR ");
        if expr.is_empty() {
            return Ok(vec![]);
        }
        let mut stmt=self.conn.prepare("SELECT s.id FROM documents JOIN symbols s ON s.rowid=documents.rowid WHERE documents MATCH ? ORDER BY bm25(documents,8,5,2,3,1),s.id LIMIT 5000")?;
        Ok(stmt
            .query_map([expr], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    }
}
