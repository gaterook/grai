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
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Receipt {
    pub db: String,
    pub policy: String,
    pub snapshot: String,
    pub watch: bool,
    pub outputs: BTreeMap<String, String>,
}
const MAX_RECEIPT: usize = 16 * 1024 * 1024;
impl Receipt {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let data = serde_json::to_vec(self)?;
        ensure!(
            data.len() <= MAX_RECEIPT,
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
}
impl Trust {
    pub fn for_root(root: &Root) -> Result<Self> {
        let name = format!("{}.json", root.identity()?);
        let dir =
            PathBuf::from(env::var_os("HOME").context("Missing HOME")?).join(".local/state/grai");
        ensure!(
            dir.is_absolute() && !dir.starts_with(&root.path),
            "Private state must be outside the project"
        );
        Ok(Self { dir, name })
    }
    fn open(&self) -> Result<Root> {
        use std::os::unix::fs::MetadataExt;
        let m = self.dir.symlink_metadata()?;
        ensure!(
            m.is_dir() && m.uid() == rustix::process::getuid().as_raw() && m.mode() & 0o077 == 0,
            "GRAI state directory must be private (0700)"
        );
        Root::new(&self.dir)
    }
    pub fn load(&self) -> Result<Option<Receipt>> {
        if !self.dir.try_exists()? {
            return Ok(None);
        }
        self.open()?
            .read(&self.name, MAX_RECEIPT)?
            .map(|s| serde_json::from_slice(&s).context("Invalid receipt"))
            .transpose()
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
        self.prepare()?.write(&self.name, &r.encode()?)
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
    pub fn read(root: &Root, receipt: &Receipt) -> Result<Self> {
        let data = root
            .read(".grai/index.db", MAX_DB)?
            .context("Missing index.db. Rebuild from source")?;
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
            CREATE INDEX callers ON sites(target,op);
            CREATE INDEX callees ON sites(owner);
            CREATE TABLE relations(src TEXT, dst TEXT, kind TEXT);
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
            tx.prepare_cached(
                "INSERT INTO documents(rowid,name,signature,path,summary,body) VALUES(?,?,?,?,?,?)",
            )?
            .execute(params![
                tx.last_insert_rowid(),
                format!("{} {}", s.name, split_identifiers(&s.name)),
                s.signature,
                s.file,
                s.summary,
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
