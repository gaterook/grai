use crate::{
    files::{MAX_DB, MAX_FILE, Root, Scan, Source, digest},
    markdown,
    store::{Analysis, Receipt, Snapshot, Store, Trust},
    worker::Worker,
};
use anyhow::{Context, Result, ensure};
use rayon::{ThreadPool, prelude::*};
use serde::Serialize;
use serde_json::{Value, json};
use std::path::Path;

#[derive(Serialize)]
struct Load<'a> {
    op: &'a str,
    current: &'a Snapshot,
    previous: Option<&'a Snapshot>,
    files: &'a [Source],
}
#[derive(Serialize)]
struct Analyze<'a> {
    op: &'a str,
    threads: usize,
    files: &'a [Source],
}

pub struct Engine {
    root: Root,
    trust: Trust,
    pool: ThreadPool,
    threads: usize,
    worker: Option<Worker>,
    active: Option<Store>,
    pub setup: bool,
    pub watch: bool,
    pub watch_error: bool,
}
impl Engine {
    pub fn new(path: &Path, threads: usize, setup: bool, watch: bool) -> Result<Self> {
        Self::from_root(Root::new(path)?, threads, setup, watch)
    }
    pub fn path(&self) -> &Path {
        &self.root.path
    }
    pub fn from_root(root: Root, threads: usize, setup: bool, watch: bool) -> Result<Self> {
        let trust = Trust::for_root(&root)?;
        ensure!((1..=32).contains(&threads), "Use 1 to 32 workers");
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()?;
        Ok(Self {
            root,
            trust,
            pool,
            threads,
            worker: None,
            active: None,
            setup,
            watch,
            watch_error: false,
        })
    }
    pub fn worker(&mut self) -> Result<&mut Worker> {
        if self.worker.is_none() {
            self.worker = Some(Worker::start()?);
        }
        self.worker.as_mut().context("Java worker unavailable")
    }
    pub fn forget(&mut self) {
        self.worker = None;
        self.active = None;
    }

    pub fn status(&self, verify_cards: bool) -> Result<Value> {
        let scan = self.root.scan(&self.pool)?;
        let receipt = self.trust.load()?;
        let db = self.root.read(".grai/index.db", MAX_DB)?;
        let indexed = receipt
            .as_ref()
            .is_some_and(|r| db.as_ref().is_some_and(|d| digest(d) == r.db));
        let stale = indexed && receipt.as_ref().is_some_and(|r| r.snapshot != scan.id);
        let policy_changed = receipt.as_ref().is_some_and(|r| r.policy != scan.policy);
        let watching =
            indexed && !policy_changed && self.watch && receipt.as_ref().is_some_and(|r| r.watch);
        let action = if db.is_some() && !indexed {
            "Unverified database. Review local state and use the CLI rebuild command."
        } else if !indexed || stale || (self.watch && !watching) {
            if self.setup && self.watch {
                "Ask the user whether to index this project and keep its maps updated while connected. Only after approval call grai_index with confirm=true."
            } else if self.setup {
                "Ask the user whether to index this project. Only after approval call grai_index with confirm=true."
            } else {
                "Run grai index for this project."
            }
        } else if self.watch_error {
            "Auto-update failed. Run grai check and review local changes."
        } else {
            "Ready for local graph queries."
        };
        if verify_cards {
            ensure!(
                indexed && !stale,
                "Index missing, stale or unverified. Run grai sync"
            );
            markdown::check(&self.root, receipt.as_ref().context("No index")?)?;
        }
        let mut response = json!({"project":self.root.path.file_name().and_then(|s|s.to_str()),"indexed":indexed,"stale":stale,
            "version":env!("CARGO_PKG_VERSION"),"source_bytes":scan.files.iter().map(|s|s.text.len()).sum::<usize>(),
            "remote_requests":false, "model_spend_usd":0, "watch_approved":!policy_changed && receipt.as_ref().is_some_and(|r|r.watch),
            "snapshot":receipt.as_ref().filter(|_|indexed).map(|r|&r.snapshot),"files":scan.files.len(),"skipped":scan.skipped,
            "threads":self.threads,"watching":watching,"watch_error":self.watch_error,"policy_changed":policy_changed,"next":action,
            "maps":".grai/src/","root_index":".grai/_index.grai"});
        if indexed {
            let state = Store::decode(
                db.context("No database")?,
                receipt.as_ref().context("No receipt")?,
            )?;
            response["changes"] = changes(&state.current, &scan);
            response["symbols"] = json!(state.current.analysis.symbols.len());
            response["sites"] = json!(state.current.analysis.sites.len());
            let mut resolution = std::collections::BTreeMap::new();
            for site in &state.current.analysis.sites {
                *resolution.entry(site.resolution.as_str()).or_insert(0usize) += 1;
            }
            response["resolution"] = json!(resolution);
            response["previous"] = json!(state.previous.as_ref().map(|s| &s.id));
            response["limitations"] = json!(state.current.analysis.limitations);
        }
        Ok(response)
    }
    pub fn poll(&mut self) -> Result<()> {
        if !self.watch || !self.setup {
            return Ok(());
        }
        if let Some(r) = self.trust.load()?
            && r.watch
            && self.root.scan_with_policy(&self.pool, Some(&r.policy))?.id != r.snapshot
        {
            self.index(false, false)?;
        }
        Ok(())
    }
    pub fn export(&self) -> Result<Value> {
        let _lock = self.root.lock()?;
        let receipt = self.trust.load()?.context("Index the project first")?;
        let scan = self.root.scan(&self.pool)?;
        ensure!(scan.id == receipt.snapshot, "Index is stale. Run grai sync");
        let state = Store::read(&self.root, &receipt)?;
        let cards = markdown::cards(&scan, &state.current)?;
        let (writes, drops) = markdown::plan(&self.root, &receipt, &cards)?;
        ensure!(
            drops.is_empty()
                && cards
                    .iter()
                    .all(|(p, body)| receipt.outputs.get(p) == Some(&digest(body))),
            "Map format changed. Run grai rebuild"
        );
        for p in &writes {
            markdown::guard(&self.root, &receipt, p)?;
            self.root.write(p, cards[p].as_bytes())?;
        }
        Ok(json!({"maps_written":writes.len(),"snapshot":scan.id}))
    }
    pub fn index(&mut self, force: bool, approval: bool) -> Result<Value> {
        let start = std::time::Instant::now();
        let _lock = self.root.lock()?;
        let receipt = self.trust.load()?.unwrap_or_default();
        ensure!(
            approval || (!receipt.db.is_empty() && (!self.watch || receipt.watch)),
            "Indexing or watch approval missing. Request a new project selection"
        );
        let scan = self
            .root
            .scan_with_policy(&self.pool, (!approval).then_some(receipt.policy.as_str()))?;
        self.active = None;
        let watch = if approval { self.watch } else { receipt.watch };
        let before = if force {
            None
        } else if !receipt.db.is_empty() {
            Some(Store::read(&self.root, &receipt)?)
        } else {
            ensure!(
                self.root.read(".grai/index.db", MAX_DB)?.is_none(),
                "Found an unverified index. Review it and use the CLI rebuild command"
            );
            None
        };
        ensure!(
            !scan.files.is_empty() || before.is_some(),
            "No eligible Java source files in this project"
        );
        let changed = before.as_ref().map(|state| changes(&state.current, &scan));
        let (current, old) = if before
            .as_ref()
            .is_some_and(|state| state.current.id == scan.id)
        {
            let state = before.context("Missing active snapshot")?;
            let cards = markdown::cards(&scan, &state.current)?;
            let (update, remove) = markdown::plan(&self.root, &receipt, &cards)?;
            if update.is_empty() && remove.is_empty() {
                self.root.ignore_outputs()?;
                if watch != receipt.watch {
                    self.trust.save(&Receipt { watch, ..receipt })?;
                }
                self.watch_error = false;
                return Ok(
                    json!({"indexed":true,"snapshot":scan.id,"files":scan.files.len(),"unchanged":true,"maps_written":0,"watching":watch,"threads":self.threads,"changes":changed,"skipped":scan.skipped,
                        "symbols":state.current.analysis.symbols.len(),"sites":state.current.analysis.sites.len(),"limitations":state.current.analysis.limitations}),
                );
            }
            (state.current, state.previous)
        } else {
            let old = before
                .filter(|_| receipt.policy == scan.policy && scan.skipped == 0)
                .map(|state| state.current);
            let msg = Analyze {
                op: "analyze",
                threads: self.threads,
                files: &scan.files,
            };
            let mut analysis: Analysis = self.worker()?.request(&msg)?;
            if scan.skipped > 0 {
                analysis.limitations.push("some_files_skipped".into());
            }
            analysis.limitations.push("static_analysis_only".into());
            (
                Snapshot {
                    id: scan.id.clone(),
                    hashes: scan.hashes.clone(),
                    analysis,
                },
                old,
            )
        };
        let cards = markdown::cards(&scan, &current)?;
        let db = Store::image(&scan, &current, old.as_ref())?;
        let next = Receipt {
            snapshot: scan.id.clone(),
            db: digest(&db),
            watch,
            policy: scan.policy.clone(),
            outputs: cards.iter().map(|(p, s)| (p.clone(), digest(s))).collect(),
        };
        next.encode()?;
        self.trust.prepare()?;
        ensure!(
            self.root
                .scan_with_policy(&self.pool, Some(&scan.policy))?
                .id
                == scan.id,
            "Sources changed during indexing. Retry after edits settle"
        );
        ensure!(
            self.trust.load()?.unwrap_or_default().db == receipt.db,
            "Concurrent publication detected. Retry"
        );
        let (update, remove) = markdown::plan(&self.root, &receipt, &cards)?;
        self.root.ignore_outputs()?;
        // Only independent cards run concurrently. The root index and receipt
        // remain publication markers and follow the completed database write.
        let root = &self.root;
        self.pool.install(|| {
            update
                .par_iter()
                .filter(|p| p.as_str() != ".grai/_index.grai")
                .try_for_each(|p| {
                    markdown::guard(root, &receipt, p)?;
                    root.write(p, cards[p].as_bytes())
                })
        })?;
        for p in &remove {
            markdown::guard(&self.root, &receipt, p)?;
            self.root.remove_card(p)?;
        }
        self.root.write(".grai/index.db", &db)?;
        if update.iter().any(|p| p == ".grai/_index.grai") {
            markdown::guard(&self.root, &receipt, ".grai/_index.grai")?;
            self.root
                .write(".grai/_index.grai", cards[".grai/_index.grai"].as_bytes())?;
        }
        self.trust.save(&next)?;
        self.active = None;
        self.watch_error = false;
        Ok(
            json!({"indexed":true,"snapshot":current.id,"previous":old.map(|s|s.id),"files":scan.files.len(),"skipped":scan.skipped,"threads":self.threads,
            "maps_written":update.len(),"maps_removed":remove.len(),"changes":changed,"watching":watch,"root_index":".grai/_index.grai",
            "symbols":current.analysis.symbols.len(),"sites":current.analysis.sites.len(),"limitations":current.analysis.limitations,
            "elapsed_ms":start.elapsed().as_millis()}),
        )
    }

    fn load(&mut self, receipt: &Receipt, scan: &Scan) -> Result<()> {
        let store = Store::read(&self.root, receipt)?;
        let msg = Load {
            op: "load",
            current: &store.current,
            previous: store.previous.as_ref(),
            files: &scan.files,
        };
        let _: Value = self.worker()?.request(&msg)?;
        self.active = Some(store);
        Ok(())
    }
    pub fn call(&mut self, tool: &str, args: &Value) -> Result<Value> {
        ensure!(args.is_object(), "Expected an arguments object");
        match tool {
            "index_status" => {
                ensure!(args == &json!({}), "index_status takes no arguments");
                return self.status(false);
            }
            "grai_index" => {
                ensure!(self.setup, "Server is read-only");
                ensure!(
                    args == &json!({"confirm":true}),
                    "Explicit indexing approval required"
                );
                return self.index(false, true);
            }
            _ => (),
        }
        let receipt = self
            .trust
            .load()?
            .context("Not indexed. Check index_status for setup instructions")?;
        let scan = self
            .root
            .scan_with_policy(&self.pool, Some(&receipt.policy))?;
        if scan.id != receipt.snapshot {
            self.forget();
            return Ok(
                json!({"error":"source_changed","stale":true,"next":"Wait for watch or request an approved sync. Check index_status."}),
            );
        }
        if self.active.as_ref().is_none_or(|s| s.digest != receipt.db) {
            self.load(&receipt, &scan)?;
        } else {
            let bytes = self
                .root
                .read(".grai/index.db", MAX_DB)?
                .context("Missing database")?;
            ensure!(
                digest(bytes) == receipt.db,
                "Index changed. Check local state and rebuild"
            );
        }
        let store = self.active.as_ref().context("Graph unavailable")?;
        let hits = if tool == "search" {
            let q = args["query"].as_str().context("Expected query string")?;
            ensure!(q.len() <= 4096, "Query too long");
            store.search(q)?
        } else {
            vec![]
        };
        let result: Value = self
            .worker()?
            .request(&json!({"op":"query","tool":tool,"args":args,"hits":hits}))?;
        ensure!(
            self.trust.load()?.is_some_and(|r| r.db == receipt.db),
            "Snapshot changed. Retry"
        );
        self.root.verify()?;
        if tool == "get_source" && result.get("error").is_none() {
            let row = &result["results"][0];
            let path = row["file"].as_str().context("Missing source file")?;
            let bytes = self.root.read(path, MAX_FILE)?.context("Source removed")?;
            ensure!(
                digest(bytes) == row["source_sha256"],
                "Source changed during read. Refresh and retry"
            );
        }
        Ok(result)
    }
}

fn changes(base: &Snapshot, scan: &Scan) -> Value {
    let added = scan
        .hashes
        .keys()
        .filter(|p| !base.hashes.contains_key(*p))
        .count();
    let removed = base
        .hashes
        .keys()
        .filter(|p| !scan.hashes.contains_key(*p))
        .count();
    let modified = scan
        .hashes
        .iter()
        .filter(|(p, h)| base.hashes.get(*p).is_some_and(|old| old != *h))
        .count();
    json!({"added":added,"modified":modified,"removed":removed})
}
