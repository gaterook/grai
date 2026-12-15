use crate::{
    behavior,
    cache::{Graphs, Outcome},
    enrich,
    files::{Root, Scan, Source, digest},
    markdown,
    progress::Progress,
    store::{Analysis, Published, Receipt, Snapshot, Store, Trust},
    worker::Worker,
};
use anyhow::{Context, Result, ensure};
use rayon::{ThreadPool, prelude::*};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    path::Path,
    time::{Duration, Instant},
};

#[derive(Serialize)]
struct Load<'a> {
    op: &'a str,
    current: &'a Snapshot,
    previous: Option<&'a Snapshot>,
}
#[derive(Serialize)]
struct LocateSources<'a> {
    op: &'a str,
    files: &'a [Source],
}
#[derive(Serialize)]
struct Analyze<'a> {
    op: &'a str,
    threads: usize,
    files: &'a [Source],
}

enum Publication<'a> {
    Index {
        current: &'a Snapshot,
        old: Option<&'a Snapshot>,
        prior: Option<&'a rusqlite::Connection>,
        watch: bool,
        head: Option<String>,
        pool: &'a enrich::Pool,
        /// An explicit approval may replace a private `*` ignore policy.
        share: bool,
    },
    Batch {
        state: &'a mut Store,
        ids: &'a [&'a str],
        /// The verified image that `state` decoded and the stamp of its read.
        base: Option<(&'a [u8], crate::files::Stamp)>,
    },
}

// Task reads and queries share one immutable decoded image. Loading the
// corresponding Java graph is deferred until a query actually needs it.
struct ActiveStore {
    store: Store,
    db_stamp: Option<(crate::files::Stamp, std::time::Instant)>,
    java_loaded: bool,
    java_sources_loaded: bool,
    behavior: Option<behavior::Index>,
}

/// The bytes a save verified and the stamp of their read, the base of the
/// pages it writes.
type SaveBase = (crate::files::Stamp, Vec<u8>);

impl ActiveStore {
    /// Reads pass the bytes by value, so decoding frees them early.
    fn verified<D: AsRef<[u8]>>(
        previous: Option<Self>,
        bytes: D,
        receipt: &Receipt,
    ) -> Result<Self> {
        if let Some(active) = previous
            && active.store.digest == receipt.db
        {
            ensure!(
                digest(bytes) == receipt.db,
                "Index changed. Check local state and rebuild"
            );
            ensure!(
                active.store.current.id == receipt.snapshot,
                "Wrong graph version"
            );
            return Ok(active);
        }
        Ok(Self {
            store: Store::decode(bytes, receipt)?,
            db_stamp: None,
            java_loaded: false,
            java_sources_loaded: false,
            behavior: None,
        })
    }
}

/// A request refused before it read or changed cached state, or after that
/// state was restored: an invalid argument, an invalid or expired cursor or a
/// result over the caller's budget. A session keeps its Java worker, verified
/// image and scan cache. Never raise it after a write mutated a store.
#[derive(Debug)]
pub(crate) struct Rejected(pub &'static str);
impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Rejected {}
impl Rejected {
    /// Whether an error is a rejection: this marker anywhere in its chain, or
    /// worker items refused as invalid or bound to changed evidence before
    /// anything was written.
    pub(crate) fn marks(error: &anyhow::Error) -> bool {
        error.is::<Self>() || error.is::<enrich::InvalidItems>() || error.is::<enrich::Stale>()
    }
}

/// The watcher's regular pause between polls.
pub const POLL: Duration = Duration::from_secs(5);
/// The pause before a second poll confirms a source change.
const SETTLE: Duration = Duration::from_secs(2);
/// How often the watcher compares shared maps with the receipt.
const MAP_CHECK: Duration = Duration::from_secs(60);
/// The longest unchanged card stamps stand in for reading the cards.
const MAP_VERIFY: Duration = Duration::from_secs(600);
/// The longest pause before a refresh that failed is retried on the same input.
const MAX_PAUSE: Duration = Duration::from_secs(600);

/// The last failed automatic refresh. `input` identifies what it saw: the
/// listing and policy, the published database and the card stamps. `None`
/// marks a failure before that was known.
struct Failure {
    input: Option<String>,
    cause: String,
    count: u32,
    /// Unix seconds of the first failure in a row.
    since: u64,
    retry: Instant,
}

impl Failure {
    /// Whether to try again: the input changed or the pause is over.
    fn due(&self, key: &str, now: Instant) -> bool {
        self.input.as_deref() != Some(key) || now >= self.retry
    }
}

/// The verdict of the last full map check and the card stamps it saw.
struct MapCheck {
    stamps: String,
    matched: bool,
    at: Instant,
}

/// The pause after `count` failures on the same input: 5 seconds, doubling up
/// to 10 minutes.
fn backoff(count: u32) -> Duration {
    POLL.saturating_mul(1 << count.saturating_sub(1).min(16))
        .min(MAX_PAUSE)
}

/// One line of at most `limit` characters. Control and bidirectional
/// characters become spaces.
fn one_line(text: &str, limit: usize) -> String {
    text.chars()
        .take(limit)
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

pub struct Engine {
    root: Root,
    trust: Trust,
    pool: ThreadPool,
    threads: usize,
    worker: Option<Worker>,
    active: Option<ActiveStore>,
    scan_cache: Option<crate::files::ScanCache>,
    pub selection: Option<String>,
    /// Policies approved in this session: the selection's own and those the
    /// checkout remembered when it was approved. Without a session, every
    /// policy the checkout remembers is approved.
    approved: Option<Vec<String>>,
    pub setup: bool,
    pub watch: bool,
    last_map_check: std::time::Instant,
    /// The last failed automatic refresh, until a poll or an index succeeds or
    /// the watcher stops refreshing this index.
    failure: Option<Failure>,
    /// The input key of a source change that the latest poll saw, waiting for
    /// a second poll.
    settling: Option<String>,
    /// The latest map verdict. `None` means none yet and counts as current.
    maps: Option<MapCheck>,
}
impl Engine {
    pub fn new(path: &Path, threads: usize, setup: bool, watch: bool) -> Result<Self> {
        Self::from_root(Root::new(path)?, threads, setup, watch)
    }
    pub fn scope(&self) -> Result<String> {
        match &self.selection {
            Some(id) => Ok(id.clone()),
            None => self.root.identity(),
        }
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
            scan_cache: None,
            selection: None,
            approved: None,
            setup,
            watch,
            last_map_check: std::time::Instant::now(),
            failure: None,
            settling: None,
            maps: None,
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
        self.scan_cache = None;
    }
    /// Drops the worker and the verified image after a refresh or a failed
    /// poll. Keeps the scan stamps and the source identity, not source text.
    pub fn release(&mut self) {
        self.worker = None;
        self.active = None;
        if let Some(cache) = &mut self.scan_cache {
            cache.release();
        }
    }
    /// The pause before the next poll: shorter while a change settles.
    pub fn pause(&self) -> Duration {
        if self.settling.is_some() {
            SETTLE
        } else {
            POLL
        }
    }
    /// Whether the last automatic refresh failed and waits for a retry.
    pub fn failing(&self) -> bool {
        self.failure.is_some()
    }

    /// Whether this session's approval still covers the checkout's index.
    fn covers(&self, receipt: &Receipt) -> bool {
        self.approved
            .as_ref()
            .is_none_or(|set| set.contains(&receipt.policy))
    }

    /// Policies that can be indexed without a new approval.
    fn allowed(&self, receipt: &Receipt) -> Vec<String> {
        match &self.approved {
            Some(set) => set.clone(),
            None => receipt.policies(),
        }
    }

    pub fn status(&self, verify_cards: bool) -> Result<Value> {
        let receipt = self.trust.load()?;
        let scan = match self
            .root
            .scan_with_policy(&self.pool, self.approved.as_deref())
        {
            Err(e) if e.is::<crate::files::PolicyChanged>() => {
                let mut changed = json!({"schema":1,"version":env!("CARGO_PKG_VERSION"),"indexed":false,"policy_changed":true,
                    "watching":false,"watch_approved":false,"stale":true,"snapshot":receipt.as_ref().map(|r|&r.snapshot),
                    "next":"Review permissions and exclusions. Use grai_analyze to approve a new selection."});
                changed["worker_policy"] = enrich::policy::status();
                return Ok(changed);
            }
            result => result?,
        };
        let db = self.trust.database()?;
        let indexed = receipt
            .as_ref()
            .is_some_and(|r| db.as_ref().is_some_and(|d| digest(d) == r.db));
        let stale = indexed && receipt.as_ref().is_some_and(|r| r.source() != scan.id);
        let policy_changed = receipt
            .as_ref()
            .is_some_and(|r| !self.allowed(r).contains(&scan.policy));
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
        } else if self.failure.is_some() {
            "Auto-update failed. Report watch_failure.cause. The watcher retries after sources, exclusions or maps change, or after retry_in_s seconds. Fix the cause or call grai_index with confirm=true to retry now."
        } else {
            "Ready for local graph queries."
        };
        if verify_cards {
            ensure!(
                indexed || db.is_none(),
                "Unverified database. Review local state and use grai rebuild"
            );
            ensure!(indexed && !stale, "Index missing or stale. Run grai sync");
            markdown::check(
                &self.root,
                receipt.as_ref().context("No index")?,
                &self.pool,
            )?;
            // The layout check below expects every card published.
            markdown::refuse_held(receipt.as_ref().context("No index")?)?;
        }
        let mut response = json!({"schema":1,"database_path":self.trust.database_path(),"storage":"user_private",
            "legacy_database_present":self.root.path.join(".grai/index.db").symlink_metadata().is_ok(),"description_language":scan.language,"project":self.root.path.file_name().and_then(|s|s.to_str()),"indexed":indexed,"stale":stale,
            "version":env!("CARGO_PKG_VERSION"),"source_bytes":scan.files.iter().map(|s|s.text.len()).sum::<usize>(),
            "remote_requests":false, "model_spend_usd":0, "watch_approved":!policy_changed && receipt.as_ref().is_some_and(|r|r.watch),
            "snapshot":receipt.as_ref().filter(|_|indexed).map(|r|&r.snapshot),"files":scan.files.len(),"skipped":scan.skipped,"skipped_by_reason":scan.skipped_by_reason,
            "threads":self.threads,"watching":watching,"watch_error":self.failure.is_some(),"policy_changed":policy_changed,"next":action,
            "maps":".grai/src/","root_index":".grai/_index.grai"});
        if let Some(failure) = &self.failure {
            let left = failure.retry.saturating_duration_since(Instant::now());
            response["watch_failure"] = json!({"cause":failure.cause,"failures":failure.count,"since":failure.since,
                "retry_in_s":left.as_secs() + u64::from(left.subsec_nanos() > 0)});
        }
        name_skipped(&mut response, &scan);
        response["worker_policy"] = enrich::policy::status();
        // Held cards come after setup, selection, staleness and a failed
        // automatic refresh, and replace only the plain ready text.
        if indexed
            && let Some(receipt) = receipt.as_ref()
            && let Some(held) = markdown::held_report(receipt)
        {
            if response["next"] == "Ready for local graph queries." {
                response["next"] = json!(markdown::held_advice(receipt));
            }
            response["held_cards"] = held;
        }
        if indexed {
            let receipt = receipt.as_ref().context("No receipt")?;
            // Only graph statistics are reusable. Always scan sources and verify
            // the database digest, permissions and current watch state above.
            let cached = receipt
                .status_cache
                .as_ref()
                .filter(|_| !verify_cards && !stale && !policy_changed);
            let summary = if let Some(cache) = cached
                && cache["checksum"]
                    == summary_checksum(
                        &receipt.db,
                        &receipt.snapshot,
                        &scan.id,
                        scan.drafting,
                        &cache["summary"],
                    )?
                && let Ok(summary) =
                    serde_json::from_value::<GraphSummary>(cache["summary"].clone())
            {
                response["changes"] = json!({"added":0,"modified":0,"removed":0});
                summary
            } else {
                let state = Store::decode(db.context("No database")?, receipt)?;
                if verify_cards {
                    markdown::verify_layout(&self.root, &scan, &state.current, receipt)?;
                }
                response["changes"] = changes(&state.current, &scan);
                GraphSummary::new(&state.current, state.previous.as_ref(), scan.drafting)
            };
            response["source_snapshot"] = json!(scan.id);
            if self.trust.has_progress().unwrap_or(false) {
                response["progress_path"] =
                    json!(self.trust.database_path().with_file_name("progress.html"));
            }
            response["enrichment"] = summary.enrichment;
            response["scip"] = summary.scip;
            response["symbols"] = json!(summary.symbols);
            response["sites"] = json!(summary.sites);
            response["resolution"] = json!(summary.resolution);
            response["previous"] = summary.previous;
            response["limitations"] = json!(summary.limitations);
        }
        Ok(response)
    }
    /// Finishes a publication that an error interrupted after it saved its
    /// pending receipt, so a session never waits for a manual sync. Recovery
    /// keeps only the two images this account prepared. It needs the writer
    /// lock, so a publication still running elsewhere is left alone and the
    /// next read reports it. CLI status and check only report the state.
    pub fn resume(&self) -> Result<()> {
        if self.trust.interrupted()?
            && let Ok(_lock) = self.root.lock()
        {
            self.trust.recover(&self.root, false)?;
        }
        Ok(())
    }
    /// Revokes the stored watch approval. Connected servers stop automatic
    /// refreshes and outstanding worker saves until a new approved selection.
    /// A checkout without a receipt is never locked or written.
    pub fn unwatch(&self) -> Result<Value> {
        let mut revoked = false;
        if self.trust.interrupted()? || self.trust.load()?.is_some_and(|r| r.watch) {
            let _lock = self.root.lock()?;
            let r = self.trust.recover(&self.root, false)?;
            if r.watch {
                self.trust.save(&Receipt { watch: false, ..r })?;
                revoked = true;
            }
        }
        Ok(json!({"watching":false,"watch_approved":false,"revoked":revoked}))
    }
    /// The one refresh entry point of the watcher and of worker requests
    /// that find stale source. It keeps the scan stamps, and the next map
    /// check starts from the new publication.
    fn refresh(&mut self) -> Result<()> {
        self.index(false, false)?;
        self.last_map_check = Instant::now();
        self.maps = None;
        self.release();
        Ok(())
    }
    /// Whether this process refreshes the receipt's checkout by itself.
    fn refreshes(&self, r: &Receipt) -> bool {
        self.setup && self.watch && r.watch && self.covers(r)
    }
    /// One watcher step. A failure is remembered with the input it saw and
    /// retried when that input changes or after a growing pause. Exclusion
    /// changes are not failures: status reports them as policy_changed.
    pub fn poll(&mut self) -> Result<()> {
        if !self.watch || !self.setup {
            return Ok(());
        }
        let mut input = None;
        let result = self.watch_step(&mut input);
        if let Err(e) = &result {
            if e.is::<crate::files::PolicyChanged>() {
                // The watcher waits for a new approval, so nothing retries.
                self.failure = None;
            } else {
                self.fail(input, e);
            }
            self.settling = None;
            self.release();
        }
        result
    }

    fn watch_step(&mut self, input: &mut Option<String>) -> Result<()> {
        // Only the latest poll can keep a change waiting for a second poll.
        let settling = self.settling.take();
        self.resume()?;
        let Some(r) = self.trust.load()?.filter(|r| r.watch && self.covers(r)) else {
            // Nothing retries a failure for an index this watcher no longer refreshes.
            self.failure = None;
            return Ok(());
        };
        let allowed = self.allowed(&r);
        let inputs = self.root.inputs(&allowed)?;
        // A pull can contain only descriptions. Bound map verification
        // separately from the much more frequent Java source checks.
        let now = Instant::now();
        if now.duration_since(self.last_map_check) >= MAP_CHECK {
            self.last_map_check = now;
            self.check_maps(&r);
        }
        let key = self.input_key(&inputs, &r)?;
        if self.failure.as_ref().is_some_and(|f| !f.due(&key, now)) {
            return Ok(());
        }
        let drafting = inputs.drafting();
        let source = self
            .root
            .source_id(&self.pool, inputs, &mut self.scan_cache);
        // This includes a switch edit that outdated only the status hint.
        let stale = !self.trust.database_path().try_exists()?
            || match &source {
                Ok(id) => outdated(&r, id, drafting)?,
                Err(_) => true,
            };
        if !stale && self.maps.as_ref().is_none_or(|m| m.matched) {
            self.failure = None;
            return Ok(());
        }
        // Act on a source change only when a second poll sees the same input,
        // so a burst of saves or a checkout is analyzed once.
        if stale && settling.as_ref() != Some(&key) {
            self.settling = Some(key);
            return Ok(());
        }
        *input = Some(key);
        source?;
        self.refresh()
    }

    /// What a refresh sees: the listing and policy, the published database
    /// and the card stamps of the latest map check.
    fn input_key(&self, inputs: &crate::files::Inputs, r: &Receipt) -> Result<String> {
        Ok(digest(serde_json::to_vec(&(
            inputs.digest()?,
            &r.db,
            self.maps.as_ref().map(|m| &m.stamps),
        ))?))
    }

    /// Refreshes stale source at once for a waiting worker request, without
    /// the watcher's settle pause. A refresh that failed on the same input is
    /// not run again before its retry time: the request gets a retry hint.
    /// A failure is remembered like one of the watcher's.
    fn refresh_now(&mut self) -> Result<()> {
        let r = self
            .trust
            .load()?
            .context("Select and index a project first")?;
        let inputs = self.root.inputs(&self.allowed(&r))?;
        let key = self.input_key(&inputs, &r)?;
        let now = Instant::now();
        if let Some(failure) = &self.failure
            && !failure.due(&key, now)
        {
            // Nothing entered cached state yet, so the session keeps it.
            let left = failure.retry.saturating_duration_since(now);
            let seconds = left.as_secs() + u64::from(left.subsec_nanos() > 0);
            return Err(anyhow::Error::new(Rejected("Automatic refresh failed")).context(
                format!("Automatic refresh failed on this source. Retry in {seconds} s, or report index_status watch_failure"),
            ));
        }
        let result = self.refresh();
        if let Err(e) = &result {
            if !e.is::<crate::files::PolicyChanged>() {
                self.fail(Some(key), e);
            }
            self.settling = None;
            self.release();
        }
        result
    }

    /// Compares shared maps with the receipt. Unchanged and reliable card
    /// stamps keep a failed verdict, and a matching one for MAP_VERIFY.
    /// Otherwise every card is read and hashed.
    fn check_maps(&mut self, receipt: &Receipt) {
        let now = Instant::now();
        let stamps = markdown::stamps(&self.root, receipt);
        if let (Ok((stamps, true)), Some(last)) = (&stamps, &self.maps)
            && last.stamps == *stamps
            && (!last.matched || now.duration_since(last.at) < MAP_VERIFY)
        {
            return;
        }
        self.maps = Some(MapCheck {
            stamps: stamps.map(|(stamps, _)| stamps).unwrap_or_default(),
            matched: markdown::check(&self.root, receipt, &self.pool).is_ok(),
            at: now,
        });
    }

    fn fail(&mut self, input: Option<String>, e: &anyhow::Error) {
        let now = Instant::now();
        let (count, since) = match &self.failure {
            Some(last) => (last.count.saturating_add(1), last.since),
            None => (
                1,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs()),
            ),
        };
        let retry = if input.is_some() {
            now + backoff(count)
        } else {
            now
        };
        self.failure = Some(Failure {
            input,
            cause: one_line(&e.to_string(), 300),
            count,
            since,
            retry,
        });
    }
    pub fn export(&self, dry_run: bool) -> Result<Value> {
        let _lock = (!dry_run).then(|| self.root.lock()).transpose()?;
        let receipt = self.trust.load()?.context("Index the project first")?;
        let scan = self.root.scan(&self.pool)?;
        ensure!(scan.id == receipt.source(), "Index is stale. Run grai sync");
        let state = Store::read(&self.trust, &receipt)?;
        let mut cards = markdown::cards(&scan, &state.current)?;
        // Held cards and their evidence stay untouched, as in sync.
        let held = markdown::held_paths(&receipt);
        cards.retain(|p, _| !held.contains(p.as_str()));
        markdown::keep_root(&self.root, &receipt, &mut cards)?;
        if !dry_run {
            markdown::preserve_conflicts(&self.root, &receipt, &cards)?;
        }
        let (writes, drops) = markdown::plan(&self.root, &receipt, &cards, &self.pool)?;
        ensure!(
            receipt.map_format == markdown::MAP_FORMAT,
            "Older map format. Run grai sync to regenerate the shared maps"
        );
        ensure!(
            drops.is_empty()
                && cards
                    .iter()
                    .all(|(p, body)| receipt.outputs.get(p) == Some(&digest(body))),
            "Map format changed. Run grai rebuild"
        );
        if dry_run {
            let mut result =
                json!({"dry_run":true,"would_write":writes,"snapshot":state.current.id});
            card_report(&mut result, &receipt, None);
            return Ok(result);
        }
        for p in &writes {
            markdown::guard(&self.root, &receipt, p)?;
            self.root.write(p, cards[p].as_bytes())?;
        }
        let mut result =
            json!({"maps_written":markdown::map_count(&writes),"snapshot":state.current.id});
        card_report(&mut result, &receipt, None);
        Ok(result)
    }
    pub fn index(&mut self, force: bool, approval: bool) -> Result<Value> {
        self.index_with(force, approval, None, false)
    }

    pub fn index_with(
        &mut self,
        force: bool,
        approval: bool,
        import: Option<(&Path, &Path, &str)>,
        dry_run: bool,
    ) -> Result<Value> {
        let mut result = self.build_index(force, approval, import, dry_run)?;
        result["database_path"] = json!(self.trust.database_path());
        result["storage"] = json!("user_private");
        result["legacy_database_present"] = json!(
            self.root
                .path
                .join(".grai/index.db")
                .symlink_metadata()
                .is_ok()
        );
        Ok(result)
    }

    fn build_index(
        &mut self,
        force: bool,
        approval: bool,
        import: Option<(&Path, &Path, &str)>,
        dry_run: bool,
    ) -> Result<Value> {
        let start = std::time::Instant::now();
        let _lock = (!dry_run).then(|| self.root.lock()).transpose()?;
        let mut receipt = if dry_run || !approval {
            self.trust.load()?.unwrap_or_default()
        } else {
            self.trust.recover(&self.root, force)?
        };
        ensure!(
            approval || self.covers(&receipt),
            "Approval changed. Select the project again"
        );
        ensure!(
            approval || (!receipt.db.is_empty() && (!self.watch || receipt.watch)),
            "Indexing or watch approval missing. Request a new project selection"
        );
        let mut progress = Progress::start(&self.trust, !dry_run, None);
        let allowed = self.allowed(&receipt);
        let scan = self
            .root
            .scan_with_policy(&self.pool, (!approval).then_some(allowed.as_slice()))?;
        progress.scan(&scan);
        self.active = None;
        self.scan_cache = None;
        if approval && self.selection.is_some() {
            let earlier = receipt.policies().into_iter().filter(|p| p != &scan.policy);
            let set = std::iter::once(scan.policy.clone()).chain(earlier);
            self.approved = Some(set.take(crate::store::MAX_POLICIES).collect());
        }
        // Only an approval in a watching process grants automatic refreshes.
        // CLI refreshes and watcher refreshes keep the stored grant, and
        // `grai unwatch` revokes it.
        let watch = (approval && self.watch) || receipt.watch;
        // A branch switch carries descriptions of identical code to the new
        // branch. On the same branch, a changed card is authoritative.
        let head = crate::workspace::head(&self.root.path);
        let switched = !force && head.is_some() && receipt.head.is_some() && head != receipt.head;
        let mut pool = if force {
            enrich::Pool::default()
        } else {
            self.trust.pool()
        };
        let before = if force {
            None
        } else if let Some(bytes) = self.trust.database()? {
            ensure!(
                !receipt.db.is_empty(),
                "Found an unverified private index. Review and use the CLI rebuild command"
            );
            Some(Store::decode(bytes, &receipt)?)
        } else {
            None
        };
        let recoverable =
            !force && before.is_none() && !receipt.db.is_empty() && receipt.policy == scan.policy;
        let backup = if recoverable {
            self.trust.backup(&receipt)?
        } else {
            None
        };
        ensure!(
            !scan.files.is_empty() || before.is_some() || recoverable,
            "No eligible Java source files in this project"
        );
        let changed = before.as_ref().map(|state| changes(&state.current, &scan));
        let mut graph_cache = None;
        let mut imported = None;
        let (current, old, prior_db) = if import.is_none()
            && before.as_ref().is_some_and(|_| receipt.source() == scan.id)
        {
            progress.stage(2., "Checking existing maps");
            let mut state = before.context("Missing active snapshot")?;
            let mut restored = false;
            let (update, remove) = if receipt.status_cache.is_some()
                && markdown::check(&self.root, &receipt, &self.pool).is_ok()
                // An explicit sync retries held cards, which covers an upgrade
                // or a fix that left both files unchanged.
                && !(approval && !receipt.held.is_empty())
            {
                (Vec::new(), Vec::new())
            } else {
                let r = enrich::shared::restore(
                    &self.root,
                    &scan,
                    &mut state.current,
                    &mut receipt,
                    false,
                    switched,
                )?;
                // A new, released or changed hold is published and saved.
                restored = r.cards > 0 || r.held_changed;
                pool.forget(&r.removed);
                imported = Some(r);
                enrich::fill(&scan, &mut state.current, &pool)?;
                pool.settle(&scan, &state.current)?;
                let cards = markdown::cards(&scan, &state.current)?;
                markdown::plan(&self.root, &receipt, &cards, &self.pool)?
            };
            if dry_run {
                let mut result = json!({"dry_run":true,"files":scan.files.len(),"skipped":scan.skipped,"snapshot":state.current.id,
                    "scip":state.current.scip,"would_write":update,"would_remove":remove,"enrichment":enrich::status(&state.current, scan.drafting)});
                name_skipped(&mut result, &scan);
                card_report(&mut result, &receipt, imported.as_ref());
                result["estimate"] = enrich::estimate(&scan, &state.current, &Default::default());
                return Ok(result);
            }
            if receipt.map_format == markdown::MAP_FORMAT
                && !restored
                && update.is_empty()
                && remove.is_empty()
                && state.current_image()?
                && (state.current.descriptions.is_empty()
                    || behavior::compatible(&state.conn, &scan)?)
            {
                let shared = self.root.prepare_maps(approval)?;
                let backup = self.trust.refresh_backup(&receipt, &state.current)?;
                // An edit of the description switches changes no source or
                // map, only the status hint, which the refresh renews.
                let checksum = |summary: &Value| {
                    summary_checksum(
                        &receipt.db,
                        &receipt.snapshot,
                        &scan.id,
                        scan.drafting,
                        summary,
                    )
                };
                let status_cache = match &receipt.status_cache {
                    Some(cache) if cache["checksum"] != checksum(&cache["summary"])? => {
                        let summary = serde_json::to_value(GraphSummary::new(
                            &state.current,
                            state.previous.as_ref(),
                            scan.drafting,
                        ))?;
                        Some(json!({"checksum":checksum(&summary)?,"summary":summary}))
                    }
                    cache => cache.clone(),
                };
                if watch != receipt.watch
                    || head != receipt.head
                    || status_cache != receipt.status_cache
                    || backup.is_some()
                {
                    self.trust.save(&Receipt {
                        watch,
                        head,
                        status_cache,
                        backup: backup.or_else(|| receipt.backup.clone()),
                        ..receipt.clone()
                    })?;
                }
                self.failure = None;
                self.settling = None;
                let mut result = json!({"indexed":true,"snapshot":state.current.id,"scip":state.current.scip,"files":scan.files.len(),"unchanged":true,"maps_written":0,"watching":watch,"threads":self.threads,"changes":changed,"skipped":scan.skipped,
                    "enrichment":enrich::status(&state.current, scan.drafting),"symbols":state.current.analysis.symbols.len(),"sites":state.current.analysis.sites.len(),"limitations":state.current.analysis.limitations});
                if shared {
                    result["maps_sharing_enabled"] = json!(true);
                }
                name_skipped(&mut result, &scan);
                card_report(&mut result, &receipt, imported.as_ref());
                // This process refreshes only while it watches. The stored
                // grant is reported separately because CLI refreshes keep it.
                result["watching"] = json!(watch && self.watch);
                result["watch_approved"] = json!(watch);
                result["estimate"] = enrich::estimate(&scan, &state.current, &Default::default());
                return Ok(progress.finish(result));
            }
            (state.current, state.previous, Some(state.conn))
        } else {
            let prior = before.filter(|_| receipt.policy == scan.policy);
            let (mut analysis, outcome) = self.analysis(&scan, force, dry_run, &mut progress)?;
            graph_cache = Some(outcome.name());
            if scan.skipped > 0 {
                analysis.limitations.push("some_files_skipped".into());
            }
            analysis.limitations.push("static_analysis_only".into());
            let scip = if let Some((artifact, manifest, pin)) = import {
                let proof = crate::scip::apply(&scan, &mut analysis, artifact, manifest, pin)?;
                ensure!(
                    proof["verified"] == true && proof["source_snapshot"] == scan.id,
                    "SCIP provenance mismatch"
                );
                Some(proof)
            } else {
                None
            };
            let id = match &scip {
                Some(proof) => digest(serde_json::to_vec(&(&scan.id, proof))?),
                None => scan.id.clone(),
            };
            let mut current = Snapshot {
                id,
                scip,
                hashes: scan.hashes.clone(),
                analysis,
                descriptions: Default::default(),
            };
            enrich::reconcile(
                &scan,
                &mut current,
                prior.as_ref().map(|s| &s.current),
                backup.as_ref(),
            )?;
            let r = enrich::shared::restore(
                &self.root,
                &scan,
                &mut current,
                &mut receipt,
                force || (prior.is_none() && backup.is_none()),
                switched,
            )?;
            pool.forget(&r.removed);
            if !force {
                enrich::fill(&scan, &mut current, &pool)?;
            }
            if let Some(previous) = &prior {
                pool.retire(&previous.current, &current, &r.removed);
            }
            pool.settle(&scan, &current)?;
            imported = Some(r);
            let (old, prior_db) = prior.map_or((None, None), |s| {
                let old = if scan.skipped != 0 {
                    None
                } else if s.current.id == current.id {
                    s.previous
                } else {
                    Some(s.current)
                };
                (old, Some(s.conn))
            });
            (current, old, prior_db)
        };
        if dry_run {
            let cards = markdown::cards(&scan, &current)?;
            let (writes, remove) = markdown::plan(&self.root, &receipt, &cards, &self.pool)?;
            let mut result = json!({"dry_run":true,"files":scan.files.len(),"skipped":scan.skipped,"snapshot":current.id,
                "scip":current.scip,"would_write":writes,"would_remove":remove,"enrichment":enrich::status(&current, scan.drafting),"graph_cache":graph_cache});
            name_skipped(&mut result, &scan);
            card_report(&mut result, &receipt, imported.as_ref());
            result["estimate"] = enrich::estimate(&scan, &current, &Default::default());
            return Ok(result);
        }
        let (written, removed, shared) = self.publish(
            &receipt,
            &scan,
            Publication::Index {
                current: &current,
                old: old.as_ref(),
                prior: prior_db.as_ref(),
                watch,
                head,
                pool: &pool,
                share: approval,
            },
            &mut progress,
        )?;
        let mut result = json!({"indexed":true,"snapshot":current.id,"scip":current.scip,"previous":old.map(|s|s.id),"files":scan.files.len(),"skipped":scan.skipped,"threads":self.threads,
            "maps_written":written,"maps_removed":removed,"enrichment":enrich::status(&current, scan.drafting),"changes":changed,"watching":watch,"root_index":".grai/_index.grai",
            "symbols":current.analysis.symbols.len(),"sites":current.analysis.sites.len(),"limitations":current.analysis.limitations,
            "graph_cache":graph_cache,"elapsed_ms":start.elapsed().as_millis()});
        if shared {
            result["maps_sharing_enabled"] = json!(true);
        }
        name_skipped(&mut result, &scan);
        card_report(&mut result, &receipt, imported.as_ref());
        result["watching"] = json!(watch && self.watch);
        result["watch_approved"] = json!(watch);
        result["estimate"] = enrich::estimate(&scan, &current, &Default::default());
        Ok(progress.finish(result))
    }

    /// The Java analysis of a scan. A tree analyzed before, on any branch or
    /// in any checkout, comes from the content-keyed cache without Java. A
    /// rebuild always analyzes again, and a dry run keeps nothing.
    fn analysis(
        &mut self,
        scan: &Scan,
        force: bool,
        dry_run: bool,
        progress: &mut Progress,
    ) -> Result<(Analysis, Outcome)> {
        let graphs = self.trust.graphs(!dry_run).ok().flatten();
        if !force && let Some(graphs) = &graphs {
            let analyzer = match &self.worker {
                Some(worker) => worker.identity.clone(),
                None => crate::worker::identity().ok(),
            };
            let cached = analyzer
                .and_then(|a| graphs.load(&Graphs::key(&a, &scan.id)))
                .and_then(|raw| serde_json::from_slice(&raw).ok());
            if let Some(analysis) = cached {
                progress.stage(
                    2.,
                    &format!("Reusing the analysis of {} Java files", scan.files.len()),
                );
                return Ok((analysis, Outcome::Hit));
            }
        }
        progress.stage(
            2.,
            &format!(
                "Analyzing {} Java files with {} workers",
                scan.files.len(),
                self.threads
            ),
        );
        let msg = Analyze {
            op: "analyze",
            threads: self.threads,
            files: &scan.files,
        };
        let worker = self.worker()?;
        let raw = worker.request_bytes(&msg)?;
        let analysis = serde_json::from_slice(&raw).context("Invalid Java worker response")?;
        let outcome = match (&graphs, &worker.identity) {
            // A full disk or a concurrent writer costs only a later analysis.
            (Some(graphs), Some(analyzer)) if !dry_run => {
                match graphs.store(&Graphs::key(analyzer, &scan.id), &raw) {
                    Ok(true) => Outcome::Stored,
                    _ => Outcome::Missed,
                }
            }
            _ => Outcome::Off,
        };
        Ok((analysis, outcome))
    }

    // Both analysis and host submissions go through the same guarded publication.
    // The caller holds the worktree writer lock through the final receipt update.
    fn publish(
        &mut self,
        receipt: &Receipt,
        scan: &Scan,
        publication: Publication<'_>,
        progress: &mut Progress,
    ) -> Result<(usize, usize, bool)> {
        let batch = matches!(&publication, Publication::Batch { .. });
        let (ids, base) = match &publication {
            Publication::Batch { ids, base, .. } => (Some(*ids), *base),
            Publication::Index { .. } => (None, None),
        };
        let share = matches!(&publication, Publication::Index { share: true, .. });
        progress.stage(3., "Rendering Markdown maps");
        // A new image is hashed once. A batch borrows its bytes from the
        // in-memory database instead of copying them.
        let owned;
        let borrowed;
        let (current, old, watch, cards, db, db_hash, kept) = match publication {
            Publication::Index {
                current,
                old,
                prior,
                watch,
                head,
                pool,
                share: _,
            } => {
                let cards = markdown::cards(scan, current)?;
                progress.stage(4., "Building the private SQLite index");
                owned = Store::image(scan, current, old, prior, &self.pool, Some(progress))?;
                let db_hash = digest(&owned);
                (
                    current,
                    old,
                    watch,
                    cards,
                    owned.as_slice(),
                    db_hash,
                    Some((head, pool)),
                )
            }
            Publication::Batch { state, ids, .. } => {
                let cards = markdown::batch_cards(scan, &state.current, ids)?;
                progress.stage(4., "Updating the description and search indexes");
                state.batch_image(scan, ids, &self.pool, Some(progress))?;
                let Published {
                    bytes,
                    current,
                    previous,
                    digest: slot,
                } = state.published()?;
                let db_hash = digest(&*bytes);
                // This private copy is reusable only after the entire publication succeeds.
                slot.clone_from(&db_hash);
                borrowed = bytes;
                (
                    current,
                    previous,
                    receipt.watch,
                    cards,
                    &*borrowed,
                    db_hash,
                    None,
                )
            }
        };
        // A group save appends its descriptions to the backup log.
        let (backup, backup_state) = self.trust.plan_backup(receipt, current, ids)?;
        let summary = serde_json::to_value(GraphSummary::new(current, old, scan.drafting))?;
        let checksum = summary_checksum(&db_hash, &current.id, &scan.id, scan.drafting, &summary)?;
        let mut outputs = if batch {
            receipt.outputs.clone()
        } else {
            Default::default()
        };
        let held = markdown::held_paths(receipt);
        outputs.extend(
            cards
                .iter()
                .filter(|(p, _)| !held.contains(p.as_str()))
                .map(|(p, s)| (p.clone(), digest(s))),
        );
        let next = Receipt {
            map_format: markdown::MAP_FORMAT,
            status_cache: Some(json!({"checksum":checksum,"summary":summary})),
            backup: Some(backup_state),
            pending: None,
            snapshot: current.id.clone(),
            source_snapshot: (current.id != scan.id).then(|| scan.id.clone()),
            db: db_hash,
            watch,
            policy: scan.policy.clone(),
            // A submission writes cards for the branch checked out now.
            head: kept.as_ref().map_or_else(
                || crate::workspace::head(&self.root.path),
                |(head, _)| head.clone(),
            ),
            approved: receipt
                .policies()
                .into_iter()
                .filter(|p| p != &scan.policy)
                .take(crate::store::MAX_POLICIES - 1)
                .collect(),
            outputs,
            held: receipt.held.clone(),
        };
        next.encode()?;
        self.trust.check_destinations(&backup)?;
        ensure!(
            self.root
                .scan_with_policy(&self.pool, Some(std::slice::from_ref(&scan.policy)))?
                .id
                == scan.id,
            "Sources changed during indexing. Retry after edits settle"
        );
        ensure!(
            self.trust.load()?.unwrap_or_default().db == receipt.db,
            "Concurrent publication detected. Retry"
        );
        let (update, remove) = if batch {
            markdown::batch_plan(&self.root, receipt, &cards, &self.pool)?
        } else {
            markdown::plan(&self.root, receipt, &cards, &self.pool)?
        };
        let shared = self.root.prepare_maps(share)?;
        // Readers refuse a torn publication. An explicitly approved sync can
        // recover a crash on either side of the atomic database replacement.
        self.trust.save_pending(&Receipt {
            pending: Some(Box::new(next.clone())),
            ..receipt.clone()
        })?;
        // Only independent cards run concurrently. The root index and receipt
        // remain publication markers and follow the completed database write.
        let root = &self.root;
        for (i, batch) in update.chunks(512).enumerate() {
            let written = i * 512;
            progress.stage(
                5. + written as f64 / update.len() as f64,
                &format!("Publishing maps · {written} of {}", update.len()),
            );
            self.pool.install(|| {
                batch
                    .par_iter()
                    .filter(|p| p.as_str() != ".grai/_index.grai")
                    .try_for_each(|p| {
                        markdown::guard(root, receipt, p)?;
                        root.write(p, cards[p].as_bytes())
                    })
            })?;
        }
        for p in &remove {
            markdown::guard(&self.root, receipt, p)?;
            self.root.remove_card(p)?;
        }
        self.trust.publish_data(db, &backup, base)?;
        if let Some((_, pool)) = kept {
            self.trust.save_pool(pool)?;
        }
        if update.iter().any(|p| p == ".grai/_index.grai") {
            markdown::guard(&self.root, receipt, ".grai/_index.grai")?;
            self.root
                .write(".grai/_index.grai", cards[".grai/_index.grai"].as_bytes())?;
        }
        self.trust.save(&next)?;
        self.active = None;
        self.failure = None;
        self.settling = None;
        Ok((
            markdown::map_count(&update),
            markdown::map_count(&remove),
            shared,
        ))
    }

    pub fn submit(&mut self, args: &Value, dry_run: bool) -> Result<Value> {
        self.enrichment(args, true, dry_run, enrich::Tasks::Page, None)
    }
    pub fn tasks(&mut self, args: &Value, mode: enrich::Tasks) -> Result<Value> {
        self.enrichment(args, false, false, mode, None)
    }
    /// Saves one direct worker group. The session token proves membership,
    /// so each declaration is bound to its fingerprint and file digest
    /// instead of the snapshot the run started on.
    pub fn save_group(
        &mut self,
        args: &Value,
        bound: &[enrich::Bound],
        dry_run: bool,
    ) -> Result<Value> {
        self.enrichment(args, true, dry_run, enrich::Tasks::Page, Some(bound))
    }
    fn enrichment(
        &mut self,
        args: &Value,
        write: bool,
        dry_run: bool,
        mode: enrich::Tasks,
        bound: Option<&[enrich::Bound]>,
    ) -> Result<Value> {
        ensure!(!write || self.setup, "Server is read-only");
        ensure!(
            !write || args["confirm"] == true,
            "Confirm enrichment before writing"
        );
        // Checked again before writing, but first here: a refused worker
        // model returns before the lock, the scan and the verified image.
        if write {
            enrich::worker_model(args)?;
        }
        // Direct worker requests bypass Engine::call.
        self.resume()?;
        if let Some(value) = self.enrich_now(args, write, dry_run, mode, bound)? {
            return Ok(value);
        }
        // A watching session refreshes stale source once, so a worker never
        // waits for the next poll or the settle pause. A refresh that failed
        // on the same input answers with its retry time instead of running
        // again. The lock of enrich_now is released here.
        self.refresh_now()?;
        self.enrich_now(args, write, dry_run, mode, bound)?
            .context("Source changed. Refresh before requesting new tasks")
    }
    /// None when the source changed and this session refreshes by itself.
    fn enrich_now(
        &mut self,
        args: &Value,
        write: bool,
        dry_run: bool,
        mode: enrich::Tasks,
        bound: Option<&[enrich::Bound]>,
    ) -> Result<Option<Value>> {
        let _lock = (write && !dry_run).then(|| self.root.lock()).transpose()?;
        let receipt = self
            .trust
            .load()?
            .context("Select and index a project first")?;
        ensure!(
            self.covers(&receipt),
            "Approval changed. Select the project again"
        );
        ensure!(
            !self.watch || receipt.watch,
            "Watch approval revoked. Select the project again"
        );
        let scan = self
            .root
            .scan_with_policy(&self.pool, Some(&self.allowed(&receipt)))?;
        if scan.id != receipt.source() && self.refreshes(&receipt) {
            return Ok(None);
        }
        ensure!(
            scan.id == receipt.source(),
            "Source changed. Refresh before requesting new tasks"
        );
        ensure!(
            !write || receipt.map_format == markdown::MAP_FORMAT,
            "Run grai sync before submitting to older maps"
        );
        // Only a save keeps the verified bytes, to find the pages it changes.
        let (mut active, base) = self.take_store(&receipt, write && !dry_run)?;
        let state = &mut active.store;
        let scope = self.scope()?;
        if !write {
            let mut tasks = enrich::tasks(&scan, &state.current, args, Some(&scope), mode)?;
            ensure!(
                self.trust
                    .load()?
                    .is_some_and(|r| r.db == receipt.db && r.watch == receipt.watch),
                "Index changed while reading tasks. Retry"
            );
            self.root.verify()?;
            tasks["enrichment"] = enrich::status(&state.current, scan.drafting);
            self.active = Some(active);
            return Ok(Some(tasks));
        }
        let previous = enrich::status(&state.current, scan.drafting);
        let ids: Vec<_> = args["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| row["id"].as_str())
            .filter(|id| !state.current.descriptions.contains_key(*id))
            .collect();
        let accepted = enrich::submit(&scan, &mut state.current, args, Some(&scope), bound)?;
        if dry_run {
            return Ok(Some(
                json!({"dry_run":true,"would_accept":accepted,"snapshot":state.current.id}),
            ));
        }
        // An invalid batch must not replace even the private progress view.
        let mut progress = Progress::start(&self.trust, true, Some(previous));
        progress.scan(&scan);
        progress.stage(2., &format!("Validated {accepted} new descriptions"));
        let written = if accepted > 0 {
            self.publish(
                &receipt,
                &scan,
                Publication::Batch {
                    state,
                    ids: &ids,
                    base: base
                        .as_ref()
                        .map(|(stamp, bytes)| (bytes.as_slice(), *stamp)),
                },
                &mut progress,
            )?
            .0
        } else {
            0
        };
        let result = progress.finish(
            json!({"snapshot":state.current.id, "accepted":accepted,"maps_written":written,
            "files":scan.files.len(),"skipped":scan.skipped,"limitations":state.current.analysis.limitations,
            "enrichment":enrich::status(&state.current, scan.drafting)}),
        );
        if accepted > 0 {
            active.db_stamp = None;
            active.java_loaded = false;
            active.java_sources_loaded = false;
            active.behavior = None;
        }
        self.active = Some(active);
        Ok(Some(result))
    }

    // Reopen and authenticate the private image on every use. Only successful
    // reads return it to the cache. Failed or unpublished writes cannot leak.
    // With `keep`, the verified bytes return with the stamp of their read.
    // Otherwise decoding frees them.
    fn take_store(
        &mut self,
        receipt: &Receipt,
        keep: bool,
    ) -> Result<(ActiveStore, Option<SaveBase>)> {
        let previous = self.active.take();
        let (stamp, bytes) = self
            .trust
            .stamped_database()?
            .context("Missing private index.db. Analyze the project to recreate it")?;
        if keep {
            let active = ActiveStore::verified(previous, &bytes, receipt)?;
            return Ok((active, Some((stamp, bytes))));
        }
        Ok((ActiveStore::verified(previous, bytes, receipt)?, None))
    }

    // Only immutable graph reads can reuse verified bytes. Enrichment, status
    // and publication continue to authenticate the full on-disk image.
    fn query_store(&mut self, receipt: &Receipt) -> Result<ActiveStore> {
        let previous = self.active.take();
        let cached = previous
            .as_ref()
            .filter(|a| a.store.digest == receipt.db && a.store.current.id == receipt.snapshot)
            .and_then(|a| a.db_stamp)
            .filter(|(_, checked)| checked.elapsed() < crate::files::RECHECK)
            .map(|(stamp, _)| stamp);
        let (stamp, image) = self.trust.query_database(cached)?;
        if let Some(bytes) = image {
            let mut active = ActiveStore::verified(previous, bytes, receipt)?;
            active.db_stamp = Some((stamp, std::time::Instant::now()));
            Ok(active)
        } else {
            previous.context("Missing cached index")
        }
    }

    fn load(&mut self, store: &Store) -> Result<()> {
        let msg = Load {
            op: "load",
            current: &store.current,
            previous: store.previous.as_ref(),
        };
        let _: Value = self.worker()?.request(&msg)?;
        Ok(())
    }
    pub fn call(&mut self, tool: &str, args: &Value) -> Result<Value> {
        ensure!(args.is_object(), Rejected("Expected an arguments object"));
        self.resume()?;
        match tool {
            "grai_tasks" => return self.tasks(args, enrich::Tasks::Page),
            "grai_submit" => return self.submit(args, false),
            "index_status" => {
                ensure!(
                    args == &json!({}),
                    Rejected("index_status takes no arguments")
                );
                return self.status(false);
            }
            "grai_index" => {
                ensure!(self.setup, Rejected("Server is read-only"));
                ensure!(
                    args == &json!({"confirm":true}),
                    Rejected("Explicit indexing approval required")
                );
                return self.index(false, true);
            }
            _ => (),
        }
        // Check every argument before reading cached state, so a rejected
        // request keeps the worker, the verified image and the scan cache.
        let phrases = (tool == "locate" && args["mode"] != "code")
            .then(|| behavior::phrases(args))
            .transpose()?;
        let query = if matches!(tool, "search" | "locate") {
            let q = args["query"]
                .as_str()
                .context(Rejected("Expected query string"))?;
            ensure!(q.chars().count() <= 4096, Rejected("Query too long"));
            Some(q)
        } else {
            None
        };
        let receipt = self
            .trust
            .load()?
            .context("Not indexed. Check index_status for setup instructions")?;
        ensure!(
            self.covers(&receipt),
            "Approval changed. Select the project again"
        );
        let allowed = self.allowed(&receipt);
        let scan = self
            .root
            .query_scan(&self.pool, &allowed, &mut self.scan_cache)?;
        let mut active = self.query_store(&receipt)?;
        if scan.id != receipt.source() {
            let delta = changes(&active.store.current, &scan);
            // The image still matches the receipt. Keep it and the worker.
            self.active = Some(active);
            let watching = self.watch && receipt.watch && self.failure.is_none();
            let next = if watching {
                "Wait for the watcher and check index_status."
            } else {
                "Refresh the approved index before retrying."
            };
            return Ok(
                json!({"error":"source_changed","stale":true,"changes":delta,"watching":watching,"next":next}),
            );
        }
        let store = &active.store;
        if !active.java_loaded {
            self.load(store)?;
            active.java_loaded = true;
        }
        let ranking = if let Some(phrases) = phrases {
            Some(behavior::query(
                &mut active.behavior,
                store,
                &scan,
                args,
                phrases,
            )?)
        } else {
            None
        };
        let behavior = ranking.as_ref().and_then(|r| r.behavior.as_ref());
        // Search and every locate mode except behavior consult code. The query
        // was checked before any cached state was read.
        let code = tool == "search" || tool == "locate" && args["mode"] != "behavior";
        let hits = match query {
            Some(q) if code => store.search(q, args)?,
            _ => vec![],
        };
        // Code and auto locate scan literals. Cache their source image until the
        // next graph load. All get_source reads go through Root in this process.
        if tool == "locate" && code && !active.java_sources_loaded {
            let _: Value = self.worker()?.request(&LocateSources {
                op: "sources",
                files: &scan.files,
            })?;
            active.java_sources_loaded = true;
        }
        let enriched = !store.current.descriptions.is_empty();
        let mut request = json!({"op":"query","tool":tool,"args":args,"hits":hits});
        // The worker decodes an optional JSON object. Omit the field on the code path.
        if let Some(value) = behavior {
            request["behavior"] = value.clone();
        }
        let mut result: Value = self.worker()?.request(&request)?;
        if tool == "get_source" && result.get("error").is_none() {
            crate::source::attach(&self.root, &store.current, &mut result);
        }
        ensure!(
            self.trust.load()?.is_some_and(|r| r.db == receipt.db),
            "Snapshot changed. Retry"
        );
        self.root.verify()?;
        if enriched && result.get("error").is_none() {
            result["freshness"] = json!({"descriptions":"mixed"});
        }
        if let Some(ranking) = ranking
            && result.get("error").is_none()
        {
            result["freshness"]["vectors"] = json!(ranking.freshness);
            if let Some(fallback) = ranking.fallback {
                result["limitations"]
                    .as_array_mut()
                    .context("Expected query limitations")?
                    .push(json!(fallback));
            }
        }
        self.active = Some(active);
        Ok(result)
    }
}

#[derive(Serialize, serde::Deserialize)]
struct GraphSummary {
    enrichment: Value,
    scip: Value,
    symbols: usize,
    sites: usize,
    resolution: std::collections::BTreeMap<String, usize>,
    previous: Value,
    limitations: Vec<String>,
}

impl GraphSummary {
    fn new(current: &Snapshot, previous: Option<&Snapshot>, drafting: enrich::Drafting) -> Self {
        let mut resolution = std::collections::BTreeMap::new();
        for site in &current.analysis.sites {
            *resolution.entry(site.resolution.as_str()).or_insert(0usize) += 1;
        }
        Self {
            enrichment: enrich::status(current, drafting),
            scip: json!(current.scip),
            symbols: current.analysis.symbols.len(),
            sites: current.analysis.sites.len(),
            resolution: resolution
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
            previous: json!(previous.map(|s| &s.id)),
            limitations: current.analysis.limitations.clone(),
        }
    }
}

// Bind the hint to the exact published image, including enrichment-only
// updates that retain the same source and graph identifiers. The description
// switches change neither, so they are bound too.
fn summary_checksum(
    db: &str,
    snapshot: &str,
    source: &str,
    drafting: enrich::Drafting,
    summary: &Value,
) -> Result<String> {
    Ok(digest(serde_json::to_vec(&(
        "status-v2",
        db,
        snapshot,
        source,
        drafting,
        summary,
    ))?))
}

/// Names the skipped files a user can fix, when there are any.
fn name_skipped(result: &mut Value, scan: &Scan) {
    if !scan.skipped_files.is_empty() {
        result["skipped_files"] = json!(scan.skipped_files);
    }
}

/// Whether a watcher refreshes: the source changed, or an edit of the
/// description switches outdated the stored status hint. Status never writes,
/// so until a refresh renews the hint every status read decodes the store.
fn outdated(receipt: &Receipt, source: &str, drafting: enrich::Drafting) -> Result<bool> {
    if source != receipt.source() {
        return Ok(true);
    }
    Ok(match &receipt.status_cache {
        Some(cache) => {
            cache["checksum"]
                != summary_checksum(
                    &receipt.db,
                    &receipt.snapshot,
                    source,
                    drafting,
                    &cache["summary"],
                )?
        }
        None => false,
    })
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

/// Adds held cards and, when cards changed on disk, what their import did.
/// `removed` counts descriptions a card on the same branch dropped.
fn card_report(result: &mut Value, receipt: &Receipt, restored: Option<&enrich::shared::Restored>) {
    if let Some(held) = markdown::held_report(receipt) {
        result["held_cards"] = held;
    }
    if let Some(r) = restored.filter(|r| r.cards > 0) {
        result["card_import"] =
            json!({"cards":r.cards,"descriptions":r.descriptions,"removed":r.dropped});
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_tasks_recheck_bytes_and_invalidate_java_on_a_new_image() -> Result<()> {
        let scan = Scan {
            files: vec![],
            hashes: Default::default(),
            id: "same-source".into(),
            skipped: 0,
            skipped_by_reason: Default::default(),
            policy: "test".into(),
            language: "en".into(),
            vectors: false,
            skipped_files: vec![],
            drafting: Default::default(),
        };
        let mut graph: Snapshot = serde_json::from_value(json!({
            "id":scan.id, "hashes":{},
            "analysis":{"symbols":[],"sites":[],"relations":[],"limitations":[]}
        }))?;
        let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
        let image = Store::image(&scan, &graph, None, None, &pool, None)?;
        let mut receipt = Receipt {
            db: digest(&image),
            snapshot: graph.id.clone(),
            ..Receipt::default()
        };
        let mut cached = ActiveStore::verified(None, image.clone(), &receipt)?;
        assert!(!cached.java_loaded);
        cached.java_loaded = true;
        let warm = ActiveStore::verified(Some(cached), image.clone(), &receipt)?;
        assert!(warm.java_loaded);
        let mut changed = image.clone();
        changed[0] ^= 1;
        assert!(ActiveStore::verified(Some(warm), changed, &receipt).is_err());

        let mut cached = ActiveStore::verified(None, image, &receipt)?;
        cached.java_loaded = true;
        graph.analysis.limitations.push("changed".into());
        let replacement = Store::image(&scan, &graph, None, None, &pool, None)?;
        receipt.db = digest(&replacement);
        let fresh = ActiveStore::verified(Some(cached), replacement.clone(), &receipt)?;
        assert!(!fresh.java_loaded);
        assert_eq!(fresh.store.current.analysis.limitations, ["changed"]);
        receipt.snapshot = "wrong-snapshot".into();
        assert!(ActiveStore::verified(Some(fresh), replacement, &receipt).is_err());
        Ok(())
    }

    #[test]
    fn backoff_doubles_from_poll_to_ten_minutes() {
        let seconds = |count| backoff(count).as_secs();
        assert_eq!(
            (1..=8).map(seconds).collect::<Vec<_>>(),
            [5, 10, 20, 40, 80, 160, 320, 600]
        );
        assert_eq!(seconds(0), 5);
        assert_eq!(seconds(u32::MAX), 600);
    }

    #[test]
    fn failures_retry_on_new_input_or_after_the_pause() {
        let now = Instant::now();
        let failure = |input: Option<&str>| Failure {
            input: input.map(str::to_owned),
            cause: "Indexing already in progress".into(),
            count: 2,
            since: 0,
            retry: now + Duration::from_secs(10),
        };
        let same = failure(Some("a"));
        assert!(!same.due("a", now));
        assert!(!same.due("a", now + Duration::from_secs(9)));
        assert!(same.due("a", now + Duration::from_secs(10)));
        assert!(same.due("b", now));
        assert!(failure(None).due("a", now));
    }

    #[test]
    fn failure_causes_stay_on_one_line() {
        assert_eq!(
            one_line("Map conflict\nin \u{202e}x\u{2066}y\r", 300),
            "Map conflict in  x y "
        );
        let long = "ä".repeat(400);
        let line = one_line(&long, 300);
        assert_eq!(line.chars().count(), 300);
        assert!(line.chars().all(|c| c == 'ä'));
    }

    #[test]
    fn watcher_failures_back_off_and_end_with_the_watch() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let project = tempfile::tempdir()?;
        let home = tempfile::tempdir()?;
        for dir in [&project, &home] {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        std::fs::write(project.path().join("A.java"), "class A {}")?;
        let mut engine = Engine::new(project.path(), 1, true, true)?;
        engine.trust = Trust::in_home(&engine.root, home.path())?;
        let mut receipt = Receipt {
            policy: engine.root.scan(&engine.pool)?.policy,
            snapshot: "published".into(),
            watch: true,
            ..Receipt::default()
        };
        engine.trust.save(&receipt)?;
        // Without its database the index is stale: a refresh waits for a second poll.
        engine.poll()?;
        assert_eq!(engine.pause(), SETTLE);
        let input = engine.settling.take();
        let blocked = anyhow::anyhow!("Indexing already in progress");
        engine.fail(input.clone(), &blocked);
        // The failed input is left alone until its pause ends.
        engine.poll()?;
        assert_eq!(engine.pause(), POLL);
        engine.fail(input, &blocked);
        let failure = engine.failure.as_ref().context("No failure")?;
        let left = failure.retry.saturating_duration_since(Instant::now());
        assert_eq!(failure.count, 2);
        assert!(
            left > Duration::from_secs(9) && left <= Duration::from_secs(10),
            "{left:?}"
        );
        // When the watcher stops refreshing this index, nothing retries an
        // earlier failure and a change no longer waits for a second poll.
        let saved = home
            .path()
            .canonicalize()?
            .join(format!(".grai/{}.json", engine.root.identity()?));
        for end in [
            "watch revoked",
            "receipt removed",
            "not approved",
            "exclusions",
        ] {
            receipt.watch = true;
            engine.trust.save(&receipt)?;
            engine.approved = None;
            engine.fail(Some("an earlier input".into()), &blocked);
            engine.poll()?;
            assert!(engine.failing() && engine.pause() == SETTLE, "{end}");
            match end {
                "watch revoked" => {
                    receipt.watch = false;
                    engine.trust.save(&receipt)?;
                }
                "receipt removed" => std::fs::remove_file(&saved)?,
                "not approved" => engine.approved = Some(vec![]),
                _ => std::fs::write(project.path().join(".graiignore"), "B.java\n")?,
            }
            let changed = engine
                .poll()
                .is_err_and(|e| e.is::<crate::files::PolicyChanged>());
            assert_eq!(changed, end == "exclusions");
            assert!(!engine.failing(), "{end}");
            assert_eq!(engine.pause(), POLL, "{end}");
        }
        Ok(())
    }

    #[test]
    fn worker_refreshes_skip_the_settle_but_wait_for_a_failed_input() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let project = tempfile::tempdir()?;
        let home = tempfile::tempdir()?;
        for dir in [&project, &home] {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        std::fs::write(project.path().join("A.java"), "class A {}")?;
        let mut engine = Engine::new(project.path(), 1, true, true)?;
        engine.trust = Trust::in_home(&engine.root, home.path())?;
        engine.trust.save(&Receipt {
            policy: engine.root.scan(&engine.pool)?.policy,
            snapshot: "published".into(),
            watch: true,
            ..Receipt::default()
        })?;
        // The watcher waits for a second poll, then its refresh fails.
        engine.poll()?;
        let input = engine.settling.take();
        assert!(input.is_some());
        engine.fail(input, &anyhow::anyhow!("Indexing already in progress"));
        // A worker request on the same input waits for the retry instead of
        // analyzing again, and keeps the session's warm state.
        let hint = engine.refresh_now().unwrap_err();
        assert!(Rejected::marks(&hint), "{hint}");
        assert!(
            hint.to_string()
                .starts_with("Automatic refresh failed on this source. Retry in "),
            "{hint}"
        );
        assert_eq!(engine.failure.as_ref().map(|f| f.count), Some(1));
        // After a failure on another input it refreshes at once, without a
        // settle pause, and remembers its own failure with its input.
        engine.fail(Some("an earlier input".into()), &anyhow::anyhow!("Earlier"));
        let _lock = engine.root.lock()?;
        let error = engine.refresh_now().unwrap_err();
        assert!(!Rejected::marks(&error), "{error}");
        assert!(error.to_string().contains("in progress"), "{error}");
        let failure = engine.failure.as_ref().context("No failure")?;
        assert_eq!(failure.count, 3);
        assert_ne!(failure.input.as_deref(), Some("an earlier input"));
        assert_eq!(engine.pause(), POLL);
        let hint = engine.refresh_now().unwrap_err();
        assert!(Rejected::marks(&hint), "{hint}");
        Ok(())
    }

    #[test]
    fn reads_free_the_image_while_decoding_and_only_saves_keep_it() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let project = tempfile::tempdir()?;
        let home = tempfile::tempdir()?;
        for dir in [&project, &home] {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        std::fs::write(project.path().join("A.java"), "class A {}")?;
        let mut engine = Engine::new(project.path(), 1, false, false)?;
        engine.trust = Trust::in_home(&engine.root, home.path())?;
        let scan = engine.root.scan(&engine.pool)?;
        let graph: Snapshot = serde_json::from_value(json!({
            "id":scan.id, "hashes":{},
            "analysis":{"symbols":[],"sites":[],"relations":[],"limitations":[]}
        }))?;
        let image = Store::image(&scan, &graph, None, None, &engine.pool, None)?;
        let backup = crate::store::BackupWrite::Replace(b"{}".to_vec());
        engine.trust.publish_data(&image, &backup, None)?;
        let receipt = Receipt {
            db: digest(&image),
            snapshot: graph.id.clone(),
            policy: scan.policy.clone(),
            ..Receipt::default()
        };
        engine.trust.save(&receipt)?;
        // Each decode records whether it freed the caller's bytes before it
        // decoded the graphs, so a read never holds the image twice.
        let decodes = || crate::store::DECODES.with(|freed| freed.take());
        decodes();
        Store::read(&engine.trust, &receipt)?;
        assert_eq!(decodes(), [true]);
        assert!(engine.status(false)?["indexed"] == true);
        assert_eq!(decodes(), [true]);
        engine.query_store(&receipt)?;
        assert_eq!(decodes(), [true]);
        let (_, kept) = engine.take_store(&receipt, false)?;
        assert!(kept.is_none());
        assert_eq!(decodes(), [true]);
        // Only a save keeps the verified bytes, as the base of its page diff.
        let (_, kept) = engine.take_store(&receipt, true)?;
        assert_eq!(kept.map(|(_, bytes)| bytes), Some(image));
        assert_eq!(decodes(), [false]);
        Ok(())
    }

    #[test]
    fn a_group_save_flushes_only_its_database_and_final_receipt_through_the_cache() -> Result<()> {
        use crate::files::Durability::{self, Commit, Ordered};
        use std::os::unix::fs::PermissionsExt;
        let scratch = tempfile::tempdir()?;
        let top = scratch.path().canonicalize()?;
        let (project, home) = (top.join("project"), top.join("home"));
        for dir in [&top, &project, &home] {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let source = "class A { void m() { m(); } }\n";
        std::fs::write(project.join("A.java"), source)?;
        let mut engine = Engine::new(&project, 2, true, false)?;
        engine.trust = Trust::in_home(&engine.root, &home)?;
        let scan = engine.root.scan(&engine.pool)?;
        let symbol = |id: &str, kind: &str| {
            json!({"id":id,"kind":kind,"name":id,"signature":id,"file":"A.java","startLine":1,"endLine":1,
                "startByte":0,"endByte":source.len() - 1,"parent":"","test":false,"entry":false,"summary":""})
        };
        let graph: Snapshot = serde_json::from_value(json!({
            "id":scan.id, "hashes":{"A.java": digest(source)},
            "analysis":{"symbols":[symbol("A", "type"), symbol("A#m()", "method")],
                "sites":[],"relations":[],"limitations":[]}
        }))?;
        let mut progress = Progress::start(&engine.trust, true, None);
        let first = Receipt {
            policy: scan.policy.clone(),
            ..Receipt::default()
        };
        let pool = enrich::Pool::default();
        let index = Publication::Index {
            current: &graph,
            old: None,
            prior: None,
            watch: false,
            head: None,
            pool: &pool,
            share: false,
        };
        engine.publish(&first, &scan, index, &mut progress)?;
        let receipt = engine.trust.load()?.context("Missing receipt")?;
        // A group save of one description through the engine's publication.
        let (mut active, base) = engine.take_store(&receipt, true)?;
        let description = serde_json::from_value(json!({
            "owner":"A#m()","fingerprint":"f","summary":"Repeats itself.","model":"m","host":"codex",
            "links":{},"cache_key":"k","evidence":{"schema":"java-v2","language":"en","purpose":null,
                "unknown":[],"facts":[{"text":"Repeats itself.","lines":[1],"sites":[]}]}
        }))?;
        active
            .store
            .current
            .descriptions
            .insert("A#m()".into(), description);
        let mut progress = Progress::start(&engine.trust, true, Some(json!({})));
        crate::files::watch_flushes(&top);
        let batch = Publication::Batch {
            state: &mut active.store,
            ids: &["A#m()"],
            base: base
                .as_ref()
                .map(|(stamp, bytes)| (bytes.as_slice(), *stamp)),
        };
        engine.publish(&receipt, &scan, batch, &mut progress)?;
        // Progress views are never flushed. The pending receipt, the cards
        // and the description record are ordered before the database image,
        // the root index after it, and only the image and the final receipt
        // pass through the drive cache. Pool threads write the cards.
        let mut flushed: Vec<(String, Durability)> = crate::files::flushed(&top)
            .into_iter()
            .filter(|(_, durability)| *durability != Durability::View)
            .map(|(path, durability)| {
                (
                    path.strip_prefix(&top).unwrap().display().to_string(),
                    durability,
                )
            })
            .collect();
        if let Some(cards) = flushed.get_mut(1..3) {
            cards.sort_by(|a, b| a.0.cmp(&b.0));
        }
        let key = engine.root.identity()?;
        let (saved, area) = (
            format!("home/.grai/{key}.json"),
            format!("home/.grai/db/{key}"),
        );
        let expected = [
            (saved.clone(), Ordered),
            ("project/.grai/evidence/A.java.json".into(), Ordered),
            ("project/.grai/src/A.java.grai".into(), Ordered),
            (format!("{area}/descriptions.log"), Ordered),
            (format!("{area}/index.db"), Commit),
            ("project/.grai/_index.grai".into(), Ordered),
            (saved, Commit),
        ];
        assert_eq!(flushed, expected);
        Ok(())
    }
}
