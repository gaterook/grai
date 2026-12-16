//! Test impact and result reuse. A negative reachability result alone can
//! postpone work, never certify a pass. The host owns execution and reports.
mod api;
mod graph;

use crate::{
    engine::Rejected,
    files::{Root, Scan, digest},
    store::{Snapshot, Store},
};
use anyhow::{Context, Result, ensure};
pub(crate) use api::schema;
use api::{Outcome, Request};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const PLAN: &str = "grai_test_plan";
pub(crate) const RECORD: &str = "grai_test_record";
const CACHE: &str = "test-results-v1.json";
const MAX_CACHE: usize = 32 * 1024 * 1024;
const VERSION: &str = "grai-test-plan/1";

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Passed,
    Failed,
    Error,
    Skipped,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    status: Status,
    duration_ms: Option<u64>,
    cacheable: bool,
    complete: bool,
    // These keys belong to this test's last actual run, even across many
    // intervening index refreshes and partial runs of *other* tests.
    context: String,
    inventory: String,
    snapshot: String,
    static_key: Option<String>,
    covered: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize, Default)]
struct History {
    revision: u64,
    entries: BTreeMap<String, Entry>,
}

fn hash(data: impl Serialize) -> Result<String> {
    Ok(digest(serde_json::to_vec(&data)?))
}

impl History {
    // A cache miss costs a run. A damaged file must never manufacture a hit.
    fn read(area: &Root) -> Result<(Self, String, bool)> {
        let Some(bytes) = area.read(CACHE, MAX_CACHE)? else {
            return Ok((Self::default(), String::new(), false));
        };
        let key = digest(&bytes);
        let parsed = serde_json::from_slice::<(String, Self)>(&bytes);
        if let Ok((checksum, history)) = parsed
            && checksum == hash((VERSION, area.identity()?, &history))?
        {
            return Ok((history, key, false));
        }
        Ok((Self::default(), key, true))
    }

    fn encode(&mut self, area: &Root) -> Result<Vec<u8>> {
        self.revision = self
            .revision
            .checked_add(1)
            .context("Test cache revision overflow")?;
        let checksum = hash((VERSION, area.identity()?, &*self))?;
        let bytes = serde_json::to_vec(&(checksum, self))?;
        ensure!(
            bytes.len() <= MAX_CACHE,
            "Test history exceeds 32 MiB. Clear the private test cache"
        );
        Ok(bytes)
    }
}

struct Plan<'a> {
    snapshot: &'a Snapshot,
    tests: BTreeMap<String, String>,
    // One digest per test source even when a runner lists thousands of cases.
    statics: BTreeMap<String, String>,
    recent: BTreeSet<String>,
    fallback: bool,
    skipped: usize,
    catalog: &'static str,
    context: String,
    inventory: String,
    key: String,
}

fn static_keys(
    snapshot: &Snapshot,
    tests: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>> {
    graph::dependencies(snapshot, tests)?
        .into_iter()
        .map(|(test, inputs)| {
            let pairs: Vec<_> = inputs
                .iter()
                .map(|path| (path, &snapshot.hashes[path]))
                .collect();
            Ok((test, hash(pairs)?))
        })
        .collect()
}

impl<'a> Plan<'a> {
    fn new(req: &Request, store: &'a Store, scan: &Scan, scope: &str) -> Result<Self> {
        let snapshot = &store.current;
        let tests = req.catalog(scan, snapshot)?;
        let context = hash((&req.context, &req.inputs))?;
        let inventory = hash((
            VERSION,
            &scan.policy,
            snapshot.hashes.keys().collect::<Vec<_>>(),
            req.tests.is_some(),
            &tests,
        ))?;
        // Retain the 0.4.0 fingerprint on Java-only checkouts. Changes in
        // module resolution or the TS analyzer can affect any TypeScript test.
        let inventory = if scan.files.iter().any(|f| crate::files::typescript(&f.path)) {
            hash((inventory, &scan.configs, crate::typescript::identity()))?
        } else {
            inventory
        };
        let mut fallback = snapshot.analysis.limitations.iter().any(|s| {
            s.starts_with("syntax_only")
                || matches!(
                    s.as_str(),
                    "ts_parse_errors"
                        | "ts_config_errors"
                        | "ts_config_inheritance_incomplete"
                        | "ts_unresolved_imports"
                        | "syntax_scan_incomplete"
                        | "java_parse_errors"
                        | "duplicate_type_declarations"
                        | "duplicate_signatures"
                )
        });
        let statics = static_keys(snapshot, &tests).unwrap_or_else(|_| {
            fallback = true;
            BTreeMap::new()
        });
        // Only for ordering a cold plan. A previous snapshot is not a baseline
        // for result reuse: it might never have been tested.
        let mut recent = BTreeSet::new();
        if let Some(old) = &store.previous
            && let Ok(keys) = static_keys(old, &tests)
        {
            for (file, stamp) in &statics {
                if keys.get(file) != Some(stamp) {
                    recent.insert(file.clone());
                }
            }
        }
        let key = hash((
            VERSION,
            scope,
            &snapshot.id,
            &context,
            &inventory,
            &statics,
            &recent,
            fallback,
        ))?;
        Ok(Self {
            snapshot,
            tests,
            statics,
            recent,
            fallback,
            skipped: scan.skipped,
            catalog: if req.tests.is_some() {
                "runner"
            } else {
                match crate::typescript::scope(scan) {
                    "indexed_java_sources" => "java_test_sources",
                    "indexed_typescript_sources" => "typescript_test_sources",
                    _ => "mixed_test_sources",
                }
            },
            context,
            inventory,
            key,
        })
    }

    fn id(&self, history_key: &str) -> String {
        digest(format!("{}:{}", self.key, history_key))
    }

    fn decision(
        &self,
        req: &Request,
        source: &str,
        prior: Option<&Entry>,
    ) -> (&'static str, &'static str) {
        if self.fallback {
            return ("run", "incomplete_graph");
        }
        if req.context.is_none() {
            return ("run", "preview_without_context");
        }
        let Some(prior) = prior else {
            return ("run", "not_recorded");
        };
        if prior.status != Status::Passed {
            return ("run", "previous_not_passed");
        }
        if !prior.cacheable {
            return ("run", "always_run");
        }
        if prior.context != self.context {
            return ("run", "context_or_external_input_changed");
        }
        if prior.inventory != self.inventory {
            return ("run", "inventory_changed");
        }
        if prior.static_key.as_ref() != self.statics.get(source) {
            return ("run", "static_dependency_changed");
        }
        if prior.covered.iter().any(|(path, hash)| {
            self.snapshot
                .hashes
                .get(path)
                .or_else(|| req.inputs.get(path))
                != Some(hash)
        }) {
            return ("run", "observed_input_changed");
        }
        if prior.snapshot == self.snapshot.id {
            return ("cached", "same_snapshot");
        }
        if prior.complete {
            return ("cached", "verified_inputs_unchanged");
        }
        if prior.static_key.is_none() && prior.covered.is_empty() {
            return ("run", "unknown_dependencies");
        }
        ("deferred", "no_known_impact")
    }

    fn page(&self, req: &Request, history: &History, key: &str, damaged: bool) -> Result<Value> {
        let plan_id = self.id(key);
        let cursor = |offset: usize| format!("{}.{offset}", digest(format!("{plan_id}:{offset}")));
        let start = if let Some(value) = &req.cursor {
            value
                .split_once('.')
                .and_then(|(_, s)| s.parse::<usize>().ok())
                .filter(|&n| n > 0 && n < self.tests.len() && cursor(n) == *value)
                .context(Rejected("Invalid or stale test cursor. Replan"))?
        } else {
            0
        };
        let mut counts = [0usize; 3];
        let mut saved = 0u64;
        let mut rows = Vec::with_capacity(self.tests.len());
        for (id, source) in &self.tests {
            let prior = history.entries.get(id);
            let (action, reason) = self.decision(req, source, prior);
            let rank = match action {
                "run" => 0,
                "deferred" => 1,
                _ => 2,
            };
            counts[rank] += 1;
            if action == "cached" {
                saved += prior.and_then(|p| p.duration_ms).unwrap_or_default();
            }
            let recent = self.recent.contains(source);
            let priority = match reason {
                "previous_not_passed" => 0,
                "static_dependency_changed" | "observed_input_changed" => 1,
                _ if recent => 2,
                _ => 3,
            };
            rows.push(((rank, priority, id), source, action, reason, recent, prior));
        }
        rows.sort_unstable_by_key(|r| r.0);
        let mut page = vec![];
        let mut bytes = 0;
        for ((_, _, id), source, action, reason, recent, prior) in
            rows.into_iter().skip(start).take(req.limit.unwrap_or(25))
        {
            let mut row = json!({"id":id,"action":action,"reason":reason});
            if id != source {
                row["source"] = json!(source)
            }
            if recent {
                row["changed_since_previous"] = json!(true)
            }
            if let Some(prev) = prior {
                row["last_status"] = json!(prev.status);
                row["duration_ms"] = json!(prev.duration_ms);
                if action == "cached" {
                    row["from_snapshot"] = json!(prev.snapshot)
                }
                if reason == "observed_input_changed" {
                    row["changed_input"] = json!(
                        prev.covered
                            .iter()
                            .find(|(file, sha)| self.snapshot.hashes.get(*file) != Some(*sha)
                                && req.inputs.get(*file) != Some(*sha))
                            .map(|(file, _)| file)
                    );
                }
            }
            bytes += serde_json::to_vec(&row)?.len();
            if !page.is_empty() && bytes > 24_000 {
                break;
            }
            page.push(row);
        }
        let end = start + page.len();
        let more = end < self.tests.len();
        let mut result = json!({
            "tool":PLAN,"schema":1,"snapshot":self.snapshot.id,"plan_id":plan_id,
            "indexed_sources_sha256":hash(&self.snapshot.hashes)?,
            "catalog":self.catalog,
            "preview":req.context.is_none(),"cache_damaged":damaged,
            "summary":{"total":self.tests.len(),"run":counts[0],"deferred":counts[1],"cached":counts[2],
            "cached_duration_ms":saved},
            "coverage":{"partial":true,"graph_fallback":self.fallback,"index_skipped":self.skipped,"limitations":self.snapshot.analysis.limitations},
            "results":page,"truncated":more,
            "next":if more {"Continue with cursor and the same inputs before execution."}
                else if self.tests.is_empty() {"No test sources found. Supply the runner test inventory or run the full suite."}
                else if req.context.is_none() {"Preview only. Use a runner context and replan before recording."}
                else {"Run selected checks outside MCP. Deferred tests are unverified. Keep full integration checks."}
        });
        if more {
            result["cursor"] = json!(cursor(end))
        }
        Ok(result)
    }

    fn entry(&self, req: &Request, outcome: Outcome) -> Result<(String, Entry)> {
        let source = self
            .tests
            .get(&outcome.id)
            .context(Rejected("Unknown test ID"))?;
        ensure!(
            outcome.duration_ms.is_none_or(|ms| ms <= 86_400_000)
                && (!outcome.complete || outcome.covered.as_ref().is_some_and(|c| !c.is_empty())),
            Rejected("Invalid duration or missing complete input list")
        );
        let paths = outcome.covered.unwrap_or_default();
        ensure!(paths.len() <= 1000, Rejected("Too many observed inputs"));
        let mut covered = BTreeMap::new();
        for path in paths {
            let fingerprint = self
                .snapshot
                .hashes
                .get(&path)
                .or_else(|| req.inputs.get(&path))
                .context(Rejected(
                    "Unknown covered input. Refresh the index or supply its digest",
                ))?;
            ensure!(
                covered.insert(path, fingerprint.clone()).is_none(),
                Rejected("Duplicate covered input")
            );
        }
        Ok((
            outcome.id,
            Entry {
                status: outcome.status,
                duration_ms: outcome.duration_ms,
                cacheable: outcome.cacheable.unwrap_or(true) && !self.fallback,
                complete: outcome.complete,
                context: self.context.clone(),
                inventory: self.inventory.clone(),
                snapshot: self.snapshot.id.clone(),
                static_key: self.statics.get(source).cloned(),
                covered,
            },
        ))
    }
}

pub(crate) fn handle(
    recording: bool,
    args: &Value,
    area: &Root,
    store: &Store,
    scan: &Scan,
    scope: &str,
    recheck: impl FnOnce() -> Result<()>,
) -> Result<Value> {
    let mut req = Request::parse(args, recording)?;
    let plan = Plan::new(&req, store, scan, scope)?;
    let (mut history, key, damaged) = History::read(area)?;
    let Some(results) = req.results.take() else {
        let page = plan.page(&req, &history, &key, damaged)?;
        recheck()?;
        return Ok(page);
    };
    ensure!(
        req.plan_id.as_deref() == Some(&plan.id(&key)),
        Rejected("Stale test plan. Refresh and replan before running tests")
    );
    let count = results.len();
    let mut ids = BTreeSet::new();
    for outcome in results {
        ensure!(
            ids.insert(outcome.id.clone()),
            Rejected("Duplicate test result")
        );
        let (id, entry) = plan.entry(&req, outcome)?;
        history.entries.insert(id, entry);
    }
    let bytes = history.encode(area)?;
    recheck()?;
    area.write(CACHE, &bytes)?;
    Ok(
        json!({"tool":RECORD,"schema":1,"recorded":count,"snapshot":plan.snapshot.id,
        "plan_id":plan.id(&digest(bytes))}),
    )
}
