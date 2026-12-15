//! Evidence and validation for optional, host-provided Java descriptions.
mod file;
pub mod shared;
use crate::{
    files::{SENSITIVE, Scan, Source, digest},
    store::{Site, Snapshot, Symbol},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::LazyLock,
};

pub(crate) const SCHEMA: &str = "java-v2";
pub(crate) const TASK_BUDGET: usize = 59 * 1024;
const MAX_LINKS: usize = 32;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Description {
    pub owner: String,
    pub fingerprint: String,
    pub summary: String,
    pub model: String,
    pub host: String,
    pub links: BTreeMap<usize, String>,
    pub evidence: Proof,
    pub cache_key: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub text: String,
    pub lines: Vec<u32>,
    pub sites: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub schema: String,
    pub language: String,
    pub facts: Vec<Claim>,
    pub purpose: Option<Claim>,
    pub unknown: Vec<String>,
}

pub(crate) fn eligible(s: &Symbol) -> bool {
    s.kind == "type"
        || (s.kind == "method"
            && s.name != "<lambda>"
            && !s.summary.starts_with("Synthetic record accessor."))
}

pub fn status(graph: &Snapshot) -> Value {
    let eligible = graph
        .analysis
        .symbols
        .iter()
        .filter(|s| eligible(s))
        .count();
    let completed = graph.descriptions.len();
    let links: usize = graph.descriptions.values().map(|d| d.links.len()).sum();
    json!({"eligible":eligible,"completed":completed,"pending":eligible.saturating_sub(completed),
           "links":links,"parallelism":5})
}

struct Catalog<'a> {
    files: HashMap<&'a str, &'a Source>,
    symbols: HashMap<&'a str, &'a Symbol>,
    calls: HashMap<&'a str, Vec<&'a Site>>,
    hashes: HashMap<&'a str, String>,
    language: &'a str,
}

struct Evidence<'a> {
    fingerprint: String,
    links: Vec<ResolvedCall<'a>>,
    links_truncated: bool,
}

// The private DB and backups use one integer per call. Keep the existing key
// for unique starts. For chains, the high word carries the nonzero end byte.
// Both offsets fit in a Java int (see MAX_FILE); QueryGraph uses the same key.
pub(crate) fn link_key(start: usize, end: Option<usize>) -> usize {
    start | (end.unwrap_or_default() << u32::BITS)
}

/// Calls, constructions and method references are the sites a description can
/// explain. QueryGraph.linkable selects the same operations for the same keys.
pub(crate) fn linkable(op: &str) -> bool {
    matches!(op, "CALL" | "CONSTRUCT" | "REFERENCE")
}

pub(crate) struct ResolvedCall<'a> {
    pub site: &'a Site,
    pub target: &'a Symbol,
    shared_start: bool,
}

impl ResolvedCall<'_> {
    fn key_at(&self, start: usize) -> usize {
        let end = self
            .shared_start
            .then(|| start + (self.site.end_byte - self.site.start_byte));
        link_key(start, end)
    }

    pub fn key(&self) -> usize {
        self.key_at(self.site.start_byte)
    }

    pub fn site_id(&self, owner: &Symbol) -> String {
        let start = self.site.start_byte - owner.start_byte;
        if self.shared_start {
            format!("s{start}_{}", self.site.end_byte - owner.start_byte)
        } else {
            format!("s{start}")
        }
    }
}

// JavaFacts orders sites by start and end. Count collisions
// before filtering resolution: an unresolved sibling still shares the start.
pub(crate) fn resolved_calls<'a>(
    owner: &Symbol,
    sites: &[&'a Site],
    symbols: &HashMap<&str, &'a Symbol>,
) -> impl Iterator<Item = ResolvedCall<'a>> {
    sites
        .chunk_by(|a, b| a.start_byte == b.start_byte)
        .flat_map(move |group| {
            group
                .chunk_by(|a, b| a.end_byte == b.end_byte)
                .filter_map(move |span| {
                    let [site] = span else { return None };
                    let target = *symbols.get(site.target.as_deref()?)?;
                    if site.resolution != "resolved"
                        || site.candidates.len() > 1
                        || site.candidates.first().is_some_and(|id| id != &target.id)
                        || site.start_byte < owner.start_byte
                        || site.start_byte >= site.end_byte
                        || site.end_byte > owner.end_byte
                    {
                        return None;
                    }
                    Some(ResolvedCall {
                        site,
                        target,
                        shared_start: group.len() > 1,
                    })
                })
        })
}

impl<'a> Catalog<'a> {
    fn new(scan: &'a Scan, graph: &'a Snapshot) -> Result<Self> {
        ensure!(
            scan.id
                == graph
                    .scip
                    .as_ref()
                    .and_then(|p| p["source_snapshot"].as_str())
                    .unwrap_or(&graph.id),
            "Index is stale. Synchronize before enrichment"
        );
        let mut calls: HashMap<&str, Vec<&Site>> = HashMap::new();
        for p in &graph.analysis.sites {
            if linkable(&p.op) {
                calls.entry(&p.owner).or_default().push(p);
            }
        }
        Ok(Self {
            files: scan.files.iter().map(|s| (s.path.as_str(), s)).collect(),
            symbols: graph
                .analysis
                .symbols
                .iter()
                .map(|s| (s.id.as_str(), s))
                .collect(),
            calls,
            hashes: HashMap::new(),
            language: &scan.language,
        })
    }

    fn source(&self, s: &Symbol) -> Result<&'a str> {
        self.files
            .get(s.file.as_str())
            .and_then(|f| f.text.get(s.start_byte..s.end_byte))
            .context("Missing declaration evidence")
    }

    fn hash(&mut self, s: &'a Symbol) -> Result<String> {
        if let Some(value) = self.hashes.get(s.id.as_str()) {
            return Ok(value.clone());
        }
        let value = digest(self.source(s)?);
        self.hashes.insert(&s.id, value.clone());
        Ok(value)
    }

    fn evidence(&mut self, s: &'a Symbol) -> Result<Evidence<'a>> {
        let sites = self.calls.get(s.id.as_str()).map_or(&[][..], Vec::as_slice);
        let mut links = Vec::new();
        let mut links_truncated = false;
        let mut bytes = 0;
        for call in resolved_calls(s, sites, &self.symbols) {
            bytes += call.target.signature.len();
            if links.len() == MAX_LINKS || bytes > 8192 {
                links_truncated = true;
                break;
            }
            links.push(call);
        }
        // Only relative offsets and direct target evidence matter. Hashing a
        // whole file here would discard unchanged work on every unrelated edit.
        let mut context = Vec::with_capacity(links.len());
        for call in &links {
            let (p, t) = (call.site, call.target);
            context.push((
                call.key_at(p.start_byte - s.start_byte),
                p.end_byte - s.start_byte,
                &p.op,
                &p.dispatch,
                &p.condition,
                &t.id,
                &t.signature,
                self.hash(t)?,
            ));
        }
        let fingerprint = digest(serde_json::to_vec(&(
            SCHEMA,
            self.language,
            &s.file,
            &s.kind,
            &s.signature,
            self.hash(s)?,
            context,
            links_truncated,
        ))?);
        Ok(Evidence {
            fingerprint,
            links,
            links_truncated,
        })
    }
}

#[derive(Deserialize)]
pub struct Backup {
    symbols: Vec<Symbol>,
    descriptions: BTreeMap<String, Description>,
}

pub fn backup(graph: &Snapshot) -> Result<Vec<u8>> {
    #[derive(Serialize)]
    struct Saved<'a> {
        symbols: Vec<&'a Symbol>,
        descriptions: &'a BTreeMap<String, Description>,
    }
    Ok(serde_json::to_vec(&Saved {
        symbols: graph
            .analysis
            .symbols
            .iter()
            .filter(|s| graph.descriptions.contains_key(&s.id))
            .collect(),
        descriptions: &graph.descriptions,
    })?)
}

/// Descriptions whose code left the current snapshot, keyed by the
/// fingerprint of that code. When the same code returns, on this branch or
/// another, its description returns with it.
#[derive(Serialize, Deserialize, Default)]
pub struct Pool {
    format: u32,
    generation: u64,
    entries: BTreeMap<String, Kept>,
}

#[derive(Serialize, Deserialize)]
struct Kept {
    line: u32,
    byte: usize,
    seen: u64,
    description: Description,
}

const POOL_FORMAT: u32 = 1;
/// The pool keeps the most recently retired descriptions up to this count.
pub const MAX_POOL: usize = 20_000;

impl Pool {
    pub fn parse(bytes: &[u8]) -> Self {
        serde_json::from_slice::<Self>(bytes)
            .ok()
            .filter(|p| p.format == POOL_FORMAT)
            .unwrap_or_default()
    }

    pub fn bytes(&self) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Saved<'a> {
            format: u32,
            generation: u64,
            entries: &'a BTreeMap<String, Kept>,
        }
        Ok(serde_json::to_vec(&Saved {
            format: POOL_FORMAT,
            generation: self.generation,
            entries: &self.entries,
        })?)
    }

    /// Drops descriptions a card on the same branch removed, so the pool never
    /// brings them back.
    pub fn forget(&mut self, fingerprints: &[String]) {
        for f in fingerprints {
            self.entries.remove(f);
        }
    }

    /// Keeps the descriptions that `previous` had and `current` lost, apart
    /// from those a card removed, then evicts the oldest entries.
    pub fn retire(&mut self, previous: &Snapshot, current: &Snapshot, removed: &[String]) {
        self.generation += 1;
        let live: HashSet<&str> = current
            .descriptions
            .values()
            .map(|d| d.fingerprint.as_str())
            .collect();
        self.entries.retain(|f, _| !live.contains(f.as_str()));
        for s in &previous.analysis.symbols {
            let Some(d) = previous.descriptions.get(&s.id) else {
                continue;
            };
            if live.contains(d.fingerprint.as_str()) || removed.contains(&d.fingerprint) {
                continue;
            }
            self.entries.insert(
                d.fingerprint.clone(),
                Kept {
                    line: s.start_line,
                    byte: s.start_byte,
                    seen: self.generation,
                    description: d.clone(),
                },
            );
        }
        let excess = self.entries.len().saturating_sub(MAX_POOL);
        if excess > 0 {
            let mut order: Vec<(u64, String)> = self
                .entries
                .iter()
                .map(|(f, k)| (k.seen, f.clone()))
                .collect();
            order.sort_unstable();
            for (_, f) in order.into_iter().take(excess) {
                self.entries.remove(&f);
            }
        }
    }
}

/// Moves a description to the same code at another position. None when the
/// code differs or an explained call no longer matches.
fn relocate(
    d: &Description,
    line: u32,
    byte: usize,
    s: &Symbol,
    evidence: Evidence,
) -> Option<Description> {
    if d.owner != s.id || d.fingerprint != evidence.fingerprint {
        return None;
    }
    let mut relocated = d.clone();
    relocated.links.clear();
    let proof = &mut relocated.evidence;
    for claim in proof.facts.iter_mut().chain(proof.purpose.iter_mut()) {
        for l in &mut claim.lines {
            *l = s.start_line + (*l - line);
        }
    }
    for call in evidence.links {
        let offset = byte + (call.site.start_byte - s.start_byte);
        if let Some(text) = d.links.get(&call.key_at(offset)) {
            relocated.links.insert(call.key(), text.clone());
        }
    }
    (relocated.links.len() == d.links.len()).then_some(relocated)
}

/// Describes declarations that have no description from the pool, when the
/// pool kept one for exactly their code. Returns how many it described.
pub fn fill(scan: &Scan, current: &mut Snapshot, pool: &Pool) -> Result<usize> {
    if pool.entries.is_empty() {
        return Ok(0);
    }
    let owners: HashSet<&str> = pool
        .entries
        .values()
        .map(|k| k.description.owner.as_str())
        .collect();
    let mut catalog = Catalog::new(scan, current)?;
    let mut found = Vec::new();
    for s in &current.analysis.symbols {
        if !owners.contains(s.id.as_str())
            || current.descriptions.contains_key(&s.id)
            || !eligible(s)
        {
            continue;
        }
        let evidence = catalog.evidence(s)?;
        let Some(k) = pool.entries.get(&evidence.fingerprint) else {
            continue;
        };
        if let Some(d) = relocate(&k.description, k.line, k.byte, s, evidence) {
            found.push((s.id.clone(), d));
        }
    }
    let count = found.len();
    current.descriptions.extend(found);
    Ok(count)
}

pub fn reconcile(
    scan: &Scan,
    current: &mut Snapshot,
    previous: Option<&Snapshot>,
    backup: Option<&Backup>,
) -> Result<()> {
    current.descriptions.clear();
    let (symbols, descriptions) = if let Some(p) = previous {
        (&p.analysis.symbols, &p.descriptions)
    } else if let Some(b) = backup {
        (&b.symbols, &b.descriptions)
    } else {
        return Ok(());
    };
    if descriptions.is_empty() {
        return Ok(());
    }
    let mut catalog = Catalog::new(scan, current)?;
    let mut kept = BTreeMap::new();
    for before in symbols {
        let Some(d) = descriptions.get(&before.id) else {
            continue;
        };
        let Some(s) = catalog
            .symbols
            .get(before.id.as_str())
            .copied()
            .filter(|s| eligible(s))
        else {
            continue;
        };
        let evidence = catalog.evidence(s)?;
        if let Some(relocated) = relocate(d, before.start_line, before.start_byte, s, evidence) {
            kept.insert(s.id.clone(), relocated);
        }
    }
    current.descriptions = kept;
    Ok(())
}

fn fields(value: &Value, allowed: &[&str]) -> Result<()> {
    ensure!(
        value
            .as_object()
            .is_some_and(|m| m.keys().all(|k| allowed.contains(&k.as_str()))),
        "Expected an object with recognized fields"
    );
    Ok(())
}

fn text(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .context("Expected nonempty text")
}

pub(crate) fn batch_id(scope: Option<&str>, snapshot: &str, mut ids: Vec<&str>) -> Result<String> {
    ids.sort_unstable();
    Ok(digest(serde_json::to_vec(&(SCHEMA, scope, snapshot, ids))?))
}

// Only the session can request a file context or plan work. External task
// arguments never authorize access to a source path or an arbitrary range.
#[derive(Clone, Copy)]
pub(crate) enum Tasks {
    Page,
    Plan(usize),
    Files { workers: usize, cap: Option<usize> },
    Context { part: u32, reuse: bool },
}

pub fn tasks(
    scan: &Scan,
    graph: &Snapshot,
    args: &Value,
    scope: Option<&str>,
    mode: Tasks,
) -> Result<Value> {
    fields(args, &["limit", "file", "symbol", "after", "ids"])?;
    let limit = args
        .get("limit")
        .unwrap_or(&json!(5))
        .as_u64()
        .filter(|n| (1..=25).contains(n))
        .context("Use a task limit from 1 to 25")? as usize;
    // Only session dispatch may reserve a larger run. Keep just validated
    // identities and costs. Source excerpts are delivered on worker read.
    let limit = match mode {
        Tasks::Plan(n) => n,
        Tasks::Files { cap, .. } => cap.unwrap_or(usize::MAX),
        _ => limit,
    };
    let file_mode = matches!(mode, Tasks::Files { .. } | Tasks::Context { .. });
    let mut current_file: Option<&str> = None;
    let mut parts = None;
    let mut num_files = 0;
    let file = args.get("file").map(text).transpose()?;
    let symbol = args.get("symbol").map(text).transpose()?;
    let ids = args
        .get("ids")
        .map(|v| {
            array(v, 1, 25)?
                .iter()
                .map(text)
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?;
    let mut catalog = Catalog::new(scan, graph)?;
    let mut members: HashMap<&str, Vec<&str>> = HashMap::new();
    for s in &graph.analysis.symbols {
        if !s.parent.is_empty() && (s.kind != "method" || eligible(s)) {
            members.entry(&s.parent).or_default().push(&s.signature);
        }
    }
    let mut after = args.get("after").map(text).transpose()?;
    let mut rows = Vec::new();
    let mut truncated = false;
    let mut budget = TASK_BUDGET;
    for s in &graph.analysis.symbols {
        if let Some(last) = after {
            if last == s.id {
                after = None
            }
            continue;
        }
        if !eligible(s)
            || ids
                .as_ref()
                .is_some_and(|list| !list.contains(&s.id.as_str()))
            || file.is_some_and(|f| f != s.file)
            || symbol.is_some_and(|id| id != s.id && id != s.signature)
            || graph.descriptions.contains_key(&s.id)
        {
            continue;
        }
        if rows.len() == limit {
            truncated = true;
            break;
        }
        if file_mode && current_file != Some(s.file.as_str()) {
            if let Tasks::Files { workers, cap: None } = mode
                && num_files == workers
            {
                truncated = true;
                break;
            }
            ensure!(
                num_files == 0 || !matches!(mode, Tasks::Context { .. }),
                "Mixed worker files"
            );
            current_file = Some(&s.file);
            parts = Some(file::Parts::new(catalog.files[s.file.as_str()]));
            num_files += 1;
        }
        let evidence = catalog.evidence(s)?;
        let links: Vec<_> = evidence
            .links
            .iter()
            .map(|call| {
                let (p, t) = (call.site, call.target);
                json!({
                    "site_id":call.site_id(s),"start_byte":p.start_byte,"end_byte":p.end_byte,"line":p.line,
                    "op":p.op,"dispatch":p.dispatch,"target":t.signature,"target_id":t.id
                })
            })
            .collect();
        let all = members.get(s.id.as_str()).map_or(&[][..], Vec::as_slice);
        let mut size = 0;
        let names: Vec<_> = all
            .iter()
            .take(32)
            .take_while(|name| {
                size += name.len();
                size <= 4096
            })
            .collect();
        let mut row = json!({
            "id":s.id,"fingerprint":evidence.fingerprint,"signature":s.signature,"kind":s.kind,
            "file":s.file,"source_sha256":catalog.files[s.file.as_str()].sha256,
            "start_line":s.start_line,"end_line":s.end_line,"start_byte":s.start_byte,"end_byte":s.end_byte,
            "members":names,"members_truncated":names.len() < all.len(),
            "links":links,"links_truncated":evidence.links_truncated
        });
        if !file_mode {
            let body = catalog.source(s)?;
            let mut source = &body[..body.floor_char_boundary(8192)];
            while serde_json::to_vec(source)?.len() > 12 * 1024 {
                source = &source[..source.floor_char_boundary(source.len() / 2)];
            }
            row["source"] = json!(source);
            row["source_truncated"] = json!(source.len() < body.len());
        }
        let cost = serde_json::to_vec(&row)?.len() + 1;
        if matches!(mode, Tasks::Plan(_) | Tasks::Files { .. }) {
            ensure!(
                cost <= TASK_BUDGET,
                "Declaration metadata exceeds the response budget"
            );
            let mut plan = json!({"id":row["id"],"fingerprint":row["fingerprint"],"cost":cost});
            // Direct groups bind each declaration to the file its evidence came from.
            plan["source_sha256"] = row["source_sha256"].clone();
            if let Some(parts) = &parts {
                plan["file"] = json!(s.file);
                plan["part"] = json!(parts.part(s.end_byte));
                plan["parts"] = json!(parts.count());
            }
            rows.push(plan);
            continue;
        }
        if cost > budget {
            ensure!(
                !rows.is_empty(),
                "Declaration metadata exceeds the response budget"
            );
            truncated = true;
            break;
        }
        budget -= cost;
        rows.push(row);
    }
    ensure!(
        after.is_none(),
        "Invalid position. Request the first page again"
    );
    let batch = batch_id(
        scope,
        &graph.id,
        rows.iter().map(|t| text(&t["id"])).collect::<Result<_>>()?,
    )?;
    let mut page = json!({"snapshot":graph.id,"batch":batch,"schema":SCHEMA,"language":scan.language,"tasks":rows,"truncated":truncated});
    // An edit can remove the part of a direct worker's window. The session
    // then releases the group, because the file digest changed.
    if let (Tasks::Context { part, reuse }, Some(parts)) = (mode, parts)
        && part <= parts.count()
    {
        page["file_context"] = parts.context(part, reuse)?;
    }
    Ok(page)
}

// Generated text is untrusted even when the host is local. Keep values on one
// line and reject markup, invisible formatting and high-signal credential forms.
static UNSAFE_TEXT: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\x60<>]|\]\s*[(\[]|://|\bbearer\s+\S+|\b(?:password|passwd|api[_-]?key|(?:access[_-]?)?token|(?:client[_-]?)?secret|secret[_-]?key)\s*[:=]|\b(?:sk-|gh[pousr]_|github_pat_)[a-z0-9_-]{12,}|\bAKIA[A-Z0-9]{16}\b")
        .expect("constant generated text pattern")
});

fn summary(value: &Value, limit: usize) -> Result<String> {
    // Leading spaces could turn a card line into a heading, list or code block.
    let s = text(value)?.trim();
    ensure!(
        s.chars().count() <= limit && !SENSITIVE.is_match(s) && !UNSAFE_TEXT.is_match(s),
        "Use plain single-line text up to {limit} characters without secrets or markup"
    );
    Ok(s.to_owned())
}

fn array(value: &Value, min: usize, max: usize) -> Result<&[Value]> {
    value
        .as_array()
        .filter(|v| (min..=max).contains(&v.len()))
        .map(Vec::as_slice)
        .context("Invalid task array length or type")
}

fn validate_claim(
    raw: &Value,
    s: &Symbol,
    evidence: &Evidence,
    links: &mut BTreeMap<usize, String>,
) -> Result<Claim> {
    fields(raw, &["text", "lines", "sites"])?;
    let mut lines = Vec::new();
    let mut sites = Vec::new();
    if let Some(values) = raw.get("lines") {
        for value in array(values, 1, 16)? {
            let line = value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| (s.start_line..=s.end_line).contains(n))
                .context("Invalid line outside the declaration")?;
            ensure!(!lines.contains(&line), "Duplicate evidence line");
            lines.push(line);
        }
    }
    let message = summary(
        &raw["text"],
        if raw.get("sites").is_some() { 140 } else { 500 },
    )?;
    if let Some(values) = raw.get("sites") {
        for value in array(values, 1, MAX_LINKS)? {
            let id = text(value)?;
            let call = evidence
                .links
                .iter()
                .find(|call| call.site_id(s) == id)
                .context("Invalid site for this declaration")?;
            ensure!(
                links.insert(call.key(), message.clone()).is_none(),
                "Duplicate evidence site"
            );
            sites.push(id.to_owned());
        }
    }
    ensure!(
        !lines.is_empty() || !sites.is_empty(),
        "Invalid claim without evidence"
    );
    Ok(Claim {
        text: message,
        lines,
        sites,
    })
}

fn describe(
    item: &Value,
    s: &Symbol,
    ev: Evidence,
    host: &str,
    model: &str,
    language: &str,
) -> Result<Description> {
    let mut links = BTreeMap::new();
    let facts = array(&item["facts"], 0, 40)?
        .iter()
        .map(|v| validate_claim(v, s, &ev, &mut links))
        .collect::<Result<Vec<_>>>()?;
    let purpose = match item.get("purpose").context("Missing purpose")? {
        Value::Null => None,
        claim => Some(validate_claim(claim, s, &ev, &mut links)?),
    };
    let unknown = array(&item["unknown"], 0, 8)?
        .iter()
        .map(|v| summary(v, 100))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        !facts.is_empty() || !unknown.is_empty(),
        "Explain missing facts in unknown"
    );
    let prose = facts
        .iter()
        .filter(|f| !f.lines.is_empty())
        .chain(purpose.iter())
        .map(|f| f.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let limit = if s.kind == "type" { 500 } else { 300 };
    ensure!(
        prose.chars().count() <= limit,
        "Invalid description length. Limit is {limit} characters"
    );
    let cache_key = digest(serde_json::to_vec(&(
        SCHEMA,
        &ev.fingerprint,
        host,
        model,
        language,
    ))?);
    Ok(Description {
        owner: s.id.clone(),
        fingerprint: ev.fingerprint,
        summary: prose,
        model: model.into(),
        host: host.into(),
        links,
        cache_key,
        evidence: Proof {
            schema: SCHEMA.into(),
            language: language.into(),
            facts,
            purpose,
            unknown,
        },
    })
}

/// The host chooses the newest available stable ID in the requested family.
/// MCP can validate the declared family and floor, not attest the actual run.
/// Historical evidence, local manual imports and rebuilds retain provenance.
pub fn worker_model(args: &Value) -> Result<()> {
    static LUNA: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"^gpt-([1-9][0-9]?)(?:\.[0-9]{1,2})?-luna$").unwrap());
    static HAIKU: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"^claude-haiku-([1-9][0-9]?)-([0-9]{1,2})(?:-[0-9]{8})?$").unwrap()
    });
    let model = args["model"].as_str().unwrap_or_default();
    let supported = match args["host"].as_str() {
        Some("codex") => LUNA
            .captures(model)
            .is_some_and(|c| c[1].parse::<u8>().is_ok_and(|major| major >= 6)),
        Some("claude") => HAIKU.captures(model).is_some_and(|c| {
            (
                c[1].parse::<u8>().unwrap_or(0),
                c[2].parse::<u8>().unwrap_or(0),
            ) >= (5, 5)
        }),
        _ => false,
    };
    ensure!(
        supported,
        "Select the latest stable small model available in the host (Codex Luna 6+ or Claude Haiku 5.5+). Report the actual worker ID. Leave tasks pending if unavailable"
    );
    Ok(())
}

fn provenance(args: &Value) -> Result<(&str, String)> {
    let host = text(&args["host"])?;
    ensure!(
        matches!(host, "codex" | "claude"),
        "Expected host codex or claude"
    );
    let model = summary(&args["model"], 80)?;
    ensure!(
        model.as_bytes()[0].is_ascii_alphanumeric()
            && model
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:/+ -".contains(&b)),
        "Invalid model name"
    );
    Ok((host, model))
}

/// A direct worker's declaration, bound to the digest of the file its
/// evidence came from.
pub struct Bound {
    pub id: String,
    pub sha256: String,
}

/// Declarations of a bound group whose evidence changed since the worker
/// read it. Nothing was written.
#[derive(Debug, Default)]
pub struct Stale {
    pub ids: Vec<String>,
    /// The file of at least one declaration changed.
    pub file_changed: bool,
    /// At least one declaration was removed, renamed or became ineligible.
    pub gone: bool,
}
impl std::fmt::Display for Stale {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Stale task fingerprint. Request tasks again")
    }
}
impl std::error::Error for Stale {}

/// With `bound`, the session token proves group membership, so the snapshot
/// and batch checks give way to a check of every declaration's evidence.
pub fn submit(
    scan: &Scan,
    current: &mut Snapshot,
    args: &Value,
    scope: Option<&str>,
    bound: Option<&[Bound]>,
) -> Result<usize> {
    fields(
        args,
        &[
            "snapshot", "batch", "language", "confirm", "host", "model", "items",
        ],
    )?;
    ensure!(args["confirm"] == true, "Confirm enrichment before writing");
    ensure!(
        bound.is_some() || args["snapshot"] == current.id,
        "Stale snapshot. Request tasks again"
    );
    let (host, model) = provenance(args)?;
    let items = args["items"]
        .as_array()
        .filter(|a| (1..=25).contains(&a.len()))
        .context("Submit 1 to 25 items")?;
    ensure!(
        args["language"] == scan.language,
        "Invalid description language"
    );
    ensure!(
        bound.is_some()
            || args["batch"]
                == batch_id(
                    scope,
                    &current.id,
                    items
                        .iter()
                        .map(|i| text(&i["id"]))
                        .collect::<Result<_>>()?
                )?,
        "Invalid batch. Return all and only the requested task IDs"
    );
    let mut catalog = Catalog::new(scan, current)?;
    if let Some(bound) = bound {
        let mut stale = Stale::default();
        for item in items {
            let id = text(&item["id"])?;
            let Some(s) = catalog.symbols.get(id).copied().filter(|s| eligible(s)) else {
                stale.gone = true;
                stale.ids.push(id.to_owned());
                continue;
            };
            let read = bound.iter().find(|b| b.id == id).map(|b| b.sha256.as_str());
            if read != Some(catalog.files[s.file.as_str()].sha256.as_str()) {
                stale.file_changed = true;
                stale.ids.push(id.to_owned());
            } else if item["fingerprint"] != catalog.evidence(s)?.fingerprint {
                stale.ids.push(id.to_owned());
            }
        }
        if !stale.ids.is_empty() {
            return Err(stale.into());
        }
    }
    let mut batch = BTreeMap::new();
    for item in items {
        fields(item, &["id", "fingerprint", "facts", "purpose", "unknown"])?;
        let id = text(&item["id"])?;
        let s = catalog
            .symbols
            .get(id)
            .copied()
            .filter(|s| eligible(s))
            .context("Unknown or ineligible task")?;
        let evidence = catalog.evidence(s)?;
        ensure!(
            item["fingerprint"] == evidence.fingerprint,
            "Stale task fingerprint. Request tasks again"
        );
        let d = describe(item, s, evidence, host, &model, &scan.language)?;
        ensure!(
            current.descriptions.get(id).is_none_or(|known| *known == d),
            "Conflicting description. Existing work was preserved"
        );
        ensure!(batch.insert(s.id.clone(), d).is_none(), "Duplicate task");
    }
    // Validate the entire batch before changing even one entry. Identical
    // retries are accepted without publishing a replacement.
    batch.retain(|id, _| !current.descriptions.contains_key(id));
    let added = batch.len();
    current.descriptions.extend(batch);
    Ok(added)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_starts_need_a_unique_complete_span() -> Result<()> {
        let owner = serde_json::from_value::<Symbol>(json!({
            "id":"m", "kind":"method", "name":"m", "signature":"T#m()", "file":"T.java",
            "startLine":2, "endLine":2, "startByte":10, "endByte":64, "parent":"t",
            "test":false, "entry":false, "summary":""
        }))?;
        let symbols = HashMap::from([("m", &owner)]);
        let site = |end| {
            serde_json::from_value::<Site>(json!({
                "owner":"m", "target":"m", "name":"m", "op":"CALL", "resolution":"resolved",
                "line":2, "startByte":20, "endByte":end, "dispatch":"virtual",
                "condition":"", "candidates":["m"]
            }))
        };
        let inner = site(23)?;
        let outer = site(27)?;
        let single = resolved_calls(&owner, &[&inner], &symbols).next().unwrap();
        assert_eq!(single.site_id(&owner), "s10");
        assert_eq!(single.key(), 20);
        let spans = [&inner, &inner, &outer];
        let mut calls = resolved_calls(&owner, &spans, &symbols);
        let only = calls.next().unwrap();
        assert_eq!(only.site_id(&owner), "s10_17");
        assert_eq!(only.key(), link_key(20, Some(27)));
        assert_eq!(only.key_at(30), link_key(30, Some(37)));
        assert!(calls.next().is_none());
        Ok(())
    }

    #[test]
    fn worker_ids_are_scoped_to_a_small_model_family_and_generation() {
        for (host, model, valid) in [
            ("codex", "gpt-6-luna", true),
            ("codex", "gpt-6.1-luna", true),
            ("claude", "claude-haiku-5-5", true),
            ("claude", "claude-haiku-6-0", true),
            ("claude", "claude-haiku-5-4", false),
            ("claude", "claude-opus-5-5", false),
            ("codex", "claude-haiku-5-5", false),
            ("codex", "gpt-5.6-luna", false),
            ("codex", "gpt-6-astra", false),
            ("codex", "unknown", false),
        ] {
            assert_eq!(
                worker_model(&json!({"host":host, "model":model})).is_ok(),
                valid
            );
        }
    }

    #[test]
    fn generated_text_is_bounded_plain_prose() {
        assert!(summary(&json!("é".repeat(140)), 140).is_ok());
        assert!(summary(&json!("é".repeat(141)), 140).is_err());
        for value in [
            "",
            "  ",
            "a\nb",
            "a\u{202e}b",
            "a\u{2028}b",
            "![x](payload)",
            "<img>",
            "Authorization: Bearer example",
            "password = example",
            "-----BEGIN RSA PRIVATE KEY-----",
        ] {
            assert!(summary(&json!(value), 140).is_err());
        }
    }

    /// A.java declares the given methods and B.java declares c().
    fn project(a: &str) -> Result<(Scan, Snapshot)> {
        let files = [
            ("A.java", a),
            ("B.java", "class B { int c() { return 3; } }\n"),
        ];
        let mut symbols = Vec::new();
        for (file, text) in files {
            for name in ["a", "b", "c"] {
                let Some(start) = text.find(&format!("int {name}()")) else {
                    continue;
                };
                let end = start + text[start..].find('}').context("Missing method end")? + 1;
                symbols.push(serde_json::from_value::<Symbol>(json!({
                    "id":name, "kind":"method", "name":name, "signature":format!("T#{name}()"),
                    "file":file, "startLine":1, "endLine":1, "startByte":start, "endByte":end,
                    "parent":"", "test":false, "entry":false, "summary":""
                }))?);
            }
        }
        let scan = Scan {
            files: files
                .iter()
                .map(|(path, text)| Source {
                    path: (*path).into(),
                    sha256: digest(text),
                    text: (*text).into(),
                    test: false,
                })
                .collect(),
            hashes: BTreeMap::new(),
            id: digest(a),
            skipped: 0,
            skipped_by_reason: Default::default(),
            policy: String::new(),
            language: "en".into(),
            vectors: false,
        };
        let graph = Snapshot {
            id: scan.id.clone(),
            hashes: BTreeMap::new(),
            analysis: crate::store::Analysis {
                symbols,
                sites: Vec::new(),
                relations: Vec::new(),
                limitations: Vec::new(),
            },
            scip: None,
            descriptions: BTreeMap::new(),
        };
        Ok((scan, graph))
    }

    #[test]
    fn bound_groups_report_every_changed_declaration_before_writing() -> Result<()> {
        let (scan, mut graph) =
            project("class A { int a() { return 1; } int b() { return 2; } }\n")?;
        let mut catalog = Catalog::new(&scan, &graph)?;
        let mut fingerprints = HashMap::new();
        for id in ["a", "b", "c"] {
            let s = catalog.symbols[id];
            fingerprints.insert(id, catalog.evidence(s)?.fingerprint);
        }
        let item = |id: &str, fingerprint: &str| {
            json!({"id":id, "fingerprint":fingerprint, "purpose":null, "unknown":[],
                "facts":[{"text":"Returns a constant.", "lines":[1]}]})
        };
        let args = |items: Vec<Value>| json!({"language":"en", "host":"codex", "model":"gpt-6-luna", "confirm":true, "items":items});
        let sha = |path: &str| digest(&scan.files.iter().find(|f| f.path == path).unwrap().text);
        let bound = |a: &str| {
            [
                ("a", a.to_owned()),
                ("b", sha("A.java")),
                ("c", sha("B.java")),
                ("x", String::new()),
            ]
            .map(|(id, sha256)| Bound {
                id: id.into(),
                sha256,
            })
        };
        // A changed file, changed evidence and a removed declaration are all
        // reported at once, and nothing is written.
        let mixed = args(vec![
            item("a", &fingerprints["a"]),
            item("b", &fingerprints["b"]),
            item("c", "changed"),
            item("x", "removed"),
        ]);
        let err = submit(&scan, &mut graph, &mixed, None, Some(&bound("old")[..]))
            .expect_err("changed evidence");
        let stale = err.downcast_ref::<Stale>().expect("stale declarations");
        assert_eq!(stale.ids, ["a", "c", "x"]);
        assert!(stale.file_changed && stale.gone);
        assert_eq!(
            err.to_string(),
            "Stale task fingerprint. Request tasks again"
        );
        assert!(graph.descriptions.is_empty());
        let evidence = args(vec![item("b", &fingerprints["b"]), item("c", "changed")]);
        let err = submit(
            &scan,
            &mut graph,
            &evidence,
            None,
            Some(&bound(&sha("A.java"))[..]),
        )
        .expect_err("changed evidence");
        let stale = err.downcast_ref::<Stale>().expect("stale declarations");
        assert_eq!(stale.ids, ["c"]);
        assert!(!stale.file_changed && !stale.gone);
        assert!(graph.descriptions.is_empty());
        // Bound groups need neither the snapshot nor the batch of a page.
        let current = args(vec![
            item("a", &fingerprints["a"]),
            item("c", &fingerprints["c"]),
        ]);
        assert_eq!(
            submit(
                &scan,
                &mut graph,
                &current,
                None,
                Some(&bound(&sha("A.java"))[..])
            )?,
            2
        );
        assert_eq!(graph.descriptions.len(), 2);
        // An ordinary batch stays bound to its snapshot.
        let mut page = args(vec![item("b", &fingerprints["b"])]);
        page["snapshot"] = json!("earlier");
        let err = submit(&scan, &mut graph, &page, None, None).expect_err("stale snapshot");
        assert_eq!(err.to_string(), "Stale snapshot. Request tasks again");
        Ok(())
    }
}
