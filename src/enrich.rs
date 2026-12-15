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
/// Metadata of one file group. With a part of source it keeps a worker read
/// under about 60 KiB.
pub(crate) const FILE_GROUP_BUDGET: usize = 24 * 1024;
/// The JSON-escaped size of one file part's source, quotes included.
pub(crate) const PART_BYTES: usize = 32 * 1024;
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

/// Which pending declarations are offered for descriptions. Unlike
/// eligibility, the switches never change cards, evidence or saved text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Drafting {
    pub tests: bool,
    pub bodyless: bool,
}

impl Default for Drafting {
    fn default() -> Self {
        Self {
            tests: true,
            bodyless: false,
        }
    }
}

impl Drafting {
    pub(crate) fn offers(self, s: &Symbol) -> bool {
        (self.tests || !s.test) && (self.bodyless || !bodyless(s))
    }
}

/// Interface, abstract and native methods and annotation elements. Their
/// descriptions can cite only the signature. JavaScan.summarize writes this
/// fixed fact after any annotation or main-method fact, and compact::kind
/// reads its fixed facts the same way.
fn bodyless(s: &Symbol) -> bool {
    s.kind == "method" && s.summary.contains("Declares a method without a body.")
}

/// Completed plus pending is eligible. Undescribed declarations the settings
/// do not offer are counted apart as opted_out.
pub fn status(graph: &Snapshot, drafting: Drafting) -> Value {
    let (mut pending, mut opted_out) = (0, 0);
    for s in &graph.analysis.symbols {
        if eligible(s) && !graph.descriptions.contains_key(&s.id) {
            if drafting.offers(s) {
                pending += 1;
            } else {
                opted_out += 1;
            }
        }
    }
    let completed = graph.descriptions.len();
    let eligible = completed + pending;
    let links: usize = graph.descriptions.values().map(|d| d.links.len()).sum();
    let mut status = json!({"eligible":eligible,"completed":completed,"pending":pending,
           "links":links,"parallelism":5});
    status["opted_out"] = json!(opted_out);
    status
}

/// Which pending declarations a request selects. Previews, dispatch and the
/// estimate share it.
#[derive(Default)]
pub(crate) struct Filter<'a> {
    file: Option<&'a str>,
    symbol: Option<&'a str>,
    ids: Option<Vec<&'a str>>,
    tests: Option<bool>,
    bodyless: Option<bool>,
}

impl<'a> Filter<'a> {
    pub(crate) fn parse(args: &'a Value) -> Result<Self> {
        Ok(Self {
            file: args.get("file").map(text).transpose()?,
            symbol: args.get("symbol").map(text).transpose()?,
            ids: args
                .get("ids")
                .map(|v| {
                    array(v, 1, 25)?
                        .iter()
                        .map(text)
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?,
            tests: flag(args, "tests")?,
            bodyless: flag(args, "bodyless")?,
        })
    }

    /// A request can override the settings. Named declarations are always
    /// offered, so a worker read never depends on them.
    fn pending(&self, s: &Symbol, graph: &Snapshot, settings: Drafting) -> bool {
        let drafting = Drafting {
            tests: self.tests.unwrap_or(settings.tests),
            bodyless: self.bodyless.unwrap_or(settings.bodyless),
        };
        let named = self.ids.is_some() || self.symbol.is_some();
        eligible(s)
            && self
                .ids
                .as_ref()
                .is_none_or(|list| list.contains(&s.id.as_str()))
            && self.file.is_none_or(|f| f == s.file)
            && self.symbol.is_none_or(|id| id == s.id || id == s.signature)
            && (named || drafting.offers(s))
            && !graph.descriptions.contains_key(&s.id)
    }
}

/// Read once per file: the writing rules a worker chain receives plus the
/// read envelope. A rough constant, not a measurement.
const GROUP_BYTES: usize = 2560;
/// Task metadata a worker reads plus the description it writes.
const DECLARATION_BYTES: usize = 1536;

/// A rough host token range for the selected pending declarations. Whole
/// files are read once. Host prompts, tool definitions, reasoning and retries
/// are excluded.
pub(crate) fn estimate(scan: &Scan, graph: &Snapshot, filter: &Filter) -> Value {
    let mut files: BTreeMap<&str, usize> = BTreeMap::new();
    for s in &graph.analysis.symbols {
        if filter.pending(s, graph, scan.drafting) {
            *files.entry(&s.file).or_default() += 1;
        }
    }
    let sizes: HashMap<&str, usize> = scan
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.text.len()))
        .collect();
    estimate_files(
        files
            .into_iter()
            .map(|(path, n)| (n, sizes.get(path).copied().unwrap_or_default())),
    )
}

/// Takes (declarations, bytes) per file.
fn estimate_files(files: impl IntoIterator<Item = (usize, usize)>) -> Value {
    let (mut declarations, mut count, mut bytes) = (0, 0, 0);
    for (n, size) in files {
        declarations += n;
        count += 1;
        bytes += size;
    }
    let t = bytes + count * GROUP_BYTES + declarations * DECLARATION_BYTES;
    json!({"declarations":declarations,"files":count,"source_bytes":bytes,
           "token_range":[t / 5, t.div_ceil(2)]})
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

    /// The key and fingerprint a syntax-only analysis gives a declaration,
    /// when they differ from this analysis. That analysis spells parameter
    /// types as written and resolves no call, so its fingerprint has no call
    /// context. None in syntax-only analyses.
    fn syntax(&mut self, s: &'a Symbol) -> Result<Option<(String, String)>> {
        let key = s.syntax.as_deref().unwrap_or(&s.signature);
        let fingerprint = digest(serde_json::to_vec(&(
            SCHEMA,
            self.language,
            &s.file,
            &s.kind,
            key,
            self.hash(s)?,
            [(); 0],
            false,
        ))?);
        if s.syntax.is_none() && fingerprint == self.evidence(s)?.fingerprint {
            return Ok(None);
        }
        Ok(Some((key.to_owned(), fingerprint)))
    }

    /// Declarations by the file, kind and signature a syntax-only analysis
    /// gives them, where the signature differs from this analysis.
    fn spelled(&self) -> HashMap<(&'a str, &'a str, &'a str), &'a Symbol> {
        self.symbols
            .values()
            .filter_map(|s| {
                let syntax = s.syntax.as_deref()?;
                Some(((s.file.as_str(), s.kind.as_str(), syntax), *s))
            })
            .collect()
    }
}

#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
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

impl Backup {
    /// Adds the records of later group saves in order. A later declaration
    /// replaces an earlier one with the same ID.
    pub fn merge(&mut self, records: Vec<Backup>) {
        let mut at: HashMap<String, usize> = (self.symbols.iter().enumerate())
            .map(|(i, s)| (s.id.clone(), i))
            .collect();
        for record in records {
            for s in record.symbols {
                match at.get(&s.id) {
                    Some(&i) => self.symbols[i] = s,
                    None => {
                        at.insert(s.id.clone(), self.symbols.len());
                        self.symbols.push(s);
                    }
                }
            }
            self.descriptions.extend(record.descriptions);
        }
    }
}

/// One line of the description log: the descriptions a group save added, in
/// the layout of `backup`, and `prev`, the digest of the line before it or
/// of the full copy for the first line.
pub fn backup_record(graph: &Snapshot, ids: &[&str], prev: &str) -> Result<Vec<u8>> {
    #[derive(Serialize)]
    struct Record<'a> {
        prev: &'a str,
        symbols: Vec<&'a Symbol>,
        descriptions: BTreeMap<&'a str, &'a Description>,
    }
    let ids: HashSet<&str> = ids.iter().copied().collect();
    let descriptions: BTreeMap<_, _> = (graph.descriptions.iter())
        .filter(|(id, _)| ids.contains(id.as_str()))
        .map(|(id, d)| (id.as_str(), d))
        .collect();
    let mut line = serde_json::to_vec(&Record {
        prev,
        symbols: (graph.analysis.symbols.iter())
            .filter(|s| descriptions.contains_key(s.id.as_str()))
            .collect(),
        descriptions,
    })?;
    line.push(b'\n');
    Ok(line)
}

/// The digest of the last line of a description log, or `base` for an empty
/// log. `None` unless every line ends with a newline and names the digest of
/// the line before it, the first line naming `base`.
pub fn log_head(log: &[u8], base: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Link {
        prev: String,
    }
    let mut head = base.to_owned();
    for line in log.split_inclusive(|&b| b == b'\n') {
        let link: Link = serde_json::from_slice(line).ok()?;
        if !line.ends_with(b"\n") || link.prev != head {
            return None;
        }
        head = digest(line);
    }
    Some(head)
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
    /// Whether the code this description was kept for under the key and
    /// fingerprint of a syntax-only analysis is described in an attributed
    /// one. Only exactly that code brings it back then.
    #[serde(default)]
    carried: bool,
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
                    carried: false,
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

    /// Marks the descriptions kept under the key and fingerprint that a
    /// syntax-only analysis gives code described now: written in such an
    /// analysis, or before the calls of that code resolved. The current
    /// description has the attributed fingerprint and invalidates normally,
    /// so neither a removal nor a changed callee brings the earlier one back.
    /// Only exactly its code still does.
    pub fn settle(&mut self, scan: &Scan, current: &Snapshot) -> Result<()> {
        let owners: HashSet<&str> = self
            .entries
            .values()
            .filter(|k| !k.carried)
            .map(|k| k.description.owner.as_str())
            .collect();
        if owners.is_empty() {
            return Ok(());
        }
        let described: Vec<&str> = current
            .analysis
            .symbols
            .iter()
            .filter(|s| {
                current.descriptions.contains_key(&s.id) && owners.contains(syntax_id(s).as_str())
            })
            .map(|s| s.id.as_str())
            .collect();
        if described.is_empty() {
            return Ok(());
        }
        let mut catalog = Catalog::new(scan, current)?;
        let mut settled = Vec::new();
        for id in described {
            let s = catalog.symbols[id];
            if let Some((_, fingerprint)) = catalog.syntax(s)? {
                settled.push(fingerprint);
            }
        }
        for f in settled {
            if let Some(k) = self.entries.get_mut(&f) {
                k.carried = true;
            }
        }
        Ok(())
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

/// Carries a description that a syntax-only analysis made to the same code in
/// an attributed analysis. Such a description explains no call. It takes the
/// attributed declaration and fingerprint, so it invalidates normally.
fn carry(
    d: &Description,
    line: u32,
    s: &Symbol,
    evidence: Evidence,
    language: &str,
) -> Result<Option<Description>> {
    if !d.links.is_empty() {
        return Ok(None);
    }
    let mut carried = d.clone();
    carried.owner = s.id.clone();
    carried.cache_key = digest(serde_json::to_vec(&(
        SCHEMA,
        &evidence.fingerprint,
        &d.host,
        &d.model,
        language,
    ))?);
    carried.fingerprint = evidence.fingerprint;
    let proof = &mut carried.evidence;
    for claim in proof.facts.iter_mut().chain(proof.purpose.iter_mut()) {
        for l in &mut claim.lines {
            *l = s.start_line + (*l - line);
        }
    }
    Ok(Some(carried))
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
        if current.descriptions.contains_key(&s.id) || !eligible(s) {
            continue;
        }
        if owners.contains(s.id.as_str()) {
            let evidence = catalog.evidence(s)?;
            if let Some(k) = pool.entries.get(&evidence.fingerprint)
                && let Some(d) = relocate(&k.description, k.line, k.byte, s, evidence)
            {
                found.push((s.id.clone(), d));
                continue;
            }
        }
        // A description a syntax-only analysis made names this code by that
        // analysis's declaration ID and fingerprint.
        if owners.contains(syntax_id(s).as_str())
            && let Some((_, fingerprint)) = catalog.syntax(s)?
            && let Some(k) = pool.entries.get(&fingerprint).filter(|k| !k.carried)
            && let Some(d) = carry(
                &k.description,
                k.line,
                s,
                catalog.evidence(s)?,
                catalog.language,
            )?
        {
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
    let mut spelled = None;
    for before in symbols {
        let Some(d) = descriptions.get(&before.id) else {
            continue;
        };
        if let Some(s) = catalog
            .symbols
            .get(before.id.as_str())
            .copied()
            .filter(|s| eligible(s))
        {
            let evidence = catalog.evidence(s)?;
            if let Some(relocated) = relocate(d, before.start_line, before.start_byte, s, evidence)
            {
                kept.insert(s.id.clone(), relocated);
                continue;
            }
        }
        // A description a syntax-only analysis made, for the same code.
        let key = (
            before.file.as_str(),
            before.kind.as_str(),
            before.signature.as_str(),
        );
        let Some(s) = spelled
            .get_or_insert_with(|| catalog.spelled())
            .get(&key)
            .copied()
            .or_else(|| catalog.symbols.get(before.id.as_str()).copied())
            .filter(|s| eligible(s) && !kept.contains_key(&s.id))
        else {
            continue;
        };
        if catalog
            .syntax(s)?
            .is_some_and(|(k, f)| (k.as_str(), &f) == (key.2, &d.fingerprint))
            && let Some(d) = carry(
                d,
                before.start_line,
                s,
                catalog.evidence(s)?,
                catalog.language,
            )?
        {
            kept.insert(s.id.clone(), d);
        }
    }
    current.descriptions = kept;
    Ok(())
}

/// The declaration ID a syntax-only analysis gives this code, as
/// JavaScan.declare computes it.
fn syntax_id(s: &Symbol) -> String {
    use sha2::Digest;
    let key = s.syntax.as_deref().unwrap_or(&s.signature);
    let hash = sha2::Sha256::digest(format!("{}\0{}\0{key}", s.file, s.kind));
    hash[..16].iter().map(|b| format!("{b:02x}")).collect()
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

fn flag(args: &Value, key: &str) -> Result<Option<bool>> {
    args.get(key)
        .map(|v| {
            v.as_bool()
                .with_context(|| format!("Expected boolean {key}"))
        })
        .transpose()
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
    Files {
        workers: usize,
        cap: Option<usize>,
        allowance: usize,
    },
    Context {
        part: u32,
        reuse: bool,
    },
    Estimate,
}

pub fn tasks(
    scan: &Scan,
    graph: &Snapshot,
    args: &Value,
    scope: Option<&str>,
    mode: Tasks,
) -> Result<Value> {
    fields(
        args,
        &[
            "limit", "file", "symbol", "after", "ids", "tests", "bodyless",
        ],
    )?;
    if let Tasks::Estimate = mode {
        let estimate = estimate(scan, graph, &Filter::parse(args)?);
        return Ok(json!({"snapshot":graph.id,"estimate":estimate}));
    }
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
        Tasks::Files { cap, allowance, .. } => cap.unwrap_or(usize::MAX).min(allowance),
        _ => limit,
    };
    let file_mode = matches!(mode, Tasks::Files { .. } | Tasks::Context { .. });
    let mut current_file: Option<&str> = None;
    let mut parts = None;
    let mut num_files = 0;
    // Files with a line too long for a worker read stay pending.
    let mut skipped = Vec::new();
    let mut skip = false;
    let filter = Filter::parse(args)?;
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
        if !filter.pending(s, graph, scan.drafting) {
            continue;
        }
        if rows.len() == limit {
            truncated = true;
            break;
        }
        if file_mode && current_file != Some(s.file.as_str()) {
            if let Tasks::Files {
                workers, cap: None, ..
            } = mode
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
            let next = file::Parts::new(catalog.files[s.file.as_str()]);
            skip = matches!(mode, Tasks::Files { .. }) && next.long_line.is_some();
            if let (true, Some(line)) = (skip, next.long_line) {
                skipped.push(json!({"file":s.file,"line":line,"reason":"line_too_long"}));
            } else {
                num_files += 1;
            }
            parts = Some(next);
        }
        if skip {
            continue;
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
            let limit = if file_mode {
                FILE_GROUP_BUDGET
            } else {
                TASK_BUDGET
            };
            ensure!(
                cost <= limit,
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
    // An edit can remove the part of a direct worker's window or add a line
    // too long for a read. The session then releases the group, because the
    // file digest changed. Such files were never assigned.
    if let (Tasks::Context { part, reuse }, Some(parts)) = (mode, parts)
        && part <= parts.count()
        && parts.long_line.is_none()
    {
        page["file_context"] = parts.context(part, reuse)?;
    }
    if !skipped.is_empty() {
        if skipped.len() > 20 {
            page["files_skipped_total"] = json!(skipped.len());
            skipped.truncate(20);
        }
        page["files_skipped"] = json!(skipped);
    }
    Ok(page)
}

// Generated text is untrusted even when the host is local. Cards escape
// Markdown punctuation, so code symbols such as `<`, `>`, `->` and backticks
// stay literal. Three named rules refuse what escaping cannot neutralize.
static CONTROL: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]").expect("constant control pattern")
});
// Brackets are always escaped in cards, so only inline links and bare URLs
// matter. `www.` closes the autolink gap of GitHub's renderer for new text.
// Earlier versions accepted it, so text read back from cards may keep it.
static LINK: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)\b[a-z][a-z0-9+.-]*://|://|\bwww\.|\]\(")
        .expect("constant link pattern")
});
// A keyword or bearer match counts only when a secret-like value follows.
static CREDENTIAL: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r#"(?i)\b(?:password|passwd|api[_-]?key|(?:access[_-]?)?token|(?:client[_-]?)?secret|secret[_-]?key)\s*[:=]\s*("[^"]*"|'[^']*'|[a-z0-9+/=_.~-]+)|\bbearer\s+("[^"]*"|[a-z0-9+/=_.~-]+)|\b(?:sk-|gh[pousr]_|github_pat_)[a-z0-9_-]{12,}|\bAKIA[A-Z0-9]{16}\b"#)
        .expect("constant credential pattern")
});

/// A quoted value with at least six characters inside, or an unquoted run of
/// at least eight characters with an ASCII letter and an ASCII digit.
fn secret_like(value: &str) -> bool {
    match value.as_bytes() {
        [q @ (b'"' | b'\''), inner @ .., end] if end == q => {
            String::from_utf8_lossy(inner).chars().count() >= 6
        }
        _ => {
            value.chars().count() >= 8
                && value.bytes().any(|b| b.is_ascii_alphabetic())
                && value.bytes().any(|b| b.is_ascii_digit())
        }
    }
}

/// The byte offset of the first credential in `s`.
fn credential(s: &str) -> Option<usize> {
    let mut found = SENSITIVE.find(s).map(|m| m.start());
    let mut at = 0;
    while let Some(c) = CREDENTIAL.captures_at(s, at) {
        match c.get(1).or_else(|| c.get(2)) {
            // A harmless value can itself start the next match.
            Some(value) if !secret_like(value.as_str()) => at = value.start(),
            _ => {
                let start = c.get(0).map_or(at, |m| m.start());
                found = Some(found.map_or(start, |f| f.min(start)));
                break;
            }
        }
    }
    found
}

/// A rule that generated text broke. `at` is the character offset of the
/// first match in the trimmed text. Matched text is never echoed.
pub(crate) struct Refusal {
    reason: &'static str,
    message: String,
    allowed: Option<Value>,
    at: Option<usize>,
}

impl Refusal {
    fn into_problem(self, path: String) -> Problem {
        Problem {
            at: self.at,
            ..Problem::new(path, self.reason, self.message, self.allowed)
        }
    }
}

/// Trimmed single-line text up to `limit` characters without control
/// characters, links or credentials, or every rule it breaks. A `www.` host
/// counts as a link only in `fresh` text, not in text read back from cards.
fn plain(value: &Value, limit: usize, fresh: bool) -> std::result::Result<String, Vec<Refusal>> {
    let refusal = |reason, message: String, allowed, at| Refusal {
        reason,
        message,
        allowed,
        at,
    };
    let Some(raw) = value.as_str() else {
        return Err(vec![refusal(
            "wrong_type",
            "Use a string.".into(),
            Some(json!({"type":"string"})),
            None,
        )]);
    };
    // Leading spaces could turn a card line into a heading, list or code block.
    let s = raw.trim();
    if s.is_empty() {
        return Err(vec![refusal(
            "empty_text",
            "Write a nonempty statement.".into(),
            None,
            None,
        )]);
    }
    let offset = |byte: usize| Some(s[..byte].chars().count());
    let mut found = Vec::new();
    let count = s.chars().count();
    if count > limit {
        found.push(refusal(
            "too_long",
            format!("Shorten the text from {count} to at most {limit} characters."),
            Some(json!({"max_chars":limit})),
            None,
        ));
    }
    if let Some(m) = CONTROL.find(s) {
        let code = m.as_str().chars().next().map_or(0, u32::from);
        found.push(refusal(
            "control_character",
            format!(
                "Remove the invisible or line-breaking character U+{code:04X}. Write one line."
            ),
            None,
            offset(m.start()),
        ));
    }
    if let Some(m) = LINK
        .find_iter(s)
        .find(|m| fresh || !m.as_str().eq_ignore_ascii_case("www."))
    {
        found.push(refusal(
            "link",
            "Remove the URL or Markdown link. Name the target in words.".into(),
            None,
            offset(m.start()),
        ));
    }
    if let Some(at) = credential(s) {
        found.push(refusal(
            "credential",
            "Remove the secret-like value.".into(),
            None,
            offset(at),
        ));
    }
    if found.is_empty() {
        Ok(s.to_owned())
    } else {
        Err(found)
    }
}

// Provenance is also read back from evidence that earlier versions wrote.
// Model names never appear in Markdown, so they keep the earlier link rule.
fn summary(value: &Value, limit: usize) -> Result<String> {
    plain(value, limit, false).ok().with_context(|| {
        format!("Use plain single-line text up to {limit} characters without secrets or links")
    })
}

fn array(value: &Value, min: usize, max: usize) -> Result<&[Value]> {
    value
        .as_array()
        .filter(|v| (min..=max).contains(&v.len()))
        .map(Vec::as_slice)
        .context("Invalid task array length or type")
}

/// An array with `min..=max` entries, or a problem at `path`.
fn sized<'v>(
    value: &'v Value,
    path: &str,
    min: usize,
    max: usize,
    found: &mut Vec<Problem>,
) -> Option<&'v [Value]> {
    let Some(values) = value.as_array() else {
        found.push(Problem::new(
            path,
            "wrong_type",
            "Use an array.",
            Some(json!({"type":"array"})),
        ));
        return None;
    };
    if !(min..=max).contains(&values.len()) {
        found.push(Problem::new(
            path,
            "count",
            format!("Use {min} to {max} entries."),
            Some(json!({"min":min,"max":max})),
        ));
        return None;
    }
    Some(values)
}

/// Checks one claim completely and adds each of its problems to `found`.
fn validate_claim(
    raw: &Value,
    path: &str,
    s: &Symbol,
    evidence: &Evidence,
    links: &mut BTreeMap<usize, String>,
    found: &mut Vec<Problem>,
    fresh: bool,
) -> Option<Claim> {
    let before = found.len();
    let Some(row) = raw.as_object() else {
        found.push(Problem::new(
            path,
            "wrong_type",
            "Use an object with text and lines or sites.",
            Some(json!({"type":"object"})),
        ));
        return None;
    };
    if row
        .keys()
        .any(|k| !["text", "lines", "sites"].contains(&k.as_str()))
    {
        found.push(Problem::new(
            path,
            "unknown_field",
            "Use only text, lines and sites.",
            Some(json!({"fields":["text","lines","sites"]})),
        ));
    }
    let mut lines = Vec::new();
    if let Some(values) = raw.get("lines") {
        let path = format!("{path}.lines");
        for (j, value) in sized(values, &path, 1, 16, found)
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let path = format!("{path}[{j}]");
            match value.as_u64().and_then(|n| u32::try_from(n).ok()) {
                Some(line) if (s.start_line..=s.end_line).contains(&line) => {
                    if lines.contains(&line) {
                        found.push(Problem::new(
                            path,
                            "duplicate_line",
                            "Cite each line once per claim.",
                            None,
                        ));
                    } else {
                        lines.push(line);
                    }
                }
                _ => found.push(Problem::new(
                    path,
                    "line_outside_declaration",
                    format!("Cite a line from {} to {}.", s.start_line, s.end_line),
                    Some(json!({"lines":[s.start_line, s.end_line]})),
                )),
            }
        }
    }
    let limit = if raw.get("sites").is_some() { 140 } else { 500 };
    let text = match plain(&raw["text"], limit, fresh) {
        Ok(text) => Some(text),
        Err(refusals) => {
            let path = format!("{path}.text");
            found.extend(refusals.into_iter().map(|r| r.into_problem(path.clone())));
            None
        }
    };
    let mut sites = Vec::new();
    if let Some(values) = raw.get("sites") {
        let path = format!("{path}.sites");
        for (j, value) in sized(values, &path, 1, MAX_LINKS, found)
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let path = format!("{path}[{j}]");
            let id = value.as_str().unwrap_or_default();
            let Some(call) = evidence.links.iter().find(|call| call.site_id(s) == id) else {
                let offered = evidence
                    .links
                    .iter()
                    .map(|call| call.site_id(s))
                    .collect::<Vec<_>>();
                found.push(Problem::new(
                    path,
                    "unknown_site",
                    "Cite an offered site_id of this declaration.",
                    Some(json!({"sites":offered})),
                ));
                continue;
            };
            if links
                .insert(call.key(), text.clone().unwrap_or_default())
                .is_some()
            {
                found.push(Problem::new(
                    path,
                    "duplicate_site",
                    "Cite each site once per declaration.",
                    None,
                ));
            } else {
                sites.push(id.to_owned());
            }
        }
    }
    if raw.get("lines").is_none() && raw.get("sites").is_none() {
        found.push(Problem::new(
            path,
            "no_evidence",
            "Cite lines or sites for this claim.",
            None,
        ));
    }
    if found.len() > before {
        return None;
    }
    Some(Claim {
        text: text?,
        lines,
        sites,
    })
}

/// Checks every claim and unknown entry of an item. The error is
/// `InvalidItems` with each problem of this item. `fresh` is false for text
/// read back from a card.
fn describe(
    item: &Value,
    s: &Symbol,
    ev: Evidence,
    host: &str,
    model: &str,
    language: &str,
    fresh: bool,
) -> Result<Description> {
    let mut found = Vec::new();
    let mut links = BTreeMap::new();
    let mut facts = Vec::new();
    for (i, v) in sized(&item["facts"], "facts", 0, 40, &mut found)
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        facts.extend(validate_claim(
            v,
            &format!("facts[{i}]"),
            s,
            &ev,
            &mut links,
            &mut found,
            fresh,
        ));
    }
    let purpose = match item.get("purpose") {
        None => {
            found.push(Problem::new(
                "purpose",
                "missing_purpose",
                "Add purpose: null unless the code supports one.",
                Some(json!({"type":"null or object"})),
            ));
            None
        }
        Some(Value::Null) => None,
        Some(claim) => validate_claim(claim, "purpose", s, &ev, &mut links, &mut found, fresh),
    };
    let mut unknown = Vec::new();
    for (i, v) in sized(&item["unknown"], "unknown", 0, 8, &mut found)
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        match plain(v, 100, fresh) {
            Ok(text) => unknown.push(text),
            Err(refusals) => found.extend(
                refusals
                    .into_iter()
                    .map(|r| r.into_problem(format!("unknown[{i}]"))),
            ),
        }
    }
    if item["facts"].as_array().is_some_and(Vec::is_empty)
        && item["unknown"].as_array().is_some_and(Vec::is_empty)
    {
        found.push(Problem::new(
            "item",
            "no_content",
            "Add a fact or explain the missing evidence in unknown.",
            None,
        ));
    }
    let prose = facts
        .iter()
        .filter(|f| !f.lines.is_empty())
        .chain(purpose.iter())
        .map(|f| f.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let limit = if s.kind == "type" { 500 } else { 300 };
    let length = prose.chars().count();
    if length > limit {
        found.push(Problem::new(
            "item",
            "description_too_long",
            format!("Shorten the line facts and purpose from {length} to at most {limit} characters, spaces included."),
            Some(json!({"max_chars":limit})),
        ));
    }
    if !found.is_empty() {
        for problem in &mut found {
            problem.id = s.id.clone();
        }
        return Err(InvalidItems(found).into());
    }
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
/// read it, with the problems of the group's other items. Nothing was written.
#[derive(Debug, Default)]
pub struct Stale {
    pub ids: Vec<String>,
    /// The file of at least one declaration changed.
    pub file_changed: bool,
    /// At least one declaration was removed, renamed, became ineligible or
    /// was described elsewhere.
    pub gone: bool,
    /// An `evidence_changed` problem for each listed declaration, then every
    /// problem of the other items, in the same envelope as `InvalidItems`.
    pub(crate) problems: InvalidItems,
}
impl Stale {
    fn add(&mut self, item: usize, id: &str) {
        self.ids.push(id.to_owned());
        self.problems.0.push(Problem {
            item,
            id: id.to_owned(),
            ..Problem::new(
                "item",
                "evidence_changed",
                "Read the assignment again and rewrite this item from the new evidence.",
                None,
            )
        });
    }
}
impl std::fmt::Display for Stale {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Stale task fingerprint. Request tasks again")
    }
}
impl std::error::Error for Stale {}

/// A reply lists at most this many problems and counts the rest.
pub(crate) const MAX_PROBLEMS: usize = 50;
const ITEM_FIELDS: [&str; 5] = ["id", "fingerprint", "facts", "purpose", "unknown"];

/// One thing to fix in a submitted item. `path` is relative to the item.
#[derive(Debug)]
pub(crate) struct Problem {
    /// The item's index in the submitted order.
    pub item: usize,
    /// The declaration ID.
    pub id: String,
    pub path: String,
    pub reason: &'static str,
    pub message: String,
    pub allowed: Option<Value>,
    /// The character offset of a refused construct in the trimmed text.
    pub at: Option<usize>,
}

impl Problem {
    pub(crate) fn new(
        path: impl Into<String>,
        reason: &'static str,
        message: impl Into<String>,
        allowed: Option<Value>,
    ) -> Self {
        Self {
            item: 0,
            id: String::new(),
            path: path.into(),
            reason,
            message: message.into(),
            allowed,
            at: None,
        }
    }

    fn body(&self) -> Value {
        let mut body = json!({"path":self.path,"reason":self.reason,"message":self.message});
        if let Some(allowed) = &self.allowed {
            body["allowed"] = allowed.clone();
        }
        if let Some(at) = self.at {
            body["at"] = json!(at);
        }
        body
    }
}

/// Every problem of a refused submission. Nothing was written.
#[derive(Debug, Default)]
pub(crate) struct InvalidItems(pub Vec<Problem>);

impl InvalidItems {
    /// Each problem with its item index, keyed by worker ref when `refs`
    /// maps declaration IDs to refs, otherwise by item and declaration ID.
    pub(crate) fn keyed<'a>(
        &'a self,
        refs: Option<&'a HashMap<&str, &str>>,
    ) -> impl Iterator<Item = (usize, Value)> + 'a {
        self.0.iter().map(move |p| {
            let mut body = p.body();
            match refs.and_then(|refs| refs.get(p.id.as_str())) {
                Some(key) => body["ref"] = json!(key),
                None => {
                    body["item"] = json!(p.item);
                    body["id"] = json!(p.id);
                }
            }
            (p.item, body)
        })
    }
}

// The CLI maps this message to exit code 2 by its first word. It must never
// contain the words that select the integrity or limit codes.
impl std::fmt::Display for InvalidItems {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Invalid submission. Fix every listed problem: ")?;
        for (n, p) in self.0.iter().take(MAX_PROBLEMS).enumerate() {
            if n > 0 {
                f.write_str("; ")?;
            }
            write!(f, "items[{}]", p.item)?;
            if p.path != "item" {
                write!(f, ".{}", p.path)?;
            }
            write!(f, " {}", p.reason)?;
            if let Some(at) = p.at {
                write!(f, " at {at}")?;
            }
            write!(f, ": {}", p.message.trim_end_matches('.'))?;
        }
        if self.0.len() > MAX_PROBLEMS {
            write!(f, "; and {} more", self.0.len() - MAX_PROBLEMS)?;
        }
        Ok(())
    }
}

impl std::error::Error for InvalidItems {}

/// One reply with the `error` code and every listed problem, such as
/// `invalid_submission` or `evidence_changed`.
pub(crate) fn rejection(error: &str, mut problems: Vec<Value>, next: &str) -> Value {
    let more = problems.len().saturating_sub(MAX_PROBLEMS);
    problems.truncate(MAX_PROBLEMS);
    let mut reply = json!({"error":error,"problems":problems,"next":next});
    if more > 0 {
        reply["more"] = json!(more);
    }
    reply
}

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
    // Changed evidence in a bound group stops nothing else. The other items
    // are still checked, so one reply lists every problem of the group.
    let mut stale = Stale::default();
    if let Some(bound) = bound {
        for (i, item) in items.iter().enumerate() {
            let id = text(&item["id"])?;
            let Some(s) = catalog.symbols.get(id).copied().filter(|s| eligible(s)) else {
                stale.gone = true;
                stale.add(i, id);
                continue;
            };
            let read = bound.iter().find(|b| b.id == id).map(|b| b.sha256.as_str());
            if read != Some(catalog.files[s.file.as_str()].sha256.as_str()) {
                stale.file_changed = true;
                stale.add(i, id);
            } else if item["fingerprint"] != catalog.evidence(s)?.fingerprint {
                stale.add(i, id);
            }
        }
    }
    let mut batch = BTreeMap::new();
    // State and protocol errors stop at once. Every problem a worker can fix
    // is collected across all items before anything changes.
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for (i, item) in items.iter().enumerate() {
        let id = text(&item["id"])?;
        if stale.ids.iter().any(|changed| changed == id) {
            continue;
        }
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
        ensure!(seen.insert(id), "Duplicate task");
        let mut problems = Vec::new();
        if item
            .as_object()
            .is_some_and(|row| row.keys().any(|k| !ITEM_FIELDS.contains(&k.as_str())))
        {
            problems.push(Problem::new(
                "item",
                "unknown_field",
                "Use only id, fingerprint, facts, purpose and unknown.",
                Some(json!({"fields":ITEM_FIELDS})),
            ));
        }
        let described = describe(item, s, evidence, host, &model, &scan.language, true);
        let known = current.descriptions.get(id);
        // Another session, the CLI or a pulled card described a bound
        // declaration after dispatch. Its group no longer owns it.
        if bound.is_some() && known.is_some_and(|known| described.as_ref().ok() != Some(known)) {
            stale.gone = true;
            stale.add(i, id);
            continue;
        }
        match described {
            Ok(d) => {
                ensure!(
                    known.is_none_or(|known| *known == d),
                    "Conflicting description. Existing work was preserved"
                );
                batch.insert(s.id.clone(), d);
            }
            Err(err) => problems.extend(err.downcast::<InvalidItems>()?.0),
        }
        for mut problem in problems {
            problem.item = i;
            problem.id = id.to_owned();
            found.push(problem);
        }
    }
    if !stale.ids.is_empty() {
        stale.problems.0.extend(found);
        return Err(stale.into());
    }
    if !found.is_empty() {
        return Err(InvalidItems(found).into());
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
            "Throws when quantity <= 0",
            "Returns a List<Order> sorted by date",
            "Maps each line -> total",
            "Calls `Basket#buy`",
            "<img>",
            "Validates the token: rejects expired values",
            "Sets password = null",
            "Adds the Bearer token header",
            "Reads args[0] (the path)",
            "Sums matrix[i][j]",
        ] {
            assert_eq!(plain(&json!(value), 140, true).ok().as_deref(), Some(value));
        }
        let github = format!("Uses ghp_{}", "a1".repeat(18));
        let aws = "Key AKIAA1B2C3D4E5F6G7H8".to_owned();
        let long = "x".repeat(141);
        for (value, reason, at) in [
            ("a\nb", "control_character", Some(1)),
            ("a\u{202e}b", "control_character", Some(1)),
            ("a\u{2028}b", "control_character", Some(1)),
            ("![x](payload)", "link", Some(3)),
            ("See https://example.com", "link", Some(4)),
            ("Visit www.example.com", "link", Some(6)),
            (
                "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9",
                "credential",
                Some(15),
            ),
            ("Sets password = \"example1\"", "credential", Some(5)),
            ("token: abc123def456", "credential", Some(0)),
            (
                "Reads token: id then token: abc123def456",
                "credential",
                Some(21),
            ),
            (github.as_str(), "credential", Some(5)),
            (aws.as_str(), "credential", Some(4)),
            ("-----BEGIN RSA PRIVATE KEY-----", "credential", Some(0)),
            (long.as_str(), "too_long", None),
            ("", "empty_text", None),
            ("  ", "empty_text", None),
        ] {
            let found = plain(&json!(value), 140, true).err().unwrap_or_default();
            let [refusal] = &found[..] else {
                panic!("{value:?} gave {} refusals", found.len());
            };
            assert_eq!((refusal.reason, refusal.at), (reason, at), "{value:?}");
            for secret in ["example", "eyJ", "abc123", "a1a1", "A1B2", "PRIVATE"] {
                assert!(!refusal.message.contains(secret), "{}", refusal.message);
            }
            let message = refusal.message.to_lowercase();
            assert!(!EXIT_WORDS.iter().any(|w| message.contains(w)), "{message}");
        }
        let newline = plain(&json!("a\u{2028}b"), 140, true)
            .err()
            .unwrap_or_default();
        assert!(newline[0].message.contains("U+2028"));
        let both = plain(&json!(format!("See https://example.com {long}")), 140, true);
        let reasons = both
            .err()
            .unwrap_or_default()
            .iter()
            .map(|r| r.reason)
            .collect::<Vec<_>>();
        assert_eq!(reasons, ["too_long", "link"]);
        let error = summary(&json!("a\nb"), 80).unwrap_err().to_string();
        assert!(error.starts_with("Use plain single-line text up to 80 characters"));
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
            skipped_files: vec![],
            drafting: Default::default(),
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

    const EXIT_WORDS: [&str; 9] = [
        "budget",
        "exceeds",
        "conflict",
        "digest",
        "mismatch",
        "integrity",
        "unverified",
        "tamper",
        "altered",
    ];

    #[test]
    fn describe_lists_every_problem_of_an_item() -> Result<()> {
        let owner = serde_json::from_value::<Symbol>(json!({
            "id":"m", "kind":"method", "name":"m", "signature":"T#m()", "file":"T.java",
            "startLine":12, "endLine":40, "startByte":10, "endByte":64, "parent":"t",
            "test":false, "entry":false, "summary":""
        }))?;
        let symbols = HashMap::from([("m", &owner)]);
        let site = serde_json::from_value::<Site>(json!({
            "owner":"m", "target":"m", "name":"m", "op":"CALL", "resolution":"resolved",
            "line":13, "startByte":20, "endByte":23, "dispatch":"virtual",
            "condition":"", "candidates":["m"]
        }))?;
        let evidence = || Evidence {
            fingerprint: "f".into(),
            links: resolved_calls(&owner, &[&site], &symbols).collect(),
            links_truncated: false,
        };
        let long = "y".repeat(160);
        let item = json!({
            "facts":[
                {"text":"Starts here.", "lines":[41, 12, 12]},
                {"text":"x".repeat(141), "sites":["s10"]},
                {"text":"Calls itself.", "sites":["s99", "s10"]},
                {"text":long, "lines":[13]},
                {"text":long, "lines":[14]},
            ],
            "purpose":null,
            "unknown":["See https://example.com"]
        });
        let error =
            describe(&item, &owner, evidence(), "codex", "gpt-6-luna", "en", true).unwrap_err();
        let invalid = error.downcast::<InvalidItems>()?;
        let found = invalid
            .0
            .iter()
            .map(|p| (p.path.as_str(), p.reason, p.allowed.clone(), p.at))
            .collect::<Vec<_>>();
        let lines = Some(json!({"lines":[12, 40]}));
        assert_eq!(
            found,
            [
                ("facts[0].lines[0]", "line_outside_declaration", lines, None),
                ("facts[0].lines[2]", "duplicate_line", None, None),
                (
                    "facts[1].text",
                    "too_long",
                    Some(json!({"max_chars":140})),
                    None
                ),
                (
                    "facts[2].sites[0]",
                    "unknown_site",
                    Some(json!({"sites":["s10"]})),
                    None
                ),
                ("facts[2].sites[1]", "duplicate_site", None, None),
                ("unknown[0]", "link", None, Some(4)),
                (
                    "item",
                    "description_too_long",
                    Some(json!({"max_chars":300})),
                    None
                ),
            ]
        );
        assert!(invalid.0.iter().all(|p| p.id == "m"));
        assert!(invalid.0[6].message.contains("321"));
        let text = invalid.to_string();
        assert!(text.starts_with("Invalid submission. Fix every listed problem: "));
        for p in &invalid.0 {
            let path = if p.path == "item" {
                String::new()
            } else {
                format!(".{}", p.path)
            };
            assert!(
                text.contains(&format!("items[0]{path} {}", p.reason)),
                "{text}"
            );
        }
        assert!(text.contains("unknown[0] link at 4: "));
        // A valid item passes.
        let valid = json!({"facts":[{"text":"Calls itself.", "sites":["s10"]}, {"text":"Starts.", "lines":[12]}],
            "purpose":null, "unknown":[]});
        let d = describe(
            &valid,
            &owner,
            evidence(),
            "codex",
            "gpt-6-luna",
            "en",
            true,
        )?;
        assert_eq!((d.summary.as_str(), d.links.len()), ("Starts.", 1));
        Ok(())
    }

    #[test]
    fn invalid_items_message_keeps_exit_code_2() {
        let problems = (0..60)
            .map(|i| Problem {
                item: i % 3,
                id: format!("id{i}"),
                ..Problem::new(
                    format!("facts[{i}].lines[0]"),
                    "line_outside_declaration",
                    "Cite a line from 12 to 40.",
                    Some(json!({"lines":[12, 40]})),
                )
            })
            .collect();
        let invalid = InvalidItems(problems);
        let text = invalid.to_string();
        assert!(text.starts_with("Invalid "));
        assert!(text.contains(
            "; items[1].facts[1].lines[0] line_outside_declaration: Cite a line from 12 to 40; "
        ));
        assert!(text.ends_with("; and 10 more"));
        let lower = text.to_lowercase();
        assert!(!EXIT_WORDS.iter().any(|w| lower.contains(w)), "{text}");
        let reply = rejection(
            "invalid_submission",
            invalid.keyed(None).map(|(_, p)| p).collect(),
            "Fix them.",
        );
        assert_eq!(reply["error"], "invalid_submission");
        assert_eq!(
            reply["problems"].as_array().map(Vec::len),
            Some(MAX_PROBLEMS)
        );
        assert_eq!(reply["more"], 10);
        assert_eq!(
            reply["problems"][1],
            json!({"item":1, "id":"id1", "path":"facts[1].lines[0]", "reason":"line_outside_declaration",
                "message":"Cite a line from 12 to 40.", "allowed":{"lines":[12, 40]}})
        );
        let refs = HashMap::from([("id1", "0f9e8d7c6b5a")]);
        let (item, keyed) = invalid.keyed(Some(&refs)).nth(1).unwrap_or_default();
        assert_eq!((item, &keyed["ref"]), (1, &json!("0f9e8d7c6b5a")));
        assert!(keyed.get("id").is_none());
        let short = rejection("invalid_submission", vec![json!({})], "Fix it.");
        assert!(short.get("more").is_none());
    }

    #[test]
    fn text_read_back_from_cards_keeps_the_earlier_link_rule() {
        let found = |value: &str, fresh| {
            plain(&json!(value), 140, fresh)
                .err()
                .unwrap_or_default()
                .iter()
                .map(|r| (r.reason, r.at))
                .collect::<Vec<_>>()
        };
        // Earlier versions accepted a www. host. New text refuses it.
        let host = "Strips the www. prefix from host names";
        assert_eq!(plain(&json!(host), 140, false).ok().as_deref(), Some(host));
        assert_eq!(found(host, true), [("link", Some(11))]);
        let both = "Visit WWW.x.org or ftp://x";
        assert_eq!(found(both, true), [("link", Some(6))]);
        // Every other rule still applies to text read back from cards.
        for (value, refusal) in [
            (both, ("link", Some(19))),
            ("See ![x](y)", ("link", Some(7))),
            ("a\u{2028}b", ("control_character", Some(1))),
            ("token: abc123def456", ("credential", Some(0))),
        ] {
            assert_eq!(found(value, false), [refusal], "{value}");
        }
        assert!(summary(&json!("www.local-model"), 80).is_ok());
    }

    #[test]
    fn bound_groups_list_every_problem_and_release_what_was_described_elsewhere() -> Result<()> {
        let (scan, mut graph) =
            project("class A { int a() { return 1; } int b() { return 2; } }\n")?;
        let mut catalog = Catalog::new(&scan, &graph)?;
        let mut fingerprints = HashMap::new();
        for id in ["a", "b", "c"] {
            let s = catalog.symbols[id];
            fingerprints.insert(id, catalog.evidence(s)?.fingerprint);
        }
        let item = |id: &str, fingerprint: &str, text: &str, line: u32| {
            json!({"id":id, "fingerprint":fingerprint, "purpose":null, "unknown":[],
                "facts":[{"text":text, "lines":[line]}]})
        };
        let constant = |id: &str| item(id, &fingerprints[id], "Returns a constant.", 1);
        let args = |items: Vec<Value>| json!({"language":"en", "host":"codex", "model":"gpt-6-luna", "confirm":true, "items":items});
        let sha = |path: &str| digest(&scan.files.iter().find(|f| f.path == path).unwrap().text);
        let bound = [("a", "A.java"), ("b", "A.java"), ("c", "B.java")].map(|(id, path)| Bound {
            id: id.into(),
            sha256: sha(path),
        });
        let save =
            |graph: &mut Snapshot, items| submit(&scan, graph, &args(items), None, Some(&bound));
        let stale = |err: anyhow::Error| {
            let stale = err.downcast::<Stale>().expect("stale declarations");
            let problems = stale.problems.0.iter();
            let listed = problems.map(|p| (p.item, p.id.clone(), p.path.clone(), p.reason));
            (stale.ids.clone(), stale.gone, listed.collect::<Vec<_>>())
        };
        // Changed evidence leaves the other items checked, in the same envelope.
        let mixed = vec![
            item("a", &fingerprints["a"], "Returns a constant.", 9),
            constant("b"),
            item("c", "changed", "Returns a constant.", 1),
        ];
        let changed = (2, "c".into(), "item".into(), "evidence_changed");
        let invalid = (
            0,
            "a".into(),
            "facts[0].lines[0]".into(),
            "line_outside_declaration",
        );
        let err = save(&mut graph, mixed).expect_err("changed evidence");
        assert_eq!(
            stale(err),
            (vec!["c".into()], false, vec![changed, invalid])
        );
        assert!(graph.descriptions.is_empty());
        assert_eq!(save(&mut graph, vec![constant("b")])?, 1);
        // Another client describes a with other text after dispatch.
        let mut page = args(vec![item("a", &fingerprints["a"], "Returns one.", 1)]);
        page["snapshot"] = json!(graph.id);
        page["batch"] = json!(batch_id(None, &graph.id, vec!["a"])?);
        assert_eq!(submit(&scan, &mut graph, &page, None, None)?, 1);
        // The group gives a up, and its identical retry of b stays accepted.
        let err = save(&mut graph, vec![constant("a"), constant("b")]).expect_err("taken");
        let taken = (0, "a".into(), "item".into(), "evidence_changed");
        assert_eq!(stale(err), (vec!["a".into()], true, vec![taken]));
        assert_eq!(save(&mut graph, vec![constant("b")])?, 0);
        // An ordinary batch keeps the plain conflict, and the earlier text stays.
        page["items"] = json!([constant("a")]);
        let err = submit(&scan, &mut graph, &page, None, None).expect_err("conflict");
        assert_eq!(
            err.to_string(),
            "Conflicting description. Existing work was preserved"
        );
        assert_eq!(graph.descriptions["a"].summary, "Returns one.");
        Ok(())
    }

    #[test]
    fn syntax_key_carries_syntax_descriptions() -> Result<()> {
        let scan = |text: &str| Scan {
            files: vec![crate::files::Source {
                path: "A.java".into(),
                sha256: digest(text),
                text: text.into(),
                test: false,
            }],
            hashes: Default::default(),
            id: "source".into(),
            skipped: 0,
            skipped_by_reason: Default::default(),
            policy: "test".into(),
            language: "en".into(),
            vectors: false,
            skipped_files: vec![],
            drafting: Default::default(),
        };
        let method = |text: &str, signature: &str, syntax: Option<&str>| -> Result<Value> {
            let start = text.find("void m").context("method")?;
            let mut value = json!({
                "id":"", "kind":"method", "name":"m", "signature":signature, "file":"A.java",
                "startLine":2, "endLine":2, "startByte":start,
                "endByte":text.find("}\n    void helper").context("end")? + 1,
                "parent":"", "test":false, "entry":false, "summary":"", "syntax":syntax
            });
            let mut symbol: Symbol = serde_json::from_value(value.clone())?;
            symbol.syntax = None;
            value["id"] = json!(syntax_id(&symbol));
            Ok(value)
        };
        // The attributed analysis resolves the call, which the syntax scan cannot.
        let graph = |text: &str, m: Value, resolved: bool| -> Result<Snapshot> {
            let start = text.find("void helper").context("helper")?;
            let call = text.find("helper();").context("call")?;
            let sites = if resolved {
                json!([{"owner":m["id"], "target":"h", "name":"helper", "op":"CALL",
                        "resolution":"resolved", "line":2, "startByte":call, "endByte":call + 8,
                        "dispatch":"virtual", "condition":"", "candidates":["h"]}])
            } else {
                json!([])
            };
            Ok(serde_json::from_value(json!({
                "id":"source", "hashes":{},
                "analysis":{"symbols":[m, {
                    "id":"h", "kind":"method", "name":"helper", "signature":"A#helper()",
                    "file":"A.java", "startLine":3, "endLine":3, "startByte":start,
                    "endByte":start + 16, "parent":"", "test":false, "entry":false, "summary":""
                }], "sites":sites, "relations":[], "limitations":[]}
            }))?)
        };
        let item = json!({"facts":[{"text":"Calls the helper.", "lines":[2]}], "purpose":null, "unknown":[]});
        // Parameter types spelled as written, and a signature both scans share.
        for (declaration, spelled, signature) in [
            (
                "void m(List<String> xs) { helper(); }",
                "A#m(List)",
                "A#m(java.util.List)",
            ),
            ("void m() { helper(); }", "A#m()", "A#m()"),
        ] {
            let text = format!("class A {{\n    {declaration}\n    void helper() {{}}\n}}\n");
            let syntax = (spelled != signature).then_some(spelled);
            let same = scan(&text);
            let mut before = graph(&text, method(&text, spelled, None)?, false)?;
            let mut catalog = Catalog::new(&same, &before)?;
            let s = catalog.symbols[before.analysis.symbols[0].id.as_str()];
            let d = describe(
                &item,
                s,
                catalog.evidence(s)?,
                "codex",
                "gpt-6-luna",
                "en",
                true,
            )?;
            // A syntax-only analysis has no other key for its own declarations.
            assert_eq!(catalog.syntax(s)?, None);
            before.descriptions.insert(d.owner.clone(), d.clone());
            let attributed = |text: &str| graph(text, method(text, signature, syntax)?, true);
            let current = attributed(&text)?;
            let mut catalog = Catalog::new(&same, &current)?;
            let s = catalog.symbols[current.analysis.symbols[0].id.as_str()];
            assert_eq!(
                catalog.syntax(s)?,
                Some((spelled.into(), d.fingerprint.clone()))
            );
            let wanted = describe(
                &item,
                s,
                catalog.evidence(s)?,
                "codex",
                "gpt-6-luna",
                "en",
                true,
            )?;
            assert_ne!(wanted.fingerprint, d.fingerprint);
            assert_eq!(wanted.owner == d.owner, syntax.is_none());
            let mut current = attributed(&text)?;
            reconcile(&same, &mut current, Some(&before), None)?;
            assert_eq!(current.descriptions.values().collect::<Vec<_>>(), [&wanted]);
            let mut pool = Pool::default();
            pool.entries.insert(
                d.fingerprint.clone(),
                Kept {
                    line: 2,
                    byte: 0,
                    seen: 0,
                    description: d.clone(),
                    carried: false,
                },
            );
            let mut current = attributed(&text)?;
            assert_eq!(fill(&same, &mut current, &pool)?, 1);
            assert_eq!(current.descriptions.values().collect::<Vec<_>>(), [&wanted]);
            // Other code, or an explained call, is never carried.
            let edited = text.replace("{ helper(); }", "{ helper(); helper(); }");
            let other = scan(&edited);
            let mut current = attributed(&edited)?;
            reconcile(&other, &mut current, Some(&before), None)?;
            assert_eq!(fill(&other, &mut current, &pool)?, 0);
            assert!(current.descriptions.is_empty());
            let mut linked = d.clone();
            linked.links.insert(0, "Calls the helper.".into());
            before.descriptions.insert(d.owner.clone(), linked.clone());
            pool.entries
                .values_mut()
                .for_each(|k| k.description = linked.clone());
            let mut current = attributed(&text)?;
            reconcile(&same, &mut current, Some(&before), None)?;
            assert_eq!(fill(&same, &mut current, &pool)?, 0);
            assert!(current.descriptions.is_empty());
            // Once the attributed analysis describes the code, neither a
            // removal nor a changed call brings the syntax description back.
            // Exactly its code still does.
            before.descriptions.insert(d.owner.clone(), d.clone());
            let mut current = attributed(&text)?;
            reconcile(&same, &mut current, Some(&before), None)?;
            let mut pool = Pool::default();
            pool.retire(&before, &current, &[]);
            pool.settle(&same, &current)?;
            assert_eq!(fill(&same, &mut attributed(&text)?, &pool)?, 0);
            let callee = text.replace("void helper() {}", "void helper(){ }");
            let changed = scan(&callee);
            let mut next = attributed(&callee)?;
            reconcile(&changed, &mut next, Some(&current), None)?;
            assert_eq!(fill(&changed, &mut next, &pool)?, 0);
            assert!(next.descriptions.is_empty());
            let mut syntax_only = graph(&text, method(&text, spelled, None)?, false)?;
            assert_eq!(fill(&same, &mut syntax_only, &pool)?, 1);
            assert_eq!(syntax_only.descriptions.values().collect::<Vec<_>>(), [&d]);
        }
        Ok(())
    }

    #[test]
    fn drafting_switches_never_change_eligibility() -> Result<()> {
        let symbol = |name: &str, kind: &str, test: bool, summary: &str| {
            serde_json::from_value::<Symbol>(json!({
                "id":name, "kind":kind, "name":name, "signature":format!("T#{name}()"),
                "file":"T.java", "startLine":1, "endLine":1, "startByte":0, "endByte":1,
                "parent":"", "test":test, "entry":false, "summary":summary
            }))
        };
        let graph = Snapshot {
            id: "snapshot".into(),
            hashes: BTreeMap::new(),
            analysis: crate::store::Analysis {
                symbols: vec![
                    symbol("T", "type", true, "Declares a class.")?,
                    symbol("check", "method", true, "Invokes assertEquals.")?,
                    symbol(
                        "get",
                        "method",
                        false,
                        "Annotated with @GET. Declares a method without a body.",
                    )?,
                    symbol("<init>", "method", false, "Declares a constructor.")?,
                    symbol(
                        "<lambda>",
                        "method",
                        false,
                        "Declares a method without a body.",
                    )?,
                ],
                sites: Vec::new(),
                relations: Vec::new(),
                limitations: Vec::new(),
            },
            scip: None,
            descriptions: BTreeMap::new(),
        };
        let symbols = &graph.analysis.symbols;
        let eligibility: Vec<_> = symbols.iter().map(eligible).collect();
        assert_eq!(eligibility, [true, true, true, true, false]);
        let offered = |drafting: Drafting| {
            symbols
                .iter()
                .filter(|s| eligible(s) && drafting.offers(s))
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
        };
        let drafting = |tests, bodyless| Drafting { tests, bodyless };
        assert_eq!(offered(Drafting::default()), ["T", "check", "<init>"]);
        assert_eq!(offered(drafting(false, false)), ["<init>"]);
        assert_eq!(offered(drafting(false, true)), ["get", "<init>"]);
        assert_eq!(
            offered(drafting(true, true)),
            ["T", "check", "get", "<init>"]
        );
        // Status splits eligible declarations into offered and opted-out work.
        let counts = |drafting| {
            let status = status(&graph, drafting);
            let count = |key: &str| status[key].as_u64().unwrap_or(u64::MAX);
            [count("eligible"), count("pending"), count("opted_out")]
        };
        assert_eq!(counts(Drafting::default()), [3, 3, 1]);
        assert_eq!(counts(drafting(false, false)), [1, 1, 3]);
        assert_eq!(counts(drafting(true, true)), [4, 4, 0]);
        Ok(())
    }

    #[test]
    fn estimate_counts_each_file_once() -> Result<()> {
        // 1,010 bytes of source, 2,560 per file and 1,536 per declaration.
        assert_eq!(
            estimate_files([(26, 1000), (1, 10)]),
            json!({"declarations":27,"files":2,"source_bytes":1010,"token_range":[9520, 23801]})
        );
        // One chain reads a file's rules once, however many groups it saves.
        assert_eq!(
            estimate_files([(60, 100)]),
            json!({"declarations":60,"files":1,"source_bytes":100,"token_range":[18964, 47410]})
        );
        assert_eq!(
            estimate_files(std::iter::empty()),
            json!({"declarations":0,"files":0,"source_bytes":0,"token_range":[0, 0]})
        );
        let a = "class A { int a() { return 1; } int b() { return 2; } }\n";
        let (scan, graph) = project(a)?;
        let b = scan.files[1].text.len();
        let all = estimate(&scan, &graph, &Filter::default());
        assert_eq!(
            [&all["declarations"], &all["files"], &all["source_bytes"]],
            [&json!(3), &json!(2), &json!(a.len() + b)]
        );
        let args = json!({"file":"B.java"});
        let one = estimate(&scan, &graph, &Filter::parse(&args)?);
        assert_eq!(
            [&one["declarations"], &one["files"], &one["source_bytes"]],
            [&json!(1), &json!(1), &json!(b)]
        );
        Ok(())
    }

    #[test]
    fn docs_describe_switch_overrides_and_opted_out_work() {
        // Status counts follow the configured switches, never a request's
        // override, so the docs say how to find work only an override offers.
        let counts = "An override changes only the tasks that request offers";
        for doc in [
            include_str!("../README.md"),
            include_str!("../ENRICHMENT.md"),
        ] {
            assert!(doc.contains(counts));
        }
        let skill = include_str!("../packaging/codex/skills/enrich/SKILL.md");
        for phrase in [
            "Pass `tests` or `bodyless` only when the user asks.",
            "When `opted_out` is above zero, report it",
        ] {
            assert!(
                skill.contains(phrase),
                "{phrase} missing in the enrich skill"
            );
        }
    }
}
