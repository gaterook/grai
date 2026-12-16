//! Source cards contain the prose. The accompanying evidence names each claim
//! by a short hash of its text and carries source-relative citations only.
//!
//! Layout `grai-md/3` puts one fact on each line, so a single search hit is
//! self-contained. A type heading names the type, its kind and its project
//! supertypes, and the type description follows on one line. Each method is
//! one list item with its signature and description. Nested items name the
//! calling method, the callee and the explanation of each explained call.
//! Cards list no unexplained calls: source and the graph queries answer that
//! better. Every card names a declaration as its own card does, so searching
//! for that name finds each explained call to it. Only types are separated by
//! blank lines, and the trailer keeps 12 hex digits of the source SHA-256.
//!
//! Both files merge line by line. Nothing depends on byte offsets or on the
//! rest of the card, and the evidence keys each entry by its declaration and
//! writes one entry per line in card order. Changes to adjacent described
//! declarations touch in both files, and Git's union merge, which
//! `.grai/.gitattributes` selects, keeps both sides of such a hunk in both,
//! so each description it keeps still has its entry. A change to an
//! undescribed line touches the card only: beside it, the union can keep a
//! description that the other side dropped together with its entry. Readers
//! accept a merged card with both sides' lines and two trailers, evidence
//! with repeated lines or two headers, and the conflict markers of a merge
//! without the union driver. Sync verifies every line, leaves a description
//! without evidence in such a card pending, and then rewrites both files.
use super::{code, link};
use crate::{
    enrich::{Description, SCHEMA, eligible, resolved_calls},
    files::{Source, digest},
    store::{Site, Snapshot, Symbol},
};
use anyhow::{Context, Result, bail, ensure};
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::sync::LazyLock;

/// Layout tag in the trailer. Readers accept no other card layout.
pub(crate) const FORMAT: &str = "grai-md/3";
/// Hex digits kept from each SHA-256. They detect accidental edits, not
/// authorship. Every citation is still validated against source.
const SHORT: usize = 12;
/// Longest claim, in escaped Markdown bytes.
const MAX_CLAIM: usize = 4000;

pub(crate) fn short(hash: &str) -> &str {
    hash.get(..SHORT).unwrap_or(hash)
}

/// Short hash of a claim's text, as the evidence records it.
fn claim_hash(text: &str) -> String {
    short(&digest(text)).to_owned()
}

pub(crate) fn evidence_path(file: &str) -> String {
    format!(".grai/evidence/{file}.json")
}

/// The closing line of an evidence file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Header {
    pub schema: String,
    pub language: String,
}

/// An evidence file is a JSON array. The opening bracket has a line of its
/// own, each entry follows on one line in the order of the card, and the
/// header closes the array. Inserting an entry therefore never changes
/// another line, and entries touch exactly where their card lines do.
pub(crate) struct Record {
    pub header: Header,
    pub entries: Vec<Entry>,
}

impl Record {
    pub(crate) fn read(bytes: &[u8]) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Line {
            Entry(Entry),
            Header(Header),
        }
        let mut lines: Vec<Line> = serde_json::from_slice(bytes)?;
        let Some(Line::Header(header)) = lines.pop() else {
            bail!("Missing evidence schema");
        };
        let entries = lines
            .into_iter()
            .map(|line| match line {
                Line::Entry(entry) => Ok(entry),
                Line::Header(_) => bail!("Malformed evidence"),
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { header, entries })
    }

    /// The entries of both sides of a merge, in the order a union merge or
    /// `unmerge` leaves them: the current branch's first. Each distinct entry
    /// is kept, because the card shows the prose of both sides until sync
    /// rewrites it. A union merge can repeat the opening and closing lines.
    pub(crate) fn merged(text: &str) -> Result<Self> {
        let mut header: Option<Header> = None;
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        for line in text.lines().filter(|l| !l.is_empty() && *l != "[") {
            if let Some(entry) = line.strip_suffix(',') {
                if seen.insert(entry) {
                    entries.push(serde_json::from_str(entry)?);
                }
            } else {
                let last: Header =
                    serde_json::from_str(line.strip_suffix(']').context("Malformed evidence")?)?;
                ensure!(
                    header
                        .as_ref()
                        .is_none_or(|h| (&h.schema, &h.language) == (&last.schema, &last.language)),
                    "The merged evidence names two schemas or languages"
                );
                header = Some(last);
            }
        }
        let header = header.context("Missing evidence schema")?;
        Ok(Self { header, entries })
    }

    /// Entries keep the order of the card, which `render` writes them in.
    fn write(language: &str, entries: Vec<Entry>) -> Result<String> {
        let mut out = String::from("[\n");
        for entry in &entries {
            out.push_str(&serde_json::to_string(entry)?);
            out.push_str(",\n");
        }
        let header = Header {
            schema: SCHEMA.to_owned(),
            language: language.to_owned(),
        };
        out.push_str(&serde_json::to_string(&header)?);
        out.push_str("]\n");
        Ok(out)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    /// Signature of the described declaration. The card's simple names
    /// cannot identify it.
    pub key: String,
    pub fingerprint: String,
    pub host: String,
    pub model: String,
    facts: Vec<Citation>,
    purpose: Option<Citation>,
    unknown: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Citation {
    /// Short hash of the claim's text. The card holds the text itself.
    hash: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    lines: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sites: Vec<String>,
}

fn escape(text: &str) -> String {
    let mut result = String::new();
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    for (pos, c) in text.char_indices() {
        if "\\[]*_&~|<`".contains(c)
            || (pos == 0 && "#-+=!>".contains(c))
            || (pos == digits && digits > 0 && ".)".contains(c))
        {
            result.push('\\');
        }
        result.push(c);
    }
    result
}

/// The text of escaped Markdown, if the escaping is exactly what the writer
/// produces. Any other form could carry active Markdown.
fn unescape(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_CLAIM {
        return None;
    }
    let mut text = String::new();
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        text.push(if c == '\\' { chars.next()? } else { c });
    }
    (escape(&text) == raw).then_some(text)
}

/// Each prefix of escaped Markdown that ends before a space or at the end,
/// as its byte length and the short hash of its text.
fn prefixes(raw: &str) -> Vec<(usize, String)> {
    let finish = |hasher: Sha256| short(&format!("{:x}", hasher.finalize())).to_owned();
    let mut hasher = Sha256::new();
    let mut found = Vec::new();
    let mut chars = raw.char_indices();
    let mut buffer = [0; 4];
    while let Some((at, c)) = chars.next() {
        if c == ' ' {
            found.push((at, finish(hasher.clone())));
        }
        let c = match c {
            '\\' => match chars.next() {
                Some((_, next)) => next,
                None => return found,
            },
            c => c,
        };
        hasher.update(c.encode_utf8(&mut buffer).as_bytes());
    }
    found.push((raw.len(), finish(hasher)));
    found
}

/// Split escaped Markdown into claims with these hashes, in order, joined by
/// single spaces. Only one prefix can have a claim's hash, so the split is
/// exact.
fn split<'a>(raw: &'a str, hashes: &[&str]) -> Option<Vec<&'a str>> {
    let (last, init) = hashes.split_last()?;
    let mut rest = raw;
    let mut claims = Vec::new();
    for hash in init {
        let (end, _) = prefixes(rest).into_iter().find(|(_, h)| h == hash)?;
        claims.push(&rest[..end]);
        rest = rest.get(end + 1..)?;
    }
    let (end, _) = prefixes(rest).into_iter().find(|(_, h)| h == last)?;
    (end == rest.len()).then(|| {
        claims.push(rest);
        claims
    })
}

/// A card line that holds prose, without its structure.
enum Part<'a> {
    /// A declaration's claims, joined by single spaces: the text after the
    /// dash of a method line, or the line below a type heading.
    Description(&'a str),
    /// The explanation on a call line.
    Call(&'a str),
}

/// Escaping keeps every prose line from looking like a heading or list item,
/// and no signature, name or link contains a spaced dash. Escaped prose never
/// starts with `<`, so a comment line is a trailer that a conflicted merge
/// left behind.
fn parts(body: &str) -> impl Iterator<Item = Part<'_>> {
    body.lines().filter_map(|line| {
        if line.is_empty() || line.starts_with('#') || line.starts_with("<!--") {
            return None;
        }
        let Some(item) = line.strip_prefix("  ").unwrap_or(line).strip_prefix("- ") else {
            return Some(Part::Description(line));
        };
        let (head, prose) = item.split_once(" — ")?;
        Some(if head.contains(" -> ") {
            Part::Call(prose)
        } else {
            Part::Description(prose)
        })
    })
}

/// Card prose matched to its evidence.
pub(crate) struct Prose {
    /// The text of each claim found in the card, by short hash.
    texts: HashMap<String, String>,
    /// Whether every claim of each entry appears in the card.
    pub complete: Vec<bool>,
}

/// Both sides of every Git conflict in a card or its evidence, without the
/// markers or the common ancestor's lines, or `None` without conflicts.
/// Escaped prose never starts with `<`, `|`, `=` or `>`, and evidence lines
/// start with a bracket, so a marker line is never content. Import still
/// verifies every line, and sync then rewrites both files.
pub(crate) fn unmerge(text: &str) -> Result<Option<String>> {
    #[derive(PartialEq)]
    enum Side {
        Both,
        Ours,
        Base,
        Theirs,
    }
    let marker = |line: &str, mark: &str| {
        line.strip_prefix(mark)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
    };
    let mut side = Side::Both;
    let mut found = false;
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let bare = line.strip_suffix('\n').unwrap_or(line);
        let next = match side {
            Side::Both if marker(bare, "<<<<<<<") => Some(Side::Ours),
            Side::Ours if marker(bare, "|||||||") => Some(Side::Base),
            Side::Ours | Side::Base if bare == "=======" => Some(Side::Theirs),
            Side::Theirs if marker(bare, ">>>>>>>") => Some(Side::Both),
            _ => None,
        };
        if let Some(next) = next {
            side = next;
            found = true;
        } else if side != Side::Base {
            out.push_str(line);
        }
    }
    ensure!(side == Side::Both, "An unfinished merge conflict remains");
    Ok(found.then_some(out))
}

/// Whether a card holds any description or call explanation.
pub(crate) fn has_prose(body: &str) -> bool {
    parts(body).next().is_some()
}

/// Whether a merge combined both sides of a card: its body keeps the other
/// side's trailer, or lists one declaration twice under one heading. A change
/// to an undescribed line has no evidence, so beside it the union, or
/// `unmerge`, can keep a description that the other side dropped together
/// with its evidence entry.
pub(crate) fn combined(body: &str) -> bool {
    let mut heading = "";
    let mut seen = HashSet::new();
    body.lines().any(|line| {
        let key = if line.starts_with("<!--") {
            return true;
        } else if let Some(rest) = line.strip_prefix("# ") {
            heading = rest.split(' ').next().unwrap_or(rest);
            ""
        } else if let Some(item) = line.strip_prefix("- ") {
            item.split_once(" — ").map_or(item, |(head, _)| head)
        } else {
            return false;
        };
        !seen.insert((heading, key))
    })
}

/// Find the claims of every evidence entry in the card. Each description and
/// call explanation in the card must belong to an entry, so an edited line or
/// a mismatched merge never passes for verified text. In a card that a merge
/// combined, a line without an entry is what one side dropped: it is never
/// imported, and its declaration stays pending.
pub(crate) fn verify(body: &str, entries: &[Entry]) -> Result<Prose> {
    let merged = combined(body);
    // The writer renders each distinct description claim once, in order.
    let lines = entries
        .iter()
        .map(|e| {
            let mut hashes = Vec::new();
            for c in e.claims().filter(|c| c.sites.is_empty()) {
                if !hashes.contains(&c.hash.as_str()) {
                    hashes.push(c.hash.as_str());
                }
            }
            hashes
        })
        .collect::<Vec<_>>();
    let mut first = HashMap::<&str, Vec<usize>>::new();
    for (i, hashes) in lines.iter().enumerate() {
        if let Some(hash) = hashes.first() {
            first.entry(hash).or_default().push(i);
        }
    }
    let edges = entries
        .iter()
        .flat_map(Entry::claims)
        .filter(|c| !c.sites.is_empty())
        .map(|c| c.hash.as_str())
        .collect::<HashSet<_>>();
    let mut texts = HashMap::new();
    let mut described = vec![false; entries.len()];
    let mut calls = HashSet::new();
    for part in parts(body) {
        match part {
            Part::Call(raw) => {
                let text = unescape(raw).context("A call explanation in the card is malformed")?;
                let hash = claim_hash(&text);
                if !edges.contains(hash.as_str()) {
                    ensure!(
                        merged,
                        "A call explanation in the card has no matching evidence"
                    );
                    continue;
                }
                calls.insert(hash.clone());
                texts.insert(hash, text);
            }
            Part::Description(raw) => {
                // Entries whose first claim has the hash of some prefix.
                let mut matched = false;
                for (_, hash) in prefixes(raw) {
                    for &i in first.get(hash.as_str()).map_or(&[][..], Vec::as_slice) {
                        let Some(found) = split(raw, &lines[i]).and_then(|claims| {
                            claims.into_iter().map(unescape).collect::<Option<Vec<_>>>()
                        }) else {
                            continue;
                        };
                        for (hash, text) in lines[i].iter().zip(found) {
                            texts.insert((*hash).to_owned(), text);
                        }
                        described[i] = true;
                        matched = true;
                    }
                }
                ensure!(
                    matched || merged,
                    "A description in the card has no matching evidence"
                );
            }
        }
    }
    let complete = entries
        .iter()
        .zip(&lines)
        .zip(&described)
        .map(|((e, hashes), described)| {
            (hashes.is_empty() || *described)
                && e.claims()
                    .filter(|c| !c.sites.is_empty())
                    .all(|c| calls.contains(&c.hash))
        })
        .collect();
    Ok(Prose { texts, complete })
}

impl Entry {
    /// Facts, then the purpose.
    fn claims(&self) -> impl Iterator<Item = &Citation> {
        self.facts.iter().chain(&self.purpose)
    }

    /// The submission this entry records, with each claim's text from the
    /// card. Lines are relative to the declaration's first line.
    pub(crate) fn item(&self, prose: &Prose, s: &Symbol) -> Result<Value> {
        ensure!(
            self.facts.len() <= 40 && self.unknown.len() <= 8,
            "Too many shared claims"
        );
        let claim = |c: &Citation| -> Result<Value> {
            let text = prose.texts.get(&c.hash).context("Missing shared claim")?;
            let mut item = json!({"text":text});
            if !c.lines.is_empty() {
                let lines = c
                    .lines
                    .iter()
                    .map(|n| s.start_line.checked_add(*n).context("Invalid shared line"))
                    .collect::<Result<Vec<_>>>()?;
                item["lines"] = json!(lines);
            }
            if !c.sites.is_empty() {
                item["sites"] = json!(c.sites);
            }
            Ok(item)
        };
        let facts = self.facts.iter().map(claim).collect::<Result<Vec<_>>>()?;
        let purpose = self.purpose.as_ref().map(claim).transpose()?;
        Ok(json!({"facts":facts, "purpose":purpose, "unknown":self.unknown}))
    }
}

/// A card written in another `grai-md` layout. Readers name the card and
/// the remedy, because this build keeps no converter.
#[derive(Debug)]
pub(crate) struct UnsupportedLayout;

impl std::fmt::Display for UnsupportedLayout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Unsupported card layout. Remove the card and its evidence, then run grai sync")
    }
}

impl std::error::Error for UnsupportedLayout {}

/// A later GRAI wrote the card. An older writer must neither import nor
/// rewrite it.
#[derive(Debug)]
pub(crate) struct NewerLayout;

impl std::fmt::Display for NewerLayout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("A newer GRAI wrote this card. Upgrade GRAI before syncing")
    }
}

impl std::error::Error for NewerLayout {}

/// The layout number in a card's trailer, if it has one.
fn layout(data: &str) -> Option<u32> {
    let rest = data
        .trim_end()
        .rsplit('\n')
        .next()?
        .strip_prefix("<!-- grai-md/")?;
    let end = rest.find(|c: char| !c.is_ascii_digit())?;
    rest[..end].parse().ok()
}

/// Whether a later GRAI wrote the card.
pub(crate) fn newer(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(layout)
        .is_some_and(|n| n > u32::from(super::MAP_FORMAT))
}

/// A card's body without its trailer `<!-- grai-md/3 SOURCE -->`, where
/// SOURCE is the short SHA-256 of the source file. Prose is verified against
/// the evidence, so nothing else in the trailer would survive a merge.
pub(crate) fn open(bytes: &[u8]) -> Result<&str> {
    let data = std::str::from_utf8(bytes)?;
    match layout(data) {
        Some(n) if n > u32::from(super::MAP_FORMAT) => return Err(NewerLayout.into()),
        Some(n) if n < u32::from(super::MAP_FORMAT) => return Err(UnsupportedLayout.into()),
        // The first layout had no trailer and named itself in its header.
        None if data.lines().nth(2) == Some("- Format · `grai-md/1`") => {
            return Err(UnsupportedLayout.into());
        }
        _ => {}
    }
    let (body, source) = data
        .strip_suffix(" -->\n")
        .and_then(|s| s.rsplit_once(&format!("<!-- {FORMAT} ")))
        .context("Missing map footer")?;
    ensure!(
        source.len() == SHORT
            && source
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "Invalid source digest"
    );
    Ok(body)
}

fn member(s: &Symbol) -> &str {
    s.signature
        .rsplit_once('#')
        .map_or(&s.signature, |(_, name)| name)
}

/// The qualified text a card shows for a declaration before names shrink.
fn shown(s: &Symbol) -> &str {
    if s.kind == "type" {
        &s.signature
    } else {
        member(s)
    }
}

/// The kind word of a type heading, from fixed analyzer summaries.
fn kind(s: &Symbol) -> Option<&'static str> {
    Some(match s.summary.as_str() {
        "Declares a class." => "class",
        "Declares an interface." => "interface",
        "Declares an enumeration." => "enum",
        "Declares a record." => "record",
        "Declares an annotation type." => "annotation",
        "Declares a type alias." => "type alias",
        "Declares a TypeScript module." => "module",
        _ => return None,
    })
}

/// A Java identifier: a letter, letter number, currency symbol or connector
/// punctuation, followed by any of those, digits or combining marks.
const IDENTIFIER: &str = r"[\p{L}\p{Nl}\p{Sc}\p{Pc}][\p{L}\p{Nl}\p{Sc}\p{Pc}\p{Mn}\p{Mc}\p{Nd}]*";

/// A qualified name. Its last identifier is the simple name.
static QUALIFIED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?:{IDENTIFIER}\.)+({IDENTIFIER})"))
        .expect("constant qualified name pattern")
});

/// Any type name, including a default-package, local or source-spelled one.
static TYPE_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?:{IDENTIFIER}\.)*({IDENTIFIER})")).expect("constant type name pattern")
});

/// Simple type names for the declarations of one source file. A name stays
/// qualified only when two of the file's own declarations use different
/// types with that simple name. Other files do not affect it, so every card
/// names a declaration exactly as its declaring card does.
#[derive(Default)]
pub(super) struct Names(HashSet<String>);

impl Names {
    pub(super) fn of(declarations: &[&Symbol]) -> Self {
        // Only type names take part: declared types and parameter types. A
        // constructor shares its type's name without making it ambiguous.
        Self::new(declarations.iter().filter(|s| eligible(s)).map(|s| {
            let shown = shown(s);
            if s.kind == "type" {
                shown
            } else {
                shown.find('(').map_or("", |at| &shown[at..])
            }
        }))
    }

    fn new<'a>(members: impl IntoIterator<Item = &'a str>) -> Self {
        let mut first = HashMap::<&str, &str>::new();
        let mut clashes = HashSet::new();
        for text in members {
            for c in TYPE_NAME.captures_iter(text) {
                let (Some(full), Some(simple)) = (c.get(0), c.get(1)) else {
                    continue;
                };
                if *first.entry(simple.as_str()).or_insert(full.as_str()) != full.as_str() {
                    clashes.insert(simple.as_str().to_owned());
                }
            }
        }
        Self(clashes)
    }

    fn short(&self, text: &str) -> String {
        QUALIFIED
            .replace_all(text, |c: &Captures| {
                if self.0.contains(&c[1]) {
                    c[0].to_owned()
                } else {
                    c[1].to_owned()
                }
            })
            .into_owned()
    }
}

fn linked(from: &Source, target: &Symbol, label: String) -> String {
    if target.file == from.path {
        return label;
    }
    let to = format!(".grai/src/{}.grai", target.file);
    let src = format!(".grai/src/{}.grai", from.path);
    format!("[{}]({})", label, link(&src, &to).replace("%2E", "."))
}

/// What one declaration contributes to its card, before any text is written.
struct Section<'a> {
    symbol: &'a Symbol,
    desc: Option<&'a Description>,
    /// Targets of verified call explanations by site ID.
    explained: HashMap<String, &'a Symbol>,
}

fn plan<'a>(
    s: &'a Symbol,
    sites: &[&'a Site],
    desc: Option<&'a Description>,
    all: &HashMap<&str, &'a Symbol>,
) -> Section<'a> {
    let mut explained = HashMap::new();
    if let Some(d) = desc {
        for call in resolved_calls(s, sites, all) {
            if d.links.contains_key(&call.key()) {
                explained.insert(call.site_id(s), call.target);
            }
        }
    }
    Section {
        symbol: s,
        desc,
        explained,
    }
}

struct Card<'a> {
    source: &'a Source,
    all: &'a HashMap<&'a str, &'a Symbol>,
    /// Type names of the declarations of each file the card shows.
    naming: &'a HashMap<&'a str, Names>,
    /// Declaring type and name of methods that share their name with another.
    overloaded: HashSet<(&'a str, &'a str)>,
    body: String,
    entries: Vec<Entry>,
}

impl Card<'_> {
    fn names(&self, file: &str) -> &Names {
        static EMPTY: LazyLock<Names> = LazyLock::new(Names::default);
        self.naming.get(file).unwrap_or(&EMPTY)
    }

    /// A callee is named as its own card names it, whichever card shows the
    /// call, so a single search string finds every explained call to it.
    fn target(&self, target: &Symbol) -> String {
        let names = self.names(&target.file);
        let label = match self.all.get(target.parent.as_str()) {
            _ if target.kind == "type" => code(&names.short(&target.signature)),
            Some(owner) if target.name == owner.name => {
                // A constructor shows its type as the declaring card shortens
                // it, so constructors of same-named nested types stay apart.
                let params = member(target).get(target.name.len()..).unwrap_or_default();
                code(&format!(
                    "{}{}",
                    names.short(&owner.signature),
                    names.short(params)
                ))
            }
            Some(owner) => code(&format!(
                "{}.{}",
                names.short(&owner.signature),
                names.short(member(target))
            )),
            None => code(&target.signature),
        };
        linked(self.source, target, label)
    }

    /// A call line names its caller briefly. Overloads keep their parameters.
    fn caller(&self, s: &Symbol) -> String {
        if s.kind != "type"
            && self
                .overloaded
                .contains(&(s.parent.as_str(), s.name.as_str()))
        {
            code(&self.names(&s.file).short(member(s)))
        } else {
            code(&s.name)
        }
    }

    fn heading(&mut self, s: &Symbol, supers: &[(&str, &Symbol)]) -> Result<()> {
        if !self.body.is_empty() {
            self.body.push('\n');
        }
        write!(self.body, "# {}", code(&s.signature))?;
        if let Some(kind) = kind(s) {
            write!(self.body, " {kind}")?;
        }
        for (word, relation) in [("extends", "EXTENDS"), ("implements", "IMPLEMENTS")] {
            let names = supers
                .iter()
                .filter(|(k, _)| *k == relation)
                .map(|(_, t)| linked(self.source, t, code(&t.signature)))
                .collect::<Vec<_>>();
            if !names.is_empty() {
                write!(self.body, " {word} {}", names.join(", "))?;
            }
        }
        self.body.push('\n');
        Ok(())
    }

    fn section(&mut self, part: &Section<'_>, supers: &[(&str, &Symbol)]) -> Result<()> {
        let s = part.symbol;
        let method = s.kind != "type";
        if method {
            let line = code(&self.names(&s.file).short(member(s)));
            write!(self.body, "- {line}")?;
        } else {
            self.heading(s, supers)?;
        }
        let caller = self.caller(s);
        match part.desc {
            Some(d) => {
                let labels = part
                    .explained
                    .iter()
                    .map(|(id, t)| (id.as_str(), self.target(t)))
                    .collect::<HashMap<_, _>>();
                self.claims(s, d, &labels, &caller, method)?;
            }
            None if method => self.body.push('\n'),
            None => {}
        }
        Ok(())
    }

    /// Prose shares the method line, or the line below a type heading. Each
    /// call explanation gets its own list item that names the caller. A claim
    /// is written once, even when its evidence covers several calls.
    fn claims(
        &mut self,
        s: &Symbol,
        d: &Description,
        labels: &HashMap<&str, String>,
        caller: &str,
        method: bool,
    ) -> Result<()> {
        let proof = &d.evidence;
        let mut entries = vec![None; proof.facts.len() + usize::from(proof.purpose.is_some())];
        let mut rendered = HashSet::new();
        for edges in [false, true] {
            let mut first = true;
            for (i, claim) in proof.facts.iter().chain(&proof.purpose).enumerate() {
                if claim.sites.is_empty() == edges {
                    continue;
                }
                let mut targets = Vec::new();
                for site in &claim.sites {
                    let label = labels
                        .get(site.as_str())
                        .context("Missing verified call target")?;
                    if !targets.contains(label) {
                        targets.push(label.clone());
                    }
                }
                let line = targets.join(", ");
                if rendered.insert((targets, &claim.text)) {
                    if edges {
                        let indent = if method { "  " } else { "" };
                        write!(self.body, "{indent}- {caller} -> {line} — ")?;
                    } else if !first {
                        self.body.push(' ');
                    } else if method {
                        self.body.push_str(" — ");
                    }
                    first = false;
                    self.body.push_str(&escape(&claim.text));
                    if edges {
                        self.body.push('\n');
                    }
                }
                let lines = claim
                    .lines
                    .iter()
                    .map(|n| n.checked_sub(s.start_line).context("Invalid source line"))
                    .collect::<Result<Vec<_>>>()?;
                entries[i] = Some(Citation {
                    hash: claim_hash(&claim.text),
                    lines,
                    sites: claim.sites.clone(),
                });
            }
            // Close the method line, or the type description when present.
            if !edges && (method || !first) {
                self.body.push('\n');
            }
        }
        let mut facts = entries
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .context("Missing rendered fact")?;
        let purpose = if proof.purpose.is_some() {
            facts.pop()
        } else {
            None
        };
        self.entries.push(Entry {
            key: s.signature.clone(),
            fingerprint: d.fingerprint.clone(),
            host: d.host.clone(),
            model: d.model.clone(),
            facts,
            purpose,
            unknown: proof.unknown.clone(),
        });
        Ok(())
    }
}

/// The project-wide lookups that every card of one render shares.
pub(super) struct Project<'a> {
    pub(super) all: &'a HashMap<&'a str, &'a Symbol>,
    /// Linkable sites by owner.
    pub(super) sites: &'a HashMap<&'a str, Vec<&'a Site>>,
    /// Project supertypes of each type, in a stable order.
    pub(super) supers: &'a HashMap<&'a str, Vec<(&'a str, &'a Symbol)>>,
    /// Type names of the declarations of each file a card shows.
    pub(super) naming: &'a HashMap<&'a str, Names>,
}

pub(super) fn render(
    source: &Source,
    symbols: &[&Symbol],
    project: &Project,
    graph: &Snapshot,
    language: &str,
) -> Result<(String, Option<String>)> {
    let Project {
        all,
        sites,
        supers,
        naming,
    } = *project;
    // Group by the actual declaring type so a nested class never takes
    // ownership of the next method in its enclosing class.
    let mut methods = HashMap::<&str, Vec<&Symbol>>::new();
    for s in symbols
        .iter()
        .copied()
        .filter(|s| s.kind == "method" && eligible(s))
    {
        methods.entry(&s.parent).or_default().push(s);
    }
    let mut order = Vec::new();
    for ty in symbols.iter().copied().filter(|s| s.kind == "type") {
        order.push(ty);
        order.extend(methods.remove(ty.id.as_str()).unwrap_or_default());
    }
    order.extend(
        symbols.iter().copied().filter(|s| {
            s.kind == "method" && eligible(s) && methods.contains_key(s.parent.as_str())
        }),
    );
    let parts = order
        .iter()
        .map(|s| {
            let desc = graph.descriptions.get(&s.id).filter(|d| d.owner == s.id);
            plan(
                s,
                sites.get(s.id.as_str()).map_or(&[], Vec::as_slice),
                desc,
                all,
            )
        })
        .collect::<Vec<_>>();
    let mut counts = HashMap::<(&str, &str), usize>::new();
    for s in order.iter().filter(|s| s.kind != "type") {
        *counts
            .entry((s.parent.as_str(), s.name.as_str()))
            .or_default() += 1;
    }
    let mut card = Card {
        source,
        all,
        naming,
        overloaded: counts
            .into_iter()
            .filter(|(_, n)| *n > 1)
            .map(|(key, _)| key)
            .collect(),
        body: String::new(),
        entries: Vec::new(),
    };
    for part in &parts {
        let own = supers
            .get(part.symbol.id.as_str())
            .map_or(&[][..], Vec::as_slice);
        card.section(part, own)?;
    }
    if card.body.is_empty() {
        writeln!(card.body, "# {}", code(&source.path))?;
    }
    let proof = if card.entries.is_empty() {
        None
    } else {
        Some(Record::write(language, card.entries)?)
    };
    writeln!(card.body, "\n<!-- {FORMAT} {} -->", short(&source.sha256))?;
    Ok((card.body, proof))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn untrusted_text_is_plain_and_reversible() {
        for s in [
            "# Heading",
            "![x](file)",
            "1. item",
            "a_b *b* \\ x",
            "=== ",
            "déjà vu",
        ] {
            let body = escape(s);
            assert_ne!(body.chars().next(), Some('#'));
            assert_eq!(unescape(&body).as_deref(), Some(s));
        }
        // Only the writer's own escaping counts as plain text.
        for raw in ["*b*", "a\\b", "x\\", ""] {
            assert_eq!(unescape(raw), None, "{raw}");
        }
    }

    fn entry(key: &str, claims: &[(&str, &[&str])]) -> Entry {
        let facts = claims
            .iter()
            .map(|(text, sites)| json!({"hash":claim_hash(text),"sites":sites}))
            .collect::<Vec<_>>();
        serde_json::from_value(json!({
            "key":key,"fingerprint":format!("f-{key}"),"host":"codex","model":"m",
            "facts":facts,"purpose":null,"unknown":[]
        }))
        .expect("entry")
    }

    #[test]
    fn card_prose_must_match_its_evidence() -> Result<()> {
        let entries = [
            entry("A", &[("Keeps orders.", &[]), ("Never empty.", &[])]),
            entry(
                "A#run()",
                &[
                    ("Runs.", &[]),
                    ("Runs it again.", &[]),
                    ("Calls B.", &["s1"]),
                ],
            ),
            entry("A#x()", &[("Returns the total.", &[])]),
            // The text of x() is a prefix of this one at a word boundary.
            entry("A#y()", &[("Returns the total. Applies discounts.", &[])]),
        ];
        let body = "# `A` class\nKeeps orders. Never empty.\n- `run()` — Runs. Runs it again.\n  \
                    - `run` -> `B.go()` — Calls B.\n- `stop()`\n- `x()` — Returns the total.\n\
                    - `y()` — Returns the total. Applies discounts.\n\n";
        let prose = verify(body, &entries)?;
        assert_eq!(prose.complete, [true; 4]);
        let item = entries[1].item(
            &prose,
            &serde_json::from_value(json!({
                "id":"r","kind":"method","name":"run","signature":"A#run()","file":"A.java",
                "startLine":3,"endLine":3,"startByte":0,"endByte":1,"parent":"","test":false,
                "entry":false,"summary":""
            }))?,
        )?;
        assert_eq!(item["facts"][1]["text"], "Runs it again.");
        assert_eq!(item["facts"][2]["sites"], json!(["s1"]));
        // An edited description or explanation has no evidence.
        for (old, new) in [
            ("Never empty.", "Never full."),
            ("Calls B.", "Calls C."),
            ("total.\n", "sum.\n"),
        ] {
            assert!(
                verify(&body.replacen(old, new, 1), &entries).is_err(),
                "{new}"
            );
        }
        assert!(
            verify(
                &body.replace("Runs it again.", "Runs *it* again."),
                &entries
            )
            .is_err()
        );
        // A missing line leaves its entry incomplete without failing the card.
        let shorter = body.replace(" — Returns the total. Applies discounts.", "");
        assert_eq!(
            verify(&shorter, &entries)?.complete,
            [true, true, true, false]
        );
        assert!(has_prose(body) && !has_prose("# `A` class\n- `stop()`\n\n"));
        Ok(())
    }

    #[test]
    fn evidence_entries_follow_card_order_and_insert_without_changing_others() -> Result<()> {
        let one = Record::write("java", vec![entry("A#b()", &[("B.", &[])])])?;
        // The card lists b() before a(), so the evidence does too.
        let two = Record::write(
            "java",
            vec![
                entry("A#b()", &[("B.", &[])]),
                entry("A#a()", &[("A.", &[])]),
            ],
        )?;
        assert!(
            one.starts_with("[\n{\"key\":\"A#b()\",")
                && one.ends_with(",\n{\"schema\":\"java-v2\",\"language\":\"java\"}]\n")
        );
        let added = two
            .lines()
            .filter(|l| !one.lines().any(|o| o == *l))
            .collect::<Vec<_>>();
        assert_eq!(added.len(), 1);
        assert!(added[0].starts_with("{\"key\":\"A#a()\","));
        assert_eq!(two.lines().position(|l| l == added[0]), Some(2));
        let record = Record::read(two.as_bytes())?;
        assert_eq!(record.header.schema, SCHEMA);
        assert_eq!(
            record
                .entries
                .iter()
                .map(|e| e.key.as_str())
                .collect::<Vec<_>>(),
            ["A#b()", "A#a()"]
        );
        for bad in [
            "{}",
            "[]",
            "[\n{\"schema\":\"java-v2\",\"language\":\"java\"},\n{\"schema\":\"x\",\"language\":\"y\"}]",
        ] {
            assert!(Record::read(bad.as_bytes()).is_err(), "{bad}");
        }
        Ok(())
    }

    #[test]
    fn parameter_types_use_simple_names_unless_they_clash() {
        let names = Names::new([
            "isAllowed(java.lang.String)",
            "put(java.util.Map<java.lang.String,shop.Order[]>,java.lang.String...)",
            "merge(shop.Item,shop.Basket.Item)",
        ]);
        assert_eq!(
            names.short("isAllowed(java.lang.String)"),
            "isAllowed(String)"
        );
        assert_eq!(
            names.short("put(java.util.Map<java.lang.String,shop.Order[]>,java.lang.String...)"),
            "put(Map<String,Order[]>,String...)"
        );
        assert_eq!(
            names.short("merge(shop.Item,shop.Basket.Item)"),
            "merge(shop.Item,shop.Basket.Item)"
        );
        assert_eq!(names.short("load(int)"), "load(int)");
    }

    #[test]
    fn unqualified_type_names_clash_and_identifiers_follow_java() {
        // A default-package, local or syntax-only type name has no dot.
        let names = Names::new(["Date", "(java.util.Date)", "(Date)"]);
        assert_eq!(names.short("of(java.util.Date)"), "of(java.util.Date)");
        let plain = Names::default();
        assert_eq!(plain.short("f(com.उदाहरण.Order)"), "f(Order)");
        assert_eq!(plain.short("h(app.€uro.Money,x.y_z.Ab$)"), "h(Money,Ab$)");
        let symbol = |kind: &str, name: &str, signature: &str| -> Symbol {
            serde_json::from_value(json!({
                "id":signature,"kind":kind,"name":name,"signature":signature,"file":"Order.java",
                "startLine":1,"endLine":1,"startByte":0,"endByte":1,"parent":"","test":false,
                "entry":false,"summary":""
            }))
            .expect("symbol")
        };
        let (order, init, merge) = (
            symbol("type", "Order", "shop.Order"),
            symbol("method", "Order", "shop.Order#Order(int)"),
            symbol("method", "merge", "shop.Order#merge(shop.Order)"),
        );
        // A constructor named after its type does not make the type ambiguous.
        let names = Names::of(&[&order, &init, &merge]);
        assert_eq!(names.short("merge(shop.Order)"), "merge(Order)");
    }

    #[test]
    fn conflicted_merges_keep_both_sides_without_the_ancestor() -> Result<()> {
        assert_eq!(unmerge("# `A` class\n- `a()`\n")?, None);
        let card = "# `A` class\n<<<<<<< HEAD\n- `a()` — Opens.\n- `b()`\n||||||| base\n- `a()`\n\
                    - `b()`\n=======\n- `a()`\n- `b()` — Closes.\n>>>>>>> other\n";
        let merged = unmerge(card)?.expect("conflict");
        assert_eq!(
            merged,
            "# `A` class\n- `a()` — Opens.\n- `b()`\n- `a()`\n- `b()` — Closes.\n"
        );
        assert!(unmerge("<<<<<<< HEAD\n- `a()`\n=======\n").is_err());
        // Escaped prose cannot look like a marker.
        assert_eq!(unmerge(&escape("======= <<<<<<< x"))?, None);
        let line = |key: &str, text: &str| -> Result<String> {
            Ok(serde_json::to_string(&entry(key, &[(text, &[])]))? + ",")
        };
        let header = r#"{"schema":"java-v2","language":"en"}]"#;
        // Lines both sides share appear once, and the current branch comes first.
        let text = format!(
            "[\n{}\n{}\n[\n{}\n{}\n{header}\n{header}\n",
            line("A#b()", "Ours.")?,
            line("A#a()", "Theirs.")?,
            line("A#b()", "Theirs.")?,
            line("A#a()", "Theirs.")?
        );
        let record = Record::merged(&text)?;
        let keys = record
            .entries
            .iter()
            .map(|e| e.key.as_str())
            .collect::<Vec<_>>();
        assert_eq!(keys, ["A#b()", "A#a()", "A#b()"]);
        assert_eq!(record.entries[0].facts[0].hash, claim_hash("Ours."));
        let other = r#"{"schema":"java-v2","language":"de"}]"#;
        assert!(Record::merged(&format!("[\n{header}\n{other}\n")).is_err());
        Ok(())
    }

    #[test]
    fn trailer_names_the_source_and_unsupported_layouts() -> Result<()> {
        let body = "# `A` class\n- `run()` — Runs.\n\n";
        let card = format!("{body}<!-- {FORMAT} 0123456789ab -->\n");
        assert_eq!(open(card.as_bytes())?, body);
        for bad in ["0123456789", "0123456789AB", "0123456789ab - 0123456789ab"] {
            let card = format!("{body}<!-- {FORMAT} {bad} -->\n");
            assert!(open(card.as_bytes()).is_err(), "{bad}");
        }
        let first = "# `A`\n\n- Format · `grai-md/1`\n- Card · `00`\n";
        let old = "# `A`\n\n<!-- grai-md/2 source=00 evidence=- card=00 -->\n";
        for card in [first, old] {
            let error = open(card.as_bytes()).unwrap_err();
            assert!(error.is::<UnsupportedLayout>(), "{error}");
        }
        let later = "# `A`\n\n<!-- grai-md/10 00 -->\n";
        assert!(newer(later.as_bytes()) && !newer(card.as_bytes()) && !newer(old.as_bytes()));
        let error = open(later.as_bytes()).unwrap_err();
        assert!(error.is::<NewerLayout>(), "{error}");
        assert_eq!(FORMAT, format!("grai-md/{}", super::super::MAP_FORMAT));
        Ok(())
    }

    #[test]
    fn type_kinds_follow_java_declaration_summaries() {
        let mut s: Symbol = serde_json::from_value(json!({
            "id":"t","kind":"type","name":"A","signature":"p.A","file":"A.java","startLine":1,
            "endLine":1,"startByte":0,"endByte":1,"parent":"","test":false,"entry":false,
            "summary":"Declares an interface."
        }))
        .expect("symbol");
        assert_eq!(kind(&s), Some("interface"));
        s.summary = "Declares a record.".into();
        assert_eq!(kind(&s), Some("record"));
        s.summary = "Something else.".into();
        assert_eq!(kind(&s), None);
    }

    #[test]
    fn union_merged_files_parse() -> Result<()> {
        // Both branches changed the source, so the union kept both trailers
        // and both sides of the hunk where the descriptions touch.
        let body = "# `A` class\n- `a()` — Opens.\n- `b()`\n- `a()`\n- `b()` — Closes.\n\n";
        let card =
            format!("{body}<!-- {FORMAT} 0123456789ab -->\n<!-- {FORMAT} ba9876543210 -->\n");
        let opened = open(card.as_bytes())?;
        assert_eq!(opened, format!("{body}<!-- {FORMAT} 0123456789ab -->\n"));
        assert_eq!(unmerge(&card)?, None);
        let entries = [
            entry("A#a()", &[("Opens.", &[])]),
            entry("A#b()", &[("Closes.", &[])]),
        ];
        assert_eq!(verify(opened, &entries)?.complete, [true, true]);
        // Ours, then theirs: the line both sides share appears twice and the
        // file is still one JSON array.
        let line = |e: &Entry| -> Result<String> { Ok(serde_json::to_string(e)? + ",") };
        let header = r#"{"schema":"java-v2","language":"en"}]"#;
        let (a, b) = (line(&entries[0])?, line(&entries[1])?);
        let union = format!("[\n{a}\n{b}\n{a}\n{header}\n");
        let keys = |r: &Record| r.entries.iter().map(|e| e.key.clone()).collect::<Vec<_>>();
        assert_eq!(
            keys(&Record::read(union.as_bytes())?),
            ["A#a()", "A#b()", "A#a()"]
        );
        // Two headers only the line reader accepts. It keeps distinct entries.
        let twice = format!("[\n{a}\n{header}\n[\n{b}\n{a}\n{header}\n");
        assert!(Record::read(twice.as_bytes()).is_err());
        assert_eq!(keys(&Record::merged(&twice)?), ["A#a()", "A#b()"]);
        // The same header written with other spacing is the same header.
        let spaced = r#"{"schema": "java-v2", "language": "en"}]"#;
        assert!(Record::merged(&format!("[\n{a}\n{header}\n{spaced}\n")).is_ok());
        let other = r#"{"schema":"java-v2","language":"de"}]"#;
        assert!(Record::merged(&format!("[\n{a}\n{header}\n{other}\n")).is_err());
        Ok(())
    }

    #[test]
    fn merged_cards_leave_lines_without_evidence_pending() -> Result<()> {
        let entries = [entry("A#b()", &[("Closes.", &[])])];
        // One side dropped the description of a() with its evidence, the other
        // added c() beside it, and the union kept both versions of a().
        let body = "# `A` class\n- `a()`\n- `a()` — Opens.\n  - `a` -> `B.go()` — Calls B.\n\
                    - `c()`\n- `b()` — Closes.\n\n";
        assert!(combined(body));
        let prose = verify(body, &entries)?;
        assert_eq!((prose.complete, prose.texts.len()), (vec![true], 1));
        // Both trailers show the merge when one side removed the declaration.
        let removed = format!(
            "# `A` class\n- `a()` — Opens.\n- `b()` — Closes.\n\n<!-- {FORMAT} 0123456789ab -->\n"
        );
        assert!(combined(&removed));
        assert_eq!(verify(&removed, &entries)?.complete, [true]);
        // A card that shows no merge still fails closed.
        let edited = "# `A` class\n- `a()` — Opens.\n- `b()` — Closes.\n\n";
        assert!(!combined(edited));
        assert!(verify(edited, &entries).is_err());
        // Methods of two types can share a line, and only a merge repeats a heading.
        assert!(!combined(
            "# `A` class\n- `a()`\n\n# `A.B` class\n- `a()`\n"
        ));
        assert!(combined("# `A` class\n- `a()`\n# `A` class extends `C`\n"));
        Ok(())
    }

    #[test]
    fn code_symbols_stay_literal_and_reversible() -> Result<()> {
        for s in [
            "List<Order>",
            "quantity <= 0",
            "a -> b",
            "`x`",
            "<!-- y -->",
            "> quote",
            "<<<<<<< x",
            ">>>>>>> y",
        ] {
            let body = escape(s);
            let bare = body.replace("\\<", "").replace("\\`", "");
            assert!(!bare.contains(['<', '`']), "{body}");
            assert!(!body.starts_with('>'), "{body}");
            assert_eq!(unescape(&body).as_deref(), Some(s));
            // Markers and comments in prose stay prose.
            assert_eq!(unmerge(&format!("# `A` class\n{body}\n"))?, None);
            assert!(matches!(
                parts(&body).collect::<Vec<_>>()[..],
                [Part::Description(found)] if *found == body
            ));
        }
        for raw in ["a<b", "`x`", ">x"] {
            assert_eq!(unescape(raw), None, "{raw}");
        }
        Ok(())
    }
}
