//! Source cards contain the prose. The accompanying evidence identifies the
//! exact text ranges in the card and carries source-relative citations only.
//!
//! Layout `grai-md/3` puts one fact on each line, so a single search hit is
//! self-contained. A type heading names the type, its kind and its project
//! supertypes, and the type description follows on one line. Each method is
//! one list item with its signature and description. Nested items name the
//! calling method, the callee and the explanation of each explained call.
//! Cards list no unexplained calls: source and the graph queries answer that
//! better. Every card names a declaration as its own card does, so searching
//! for that name finds each explained call to it. Only types are separated by
//! blank lines, and the trailer keeps 12 hex digits of each digest.
use super::{code, link};
use crate::{
    enrich::{Description, eligible, resolved_calls},
    files::{Source, digest},
    store::{Site, Snapshot, Symbol},
};
use anyhow::{Context, Result, ensure};
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::sync::LazyLock;

/// Layout tag in the trailer. Readers accept no other card layout.
pub(crate) const FORMAT: &str = "grai-md/3";
/// Hex digits kept from each SHA-256 in the trailer. They detect accidental
/// edits, not authorship. Every citation is still validated against source.
const SHORT: usize = 12;

pub(crate) fn short(hash: &str) -> &str {
    hash.get(..SHORT).unwrap_or(hash)
}

pub(crate) fn evidence_path(file: &str) -> String {
    format!(".grai/evidence/{file}.json")
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub schema: String,
    pub language: String,
    pub entries: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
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
    // UTF-8 byte span in the Markdown, excluding any link or list marker.
    text: [usize; 2],
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    lines: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sites: Vec<String>,
}

fn escape(text: &str) -> String {
    let mut result = String::new();
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    for (pos, c) in text.char_indices() {
        if "\\[]*_&~|".contains(c)
            || (pos == 0 && "#-+=!".contains(c))
            || (pos == digits && digits > 0 && ".)".contains(c))
        {
            result.push('\\');
        }
        result.push(c);
    }
    result
}

impl Citation {
    fn claim(&self, body: &str, start: u32) -> Result<Value> {
        let [a, b] = self.text;
        let raw = body
            .get(a..b)
            .filter(|s| !s.is_empty() && s.len() <= 4000)
            .context("Invalid Markdown citation")?;
        let mut value = String::new();
        let mut chars = raw.chars();
        while let Some(c) = chars.next() {
            value.push(if c == '\\' {
                chars.next().context("Incomplete escape")?
            } else {
                c
            });
        }
        ensure!(escape(&value) == raw, "Malformed Markdown citation");
        let mut item = json!({"text":value});
        if !self.lines.is_empty() {
            let lines = self
                .lines
                .iter()
                .map(|n| start.checked_add(*n).context("Invalid shared line"))
                .collect::<Result<Vec<_>>>()?;
            item["lines"] = json!(lines);
        }
        if !self.sites.is_empty() {
            item["sites"] = json!(self.sites);
        }
        Ok(item)
    }
}

impl Entry {
    pub(crate) fn item(&self, body: &str, s: &Symbol) -> Result<Value> {
        ensure!(
            self.facts.len() <= 40 && self.unknown.len() <= 8,
            "Too many shared claims"
        );
        let claim = |c: &Citation| c.claim(body, s.start_line);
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

/// Split a card into its body and the short evidence digest, if any.
/// The trailer is `<!-- grai-md/3 SOURCE EVIDENCE CARD -->`, where EVIDENCE is
/// `-` for a card without descriptions.
pub(crate) fn open<'a>(file: &str, bytes: &'a [u8]) -> Result<(&'a str, Option<&'a str>)> {
    let data = std::str::from_utf8(bytes)?;
    let tag = format!("<!-- {FORMAT} ");
    match layout(data) {
        Some(n) if n > u32::from(super::MAP_FORMAT) => return Err(NewerLayout.into()),
        Some(n) if n < u32::from(super::MAP_FORMAT) => return Err(UnsupportedLayout.into()),
        _ => {}
    }
    let (prefix, checksum) = data
        .strip_suffix(" -->\n")
        .and_then(|s| s.rsplit_once(' '))
        .context("Missing map checksum")?;
    ensure!(
        checksum == short(&digest(format!("{file}\0{prefix}"))),
        "Map checksum mismatch"
    );
    let (body, hashes) = prefix.rsplit_once(&tag).context("Missing map footer")?;
    let (source, proof) = hashes.split_once(' ').context("Missing evidence digest")?;
    let hex =
        |s: &str| s.len() == SHORT && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    ensure!(
        hex(source) && (proof == "-" || hex(proof)),
        "Invalid map digests"
    );
    Ok((body, (proof != "-").then_some(proof)))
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

/// The kind word of a type heading. JavaScan.visitClass writes these fixed
/// summaries for every declared type.
fn kind(s: &Symbol) -> Option<&'static str> {
    Some(match s.summary.as_str() {
        "Declares a class." => "class",
        "Declares an interface." => "interface",
        "Declares an enumeration." => "enum",
        "Declares a record." => "record",
        "Declares an annotation type." => "annotation",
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
        let mut rendered = HashMap::new();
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
                let key = (targets, &claim.text);
                let span = if let Some(span) = rendered.get(&key) {
                    *span
                } else {
                    if edges {
                        let indent = if method { "  " } else { "" };
                        write!(self.body, "{indent}- {caller} -> {} — ", key.0.join(", "))?;
                    } else if !first {
                        self.body.push(' ');
                    } else if method {
                        self.body.push_str(" — ");
                    }
                    first = false;
                    let start = self.body.len();
                    self.body.push_str(&escape(&claim.text));
                    let span = [start, self.body.len()];
                    if edges {
                        self.body.push('\n');
                    }
                    rendered.insert(key, span);
                    span
                };
                let lines = claim
                    .lines
                    .iter()
                    .map(|n| n.checked_sub(s.start_line).context("Invalid source line"))
                    .collect::<Result<Vec<_>>>()?;
                entries[i] = Some(Citation {
                    text: span,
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
        let record = Record {
            schema: crate::enrich::SCHEMA.to_owned(),
            language: language.to_owned(),
            entries: card.entries,
        };
        Some(serde_json::to_string_pretty(&record)? + "\n")
    };
    let evidence = proof
        .as_ref()
        .map_or_else(|| "-".to_string(), |p| short(&digest(p)).to_owned());
    write!(
        card.body,
        "\n<!-- {FORMAT} {} {evidence}",
        short(&source.sha256)
    )?;
    let hash = digest(format!("{}\0{}", source.path, card.body));
    writeln!(card.body, " {} -->", short(&hash))?;
    Ok((card.body, proof))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn untrusted_text_is_plain_and_reversible() -> Result<()> {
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
            let citation = Citation {
                text: [0, body.len()],
                lines: vec![0],
                sites: vec![],
            };
            assert_eq!(citation.claim(&body, 1)?["text"], s);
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
    fn trailer_detects_edits_and_names_unsupported_layouts() -> Result<()> {
        let body = "# `A` class\n- `run()` — Runs.\n\n";
        let prefix = format!("{body}<!-- {FORMAT} 0123456789ab -");
        let card = format!(
            "{prefix} {} -->\n",
            short(&digest(format!("src/A.java\0{prefix}")))
        );
        assert_eq!(open("src/A.java", card.as_bytes())?, (body, None));
        assert!(open("src/B.java", card.as_bytes()).is_err());
        assert!(open("src/A.java", card.replace("Runs", "Stops").as_bytes()).is_err());
        let old = "# `A`\n\n<!-- grai-md/2 source=00 evidence=- card=00 -->\n";
        let error = open("src/A.java", old.as_bytes()).unwrap_err();
        assert!(error.is::<UnsupportedLayout>(), "{error}");
        let later = "# `A`\n\n<!-- grai-md/10 00 - 00 -->\n";
        assert!(newer(later.as_bytes()) && !newer(card.as_bytes()) && !newer(old.as_bytes()));
        let error = open("src/A.java", later.as_bytes()).unwrap_err();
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
}
