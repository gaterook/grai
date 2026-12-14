//! Source cards contain the prose. The accompanying evidence identifies the
//! exact text ranges in the card and carries source-relative citations only.
use super::{code, link};
use crate::{
    enrich::{Description, eligible},
    files::{Source, digest},
    store::{Site, Snapshot, Symbol},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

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

pub(crate) fn open<'a>(file: &str, bytes: &'a [u8]) -> Result<(&'a str, Option<&'a str>)> {
    let data = std::str::from_utf8(bytes)?;
    let (prefix, checksum) = data
        .strip_suffix(" -->\n")
        .and_then(|s| s.rsplit_once(" card="))
        .context("Missing map checksum")?;
    ensure!(
        checksum == digest(format!("{file}\0{prefix}")),
        "Map checksum mismatch"
    );
    let (body, hashes) = prefix
        .rsplit_once("<!-- grai-md/2 source=")
        .context("Missing map footer")?;
    let (source, proof) = hashes
        .split_once(" evidence=")
        .context("Missing evidence digest")?;
    let sha = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    ensure!(
        sha(source) && (proof == "-" || sha(proof)),
        "Invalid map digests"
    );
    Ok((body, (proof != "-").then_some(proof)))
}

fn member(s: &Symbol) -> &str {
    s.signature
        .rsplit_once('#')
        .map_or(&s.signature, |(_, name)| name)
}

fn target_label(from: &Source, target: &Symbol, all: &HashMap<&str, &Symbol>) -> String {
    let label = match all.get(target.parent.as_str()) {
        _ if target.kind == "type" => code(&target.name),
        Some(owner) if target.name == owner.name => code(member(target)),
        Some(owner) => code(&format!("{}.{}", owner.name, member(target))),
        None => code(&target.signature),
    };
    if target.file == from.path {
        return label;
    }
    let to = format!(".grai/src/{}.grai", target.file);
    let src = format!(".grai/src/{}.grai", from.path);
    format!("[{}]({})", label, link(&src, &to).replace("%2E", "."))
}

struct Card<'a> {
    source: &'a Source,
    all: &'a HashMap<&'a str, &'a Symbol>,
    body: String,
    entries: Vec<Entry>,
}

impl Card<'_> {
    fn section(&mut self, s: &Symbol, sites: &[&Site], desc: Option<&Description>) -> Result<()> {
        if !self.body.is_empty() {
            self.body.push('\n');
        }
        if s.kind == "type" {
            writeln!(self.body, "# {}", code(&s.signature))?;
        } else {
            writeln!(self.body, "## {}", code(member(s)))?;
        }

        let mut calls = Vec::new();
        let mut explained = HashMap::new();
        let mut seen = HashSet::new();
        for group in sites.chunk_by(|a, b| a.start_byte == b.start_byte) {
            let [p] = group else { continue };
            let Some(target) = p.target.as_deref().and_then(|id| self.all.get(id)) else {
                continue;
            };
            if p.resolution != "resolved"
                || p.candidates.len() > 1
                || p.candidates.first().is_some_and(|id| id != &target.id)
            {
                continue;
            }
            if desc.is_some_and(|d| d.links.contains_key(&p.start_byte)) {
                let offset = p
                    .start_byte
                    .checked_sub(s.start_byte)
                    .context("Invalid call offset")?;
                explained.insert(
                    format!("s{offset}"),
                    target_label(self.source, target, self.all),
                );
            } else if calls.len() < 3
                && target.id != s.id
                && eligible(target)
                && seen.insert(&target.id)
            {
                calls.push(target_label(self.source, target, self.all));
            }
        }

        if let Some(d) = desc {
            let proof = &d.evidence;
            let mut entries = vec![None; proof.facts.len() + usize::from(proof.purpose.is_some())];
            let mut rendered = HashMap::new();
            // Render a claim once, even when its evidence covers several calls.
            for edges in [false, true] {
                let mut first = true;
                for (i, claim) in proof.facts.iter().chain(&proof.purpose).enumerate() {
                    if claim.sites.is_empty() == edges {
                        continue;
                    }
                    let mut targets = Vec::new();
                    for site in &claim.sites {
                        let label = explained
                            .get(site)
                            .context("Missing verified call target")?;
                        if !targets.contains(label) {
                            targets.push(label.clone());
                        }
                    }
                    let key = (targets, &claim.text);
                    let span = if let Some(span) = rendered.get(&key) {
                        *span
                    } else {
                        if first {
                            self.body.push('\n');
                            first = false;
                        }
                        if edges {
                            write!(self.body, "- {} — ", key.0.join(", "))?;
                        }
                        let start = self.body.len();
                        self.body.push_str(&escape(&claim.text));
                        let span = [start, self.body.len()];
                        self.body.push('\n');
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
        }
        if explained.is_empty() && !calls.is_empty() && s.kind == "method" {
            writeln!(self.body, "\nCalls {}", calls.join(" · "))?;
        }
        Ok(())
    }
}

pub(super) fn render(
    source: &Source,
    symbols: &[&Symbol],
    all: &HashMap<&str, &Symbol>,
    sites: &HashMap<&str, Vec<&Site>>,
    graph: &Snapshot,
    language: &str,
) -> Result<(String, Option<String>)> {
    let mut card = Card {
        source,
        all,
        body: String::new(),
        entries: Vec::new(),
    };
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
    let emit = |card: &mut Card<'_>, s: &Symbol| {
        let desc = graph.descriptions.get(&s.id).filter(|d| d.owner == s.id);
        card.section(s, sites.get(s.id.as_str()).map_or(&[], Vec::as_slice), desc)
    };
    for ty in symbols.iter().copied().filter(|s| s.kind == "type") {
        emit(&mut card, ty)?;
        for s in methods.remove(ty.id.as_str()).unwrap_or_default() {
            emit(&mut card, s)?;
        }
    }
    for s in symbols
        .iter()
        .copied()
        .filter(|s| s.kind == "method" && eligible(s) && methods.contains_key(s.parent.as_str()))
    {
        emit(&mut card, s)?;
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
    let evidence = proof.as_ref().map_or_else(|| "-".to_string(), digest);
    write!(
        card.body,
        "\n<!-- grai-md/2 source={} evidence={evidence}",
        source.sha256
    )?;
    let hash = digest(format!("{}\0{}", source.path, card.body));
    writeln!(card.body, " card={hash} -->")?;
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
}
