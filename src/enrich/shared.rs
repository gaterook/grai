//! Reuse the human-readable Markdown itself after a clone, checkout or pull.
//! Short text hashes detect accidental edits, not authorship. No graph,
//! policy, file path or authority comes from a repository-provided card.
use super::{Catalog, SCHEMA, describe, eligible, provenance};
use crate::{
    files::{Root, Scan, digest},
    markdown::{self, MAX_CARD, compact::Record},
    store::{Held, Receipt, Snapshot, Symbol},
};
use anyhow::{Result, ensure};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};

/// What `restore` changed.
pub struct Restored {
    /// Changed cards whose descriptions were imported.
    pub cards: usize,
    /// Imported descriptions that are new or differ from the local ones.
    pub descriptions: usize,
    /// Fingerprints the pool forgets: those of the descriptions a card on the
    /// same branch removed, and those a syntax-only analysis gives their code.
    pub removed: Vec<String>,
    /// Whether a card was held, released or held for another reason.
    pub held_changed: bool,
    /// How many descriptions a card on the same branch removed.
    pub dropped: usize,
}

/// The longest import error kept for a held card, in bytes.
const MAX_DETAIL: usize = 200;

impl Held {
    /// Classifies an import error. The detail can quote untrusted text, so it
    /// keeps one line without control or bidirectional characters.
    pub(crate) fn of(e: &anyhow::Error, card: String, evidence: String) -> Self {
        let reason = if e.is::<markdown::compact::NewerLayout>() {
            "newer_layout"
        } else if e.is::<markdown::compact::UnsupportedLayout>() {
            "unsupported_layout"
        } else {
            "unverified"
        };
        let detail = format!("{e:#}").replace(
            |c: char| {
                c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            },
            " ",
        );
        Self {
            card,
            evidence,
            reason: reason.to_owned(),
            detail: detail[..detail.floor_char_boundary(MAX_DETAIL)].to_owned(),
        }
    }
}

/// Every description in the card must come from its evidence. Import only
/// entries whose declaration and fingerprint match the new analysis. A valid
/// hash is never authority to reuse a changed declaration or move its
/// citations to another symbol.
fn read_compact(
    body: &str,
    record: &Record,
    symbols: &[&Symbol],
    catalog: &mut Catalog<'_>,
) -> Result<BTreeMap<String, super::Description>> {
    ensure!(
        record.header.schema == SCHEMA,
        "Unsupported shared evidence format"
    );
    let prose = markdown::compact::verify(body, &record.entries)?;
    let mut imported = BTreeMap::new();
    if record.header.language != catalog.language {
        return Ok(imported);
    }
    let mut candidates = HashMap::new();
    for symbol in symbols.iter().filter(|s| eligible(s)) {
        let s = catalog.symbols[symbol.id.as_str()];
        // An entry a syntax-only analysis wrote names the declaration and
        // its code as that analysis did. It is validated against this one.
        if let Some(key) = catalog.syntax(s)? {
            candidates.insert(key, (s, catalog.evidence(s)?));
        }
        let ev = catalog.evidence(s)?;
        candidates.insert((s.signature.clone(), ev.fingerprint.clone()), (s, ev));
    }
    let mut seen = HashSet::new();
    for (entry, complete) in record.entries.iter().zip(&prose.complete) {
        // A line the card no longer shows leaves the entry pending, and it
        // never hides a later complete copy.
        if !*complete {
            continue;
        }
        // Both sides of a merge can describe one declaration. The current
        // branch's entry comes first, after a union merge as after `unmerge`.
        let key = (entry.key.clone(), entry.fingerprint.clone());
        if !seen.insert(key.clone()) {
            continue;
        }
        // A changed declaration, target or site leaves the declaration pending.
        let Some((s, ev)) = candidates.remove(&key) else {
            continue;
        };
        if imported.contains_key(&s.id) {
            continue;
        }
        let metadata = json!({"host":entry.host,"model":entry.model});
        let (host, model) = provenance(&metadata)?;
        let validated = describe(
            &entry.item(&prose, s)?,
            s,
            ev,
            host,
            &model,
            catalog.language,
            false,
        )?;
        imported.insert(s.id.clone(), validated);
    }
    Ok(imported)
}

/// Imports cards that changed on disk. A card wins for each declaration it
/// describes. After a branch switch (`keep`), descriptions a card lacks stay,
/// so they follow identical code to the new branch. Otherwise the card is
/// authoritative for its file, and the fingerprints of the descriptions it
/// removed are returned so the pool forgets them too.
///
/// A card that fails to import is held instead of stopping the project: it
/// is neither imported, rewritten nor removed, and this checkout keeps its
/// own descriptions of that file. Held cards are retried whenever restore
/// runs. One that imports later only adds descriptions, because it was never
/// reconciled with the work done while it was held.
pub fn restore(
    root: &Root,
    scan: &Scan,
    current: &mut Snapshot,
    receipt: &mut Receipt,
    rebuild: bool,
    keep: bool,
) -> Result<Restored> {
    let mut catalog = Catalog::new(scan, current)?;
    let mut per_file: HashMap<&str, Vec<&Symbol>> = HashMap::new();
    for s in &current.analysis.symbols {
        per_file.entry(&s.file).or_default().push(s);
    }
    let before = std::mem::take(&mut receipt.held);
    let mut changes = Vec::new();
    for source in &scan.files {
        let path = format!(".grai/src/{}.grai", source.path);
        let Some(bytes) = root.read(&path, MAX_CARD)? else {
            continue;
        };
        let hash = digest(&bytes);
        let proof_path = markdown::compact::evidence_path(&source.path);
        let known_proof = receipt.outputs.get(&proof_path).cloned();
        let own = receipt.outputs.get(&path) == Some(&hash);
        // A card from a later GRAI is never skipped, so it fails closed below.
        let trusted_card = !rebuild && own && !markdown::compact::newer(&bytes);
        if trusted_card && known_proof.is_none() {
            continue;
        }
        let symbols = per_file
            .get(source.path.as_str())
            .map_or(&[][..], Vec::as_slice);
        // A held card records the digest of the evidence it was judged with.
        let proof = root.read(&proof_path, MAX_CARD);
        let evidence = match &proof {
            Ok(Some(bytes)) => digest(bytes),
            _ => String::new(),
        };
        let imported = (|| -> Result<_> {
            let proof = proof?;
            // A pair this checkout published itself needs no parsing, whatever
            // its layout: the writer regenerates it from the verified graph.
            // Only that graph can regenerate a missing companion. Never accept
            // an incomplete pair from a new clone.
            if trusted_card
                && proof
                    .as_ref()
                    .is_none_or(|p| known_proof.as_deref() == Some(digest(p).as_str()))
            {
                return Ok(None);
            }
            // After a merge, by the union driver or with conflict markers,
            // import the verified prose of both sides. The writer then
            // replaces both files.
            let text = std::str::from_utf8(&bytes)?;
            let merged = markdown::compact::unmerge(text)?;
            let body = markdown::compact::open(merged.as_deref().unwrap_or(text).as_bytes())?;
            let Some(proof) = proof else {
                // A merge can keep the prose of a description whose side
                // removed the evidence with it.
                ensure!(
                    !markdown::compact::has_prose(body) || markdown::compact::combined(body),
                    "Missing verification data. Check out .grai/evidence with .grai/src"
                );
                return Ok(Some((BTreeMap::new(), None)));
            };
            let proof_hash = digest(&proof);
            let proof_text = std::str::from_utf8(&proof)?;
            let record = match markdown::compact::unmerge(proof_text)? {
                Some(text) => Record::merged(&text)?,
                // A union merge can leave two headers, which only the line
                // reader accepts. Other damage reports the JSON error.
                None => {
                    Record::read(&proof).or_else(|e| Record::merged(proof_text).map_err(|_| e))?
                }
            };
            let data = read_compact(body, &record, symbols, &mut catalog)?;
            Ok(Some((data, Some(proof_hash))))
        })();
        let imported = match imported {
            Ok(Some((imported, proof_hash))) => {
                if let Some(proof_hash) = proof_hash {
                    receipt.outputs.insert(proof_path, proof_hash);
                }
                imported
            }
            Ok(None) => continue,
            Err(e) => {
                // Neither file is rewritten or removed while both keep these
                // digests, so they leave the published outputs.
                receipt.outputs.remove(&path);
                receipt.outputs.remove(&proof_path);
                receipt.held.insert(path, Held::of(&e, hash, evidence));
                continue;
            }
        };
        let keep = keep || before.contains_key(&path);
        changes.push((symbols, imported, keep));
        // In memory only. The writer rechecks this hash under the project
        // lock before replacing any stale generated card.
        receipt.outputs.insert(path, hash);
    }
    let cards = changes.len();
    let descriptions = changes
        .iter()
        .flat_map(|(_, imported, _)| imported)
        .filter(|(id, d)| current.descriptions.get(*id) != Some(*d))
        .count();
    // A removed description can have been carried from one kept under the
    // key and fingerprint of a syntax-only analysis, so the pool forgets
    // that fingerprint too.
    let mut spelled = Vec::new();
    for (symbols, imported, keep) in &changes {
        for s in symbols.iter().filter(|s| {
            !keep && !imported.contains_key(&s.id) && current.descriptions.contains_key(&s.id)
        }) {
            let s = catalog.symbols[s.id.as_str()];
            if let Some((_, fingerprint)) = catalog.syntax(s)? {
                spelled.push(fingerprint);
            }
        }
    }
    let mut removed = Vec::new();
    for (symbols, imported, keep) in changes {
        if !keep {
            for s in symbols {
                if let Some(d) = current.descriptions.remove(&s.id)
                    && !imported.contains_key(&s.id)
                {
                    removed.push(d.fingerprint);
                }
            }
        }
        current.descriptions.extend(imported);
    }
    let dropped = removed.len();
    removed.extend(spelled);
    Ok(Restored {
        cards,
        descriptions,
        removed,
        held_changed: receipt.held != before,
        dropped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::markdown::compact::{NewerLayout, UnsupportedLayout};

    #[test]
    fn held_reasons_follow_the_import_error() {
        let held = |e: anyhow::Error| Held::of(&e, "c".into(), String::new());
        assert_eq!(held(NewerLayout.into()).reason, "newer_layout");
        let wrapped = anyhow::Error::new(NewerLayout).context("Reading a card");
        assert_eq!(held(wrapped).reason, "newer_layout");
        assert_eq!(held(UnsupportedLayout.into()).reason, "unsupported_layout");
        let other = held(anyhow::anyhow!("Missing map footer"));
        assert_eq!(
            (other.reason.as_str(), other.detail.as_str()),
            ("unverified", "Missing map footer")
        );
        // The detail keeps the whole chain on one plain line.
        let chain = anyhow::anyhow!("Inner\u{202e}cause\n").context("Outer");
        assert_eq!(held(chain).detail, "Outer: Inner cause ");
        let long = held(anyhow::anyhow!("{}", "é".repeat(150))).detail;
        assert_eq!((long.len(), long.chars().count()), (200, 100));
        let odd = held(anyhow::anyhow!("x{}", "é".repeat(150))).detail;
        assert_eq!(odd.len(), 199);
    }
}
