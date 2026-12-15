//! Reuse the human-readable Markdown itself after a clone, checkout or pull.
//! Short text hashes detect accidental edits, not authorship. No graph,
//! policy, file path or authority comes from a repository-provided card.
use super::{Catalog, SCHEMA, describe, eligible, provenance};
use crate::{
    files::{Root, Scan, digest},
    markdown::{self, MAX_CARD, compact::Record},
    store::{Receipt, Snapshot, Symbol},
};
use anyhow::{Result, ensure};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};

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
        let ev = catalog.evidence(s)?;
        candidates.insert((s.signature.clone(), ev.fingerprint.clone()), (s, ev));
    }
    let mut seen = HashSet::new();
    for (entry, complete) in record.entries.iter().zip(&prose.complete) {
        let key = (entry.key.clone(), entry.fingerprint.clone());
        if !seen.insert(key.clone()) {
            // Both sides of a merge described the declaration. The current
            // branch's entry comes first. Elsewhere a copy is an error.
            ensure!(record.merged, "Duplicate shared entry");
            continue;
        }
        // A changed declaration, target or site, or a line the card no
        // longer shows, leaves the declaration pending.
        let (true, Some((s, ev))) = (*complete, candidates.remove(&key)) else {
            continue;
        };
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
pub fn restore(
    root: &Root,
    scan: &Scan,
    current: &mut Snapshot,
    receipt: &mut Receipt,
    rebuild: bool,
    keep: bool,
) -> Result<(bool, Vec<String>)> {
    let mut catalog = Catalog::new(scan, current)?;
    let mut per_file: HashMap<&str, Vec<&Symbol>> = HashMap::new();
    for s in &current.analysis.symbols {
        per_file.entry(&s.file).or_default().push(s);
    }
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
        let imported = (|| -> Result<_> {
            let proof = root.read(&proof_path, MAX_CARD)?;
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
            // After a conflicted merge, import the verified prose of both
            // sides. The writer then replaces both files.
            let text = std::str::from_utf8(&bytes)?;
            let merged = markdown::compact::unmerge(text)?;
            let body = markdown::compact::open(merged.as_deref().unwrap_or(text).as_bytes())?;
            let Some(proof) = proof else {
                ensure!(
                    !markdown::compact::has_prose(body),
                    "Missing verification data. Check out .grai/evidence with .grai/src"
                );
                return Ok(Some(BTreeMap::new()));
            };
            let proof_hash = digest(&proof);
            let record = match markdown::compact::unmerge(std::str::from_utf8(&proof)?)? {
                Some(text) => Record::merged(&text)?,
                None => Record::read(&proof)?,
            };
            let data = read_compact(body, &record, symbols, &mut catalog)?;
            receipt.outputs.insert(proof_path, proof_hash);
            Ok(Some(data))
        })()
        .map_err(|e| {
            // Only the outermost message reaches the user, so it names the cause.
            let remedy = if e.is::<markdown::compact::NewerLayout>() {
                "A newer GRAI wrote the card. Upgrade GRAI before syncing"
            } else if e.is::<markdown::compact::UnsupportedLayout>() {
                "The card layout is unsupported. Remove the card and its evidence, then run grai sync"
            } else {
                "Review shared evidence or preserve edits before retrying"
            };
            e.context(format!("Map conflict in {path}. {remedy}"))
        })?;
        let Some(imported) = imported else {
            continue;
        };
        changes.push((symbols, imported));
        // In memory only. The writer rechecks this hash under the project
        // lock before replacing any stale generated card.
        receipt.outputs.insert(path, hash);
    }
    let changed = !changes.is_empty();
    let mut removed = Vec::new();
    for (symbols, imported) in changes {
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
    Ok((changed, removed))
}
