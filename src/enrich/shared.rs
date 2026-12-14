//! Reuse the human-readable Markdown itself after a clone, checkout or pull.
//! A checksum detects accidental edits, not authorship. No graph, policy,
//! file path or authority comes from a repository-provided card.
use super::{Catalog, SCHEMA, describe, eligible, provenance};
use crate::{
    files::{Root, Scan, digest},
    markdown::{self, MAX_CARD},
    store::{Receipt, Snapshot, Symbol},
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

fn card<'a>(bytes: &'a [u8], file: &str) -> Result<&'a str> {
    let data = std::str::from_utf8(bytes)?;
    let (header, rest) = data
        .split_once("\n- Card · `")
        .context("Missing card checksum")?;
    let (checksum, body) = rest.split_once("`\n").context("Incomplete card checksum")?;
    ensure!(
        header.lines().nth(2) == Some("- Format · `grai-md/1`")
            && header
                .lines()
                .nth(3)
                .is_some_and(|l| l.starts_with(&format!("- Source · [{}](", markdown::code(file))))
            && body.starts_with("- Scope · Java · ")
            && checksum == &digest(format!("{header}\n{body}"))[..16],
        "Unrecognized or edited map"
    );
    Ok(body)
}

fn claim(line: &str, old: u32, symbol: &Symbol) -> Result<Value> {
    let (text, refs) = line
        .strip_prefix('`')
        .and_then(|s| s.split_once("` · "))
        .context("Invalid shared claim")?;
    let mut claim = json!({"text":text});
    let (mut lines, mut sites) = (Vec::new(), Vec::new());
    for r in refs.split(", ") {
        if let Some(n) = r.strip_prefix('L') {
            let relocated = n
                .parse::<u32>()?
                .checked_sub(old)
                .and_then(|n| symbol.start_line.checked_add(n))
                .context("Invalid shared line")?;
            lines.push(relocated);
            ensure!(lines.len() <= 16, "Too many shared lines");
        } else {
            sites.push(
                r.strip_prefix('`')
                    .and_then(|id| id.strip_suffix('`'))
                    .context("Invalid shared site")?,
            );
            ensure!(sites.len() <= super::MAX_LINKS, "Too many shared sites");
        }
    }
    if !lines.is_empty() {
        claim["lines"] = json!(lines);
    }
    if !sites.is_empty() {
        claim["sites"] = json!(sites);
    }
    Ok(claim)
}

fn item(lines: std::str::Lines<'_>, old: u32, s: &Symbol) -> Result<Value> {
    let (mut facts, mut purpose, mut unknown) = (Vec::new(), None, Vec::new());
    for line in lines.take_while(|l| !l.is_empty()) {
        if let Some(raw) = line.strip_prefix("- Fact · ") {
            facts.push(claim(raw, old, s)?);
            ensure!(facts.len() <= 40, "Too many shared facts");
        } else if let Some(raw) = line.strip_prefix("- Purpose · ") {
            ensure!(purpose.is_none(), "Duplicate purpose");
            purpose = Some(claim(raw, old, s)?);
        } else {
            unknown.push(
                line.strip_prefix("- Unknown · `")
                    .and_then(|s| s.strip_suffix('`'))
                    .context("Invalid shared note")?,
            );
            ensure!(unknown.len() <= 8, "Too many shared notes");
        }
    }
    Ok(json!({"facts":facts,"purpose":purpose,"unknown":unknown}))
}

/// Use only declarations eligible in the newly analyzed source. Recompute
/// offsets and call-site bindings through the normal submission validator.
fn read_file(
    body: &str,
    symbols: &[&Symbol],
    catalog: &mut Catalog<'_>,
) -> Result<BTreeMap<String, super::Description>> {
    let mut imported = BTreeMap::new();
    if !body.contains("\nAI evidence [derived]") {
        return Ok(imported);
    }
    let mut candidates = HashMap::new();
    for symbol in symbols.iter().filter(|s| eligible(s)) {
        let s = catalog.symbols[symbol.id.as_str()];
        let ev = catalog.evidence(s)?;
        candidates.insert(
            (markdown::code(&s.signature), ev.fingerprint.clone()),
            (s, ev),
        );
    }
    for section in body.split("\n## ").skip(1) {
        let Some((context, claims)) = section.split_once("\nAI evidence [derived] · ") else {
            continue;
        };
        let (sig, span) = context
            .lines()
            .next()
            .and_then(|h| h.rsplit_once(" · L"))
            .context("Invalid shared heading")?;
        let old = span
            .split_once('–')
            .context("Invalid shared span")?
            .0
            .parse::<u32>()?;
        let mut lines = claims.lines();
        let schema = lines.next().context("Missing evidence schema")?;
        if schema != format!("`{SCHEMA}` · `{}`", catalog.language) {
            continue;
        }
        ensure!(lines.next() == Some(""), "Malformed evidence");
        let info = lines.next().context("Missing shared provenance")?;
        let (host, rest) = info
            .strip_prefix("- Host · `")
            .and_then(|s| s.split_once("` · Model · `"))
            .context("Malformed shared host")?;
        let (model, fingerprint) = rest
            .strip_suffix('`')
            .and_then(|s| s.split_once("` · Input fingerprint · `"))
            .context("Malformed shared model")?;
        let Some((s, ev)) = candidates.remove(&(sig.to_owned(), fingerprint.to_owned())) else {
            // Changed declaration, target or site. Leave it pending.
            continue;
        };
        let metadata = json!({"host":host, "model":model});
        let (host, model) = provenance(&metadata)?;
        let validated = describe(&item(lines, old, s)?, s, ev, host, &model, catalog.language)?;
        imported.insert(s.id.clone(), validated);
    }
    Ok(imported)
}

/// Read only the verified prose ranges. A valid checksum is never authority
/// to reuse a changed declaration or move its citations to another symbol.
fn read_compact(
    body: &str,
    evidence: &[u8],
    symbols: &[&Symbol],
    catalog: &mut Catalog<'_>,
) -> Result<BTreeMap<String, super::Description>> {
    let record: markdown::compact::Record = serde_json::from_slice(evidence)?;
    ensure!(
        record.schema == SCHEMA,
        "Unsupported shared evidence format"
    );
    let mut imported = BTreeMap::new();
    if record.language != catalog.language {
        return Ok(imported);
    }
    let mut candidates = HashMap::new();
    for symbol in symbols.iter().filter(|s| eligible(s)) {
        let s = catalog.symbols[symbol.id.as_str()];
        let ev = catalog.evidence(s)?;
        candidates.insert(ev.fingerprint.clone(), (s, ev));
    }
    let mut seen = std::collections::HashSet::new();
    for entry in record.entries {
        ensure!(
            seen.insert(entry.fingerprint.clone()),
            "Duplicate shared fingerprint"
        );
        let Some((s, ev)) = candidates.remove(&entry.fingerprint) else {
            continue;
        };
        let metadata = json!({"host":entry.host,"model":entry.model});
        let (host, model) = provenance(&metadata)?;
        let validated = describe(&entry.item(body, s)?, s, ev, host, &model, catalog.language)?;
        imported.insert(s.id.clone(), validated);
    }
    Ok(imported)
}

pub fn restore(
    root: &Root,
    scan: &Scan,
    current: &mut Snapshot,
    receipt: &mut Receipt,
    rebuild: bool,
) -> Result<bool> {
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
            if bytes.starts_with(b"# ")
                && bytes.split(|&c| c == b'\n').nth(2) == Some("- Format · `grai-md/1`".as_bytes())
            {
                let body = card(&bytes, &source.path)?;
                return read_file(body, symbols, &mut catalog).map(Some);
            }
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
            let (body, expected) = markdown::compact::open(&source.path, &bytes)?;
            let Some(expected) = expected else {
                return Ok(Some(BTreeMap::new()));
            };
            let proof = proof
                .context("Missing verification data. Check out .grai/evidence with .grai/src")?;
            let proof_hash = digest(&proof);
            ensure!(
                markdown::compact::short(&proof_hash) == expected,
                "Shared verification data does not match the map"
            );
            let data = read_compact(body, &proof, symbols, &mut catalog)?;
            receipt.outputs.insert(proof_path, proof_hash);
            Ok(Some(data))
        })()
        .map_err(|e| {
            // Only the outermost message reaches the user, so it names the cause.
            let remedy = if e.is::<markdown::compact::NewerLayout>() {
                "A newer GRAI wrote the card. Upgrade GRAI before syncing"
            } else if e.is::<markdown::compact::UnsupportedLayout>() && own {
                // Only the unchanged index can regenerate this checkout's cards.
                "This checkout published the card in an earlier layout. Run grai sync with the previous exclusions before rebuilding or changing them"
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
    for (symbols, imported) in changes {
        for s in symbols {
            current.descriptions.remove(&s.id);
        }
        current.descriptions.extend(imported);
    }
    Ok(changed)
}
