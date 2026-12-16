use crate::files::{Root, Scan, digest};
use crate::store::{Receipt, Site, Snapshot, Symbol};
use anyhow::{Context, Result, ensure};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use unicode_normalization::UnicodeNormalization;

const ROOT_INDEX: &str = ".grai/_index.grai";
pub(crate) const MAX_CARD: usize = 32 * 1024 * 1024;
/// Receipt version of the published card layout (`compact::FORMAT`).
pub(crate) const MAP_FORMAT: u8 = 3;
type Cards = BTreeMap<String, String>;

pub(crate) fn code(s: &str) -> String {
    let text = s.replace(
        |c: char| c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'),
        " ",
    );
    let fence = "`".repeat(text.split(|c| c != '`').map(str::len).max().unwrap_or(0) + 1);
    if text.starts_with('`') || text.ends_with('`') {
        format!("{fence} {text} {fence}")
    } else {
        format!("{fence}{text}{fence}")
    }
}
fn link(from: &str, to: &str) -> String {
    let parts: Vec<_> = from.split('/').collect();
    let other: Vec<_> = to.split('/').collect();
    let common = parts[..parts.len() - 1]
        .iter()
        .zip(&other)
        .take_while(|(a, b)| a == b)
        .count();
    let tail = other[common..]
        .iter()
        .map(|s| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string())
        .collect::<Vec<_>>()
        .join("/");
    format!("{}{tail}", "../".repeat(parts.len() - 1 - common))
}
fn index_path(dir: &str) -> String {
    if dir.is_empty() {
        ROOT_INDEX.to_owned()
    } else {
        format!(".grai/index/{dir}/_index.grai")
    }
}
pub(crate) mod compact;

pub(crate) fn map_count(paths: &[String]) -> usize {
    paths
        .iter()
        .filter(|p| !p.starts_with(".grai/evidence/"))
        .count()
}

pub fn cards(scan: &Scan, graph: &Snapshot) -> Result<Cards> {
    render_cards(scan, graph, None)
}

/// Only the declaring file displays a description or a call rationale.
/// Other cards link by static signature, and only the root shows coverage.
pub fn batch_cards(scan: &Scan, graph: &Snapshot, ids: &[&str]) -> Result<Cards> {
    render_cards(scan, graph, Some(ids))
}

fn render_cards(scan: &Scan, graph: &Snapshot, batch: Option<&[&str]>) -> Result<Cards> {
    let all: HashMap<_, _> = graph
        .analysis
        .symbols
        .iter()
        .map(|s| (s.id.as_str(), s))
        .collect();
    let mut files = HashSet::new();
    if let Some(ids) = batch {
        ensure!(!ids.is_empty(), "No declarations to render");
        for id in ids {
            files.insert(all.get(id).context("Unknown declaration")?.file.as_str());
        }
    }
    let included = |path: &str| batch.is_none() || files.contains(path);
    let mut per_file: HashMap<&str, Vec<&Symbol>> = HashMap::new();
    let mut affected = HashSet::new();
    for s in &graph.analysis.symbols {
        if included(&s.file) {
            per_file.entry(&s.file).or_default().push(s);
            if batch.is_some() {
                affected.insert(s.id.as_str());
            }
        }
    }
    let mut sites: HashMap<&str, Vec<&Site>> = HashMap::new();
    for p in &graph.analysis.sites {
        if (batch.is_none() || affected.contains(p.owner.as_str()))
            && crate::enrich::linkable(&p.op)
        {
            sites.entry(&p.owner).or_default().push(p);
        }
    }
    // A card names each declaration as its declaring card does. Only the
    // rendered files and the files of their call targets need names.
    let mut declared: HashMap<&str, Vec<&Symbol>> = HashMap::new();
    for s in &graph.analysis.symbols {
        declared.entry(&s.file).or_default().push(s);
    }
    let mut named: HashSet<&str> = per_file.keys().copied().collect();
    named.extend(
        sites
            .values()
            .flatten()
            .filter_map(|p| all.get(p.target.as_deref()?))
            .map(|t| t.file.as_str()),
    );
    let naming: HashMap<&str, compact::Names> = named
        .into_iter()
        .map(|file| {
            let symbols = declared.get(file).map_or(&[][..], Vec::as_slice);
            (file, compact::Names::of(symbols))
        })
        .collect();
    // Project supertypes for type headings, in a stable order.
    let mut supers: HashMap<&str, Vec<(&str, &Symbol)>> = HashMap::new();
    for r in &graph.analysis.relations {
        if matches!(r.kind.as_str(), "EXTENDS" | "IMPLEMENTS")
            && (batch.is_none() || affected.contains(r.from.as_str()))
            && let Some(target) = all.get(r.to.as_str())
        {
            supers
                .entry(r.from.as_str())
                .or_default()
                .push((r.kind.as_str(), target));
        }
    }
    for list in supers.values_mut() {
        list.sort_by(|a, b| (a.0, &a.1.signature).cmp(&(b.0, &b.1.signature)));
        list.dedup_by(|a, b| a.0 == b.0 && a.1.id == b.1.id);
    }
    let project = compact::Project {
        all: &all,
        sites: &sites,
        supers: &supers,
        naming: &naming,
    };
    let mut cards = Cards::new();
    let mut children: BTreeMap<&str, BTreeSet<(&str, String)>> = BTreeMap::new();
    children.entry("").or_default();
    for file in &scan.files {
        let mut out = format!(".grai/src/{}.grai", file.path);
        if included(&file.path) {
            let names = per_file
                .get(file.path.as_str())
                .map_or(&[][..], Vec::as_slice);
            let (body, proof) = compact::render(file, names, &project, graph, &scan.language)?;
            cards.insert(out.clone(), body);
            if let Some(content) = proof {
                cards.insert(compact::evidence_path(&file.path), content);
            }
        }
        let mut path = file.path.as_str();
        if batch.is_some()
            && let Some((top, _)) = path.split_once('/')
        {
            // Keep every root link without generating unchanged directory cards.
            path = top;
            out = index_path(top);
        }
        loop {
            let (parent, child) = path.rsplit_once('/').unwrap_or(("", path));
            if !children.entry(parent).or_default().insert((child, out)) || parent.is_empty() {
                break;
            }
            out = index_path(parent);
            path = parent;
        }
    }
    ensure!(
        batch.is_none()
            || cards
                .keys()
                .filter(|path| path.starts_with(".grai/src/"))
                .count()
                == files.len(),
        "Missing declaration source"
    );
    for (directory, items) in children {
        let path = index_path(directory);
        let mut text = if directory.is_empty() {
            let status = crate::enrich::status(graph, scan.drafting);
            // The switches are local settings. Only a nonzero count shows.
            let opted_out = match status["opted_out"].as_u64() {
                Some(n) if n > 0 => format!(" · {n} opted out"),
                _ => String::new(),
            };
            let label = match (
                scan.hashes.keys().any(|file| file.ends_with(".java")),
                scan.hashes
                    .keys()
                    .any(|file| crate::files::typescript(file)),
            ) {
                (true, true) => "Java and TypeScript",
                (false, true) => "TypeScript",
                _ => "Java",
            };
            format!(
                "# GRAI · {label}\n\n- Publication · `{}`\n- Files · {} · Skipped · {}\n- AI descriptions [derived] · {} of {} completed · {} pending{opted_out} · {} link rationales\n- Relationships are static. Verify derived text against source and check `index_status` for freshness.\n\n",
                graph.id,
                scan.files.len(),
                scan.skipped,
                status["completed"],
                status["eligible"],
                status["pending"],
                status["links"]
            )
        } else {
            format!("# {}\n\n", code(directory))
        };
        for (name, item) in items {
            text.push_str(&format!("- [{}]({})\n", code(name), link(&path, &item)));
        }
        cards.insert(path, text);
    }
    let mut seen = BTreeSet::new();
    for (p, body) in &cards {
        ensure!(
            body.len() <= MAX_CARD,
            "A generated card exceeds the local limit"
        );
        let key = p.nfc().collect::<String>().to_lowercase();
        ensure!(seen.insert(key), "Case or Unicode collision in mirror");
    }
    for key in &seen {
        for (i, _) in key.match_indices('/') {
            ensure!(
                !seen.contains(&key[..i]),
                "File/directory collision in mirror"
            );
        }
    }
    Ok(cards)
}
pub fn guard(root: &Root, receipt: &Receipt, path: &str) -> Result<()> {
    let old = root.read(path, MAX_CARD)?.map(digest);
    ensure!(
        old.is_none() || old.as_ref() == receipt.outputs.get(path),
        "Map changed while indexing. Review edits and retry"
    );
    Ok(())
}

pub fn plan(
    root: &Root,
    receipt: &Receipt,
    cards: &Cards,
    pool: &rayon::ThreadPool,
) -> Result<(Vec<String>, Vec<String>)> {
    plan_changes(root, receipt, cards, false, pool)
}

pub fn batch_plan(
    root: &Root,
    receipt: &Receipt,
    cards: &Cards,
    pool: &rayon::ThreadPool,
) -> Result<(Vec<String>, Vec<String>)> {
    plan_changes(root, receipt, cards, true, pool)
}

/// The digest of each file at `paths`, or `None` when it is missing, read in
/// parallel and returned in order.
fn digests(
    root: &Root,
    paths: &[&String],
    pool: &rayon::ThreadPool,
) -> Vec<Result<Option<String>>> {
    pool.install(|| {
        (paths.par_iter())
            .map(|p| Ok(root.read(p, MAX_CARD)?.map(digest)))
            .collect()
    })
}

fn plan_changes(
    root: &Root,
    receipt: &Receipt,
    cards: &Cards,
    partial: bool,
    pool: &rayon::ThreadPool,
) -> Result<(Vec<String>, Vec<String>)> {
    let mut update = vec![];
    let mut remove = vec![];
    let held = held_paths(receipt);
    let mut ordered = cards
        .keys()
        .chain(receipt.outputs.keys())
        // A held card and its evidence are neither written nor removed.
        .filter(|p| !held.contains(p.as_str()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    ordered.sort_by_key(|p| *p == ROOT_INDEX);
    // Read and hash in parallel, then decide in order, so the first problem
    // in that order is the one reported.
    let found = digests(root, &ordered, pool);
    let wanted = pool.install(|| {
        ordered
            .par_iter()
            .map(|p| cards.get(*p).map(digest))
            .collect::<Vec<_>>()
    });
    for ((p, old), wanted) in ordered.into_iter().zip(found).zip(wanted) {
        let old = old?;
        if partial && wanted.is_none() {
            ensure!(
                old.is_some() && old.as_ref() == receipt.outputs.get(p),
                "Map conflict. An unchanged card is missing or edited. Review local changes and run grai sync"
            );
            continue;
        }
        if old == wanted {
            continue;
        }
        ensure!(
            old.is_none() || old.as_ref() == receipt.outputs.get(p),
            "Map conflict. Preserve manual edits and move the changed card aside before retrying"
        );
        if wanted.is_some() {
            update.push(p.clone())
        } else {
            remove.push(p.clone())
        }
    }
    Ok((update, remove))
}
/// A manual edit is authoritative. Only explicit exports can save proposed replacements.
pub fn preserve_conflicts(root: &Root, receipt: &Receipt, cards: &Cards) -> Result<()> {
    let mut count = 0usize;
    for (path, body) in cards {
        if let Some(bytes) = root.read(path, MAX_CARD)?
            && bytes != body.as_bytes()
            && receipt.outputs.get(path) != Some(&digest(&bytes))
        {
            let copy = format!(".grai/conflicts/{}.md", digest(body));
            root.create_default(&copy, body.as_bytes())?;
            count += 1;
        }
    }
    ensure!(
        count == 0,
        "Map conflict. Kept local edits and saved {count} proposed maps under .grai/conflicts/"
    );
    Ok(())
}

/// Check the full set of map destinations plus freshly rendered directory links.
/// Older root headers can differ, so compare the link section independently.
pub fn verify_layout(root: &Root, scan: &Scan, graph: &Snapshot, receipt: &Receipt) -> Result<()> {
    let expected = cards(scan, graph)?;
    ensure!(
        expected.keys().eq(receipt.outputs.keys()),
        "Map layout integrity mismatch"
    );
    for (path, body) in expected {
        if path == ROOT_INDEX {
            let bytes = root
                .read(ROOT_INDEX, MAX_CARD)?
                .context("Missing root index")?;
            let saved = std::str::from_utf8(&bytes)?;
            let links = |s: &str| {
                s.lines()
                    .filter(|l| l.starts_with("- ["))
                    .map(String::from)
                    .collect::<Vec<_>>()
            };
            ensure!(
                links(&body) == links(saved),
                "Root links integrity mismatch"
            );
        }
        if path != ROOT_INDEX {
            ensure!(
                receipt.outputs.get(&path) == Some(&digest(body)),
                "Generated map or evidence integrity mismatch"
            );
        }
    }
    Ok(())
}

/// A digest of the receipt's database and the stamps of its outputs, held
/// cards and their evidence, without reading a card, and whether every output
/// exists with a precise change time. A held file may be missing, because
/// that is part of what was held, but one that exists needs a precise change
/// time too, so a change to a held card or its evidence reaches the map check.
pub fn stamps(root: &Root, receipt: &Receipt) -> Result<(String, bool)> {
    let stamps = root.stamps(receipt.outputs.keys().map(String::as_str))?;
    let held = held_paths(receipt).into_iter().collect::<BTreeSet<_>>();
    let held = root.stamps(held.iter().map(String::as_str))?;
    let reliable = stamps.iter().all(|s| s.is_some_and(|s| s.precise()))
        && held.iter().all(|s| s.is_none_or(|s| s.precise()));
    Ok((
        digest(serde_json::to_vec(&(&receipt.db, &stamps, &held))?),
        reliable,
    ))
}

pub fn check(root: &Root, receipt: &Receipt, pool: &rayon::ThreadPool) -> Result<()> {
    ensure!(
        receipt.map_format == MAP_FORMAT,
        "Older map format. Run grai sync to regenerate the shared maps"
    );
    let paths = receipt.outputs.keys().collect::<Vec<_>>();
    for ((_, expected), data) in receipt.outputs.iter().zip(digests(root, &paths, pool)) {
        let data = data?.context("A generated card is missing")?;
        ensure!(
            data == *expected,
            "Map digest mismatch. A generated card has local changes"
        );
    }
    // An unchanged held card passes, so the watcher stays quiet until the
    // card or its evidence changes.
    let held = receipt.held.keys().collect::<Vec<_>>();
    let held_files = pool.install(|| {
        (held.par_iter())
            .map(|path| {
                let evidence = compact::evidence_path(held_source(path));
                (found(root, path), found(root, &evidence))
            })
            .collect::<Vec<_>>()
    });
    for ((_, held), (card, evidence)) in receipt.held.iter().zip(held_files) {
        ensure!(
            card == held.card && evidence == held.evidence,
            "Map digest mismatch. A held card or its evidence changed. Run grai sync"
        );
    }
    Ok(())
}

/// SHA-256 of a map file, or empty when it is missing or unreadable. Held
/// digests use this tolerant read when recorded and when checked, so an
/// unreadable file cannot make sync and the map check disagree forever.
pub(crate) fn found(root: &Root, path: &str) -> String {
    root.read(path, MAX_CARD)
        .ok()
        .flatten()
        .map(digest)
        .unwrap_or_default()
}

/// The source path a card path names.
fn held_source(card: &str) -> &str {
    card.strip_prefix(".grai/src/")
        .and_then(|p| p.strip_suffix(".grai"))
        .unwrap_or(card)
}

/// Every held card and the evidence beside it.
pub(crate) fn held_paths(receipt: &Receipt) -> HashSet<String> {
    receipt
        .held
        .keys()
        .flat_map(|p| [p.clone(), compact::evidence_path(held_source(p))])
        .collect()
}

/// The longest list of held cards a result shows.
const HELD_SHOWN: usize = 20;

/// Held cards for results and `index_status`, or `None` when none is held.
pub fn held_report(receipt: &Receipt) -> Option<serde_json::Value> {
    if receipt.held.is_empty() {
        return None;
    }
    let newer = receipt
        .held
        .values()
        .filter(|h| h.reason == "newer_layout")
        .count();
    let next = if newer == receipt.held.len() {
        "Upgrade GRAI, then run grai sync. Until then these cards and their evidence stay untouched."
            .to_owned()
    } else {
        let rest = "These cards and their evidence stay untouched, and this checkout keeps its own descriptions of those files. Restore a matching card and evidence from Git history, or remove both files and run grai sync to regenerate them from this checkout's descriptions.";
        if newer > 0 {
            format!("Upgrade GRAI for cards with reason newer_layout. {rest}")
        } else {
            rest.to_owned()
        }
    };
    let cards = receipt
        .held
        .iter()
        .take(HELD_SHOWN)
        .map(|(path, h)| serde_json::json!({"path":path,"reason":h.reason,"detail":h.detail}))
        .collect::<Vec<_>>();
    Some(serde_json::json!({"count":receipt.held.len(),"cards":cards,"next":next}))
}

/// Status advice while cards are held and graph queries are otherwise ready.
pub fn held_advice(receipt: &Receipt) -> String {
    let n = receipt.held.len();
    let (cards, stay) = if n == 1 {
        ("1 shared card".to_owned(), "stays")
    } else {
        (format!("{n} shared cards"), "stay")
    };
    if receipt.held.values().all(|h| h.reason == "newer_layout") {
        format!(
            "Upgrade GRAI. A newer GRAI wrote {cards}, which {stay} untouched until then. Graph queries are ready."
        )
    } else {
        format!(
            "Ready for local graph queries. {cards} could not be imported and {stay} untouched. Report held_cards to the user."
        )
    }
}

/// Fails `grai check` while a card is held. Only cards from a newer GRAI keep
/// the `NewerLayout` cause, which selects its own exit code.
pub fn refuse_held(receipt: &Receipt) -> Result<()> {
    let Some((path, first)) = receipt
        .held
        .iter()
        .find(|(_, h)| h.reason != "newer_layout")
        .or_else(|| receipt.held.iter().next())
    else {
        return Ok(());
    };
    let more = match receipt.held.len() {
        1 => String::new(),
        n => format!(" and {} more held cards", n - 1),
    };
    if first.reason == "newer_layout" {
        return Err(anyhow::Error::new(compact::NewerLayout).context(format!(
            "A newer GRAI wrote {path}{more}. Upgrade GRAI, then run grai sync"
        )));
    }
    anyhow::bail!("Map conflict in {path}{more}: {}", first.detail)
}

/// The root header counts follow the description switches, which can change
/// without a publication. Export keeps a published root whose links still
/// match. A missing one waits for sync, which publishes a current root.
pub fn keep_root(root: &Root, receipt: &Receipt, cards: &mut Cards) -> Result<()> {
    let Some(body) = cards.get_mut(ROOT_INDEX) else {
        return Ok(());
    };
    let published = receipt.outputs.get(ROOT_INDEX);
    if published == Some(&digest(&*body)) {
        return Ok(());
    }
    let saved = root
        .read(ROOT_INDEX, MAX_CARD)?
        .context("The root index is missing. Run grai sync")?;
    let links = |s: &str| {
        s.lines()
            .filter(|l| l.starts_with("- ["))
            .map(String::from)
            .collect::<Vec<_>>()
    };
    if published == Some(&digest(&saved))
        && let Ok(saved) = String::from_utf8(saved)
        && links(&saved) == links(body)
    {
        *body = saved;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relative_links_and_inert_markdown() {
        assert_eq!(
            link(
                ".grai/index/src/shop/_index.grai",
                ".grai/src/src/shop/Item A.java.grai"
            ),
            "../../../src/src/shop/Item%20A%2Ejava%2Egrai"
        );
        assert_eq!(code("a`\n# x"), "``a` # x``");
        assert_eq!(
            code("`\n![x](file:///tmp)\u{202e}`"),
            "`` ` ![x](file:///tmp) ` ``"
        );
    }

    #[test]
    fn stamps_track_outputs_without_reading_them() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let root = Root::new(dir.path())?;
        let cards = [
            (".grai/src/A.java.grai", "card a"),
            (".grai/src/B.java.grai", "card b"),
        ];
        for (path, body) in cards {
            root.write(path, body.as_bytes())?;
        }
        let receipt = Receipt {
            db: "db".into(),
            map_format: MAP_FORMAT,
            outputs: cards
                .iter()
                .map(|(path, body)| (path.to_string(), digest(body)))
                .collect(),
            ..Default::default()
        };
        let (first, reliable) = stamps(&root, &receipt)?;
        assert!(reliable);
        assert_eq!(stamps(&root, &receipt)?.0, first);
        root.write(cards[0].0, cards[0].1.as_bytes())?;
        let (second, reliable) = stamps(&root, &receipt)?;
        assert!(reliable);
        assert_ne!(first, second);
        check(&root, &receipt, &pool())?;
        let other = Receipt {
            db: "other".into(),
            ..receipt.clone()
        };
        assert_ne!(stamps(&root, &other)?.0, second);
        std::fs::remove_file(dir.path().join(cards[1].0))?;
        let (_, reliable) = stamps(&root, &receipt)?;
        assert!(!reliable);
        assert!(check(&root, &receipt, &pool()).is_err());
        Ok(())
    }

    #[test]
    fn held_cards_are_skipped_until_they_change() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = Root::new(dir.path())?;
        let card = ".grai/src/src/A.java.grai";
        let proof = ".grai/evidence/src/A.java.json";
        root.write(card, b"Handwritten\n")?;
        let mut receipt = Receipt {
            map_format: MAP_FORMAT,
            ..Receipt::default()
        };
        receipt.held.insert(
            card.into(),
            crate::store::Held {
                card: digest(b"Handwritten\n"),
                evidence: String::new(),
                reason: "unverified".into(),
                detail: "Missing map footer".into(),
            },
        );
        let cards: Cards = [card, proof, ROOT_INDEX]
            .into_iter()
            .map(|p| (p.to_owned(), format!("{p}\n")))
            .collect();
        let only_index = (vec![ROOT_INDEX.to_owned()], vec![]);
        assert_eq!(plan(&root, &receipt, &cards, &pool())?, only_index);
        assert_eq!(batch_plan(&root, &receipt, &cards, &pool())?, only_index);
        check(&root, &receipt, &pool())?;
        let report = held_report(&receipt).context("held cards")?;
        assert_eq!(report["count"], 1);
        assert_eq!(report["cards"][0]["reason"], "unverified");
        let refused = refuse_held(&receipt).unwrap_err();
        assert!(!refused.is::<compact::NewerLayout>());
        assert_eq!(
            refused.to_string(),
            format!("Map conflict in {card}: Missing map footer")
        );
        let changed = |root: &Root| {
            check(root, &receipt, &pool())
                .unwrap_err()
                .to_string()
                .contains("held card")
        };
        root.write(proof, b"[]\n")?;
        assert!(changed(&root));
        std::fs::remove_file(dir.path().join(proof))?;
        root.write(card, b"Edited\n")?;
        assert!(changed(&root));
        std::fs::remove_file(dir.path().join(card))?;
        assert!(changed(&root));
        // Cards from a newer GRAI keep the cause that selects their exit code.
        receipt
            .held
            .values_mut()
            .for_each(|h| h.reason = "newer_layout".into());
        let newer = refuse_held(&receipt).unwrap_err();
        assert!(newer.is::<compact::NewerLayout>());
        assert!(newer.to_string().starts_with("A newer GRAI wrote"));
        assert!(
            held_report(&receipt).context("held cards")?["next"]
                .as_str()
                .is_some_and(|n| n.starts_with("Upgrade GRAI, then run grai sync"))
        );
        Ok(())
    }

    #[test]
    fn stamps_cover_held_cards_and_their_evidence() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let root = Root::new(dir.path())?;
        let card = ".grai/src/src/A.java.grai";
        let proof = ".grai/evidence/src/A.java.json";
        root.write(card, b"Handwritten\n")?;
        let mut receipt = Receipt {
            db: "db".into(),
            map_format: MAP_FORMAT,
            ..Receipt::default()
        };
        let (plain, _) = stamps(&root, &receipt)?;
        receipt.held.insert(
            card.into(),
            crate::store::Held {
                card: digest(b"Handwritten\n"),
                evidence: String::new(),
                reason: "unverified".into(),
                detail: "Missing map footer".into(),
            },
        );
        // Held files are not outputs, yet their stamps count, and missing
        // evidence keeps the stamps reliable.
        let (first, reliable) = stamps(&root, &receipt)?;
        assert!(reliable);
        assert_ne!(first, plain);
        assert_eq!(stamps(&root, &receipt)?.0, first);
        check(&root, &receipt, &pool())?;
        root.write(proof, b"[]\n")?;
        let (second, reliable) = stamps(&root, &receipt)?;
        assert!(reliable);
        assert_ne!(second, first);
        root.write(card, b"Edited\n")?;
        assert_ne!(stamps(&root, &receipt)?.0, second);
        assert!(check(&root, &receipt, &pool()).is_err());
        Ok(())
    }

    fn pool() -> rayon::ThreadPool {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(4).build();
        pool.expect("Test thread pool")
    }

    #[test]
    fn parallel_plans_keep_their_order_and_report_the_first_conflict() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = Root::new(dir.path())?;
        let paths = (0..40)
            .map(|i| format!(".grai/src/C{i:02}.java.grai"))
            .collect::<Vec<_>>();
        let mut receipt = Receipt {
            map_format: MAP_FORMAT,
            ..Receipt::default()
        };
        for path in paths.iter().map(String::as_str).chain([ROOT_INDEX]) {
            let body = format!("{path} old\n");
            root.write(path, body.as_bytes())?;
            receipt.outputs.insert(path.into(), digest(body));
        }
        // Every fifth card changes, every seventh leaves and one is new.
        let mut cards = Cards::new();
        let (mut update, mut remove) = (vec![], vec![]);
        for (i, path) in paths.iter().enumerate() {
            if i % 7 == 3 {
                remove.push(path.clone());
                continue;
            }
            let body = if i % 5 == 0 { "new" } else { "old" };
            cards.insert(path.clone(), format!("{path} {body}\n"));
            if i % 5 == 0 {
                update.push(path.clone());
            }
        }
        let added = ".grai/src/D.java.grai".to_owned();
        cards.insert(added.clone(), "new\n".into());
        cards.insert(ROOT_INDEX.into(), "root\n".into());
        update.push(added);
        update.push(ROOT_INDEX.into());
        let pool = pool();
        assert_eq!(plan(&root, &receipt, &cards, &pool)?, (update, remove));
        check(&root, &receipt, &pool)?;
        // A batch writes its own cards and verifies every other one.
        let batch: Cards = [&paths[0], &paths[5], &ROOT_INDEX.to_owned()]
            .into_iter()
            .map(|p| (p.clone(), cards[p].clone()))
            .collect();
        let written = vec![paths[0].clone(), paths[5].clone(), ROOT_INDEX.to_owned()];
        assert_eq!(
            batch_plan(&root, &receipt, &batch, &pool)?,
            (written, vec![])
        );
        let error = |result: Result<_>| {
            result
                .map(|_: (Vec<_>, Vec<_>)| ())
                .unwrap_err()
                .to_string()
        };
        let unchanged = "Map conflict. An unchanged card is missing or edited. Review local changes and run grai sync";
        let manual =
            "Map conflict. Preserve manual edits and move the changed card aside before retrying";
        let changed = "Map digest mismatch. A generated card has local changes";
        let unreadable = "Refused unsafe or unreadable project file";
        let checked = |root: &Root| check(root, &receipt, &pool).unwrap_err().to_string();
        root.write(&paths[11], b"edited\n")?;
        std::fs::create_dir(dir.path().join(".grai/src/C20.java.grai.d"))?;
        std::fs::remove_file(dir.path().join(&paths[20]))?;
        std::fs::rename(
            dir.path().join(".grai/src/C20.java.grai.d"),
            dir.path().join(&paths[20]),
        )?;
        // The first problem in path order wins, whichever read ends first.
        assert_eq!(error(batch_plan(&root, &receipt, &batch, &pool)), unchanged);
        assert_eq!(error(plan(&root, &receipt, &cards, &pool)), manual);
        assert_eq!(checked(&root), changed);
        std::fs::remove_file(dir.path().join(&paths[11]))?;
        assert_eq!(error(batch_plan(&root, &receipt, &batch, &pool)), unchanged);
        assert_eq!(checked(&root), "A generated card is missing");
        // A missing card is written again by a full plan.
        assert_eq!(error(plan(&root, &receipt, &cards, &pool)), unreadable);
        std::fs::remove_dir(dir.path().join(&paths[20]))?;
        let (update, _) = plan(&root, &receipt, &cards, &pool)?;
        assert!(update.contains(&paths[11]) && update.contains(&paths[20]));
        Ok(())
    }
}
