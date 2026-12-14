use crate::files::{Root, Scan, digest};
use crate::store::{Receipt, Site, Snapshot, Symbol};
use anyhow::{Context, Result, ensure};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use unicode_normalization::UnicodeNormalization;

const ROOT_INDEX: &str = ".grai/_index.grai";
pub(crate) const MAX_CARD: usize = 32 * 1024 * 1024;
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
fn render(
    source: &crate::files::Source,
    symbols: &[&Symbol],
    all: &HashMap<&str, &Symbol>,
    sites: &HashMap<&str, Vec<&Site>>,
    incoming: &HashMap<&str, Vec<&Site>>,
    graph: &Snapshot,
) -> String {
    let path = format!(".grai/src/{}.grai", source.path);
    let map_link = |symbol: &Symbol| {
        let target = format!(".grai/src/{}.grai", symbol.file);
        format!("[{}]({})", code(&symbol.signature), link(&path, &target))
    };
    let label = symbols
        .iter()
        .find(|s| s.kind == "type")
        .map_or(source.path.as_str(), |s| &s.signature);
    let coverage = if symbols
        .iter()
        .any(|s| graph.descriptions.contains_key(&s.id))
    {
        "Static declarations with AI notes. Verify derived text against source."
    } else {
        "Static declarations only."
    };
    let mut data = format!(
        "# {}\n\n- Format · `grai-md/1`\n- Source · [{}]({}) · L1–{}\n- SHA-256 · `{}`\n- Scope · Java · {}\n- Coverage · {coverage} Runtime targets unknown.\n",
        code(label),
        code(&source.path),
        link(&path, &source.path),
        source.text.lines().count().max(1),
        source.sha256,
        if source.test { "test" } else { "main" }
    );
    let limits = &graph.analysis.limitations;
    if !limits.is_empty() {
        data.push_str(&format!(
            "- Analysis limits · {}\n",
            code(&limits.join(", "))
        ))
    }
    for s in symbols {
        data.push_str(&format!(
            "\n## {} · L{}–{}\n\n{} · {} [static]{}\n",
            code(&s.signature),
            s.start_line,
            s.end_line,
            s.kind,
            code(&s.summary),
            if s.entry { " · entry point" } else { "" }
        ));
        let description = graph.descriptions.get(&s.id).filter(|d| d.owner == s.id);
        if let Some(d) = description {
            let proof = &d.evidence;
            data.push_str(&format!("\nAI evidence [derived] · {} · {}\n\n- Host · {} · Model · {} · Input fingerprint · {}\n",
                code(&proof.schema), code(&proof.language),code(&d.host), code(&d.model), code(&d.fingerprint)));
            for (label, claim) in proof
                .facts
                .iter()
                .map(|c| ("Fact", c))
                .chain(proof.purpose.iter().map(|c| ("Purpose", c)))
            {
                let refs = claim
                    .lines
                    .iter()
                    .map(|n| format!("L{n}"))
                    .chain(claim.sites.iter().map(|id| code(id)))
                    .collect::<Vec<_>>()
                    .join(", ");
                data.push_str(&format!("- {label} · {} · {refs}\n", code(&claim.text)));
            }
            for gap in &proof.unknown {
                data.push_str(&format!("- Unknown · {}\n", code(gap)));
            }
        }
        if let Some(refs) = incoming.get(s.id.as_str()) {
            data.push_str("\n### Referenced by\n\n");
            for site in refs.iter().take(30) {
                if let Some(owner) = all.get(site.owner.as_str()) {
                    data.push_str(&format!(
                        "- {} · L{} · {} · {}\n",
                        map_link(owner),
                        site.line,
                        site.op,
                        site.resolution
                    ));
                }
            }
            if refs.len() > 30 {
                data.push_str(&format!(
                    "\n{} additional sites omitted. Use `get_calls` to inspect callers.\n",
                    refs.len() - 30
                ));
            }
        }
        let Some(uses) = sites.get(s.id.as_str()) else {
            continue;
        };
        let mut sections: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        let mut occurrence: HashMap<(&str, u32), usize> = HashMap::new();
        // Multiple calls can begin at one byte in a chained expression.
        let mut call_counts = HashMap::new();
        if description.is_some_and(|d| !d.links.is_empty()) {
            for site in uses
                .iter()
                .filter(|p| matches!(p.op.as_str(), "CALL" | "CONSTRUCT"))
            {
                *call_counts.entry(site.start_byte).or_insert(0usize) += 1;
            }
        }
        for p in uses {
            let section = match (p.resolution.as_str(), p.op.as_str()) {
                ("ambiguous" | "unresolved", _) => "Uncertain sites",
                (_, "REFERENCE") => "Method references",
                (_, "CALL" | "CONSTRUCT") => "Calls",
                _ => "Field and type dependencies",
            };
            let pos = occurrence.entry((section, p.line)).or_default();
            *pos += 1;
            let sig = p
                .target
                .as_deref()
                .and_then(|id| all.get(id))
                .map_or_else(|| code(&p.name), |t| map_link(t));
            let mut line = format!(
                "- L{}#{} · {} · {} · {} · {}",
                p.line, pos, sig, p.op, p.dispatch, p.resolution
            );
            if !p.condition.is_empty() {
                line.push_str(&format!(" · {}", code(&p.condition)));
            }
            if matches!(p.op.as_str(), "CALL" | "CONSTRUCT")
                && p.resolution == "resolved"
                && p.target.as_deref().is_some_and(|id| all.contains_key(id))
                && call_counts.get(&p.start_byte) == Some(&1)
                && let Some(why) = description.and_then(|d| d.links.get(&p.start_byte))
            {
                line.push_str(&format!(
                    " · {} · AI rationale [derived] · {}",
                    code(&format!("s{}", p.start_byte - s.start_byte)),
                    code(why)
                ));
            }
            for id in p
                .candidates
                .iter()
                .filter(|id| Some(*id) != p.target.as_ref())
                .take(10)
            {
                if let Some(c) = all.get(id.as_str()) {
                    line.push_str(&format!(
                        "\n  - Candidate · {} · {}",
                        code(&c.signature),
                        code(&c.file)
                    ));
                }
            }
            sections.entry(section).or_default().push(line);
        }
        for (section, lines) in sections {
            data.push_str(&format!("\n### {section}\n\n{}\n", lines.join("\n")));
        }
    }
    let rev = digest(&data);
    data.replacen(
        "- Scope ·",
        &format!("- Card · `{}`\n- Scope ·", &rev[..16]),
        1,
    )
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
    let mut incoming: HashMap<&str, Vec<&Site>> = HashMap::new();
    for p in &graph.analysis.sites {
        if batch.is_none() || affected.contains(p.owner.as_str()) {
            sites.entry(&p.owner).or_default().push(p);
        }
        if let Some(target) = &p.target
            && (batch.is_none() || affected.contains(target.as_str()))
        {
            incoming.entry(target).or_default().push(p);
        }
    }
    let mut cards = Cards::new();
    let mut children: BTreeMap<&str, BTreeSet<(&str, String)>> = BTreeMap::new();
    children.entry("").or_default();
    for file in &scan.files {
        let mut out = format!(".grai/src/{}.grai", file.path);
        if included(&file.path) {
            let names = per_file
                .get(file.path.as_str())
                .map_or(&[][..], Vec::as_slice);
            cards.insert(
                out.clone(),
                render(file, names, &all, &sites, &incoming, graph),
            );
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
        batch.is_none() || cards.len() == files.len(),
        "Missing declaration source"
    );
    for (directory, items) in children {
        let path = index_path(directory);
        let mut text = if directory.is_empty() {
            let status = crate::enrich::status(graph);
            format!(
                "# GRAI · Java\n\n- Publication · `{}`\n- Files · {} · Skipped · {}\n- AI descriptions [derived] · {} of {} completed · {} pending · {} link rationales\n- Relationships are static. Verify derived text against source and check `index_status` for freshness.\n\n",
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

pub fn plan(root: &Root, receipt: &Receipt, cards: &Cards) -> Result<(Vec<String>, Vec<String>)> {
    plan_changes(root, receipt, cards, false)
}

pub fn batch_plan(
    root: &Root,
    receipt: &Receipt,
    cards: &Cards,
) -> Result<(Vec<String>, Vec<String>)> {
    plan_changes(root, receipt, cards, true)
}

fn plan_changes(
    root: &Root,
    receipt: &Receipt,
    cards: &Cards,
    partial: bool,
) -> Result<(Vec<String>, Vec<String>)> {
    let mut update = vec![];
    let mut remove = vec![];
    let mut ordered = cards
        .keys()
        .chain(receipt.outputs.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    ordered.sort_by_key(|p| *p == ROOT_INDEX);
    for p in ordered {
        let old = root.read(p, MAX_CARD)?.map(digest);
        let wanted = cards.get(p).map(digest);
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
        if path.starts_with(".grai/index/") {
            ensure!(
                receipt.outputs.get(&path) == Some(&digest(body)),
                "Directory link integrity mismatch"
            );
        }
    }
    Ok(())
}

pub fn check(root: &Root, receipt: &Receipt) -> Result<()> {
    for (path, expected) in &receipt.outputs {
        let data = root
            .read(path, MAX_CARD)?
            .context("A generated card is missing")?;
        ensure!(
            digest(&data) == *expected,
            "Map digest mismatch. A generated card has local changes"
        );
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
}
