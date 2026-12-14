use crate::files::{Root, Scan, digest};
use crate::store::{Receipt, Site, Snapshot, Symbol};
use anyhow::{Context, Result, ensure};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use unicode_normalization::UnicodeNormalization;

const ROOT_INDEX: &str = ".grai/_index.grai";
const MAX_CARD: usize = 32 * 1024 * 1024;
type Cards = BTreeMap<String, String>;

fn code(s: &str) -> String {
    let text = s.replace(['\n', '\r', '\t'], " ");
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
    limits: &[String],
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
    let mut data = format!(
        "# {}\n\n- Format · `grai-md/1`\n- Source · [{}]({}) · L1–{}\n- SHA-256 · `{}`\n- Scope · Java · {}\n- Coverage · Static declarations only. Runtime targets unknown.\n",
        code(label),
        code(&source.path),
        link(&path, &source.path),
        source.text.lines().count().max(1),
        source.sha256,
        if source.test { "test" } else { "main" }
    );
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
    let mut per_file: HashMap<&str, Vec<&Symbol>> = HashMap::new();
    let mut all = HashMap::new();
    let mut sites: HashMap<&str, Vec<&Site>> = HashMap::new();
    let mut incoming: HashMap<&str, Vec<&Site>> = HashMap::new();
    for s in &graph.analysis.symbols {
        per_file.entry(&s.file).or_default().push(s);
        all.insert(s.id.as_str(), s);
    }
    for p in &graph.analysis.sites {
        sites.entry(&p.owner).or_default().push(p);
        if let Some(target) = &p.target {
            incoming.entry(target).or_default().push(p);
        }
    }
    let mut cards = Cards::new();
    let mut children: BTreeMap<&str, BTreeSet<(&str, String)>> = BTreeMap::new();
    children.entry("").or_default();
    for file in &scan.files {
        let names = per_file
            .get(file.path.as_str())
            .map_or(&[][..], Vec::as_slice);
        let mut out = format!(".grai/src/{}.grai", file.path);
        cards.insert(
            out.clone(),
            render(
                file,
                names,
                &all,
                &sites,
                &incoming,
                &graph.analysis.limitations,
            ),
        );
        let mut path = file.path.as_str();
        loop {
            let (parent, child) = path.rsplit_once('/').unwrap_or(("", path));
            if !children.entry(parent).or_default().insert((child, out)) || parent.is_empty() {
                break;
            }
            out = index_path(parent);
            path = parent;
        }
    }
    for (directory, items) in children {
        let path = index_path(directory);
        let mut text = if directory.is_empty() {
            format!(
                "# GRAI · Java\n\n- Publication · `{}`\n- Files · {} · Skipped · {}\n- Static analysis only. Check index_status before relying on these maps.\n\n",
                scan.id,
                scan.files.len(),
                scan.skipped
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
pub fn check(root: &Root, receipt: &Receipt) -> Result<()> {
    for (path, expected) in &receipt.outputs {
        let data = root
            .read(path, MAX_CARD)?
            .context("A generated card is missing")?;
        ensure!(
            digest(&data) == *expected,
            "A generated card has local changes"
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
    }
}
