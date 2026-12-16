//! Attach fresh source bytes to graph-validated references. Never open a client-supplied path.
use crate::{
    files::{MAX_FILE, Root, digest},
    store::Snapshot,
};
use serde_json::{Value, json};
use std::collections::{HashMap, hash_map::Entry};

const UNAVAILABLE: &str = "source_unavailable";
const CHANGED: &str = "source_changed";

pub(crate) fn attach(root: &Root, snapshot: &Snapshot, result: &mut Value) {
    if let Err(code) = fill(root, snapshot, &mut result["results"]) {
        // Treat the entire batch as one read, even if the last file failed.
        result["results"] = json!([]);
        result["error"] = json!(code);
    }
}

fn fill(root: &Root, snapshot: &Snapshot, rows: &mut Value) -> Result<(), &'static str> {
    let rows = rows.as_array_mut().ok_or(UNAVAILABLE)?;
    if !(1..=10).contains(&rows.len()) {
        return Err(UNAVAILABLE);
    }
    let mut files = HashMap::new();
    for row in rows {
        let (path, hash) = snapshot
            .hashes
            .get_key_value(row["file"].as_str().ok_or(UNAVAILABLE)?)
            .ok_or(UNAVAILABLE)?;
        if row["snapshot"] != snapshot.id || row["source_sha256"] != *hash {
            return Err(CHANGED);
        }
        let text = match files.entry(path) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let bytes = root
                    .read(path, MAX_FILE)
                    .map_err(|_| UNAVAILABLE)?
                    .ok_or(UNAVAILABLE)?;
                if digest(&bytes) != *hash {
                    return Err(CHANGED);
                }
                entry.insert(String::from_utf8(bytes).map_err(|_| UNAVAILABLE)?)
            }
        };
        excerpt(text, row).ok_or(UNAVAILABLE)?;
    }
    Ok(())
}

fn excerpt(text: &str, row: &mut Value) -> Option<()> {
    let mut lo = usize::try_from(row["span"][0].as_u64()?).ok()?;
    let mut hi = usize::try_from(row["span"][1].as_u64()?).ok()?;
    let mut first = row["start_line"].as_u64()?;
    let mut last = row["end_line"].as_u64()?;
    let context = row.as_object_mut()?.remove("context_lines")?.as_u64()?;
    if first == 0 || last < first || context > 20 || text.get(lo..hi)?.is_empty() {
        return None;
    }
    if context > 0 {
        // Count CRLF as one separator. TypeScript additionally recognizes
        // line and paragraph separators, both three bytes wide in UTF-8.
        let ts = row["file"].as_str().is_some_and(crate::files::typescript);
        let newline = |c| matches!(c, '\r' | '\n') || ts && matches!(c, '\u{2028}' | '\u{2029}');
        let start = |p| {
            text[..p]
                .char_indices()
                .rfind(|&(_, c)| newline(c))
                .map_or(0, |(i, c)| i + c.len_utf8())
        };
        let end = |p| text[p..].find(newline).map_or(text.len(), |i| p + i);
        lo = start(lo);
        hi = end(hi);
        for _ in 0..context {
            if lo > 0 {
                lo = start(
                    lo - if text[..lo].ends_with("\r\n") {
                        2
                    } else {
                        text[..lo].chars().next_back()?.len_utf8()
                    },
                );
                first = first.checked_sub(1)?;
            }
            if hi < text.len() {
                hi += if text[hi..].starts_with("\r\n") {
                    2
                } else {
                    text[hi..].chars().next()?.len_utf8()
                };
                if hi < text.len() {
                    last = last.checked_add(1)?;
                    hi = end(hi);
                }
            }
        }
    }
    row["excerpt_start_line"] = json!(first);
    row["excerpt_end_line"] = json!(last);
    row["source"] = Value::String(text[lo..hi].to_owned());
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typescript_context_preserves_unicode_separators() {
        let text = "a\r\n🍏\u{2028}fn()\u{2029}🙂\nb";
        let lo = text.find("fn").unwrap();
        let mut row = json!({"file":"src/f.tsx","span":[lo,lo+4],"start_line":3,"end_line":3,"context_lines":1});
        excerpt(text, &mut row).unwrap();
        assert_eq!(row["source"], "🍏\u{2028}fn()\u{2029}🙂");
        assert_eq!(row["excerpt_start_line"], 2);
        assert_eq!(row["excerpt_end_line"], 4);
    }

    #[test]
    fn context_preserves_utf8_and_original_line_endings() {
        let text = "🍏\r\n  void oldPath() { cycle(); } // tail\r\nnext\rend\n";
        let lo = text.find("void").unwrap();
        let hi = text.find(" //").unwrap();
        for (context, start, end, expected) in [
            (0, 2, 2, "void oldPath() { cycle(); }"),
            (
                1,
                1,
                3,
                "🍏\r\n  void oldPath() { cycle(); } // tail\r\nnext",
            ),
            (20, 1, 4, text),
        ] {
            let mut row =
                json!({"span":[lo,hi],"start_line":2,"end_line":2,"context_lines":context});
            excerpt(text, &mut row).unwrap();
            assert_eq!(row["source"], expected);
            assert_eq!(row["excerpt_start_line"], start);
            assert_eq!(row["excerpt_end_line"], end);
            assert!(row.get("context_lines").is_none());
        }
        for span in [[1, hi], [lo, lo], [lo, text.len() + 1]] {
            let mut row = json!({"span":span,"start_line":2,"end_line":2,"context_lines":1});
            assert!(excerpt(text, &mut row).is_none());
        }
    }

    #[test]
    fn inaccessible_or_changed_files_reject_every_excerpt() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let root = Root::new(dir.path())?;
        let text = "class Example {}";
        let hash = digest(text);
        let snapshot: Snapshot = serde_json::from_value(json!({
            "id":"v1", "hashes":{"A.java":hash, "B.java":hash},
            "analysis":{"symbols":[],"sites":[],"relations":[],"limitations":[]}
        }))?;
        let row = |file| {
            json!({"snapshot":"v1","file":file,"source_sha256":hash,
            "span":[0,text.len()],"start_line":1,"end_line":1,"context_lines":0})
        };
        let request = || json!({"results":[row("A.java"), row("B.java")]});
        std::fs::write(dir.path().join("A.java"), text)?;
        let mut result = request();
        attach(&root, &snapshot, &mut result);
        assert_eq!(result["error"], UNAVAILABLE);
        assert_eq!(result["results"], json!([]));
        std::fs::write(dir.path().join("B.java"), "class Changed {}")?;
        let mut result = request();
        attach(&root, &snapshot, &mut result);
        assert_eq!(result["error"], CHANGED);
        assert_eq!(result["results"], json!([]));
        std::fs::write(dir.path().join("B.java"), text)?;
        let mut result = request();
        attach(&root, &snapshot, &mut result);
        assert_eq!(result["results"][0]["source"], text);
        assert_eq!(result["results"][1]["source"], text);
        Ok(())
    }
}
