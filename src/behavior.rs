//! Retrieval over validated host prose. Neither names nor source tokens enter this index.
use crate::{
    embedding,
    engine::Rejected,
    enrich::{self, Description},
    files::Scan,
    store::{Snapshot, Store},
};
use anyhow::{Context, Result, ensure};
use rayon::{ThreadPool, prelude::*};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use unicode_normalization::UnicodeNormalization;

const MAX_VECTOR_BYTES: i64 = 96 * 1024 * 1024;

fn model(scan: &Scan) -> Option<String> {
    if scan.vectors {
        embedding::model(&scan.language)
    } else {
        None
    }
}

pub(crate) fn compatible(conn: &Connection, scan: &Scan) -> Result<bool> {
    if !conn.table_exists(None, "sentence_model")? {
        return Ok(false);
    }
    let stored: Option<String> =
        conn.query_row("SELECT model FROM sentence_model", [], |row| row.get(0))?;
    Ok(stored == model(scan))
}

fn passages(d: &Description) -> impl Iterator<Item = (Option<usize>, &str)> {
    std::iter::once((None, d.summary.as_str()))
        .chain(
            d.links
                .iter()
                .map(|(&site, text)| (Some(site), text.as_str())),
        )
        .filter(|(_, text)| !text.trim().is_empty())
}

fn quantize(vector: &[f32]) -> Vec<u8> {
    let peak = vector.iter().map(|v| v.abs()).fold(0f32, f32::max);
    vector
        .iter()
        .map(|v| ((v / peak * 127.).round() as i8) as u8)
        .collect()
}

// Only the writer populates the private cache. On a full publication the previous
// image can supply identical passages, but deleted prose is never copied forward.
pub(crate) fn publish(
    conn: &Connection,
    scan: &Scan,
    graph: &Snapshot,
    subset: Option<&BTreeSet<&str>>,
    prior: Option<&Connection>,
    pool: &ThreadPool,
    mut progress: Option<&mut crate::progress::Progress>,
) -> Result<()> {
    if graph.descriptions.is_empty() {
        return Ok(());
    }
    let incremental = subset.is_some() && compatible(conn, scan)?;
    let identity = model(scan);
    if !incremental {
        conn.execute_batch("DROP TABLE IF EXISTS sentence_model;
            DROP TABLE IF EXISTS sentence_vectors;
            CREATE TABLE sentence_model(model TEXT, bytes INTEGER NOT NULL);
            CREATE TABLE sentence_vectors(hash BLOB PRIMARY KEY, vector BLOB NOT NULL) WITHOUT ROWID;")?;
        conn.execute("INSERT INTO sentence_model VALUES(?,0)", [&identity])?;
    }
    if identity.is_none() {
        return Ok(());
    }
    let mut bytes: i64 = conn.query_row("SELECT bytes FROM sentence_model", [], |r| r.get(0))?;
    if bytes >= MAX_VECTOR_BYTES {
        return Ok(());
    }
    let read = "SELECT vector FROM sentence_vectors WHERE hash=?";
    let mut reuse = match prior {
        Some(old) if compatible(old, scan)? => Some(old.prepare(read)?),
        _ => None,
    };
    let mut exists = conn.prepare("SELECT 1 FROM sentence_vectors WHERE hash=?")?;
    let mut write = conn.prepare("INSERT INTO sentence_vectors VALUES(?,?)")?;
    let mut passages = if let Some(ids) = subset.filter(|_| incremental) {
        ids.iter()
            .filter_map(|id| graph.descriptions.get(*id))
            .flat_map(passages)
            .map(|(_, text)| text)
            .collect::<Vec<_>>()
    } else {
        graph
            .descriptions
            .values()
            .flat_map(passages)
            .map(|(_, text)| text)
            .collect()
    };
    passages.sort_unstable();
    passages.dedup();
    let mut last = std::time::Instant::now();
    for (n, chunk) in passages.chunks(128).enumerate() {
        if let Some(view) = progress.as_deref_mut()
            && last.elapsed().as_secs() >= 3
        {
            let done = n * 128;
            let total = passages.len();
            view.stage(
                4. + 0.9 * done as f64 / total as f64,
                &format!("Preparing local search vectors · {done} of {total}"),
            );
            last = std::time::Instant::now();
        }
        if bytes >= MAX_VECTOR_BYTES {
            break;
        }
        let mut missing = Vec::new();
        for text in chunk {
            let hash: [u8; 32] = Sha256::digest(text.as_bytes()).into();
            if incremental && exists.exists([&hash])? {
                continue;
            }
            if let Some(ref mut old) = reuse
                && let Some(vector) = old
                    .query_row([&hash], |r| r.get::<_, Vec<u8>>(0))
                    .optional()?
            {
                if bytes + vector.len() as i64 > MAX_VECTOR_BYTES {
                    break;
                }
                bytes += vector.len() as i64;
                write.execute(params![hash, vector])?;
            } else {
                missing.push((hash, *text));
            }
        }
        let encoded = pool.install(|| {
            missing
                .par_iter()
                .map(|(hash, text)| {
                    embedding::encode(&scan.language, text).map(|v| (*hash, quantize(&v)))
                })
                .collect::<Vec<_>>()
        });
        for (hash, vector) in encoded.into_iter().flatten() {
            if bytes + vector.len() as i64 > MAX_VECTOR_BYTES {
                break;
            }
            bytes += vector.len() as i64;
            write.execute(params![hash, vector])?;
        }
    }
    conn.execute("UPDATE sentence_model SET bytes=?", [bytes])?;
    Ok(())
}

struct Vector {
    bytes: Vec<u8>,
    norm: f32,
}

impl Vector {
    fn from_bytes(bytes: Vec<u8>) -> Option<Self> {
        let norm = bytes
            .iter()
            .map(|&x| i32::from(x as i8).pow(2))
            .sum::<i32>() as f32;
        (norm > 0.).then(|| Self {
            bytes,
            norm: norm.sqrt(),
        })
    }

    fn cosine(&self, other: &Self) -> f32 {
        if self.bytes.len() != other.bytes.len() {
            return 0.;
        }
        let dot = self
            .bytes
            .iter()
            .zip(&other.bytes)
            .map(|(&a, &b)| i32::from(a as i8) * i32::from(b as i8))
            .sum::<i32>();
        (dot as f32 / (self.norm * other.norm)).clamp(0., 1.)
    }
}

struct Document {
    owner: usize,
    site: Option<usize>,
    vector: Option<usize>,
    terms: usize,
    test_target: bool,
}

pub(crate) struct Index {
    documents: Vec<Document>,
    postings: HashMap<String, Vec<usize>>,
    openings: HashMap<String, Vec<usize>>,
    coverage: Value,
    vectors: usize,
    unique: Vec<Vector>,
    enabled: bool,
    drafting: enrich::Drafting,
}

fn opening(text: &str, language: &str) -> Option<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .find_map(|token| words(token, language).into_iter().next())
}

fn words(text: &str, language: &str) -> BTreeSet<String> {
    let normalized = text.nfkc().collect::<String>().to_lowercase();
    normalized
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .filter_map(|word| {
            if language != "en" {
                return Some(word.to_owned());
            }
            if matches!(
                word,
                "a" | "an"
                    | "the"
                    | "of"
                    | "in"
                    | "to"
                    | "and"
                    | "or"
                    | "is"
                    | "it"
                    | "do"
                    | "does"
                    | "how"
                    | "where"
                    | "when"
                    | "what"
                    | "for"
                    | "on"
                    | "this"
                    | "that"
                    | "at"
                    | "with"
                    | "by"
                    | "i"
                    | "we"
                    | "please"
                    | "find"
                    | "be"
                    | "are"
                    | "can"
                    | "should"
                    | "their"
                    | "from"
                    | "which"
                    | "if"
                    | "has"
                    | "have"
                    | "will"
                    | "was"
                    | "would"
                    | "been"
                    | "there"
                    | "them"
                    | "they"
                    | "its"
                    | "already"
                    | "someone"
                    | "else"
                    | "s"
            ) {
                return None;
            }
            Some(stem(word))
        })
        .collect()
}

/// Reduce an English word so that its common inflections share one term:
/// add, adds, added and adding all become add. Irregular forms stay apart.
fn stem(word: &str) -> String {
    let vowel = |text: &str| text.chars().any(|c| "aeiouy".contains(c));
    let letters = |text: &str| text.chars().count();
    // Plurals and the third person.
    let mut stem = if let Some(rest) = word.strip_suffix("ies").filter(|r| letters(r) >= 2) {
        format!("{rest}i")
    } else if let Some(rest) = word.strip_suffix("sses") {
        format!("{rest}ss")
    } else {
        match word.strip_suffix('s') {
            Some(rest)
                if letters(word) >= 3
                    && !["ss", "us", "is"].iter().any(|end| word.ends_with(end))
                    && vowel(rest) =>
            {
                rest.to_owned()
            }
            _ => word.to_owned(),
        }
    };
    // Past tense and gerund. Words such as need and exceed keep their ending.
    if let Some(rest) = stem.strip_suffix("ied").filter(|r| letters(r) >= 2) {
        stem = format!("{rest}i");
    } else if !stem.ends_with("eed")
        && let Some(rest) = stem
            .strip_suffix("ing")
            .or_else(|| stem.strip_suffix("ed"))
            .filter(|r| letters(r) >= 2 && vowel(r))
    {
        let doubled = ["bb", "dd", "gg", "mm", "nn", "pp", "rr", "tt"]
            .iter()
            .any(|pair| rest.ends_with(pair));
        stem = if doubled && letters(rest) > 3 {
            rest[..rest.len() - 1].to_owned()
        } else {
            rest.to_owned()
        };
    }
    // Endings: reserve and reserv, verify and verifi, cancell and cancel.
    let size = letters(&stem);
    let before_y = stem
        .strip_suffix('y')
        .and_then(|rest| rest.chars().last())
        .is_some_and(|c| c.is_alphabetic() && !"aeiouy".contains(c));
    if size >= 3 && stem.ends_with('e') {
        stem.pop();
    } else if size >= 3 && before_y {
        stem.pop();
        stem.push('i');
    } else if size >= 7 && stem.ends_with("ll") {
        stem.pop();
    }
    stem
}

impl Index {
    fn build(store: &Store, scan: &Scan) -> Result<Self> {
        let graph = &store.current;
        let mut index = Self {
            documents: Vec::new(),
            postings: HashMap::new(),
            openings: HashMap::new(),
            coverage: enrich::status(graph, scan.drafting),
            vectors: 0,
            unique: Vec::new(),
            enabled: scan.vectors,
            drafting: scan.drafting,
        };
        let mut lookup = if !graph.descriptions.is_empty()
            && model(scan).is_some()
            && compatible(&store.conn, scan)?
        {
            Some(
                store
                    .conn
                    .prepare("SELECT vector FROM sentence_vectors WHERE hash=?")?,
            )
        } else {
            None
        };
        if graph.descriptions.is_empty() {
            index.coverage["language"] = json!(scan.language);
            index.coverage["passages"] = json!(0);
            index.coverage["vector_passages"] = json!(0);
            return Ok(index);
        }
        // A filtered edge cannot displace a valid hit before the Java worker
        // rechecks the selected call site and target.
        let tests: std::collections::HashSet<_> = graph
            .analysis
            .symbols
            .iter()
            .filter(|s| s.test)
            .map(|s| &s.id)
            .collect();
        let test_calls: std::collections::HashSet<_> = graph
            .analysis
            .sites
            .iter()
            .filter(|p| crate::enrich::linkable(&p.op))
            .filter(|p| {
                p.target
                    .as_ref()
                    .is_some_and(|target| tests.contains(target))
            })
            // Match both storage forms without excluding a non-test sibling
            // at the same start with a different end byte.
            .flat_map(|p| {
                [
                    (&p.owner, p.start_byte),
                    (&p.owner, enrich::link_key(p.start_byte, Some(p.end_byte))),
                ]
            })
            .collect();
        let mut interned = HashMap::new();
        for (owner, s) in graph.analysis.symbols.iter().enumerate() {
            let Some(description) = graph.descriptions.get(&s.id) else {
                continue;
            };
            for (site, text) in passages(description) {
                let vector = if let Some(ref mut read) = lookup {
                    let hash: [u8; 32] = Sha256::digest(text.as_bytes()).into();
                    if let Some(&id) = interned.get(&hash) {
                        id
                    } else {
                        let id = read
                            .query_row([&hash], |row| row.get(0))
                            .optional()?
                            .and_then(Vector::from_bytes)
                            .map(|v| {
                                let id = index.unique.len();
                                index.unique.push(v);
                                id
                            });
                        interned.insert(hash, id);
                        id
                    }
                } else {
                    None
                };
                index.vectors += usize::from(vector.is_some());
                // Host descriptions normally lead each sentence with the action.
                // This helps distinguish computing a value from returning it.
                for term in text
                    .split(['.', '!', '?'])
                    .filter_map(|sentence| opening(sentence, &scan.language))
                {
                    index
                        .openings
                        .entry(term)
                        .or_default()
                        .push(index.documents.len());
                }
                let terms = words(text, &scan.language);
                for term in &terms {
                    index
                        .postings
                        .entry(term.clone())
                        .or_default()
                        .push(index.documents.len());
                }
                index.documents.push(Document {
                    owner,
                    site,
                    vector,
                    terms: terms.len(),
                    test_target: site.is_some_and(|at| test_calls.contains(&(&s.id, at))),
                });
            }
        }
        index.coverage["language"] = json!(scan.language);
        index.coverage["passages"] = json!(index.documents.len());
        index.coverage["vector_passages"] = json!(index.vectors);
        Ok(index)
    }
}

#[derive(Default, Clone, Copy)]
struct Score {
    value: f32,
    kind: &'static str,
    support: f32,
    keywords: usize,
    distinct: f32,
    candidate: bool,
    witnesses: usize,
}

impl Index {
    // Count each concept only once across paraphrases. A single passage may
    // explain both the condition from one and the consequence from another.
    fn score(
        &self,
        phrase: &str,
        language: &str,
        scores: &mut [Score],
        seen: &mut BTreeSet<String>,
    ) -> bool {
        // Avoid rewarding an explicitly excluded action. The sentence model
        // still sees the whole condition, including the exclusion.
        let positive = if language == "en" {
            phrase
                .split_once(" without ")
                .map_or(phrase, |(head, _)| head)
        } else {
            phrase
        };
        let terms = words(positive, language);
        if terms.is_empty() {
            return false;
        }
        let vector = if self.vectors > 0 && terms.len() > 1 {
            embedding::encode(language, phrase).and_then(|v| Vector::from_bytes(quantize(&v)))
        } else {
            None
        };
        let mut overlap = vec![(0usize, 0f32, false); self.documents.len()];
        if let Some(action) = opening(phrase, language)
            && let Some(matches) = self.openings.get(&action)
        {
            for &id in matches {
                overlap[id].2 = true;
            }
        }
        let mut total = 0.;
        for term in &terms {
            let postings = self.postings.get(term).map_or(&[][..], Vec::as_slice);
            let weight = if postings.is_empty() {
                2.
            } else {
                1. + ((self.documents.len() + 1) as f32 / (postings.len() + 1) as f32)
                    .ln()
                    .min(8.)
            };
            let distinct = seen.insert(term.clone());
            total += weight;
            for &id in postings {
                overlap[id].0 += 1;
                overlap[id].1 += weight;
                if distinct {
                    scores[id].keywords += 1;
                    scores[id].distinct += weight;
                }
            }
        }
        let similarities = vector
            .as_ref()
            .map(|q| self.unique.iter().map(|v| v.cosine(q)).collect::<Vec<_>>());
        for (id, (count, weight, action)) in overlap.into_iter().enumerate() {
            let doc = &self.documents[id];
            let cosine = similarities
                .as_ref()
                .zip(doc.vector)
                .map_or(0., |(scores, i)| scores[i]);
            // A common verb or weak vector similarity alone is not evidence.
            let lexical = count == terms.len() || (count >= 2 && count * 4 >= terms.len());
            if !lexical && cosine < 0.58 && count == 0 {
                continue;
            }
            let ratio = weight / total;
            let precision = count as f32 / doc.terms.max(1) as f32;
            let semantic = ((cosine - 0.35) / 0.5).clamp(0., 1.);
            let verb = if action && count >= 2 { 0.25 } else { 0. };
            let value = 0.55 * ratio + 0.05 * precision + 0.32 * semantic + verb;
            let kind = if count == 0 {
                "semantic"
            } else if semantic > 0. {
                "hybrid"
            } else {
                "lexical"
            };
            let best = &mut scores[id];
            best.support += value;
            best.witnesses += usize::from(count > 0);
            best.candidate |= lexical || cosine >= 0.58;
            if value > best.value {
                best.value = value;
                best.kind = kind;
            }
        }
        self.vectors > 0 && terms.len() > 1 && vector.is_none()
    }

    fn rank(
        &self,
        graph: &Snapshot,
        args: &Value,
        scores: &[Score],
        limit: usize,
    ) -> (usize, Vec<Value>) {
        let tests = args["include_tests"].as_bool().unwrap_or(true);
        let prefix = args["path_prefix"]
            .as_str()
            .unwrap_or("")
            .trim()
            .trim_end_matches('/');
        let mut ranked = Vec::new();
        for (id, score) in scores.iter().enumerate() {
            if !score.candidate && (score.keywords < 2 || score.witnesses < 2) {
                continue;
            }
            let doc = &self.documents[id];
            let s = &graph.analysis.symbols[doc.owner];
            if !tests && (s.test || doc.test_target) {
                continue;
            }
            if !prefix.is_empty()
                && s.file != prefix
                && !s
                    .file
                    .strip_prefix(prefix)
                    .is_some_and(|suffix| suffix.starts_with('/'))
            {
                continue;
            }
            // Several independent formulations supporting one explanation are useful,
            // but repeating the same terms cannot dominate direct evidence.
            let support = (score.support - score.value).min(1.5) * 0.45
                + score.distinct.min(25.) * 0.025
                + if score.witnesses > 1 && score.keywords > 1 {
                    0.12
                } else {
                    0.
                };
            let priority = if s.test {
                0.80
            } else if s.kind == "method" {
                1.10
            } else {
                1.
            };
            ranked.push((id, (score.value + support) * priority));
        }
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        // Suppress the long tail of weak neighbors when strong evidence exists.
        let cutoff = ranked.first().map_or(0., |(_, score)| score * 0.55);
        let mut owners = BTreeSet::new();
        let mut rows = Vec::new();
        for (id, score) in ranked {
            if score < cutoff {
                break;
            }
            let doc = &self.documents[id];
            if !owners.insert(doc.owner) || rows.len() >= limit {
                continue;
            }
            let s = &graph.analysis.symbols[doc.owner];
            let description = &graph.descriptions[&s.id];
            let (basis, text) = if let Some(site) = doc.site {
                ("derived_rationale", &description.links[&site])
            } else {
                ("derived_summary", &description.summary)
            };
            let mut row = json!({"id":s.id,"signals":[basis],"basis":basis,
                "match_kind":scores[id].kind,"match_text":text});
            if let Some(site) = doc.site {
                row["match_site"] = json!(site);
            }
            rows.push(row);
        }
        (owners.len(), rows)
    }
}

/// Extra ranked rows for the worker. It drops hits that fail grounding or
/// share an edit point with an earlier hit, and refills the page from these.
const GROUNDING_SPARE: usize = 5;

pub(crate) struct Ranking {
    pub behavior: Option<Value>,
    pub fallback: Option<&'static str>,
    pub freshness: &'static str,
}

/// The checked phrases and result limit of a behavior query.
pub(crate) struct Phrases<'a> {
    set: BTreeSet<&'a str>,
    limit: usize,
}

/// Checks a behavior query's arguments before any cached state is read.
pub(crate) fn phrases(args: &Value) -> Result<Phrases<'_>> {
    let query = args["query"]
        .as_str()
        .context(Rejected("Expected query string"))?;
    ensure!(
        !query.trim().is_empty() && query.chars().count() <= 4096 && !query.contains('\0'),
        Rejected("Invalid query")
    );
    let limit = args["limit"].as_u64().unwrap_or(3);
    ensure!(
        (1..=10).contains(&limit),
        Rejected("Expected a limit from 1 to 10")
    );
    let mut phrases = BTreeSet::new();
    if let Some(raw) = args.get("alternatives") {
        let alternatives = raw
            .as_array()
            .context(Rejected("Expected alternative phrases"))?;
        ensure!(
            (1..=3).contains(&alternatives.len()),
            Rejected("Expected one to three alternatives")
        );
        for item in alternatives {
            let phrase = item.as_str().context(Rejected("Invalid alternative"))?;
            ensure!(
                phrase.chars().count() <= 512
                    && !phrase.trim().is_empty()
                    && !phrase.contains('\0')
                    && phrases.insert(phrase.trim()),
                Rejected("Invalid or repeated alternative")
            );
        }
    }
    phrases.insert(query.trim());
    Ok(Phrases {
        set: phrases,
        limit: limit as usize,
    })
}

pub(crate) fn query(
    cache: &mut Option<Index>,
    store: &Store,
    scan: &Scan,
    args: &Value,
    phrases: Phrases,
) -> Result<Ranking> {
    let Phrases {
        set: phrases,
        limit,
    } = phrases;
    if cache
        .as_ref()
        .is_none_or(|i| i.enabled != scan.vectors || i.drafting != scan.drafting)
    {
        *cache = Some(Index::build(store, scan)?);
    }
    let index = cache.as_ref().context("Missing description index")?;
    let mut scores = vec![Score::default(); index.documents.len()];
    let mut unavailable = false;
    let mut seen = BTreeSet::new();
    for phrase in phrases {
        unavailable |= index.score(phrase, &scan.language, &mut scores, &mut seen);
    }
    let (matches, results) = index.rank(&store.current, args, &scores, limit + GROUNDING_SPARE);
    let mut limitations = Vec::new();
    if index.coverage["pending"].as_u64().is_some_and(|n| n > 0) {
        limitations.push("partial_description_coverage");
    }
    let freshness = if index.vectors == 0 {
        if !index.documents.is_empty() {
            limitations.push("semantic_vectors_unavailable");
        }
        "absent"
    } else if unavailable || index.vectors < index.documents.len() {
        limitations.push("partial_semantic_vectors");
        "partial"
    } else {
        "current"
    };
    if results.is_empty() {
        let reason = if index.documents.is_empty() {
            "behavior_unavailable"
        } else {
            "no_behavior_match"
        };
        if args["mode"] != "behavior" {
            return Ok(Ranking {
                behavior: None,
                fallback: Some(reason),
                freshness,
            });
        }
        limitations.push(reason);
    }
    let behavior = json!({"strategy":"behavior","coverage":index.coverage,"matches":matches,
        "limitations":limitations,"results":results});
    Ok(Ranking {
        behavior: Some(behavior),
        fallback: None,
        freshness,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phrases_reject_bad_arguments() {
        for args in [
            json!({}),
            json!({"query":"pay","alternatives":[]}),
            json!({"query":"pay","alternatives":["a","b","c","d"]}),
            json!({"query":"pay","alternatives":["charge","charge"]}),
            json!({"query":"pay","limit":11}),
        ] {
            let error = phrases(&args).err().expect("rejected arguments");
            assert!(error.is::<Rejected>(), "{error}");
        }
        let args = json!({"query":" pay ","alternatives":["charge"]});
        let checked = phrases(&args).unwrap();
        assert_eq!(checked.set, BTreeSet::from(["charge", "pay"]));
        assert_eq!(checked.limit, 3);
    }

    fn terms(text: &str) -> Vec<String> {
        words(text, "en").into_iter().collect()
    }

    #[test]
    fn english_inflections_share_one_term() {
        for (term, family) in [
            ("add", "add adds added adding"),
            ("get", "get gets getting"),
            ("set", "set setting"),
            ("log", "log logged logging"),
            ("run", "run running"),
            ("us", "use uses used using"),
            ("key", "key keys"),
            ("id", "id ids"),
            ("verifi", "verify verifies verified verifying"),
            ("appli", "apply applies applied"),
            ("queri", "query queries"),
            ("tri", "try tries tried trying"),
            ("reserv", "reserve reserves reserved reserving"),
            ("pass", "pass passes passed"),
            ("match", "match matches matched matching"),
            ("status", "status statuses"),
            ("exceed", "exceed exceeds exceeded exceeding"),
            ("submit", "submit submits submitted"),
            ("cancel", "cancel cancels cancelled canceled"),
        ] {
            for word in family.split(' ') {
                assert_eq!(terms(word), [term], "{word}");
            }
        }
    }

    #[test]
    fn distinct_words_stay_apart() {
        assert_eq!(terms("ad"), ["ad"]);
        assert_eq!(terms("add"), ["add"]);
        for word in ["string", "bring", "thing", "need", "status", "analysis"] {
            assert_eq!(terms(word), [word], "{word}");
        }
        assert_eq!(
            words("Adds added", "de").into_iter().collect::<Vec<_>>(),
            ["added", "adds"]
        );
    }

    #[test]
    fn imperative_and_third_person_openings_agree() {
        assert_eq!(opening("add item to cart", "en").as_deref(), Some("add"));
        assert_eq!(
            opening("add item to cart", "en"),
            opening("Adds the item to the cart.", "en")
        );
        assert_eq!(
            opening("verify the signature", "en"),
            opening("Verifies the signature.", "en")
        );
    }
}
