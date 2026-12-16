//! Pinned, offline import of Java and TypeScript occurrences. The index never supplies a filesystem path to open.
//! Field numbers follow https://github.com/scip-code/scip/blob/main/scip.proto.
use crate::{
    files::{Scan, digest},
    store::{Analysis, Site, Symbol},
};
use anyhow::{Context, Result, bail, ensure};
use prost::{
    Message,
    encoding::{WireType, decode_key, decode_length_delimiter, skip_field},
};
use rustix::fs::{Mode, OFlags, open};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    io::Read,
    path::Path,
    sync::LazyLock,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    scip_sha256: String,
    build_profile_sha256: String,
    project_root: String,
    tool: Tool,
    position_encoding: Option<i32>,
    sources: BTreeMap<String, String>,
    #[serde(default)]
    configs: BTreeMap<String, String>,
}

#[derive(Message, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Tool {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    version: String,
    #[prost(string, repeated, tag = "3")]
    arguments: Vec<String>,
}

#[derive(Message)]
struct Metadata {
    #[prost(int32, tag = "1")]
    version: i32,
    #[prost(message, optional, tag = "2")]
    tool: Option<Tool>,
    #[prost(string, tag = "3")]
    root: String,
    #[prost(int32, tag = "4")]
    text_encoding: i32,
}

#[derive(Message)]
struct Document {
    #[prost(string, tag = "1")]
    path: String,
    // Read occurrences separately, one at a time.
    #[prost(string, tag = "4")]
    language: String,
    #[prost(string, tag = "5")]
    text: String,
    #[prost(int32, tag = "6")]
    encoding: i32,
}

// The typed single-line form uses fields 1..3, the multi-line form uses 1..4.
#[derive(Message)]
struct Position {
    #[prost(int32, tag = "1")]
    line: i32,
    #[prost(int32, tag = "2")]
    start: i32,
    #[prost(int32, tag = "3")]
    third: i32,
    #[prost(int32, tag = "4")]
    fourth: i32,
}

#[derive(Message)]
struct Occurrence {
    #[prost(int32, repeated, tag = "1")]
    legacy: Vec<i32>,
    #[prost(string, tag = "2")]
    symbol: String,
    #[prost(int32, tag = "3")]
    roles: i32,
    #[prost(int32, repeated, tag = "7")]
    enclosing: Vec<i32>,
    #[prost(message, optional, tag = "8")]
    single: Option<Position>,
    #[prost(message, optional, tag = "9")]
    multi: Option<Position>,
    #[prost(message, optional, tag = "10")]
    outer_single: Option<Position>,
    #[prost(message, optional, tag = "11")]
    outer_multi: Option<Position>,
}

// Bound allocation before decoding repeated nested messages. Unknown payloads are never retained.
fn fields(
    mut data: &[u8],
    document: bool,
    mut visit: impl FnMut(u32, &[u8]) -> Result<()>,
) -> Result<()> {
    while !data.is_empty() {
        let (tag, wire) = decode_key(&mut data)?;
        if wire != WireType::LengthDelimited {
            ensure!(
                document && tag == 6 && wire == WireType::Varint,
                "Invalid SCIP field wire type"
            );
            skip_field(wire, tag, &mut data, Default::default())?;
            continue;
        }
        let len = decode_length_delimiter(&mut data)?;
        let (value, rest) = data.split_at_checked(len).context("Truncated SCIP field")?;
        visit(tag, value)?;
        data = rest;
    }
    Ok(())
}

fn artifact(path: &Path, limit: u64, expected: &str) -> Result<Vec<u8>> {
    let file = File::from(open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= limit,
        "Expected a bounded regular file"
    );
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= limit && digest(&data) == expected,
        "SHA-256 mismatch"
    );
    Ok(data)
}

type Span = (usize, usize);

// Build once per document, including invalid interior UTF-8 and surrogate offsets.
// Newline bytes belong to neither line. The last valid column is the line's end.
struct Coordinates {
    lines: Vec<usize>,
    bytes: Vec<usize>,
}

impl Coordinates {
    fn new(text: &str, encoding: i32) -> Result<Self> {
        ensure!(
            (1..=3).contains(&encoding),
            "SCIP position encoding missing or unsupported"
        );
        let mut lines = vec![0];
        let mut bytes = Vec::with_capacity(text.len() + 1);
        let mut chars = text.char_indices().peekable();
        while let Some((i, ch)) = chars.next() {
            bytes.push(i);
            if matches!(ch, '\r' | '\n') {
                if ch == '\r' {
                    chars.next_if(|(_, c)| *c == '\n');
                }
                lines.push(bytes.len());
            } else {
                let width = match encoding {
                    1 => ch.len_utf8(),
                    2 => ch.len_utf16(),
                    _ => 1,
                };
                bytes.extend(std::iter::repeat_n(usize::MAX, width - 1));
            }
        }
        bytes.push(text.len());
        lines.push(bytes.len());
        Ok(Self { lines, bytes })
    }

    fn offset(&self, line: i32, column: i32) -> Result<usize> {
        let line = usize::try_from(line)?;
        let end = *self.lines.get(line + 1).context("Invalid SCIP line")?;
        let index = self.lines[line] + usize::try_from(column)?;
        ensure!(
            index < end && self.bytes[index] != usize::MAX,
            "Invalid SCIP column or partial character"
        );
        Ok(self.bytes[index])
    }

    fn span(
        &self,
        legacy: &[i32],
        single: Option<Position>,
        multi: Option<Position>,
    ) -> Result<Option<Span>> {
        let old = match legacy {
            [] => None,
            &[l, a, b] => Some([l, a, l, b]),
            &[l, a, r, b] => Some([l, a, r, b]),
            _ => bail!("Invalid SCIP range"),
        };
        let typed = match (single, multi) {
            (Some(p), None) => Some([p.line, p.start, p.line, p.third]),
            (None, Some(p)) => Some([p.line, p.start, p.third, p.fourth]),
            (None, None) => None,
            _ => bail!("Multiple SCIP range variants"),
        };
        ensure!(
            old.is_none() || typed.is_none() || old == typed,
            "Disagreeing SCIP ranges"
        );
        let Some([l, a, r, b]) = typed.or(old) else {
            return Ok(None);
        };
        let span = (self.offset(l, a)?, self.offset(r, b)?);
        ensure!(span.0 <= span.1, "Reversed SCIP range");
        Ok(Some(span))
    }
}

// javac gives whole expressions. Match the selected identifier, not an arbitrary
// occurrence in arguments, a nested call, a literal or the body of a declaration.
static TOKEN: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
    r#"(?s)//[^\r\n]*|/\*.*?\*/|"""(?:\\.|[^\\])*?"""|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[\p{L}\p{N}\p{M}_$]+|\S"#
).expect("Java token boundaries")
});

#[derive(Default)]
struct Anchors {
    declarations: HashMap<Span, Option<usize>>,
    references: HashMap<Span, Option<usize>>,
}

impl Anchors {
    fn unique(map: &mut HashMap<Span, Option<usize>>, span: Span, id: usize) {
        map.entry(span)
            .and_modify(|v| *v = None)
            .or_insert(Some(id));
    }

    // The TypeScript compiler provides the selected identifier itself. Never
    // scan TSX, template strings, optional calls or nested arguments as Java.
    fn typescript(text: &str, methods: &[(usize, &Symbol)], sites: &[(usize, &Site)]) -> Self {
        let mut anchors = Self::default();
        let token = |identifier: Option<[usize; 2]>, start: usize, end: usize, name: &str| {
            let [a, b] = identifier?;
            (start <= a && a < b && b <= end && text.get(a..b) == Some(name)).then_some((a, b))
        };
        for &(id, s) in methods {
            if let Some(span) = token(s.identifier, s.start_byte, s.end_byte, &s.name) {
                Self::unique(&mut anchors.declarations, span, id);
            }
        }
        for &(id, s) in sites {
            if matches!(s.op.as_str(), "CALL" | "REFERENCE")
                && let Some(span) = token(s.identifier, s.start_byte, s.end_byte, &s.name)
            {
                Self::unique(&mut anchors.references, span, id);
            }
        }
        anchors
    }

    fn java(text: &str, methods: &[(usize, &Symbol)], sites: &[(usize, &Site)]) -> Self {
        let mut anchors = Self::default();
        // Java translates Unicode escapes before lexical analysis. A raw token
        // match is unsafe in this case, so keep the worker's facts unchanged.
        if text.contains("\\u") {
            return anchors;
        }
        let tokens: Vec<_> = TOKEN
            .find_iter(text)
            .filter(|m| !m.as_str().starts_with("//") && !m.as_str().starts_with("/*"))
            .collect();
        for &(id, s) in methods {
            let begin = tokens.partition_point(|t| t.start() < s.start_byte);
            for (i, pair) in tokens[begin..].windows(2).enumerate() {
                let name = pair[0];
                if pair[1].end() > s.end_byte || matches!(name.as_str(), "{" | ";") {
                    break;
                }
                if name.as_str() == s.name
                    && pair[1].as_str() == "("
                    && (i == 0 || !matches!(tokens[begin + i - 1].as_str(), "@" | "."))
                {
                    Self::unique(&mut anchors.declarations, (name.start(), name.end()), id);
                    break;
                }
            }
        }
        let mut stack = vec![];
        let mut names = HashMap::new();
        for (i, t) in tokens.iter().enumerate() {
            match t.as_str() {
                "(" => stack.push(i),
                ")" => {
                    if let Some(open) = stack.pop() {
                        // For a diamond constructor the type name precedes <>.
                        let prev = if open >= 3
                            && tokens[open - 1].as_str() == ">"
                            && tokens[open - 2].as_str() == "<"
                        {
                            open - 3
                        } else if open > 0 {
                            open - 1
                        } else {
                            continue;
                        };
                        names.insert(t.end(), tokens[prev]);
                    }
                }
                _ => (),
            }
        }
        for &(id, s) in sites {
            let name = if s.op == "REFERENCE" {
                let i = tokens.partition_point(|t| t.end() < s.end_byte);
                tokens.get(i).filter(|t| t.end() == s.end_byte)
            } else {
                names.get(&s.end_byte)
            };
            if let Some(t) = name
                && t.start() >= s.start_byte
                && (t.as_str() == s.name || (s.op == "REFERENCE" && t.as_str() == "new"))
            {
                Self::unique(&mut anchors.references, (t.start(), t.end()), id);
            }
        }
        anchors
    }
}

#[derive(Default)]
struct Evidence {
    typescript: bool,
    definitions: HashMap<String, Option<usize>>,
    references: HashMap<usize, Option<String>>,
    occurrences: usize,
}

impl Evidence {
    fn occurrence(&mut self, data: &[u8], coords: &Coordinates, ast: &Anchors) -> Result<()> {
        self.occurrences += 1;
        ensure!(
            data.len() <= 1024 * 1024 && self.occurrences <= 2_000_000,
            "SCIP occurrence limit exceeded"
        );
        let o = Occurrence::decode(data)?;
        let range = coords
            .span(&o.legacy, o.single, o.multi)?
            .context("Missing SCIP range")?;
        if let Some(outer) = coords.span(&o.enclosing, o.outer_single, o.outer_multi)? {
            ensure!(
                outer.0 <= range.0 && range.1 <= outer.1,
                "SCIP enclosing range mismatch"
            );
        }
        // Definition, read and test are the only applicable role bits.
        if o.roles & !(1 | 8 | 32) != 0
            || o.symbol.starts_with("local ")
            || if self.typescript {
                !o.symbol.starts_with("scip-typescript npm ") || !o.symbol.ends_with('.')
            } else {
                !o.symbol.ends_with(").")
            }
        {
            return Ok(());
        }
        if o.roles & 1 != 0 {
            let id = ast.declarations.get(&range).copied().flatten();
            self.definitions
                .entry(o.symbol)
                .and_modify(|x| *x = None)
                .or_insert(id);
        } else if let Some(Some(id)) = ast.references.get(&range) {
            self.references
                .entry(*id)
                .and_modify(|x| *x = None)
                .or_insert(Some(o.symbol));
        }
        Ok(())
    }

    // No mutation before every file, occurrence and coordinate has been checked.
    fn merge(self, analysis: &mut Analysis) -> Value {
        let mut upgraded = 0;
        let mut confirmed = 0;
        let mut conflicts = 0;
        for (index, reference) in self.references {
            let Some(symbol) = reference else {
                conflicts += 1;
                continue;
            };
            let Some(Some(id)) = self.definitions.get(&symbol) else {
                continue;
            };
            let target = &analysis.symbols[*id];
            let site = &mut analysis.sites[index];
            let name_matches = if self.typescript {
                // Named functions and methods have a method descriptor. A
                // variable holding an arrow function has a term descriptor.
                let clean = symbol
                    .strip_suffix("().")
                    .or_else(|| symbol.strip_suffix('.'));
                clean
                    .and_then(|s| s.rsplit_once(['/', '#', '.']))
                    .is_some_and(|(_, name)| name.trim_matches('`') == target.name)
                    && site.name == target.name
            } else {
                let Some((_, method)) = symbol.rsplit_once('#') else {
                    continue;
                };
                let Some((name, _)) = method.split_once('(') else {
                    continue;
                };
                let name = name.trim_matches('`');
                (if name == "<init>" {
                    site.op != "CALL"
                } else {
                    name == target.name && site.op != "CONSTRUCT"
                }) && (site.name == target.name || matches!(site.name.as_str(), "this" | "super"))
            };
            if !name_matches
                || site.target.as_ref().is_some_and(|id| id != &target.id)
                || (!site.candidates.is_empty() && !site.candidates.contains(&target.id))
            {
                conflicts += 1;
            } else if site.resolution == "resolved" {
                confirmed += 1;
            } else if matches!(
                site.resolution.as_str(),
                "unresolved" | "ambiguous" | "inferred"
            ) {
                site.target = Some(target.id.clone());
                site.candidates = vec![target.id.clone()];
                site.resolution = "resolved".to_owned();
                upgraded += 1;
            }
        }
        json!({"occurrences":self.occurrences,"definitions":self.definitions.values().flatten().count(),
               "upgraded":upgraded,"confirmed":confirmed,"conflicts":conflicts})
    }
}

static NPM_VERSION: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")
        .expect("npm package version")
});

fn verify_metadata(data: &[u8], pin: &Manifest) -> Result<()> {
    ensure!(data.len() <= 128 * 1024, "SCIP metadata limit exceeded");
    let m = Metadata::decode(data)?;
    ensure!(
        m.version == 0 && m.text_encoding == 1,
        "Expected SCIP protocol 0 with UTF-8 source files"
    );
    ensure!(
        m.tool.as_ref() == Some(&pin.tool) && m.root == pin.project_root,
        "SCIP tool, arguments or project root mismatch"
    );
    ensure!(
        m.root.starts_with("file:///")
            && !m.root.contains(['?', '#'])
            && !m.root.chars().any(char::is_control),
        "Expected a local SCIP project root URI"
    );
    ensure!(
        (1..=128).contains(&pin.tool.version.len())
            && (pin.tool.name == "scip-java"
                || (pin.tool.name == "scip-typescript" && NPM_VERSION.is_match(&pin.tool.version)))
            && pin
                .tool
                .version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b)),
        "Unsupported SCIP indexer or version"
    );
    Ok(())
}

pub fn apply(
    scan: &Scan,
    analysis: &mut Analysis,
    scip: &Path,
    manifest: &Path,
    trusted_sha256: &str,
) -> Result<Value> {
    let bytes = artifact(manifest, 16 * 1024 * 1024, trusted_sha256)
        .context("SCIP manifest integrity check failed")?;
    let pin: Manifest = crate::mcp::parse(&bytes)
        .and_then(serde_json::from_value)
        .map_err(|_| anyhow::anyhow!("Invalid SCIP manifest"))?;
    ensure!(
        pin.version == 1
            && pin.build_profile_sha256.len() == 64
            && pin
                .build_profile_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "Unsupported SCIP manifest or invalid build profile digest"
    );
    ensure!(
        pin.sources == scan.hashes && !pin.sources.is_empty(),
        "SCIP source inventory or hash mismatch"
    );
    let typescript = pin.tool.name == "scip-typescript";
    ensure!(
        if typescript {
            pin.configs.len() == scan.configs.len()
                && scan
                    .configs
                    .iter()
                    .all(|(path, text)| pin.configs.get(path) == Some(&digest(text)))
        } else {
            pin.configs.is_empty()
        },
        "SCIP configuration inventory or hash mismatch"
    );
    let bytes = artifact(scip, 128 * 1024 * 1024, &pin.scip_sha256)
        .context("SCIP artifact integrity check failed")?;
    let files: HashMap<_, _> = scan
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.text.as_str()))
        .collect();
    let mut owners = HashMap::new();
    let mut methods: HashMap<_, Vec<_>> = HashMap::new();
    for (index, s) in analysis.symbols.iter().enumerate() {
        owners.insert(s.id.as_str(), s.file.as_str());
        if s.kind == "method" {
            methods.entry(s.file.as_str()).or_default().push((index, s));
        }
    }
    let mut sites: HashMap<_, Vec<_>> = HashMap::new();
    for (index, s) in analysis.sites.iter().enumerate() {
        if matches!(s.op.as_str(), "CALL" | "CONSTRUCT" | "REFERENCE")
            && let Some(&file) = owners.get(s.owner.as_str())
        {
            sites.entry(file).or_default().push((index, s));
        }
    }
    let mut evidence = Evidence {
        typescript,
        ..Evidence::default()
    };
    let mut metadata = false;
    let mut seen = HashSet::new();
    fields(&bytes, false, |tag, value| {
        ensure!(metadata || tag == 1, "SCIP metadata must be first");
        match tag {
            1 => {
                ensure!(!metadata, "Duplicate SCIP metadata");
                verify_metadata(value, &pin)?;
                metadata = true;
            }
            2 => {
                ensure!(
                    value.len() <= 16 * 1024 * 1024,
                    "SCIP document limit exceeded"
                );
                let doc = Document::decode(value)?;
                ensure!(
                    if typescript {
                        crate::files::typescript(&doc.path)
                            && doc
                                .language
                                .eq_ignore_ascii_case(if doc.path.ends_with(".tsx") {
                                    "TypeScriptReact"
                                } else {
                                    "TypeScript"
                                })
                    } else {
                        doc.path.ends_with(".java") && doc.language.eq_ignore_ascii_case("java")
                    },
                    "SCIP document language or path mismatches the indexer"
                );
                let text = *files
                    .get(doc.path.as_str())
                    .context("SCIP document outside selected sources")?;
                ensure!(
                    doc.text.is_empty() || doc.text == text,
                    "Embedded SCIP text mismatch"
                );
                let encoding = if doc.encoding == 0 {
                    pin.position_encoding.unwrap_or(0)
                } else {
                    doc.encoding
                };
                ensure!(
                    pin.position_encoding
                        .is_none_or(|expected| expected == encoding),
                    "SCIP position encoding mismatch"
                );
                let coords = Coordinates::new(text, encoding)?;
                let key = doc.path.as_str();
                let methods = methods.get(key).map_or(&[][..], Vec::as_slice);
                let sites = sites.get(key).map_or(&[][..], Vec::as_slice);
                let ast = if typescript {
                    Anchors::typescript(text, methods, sites)
                } else {
                    Anchors::java(text, methods, sites)
                };
                ensure!(seen.insert(doc.path), "Duplicate SCIP document");
                fields(value, true, |number, item| {
                    if number == 2 {
                        evidence.occurrence(item, &coords, &ast)?;
                    }
                    Ok(())
                })?;
            }
            3 => (), // External symbols cannot establish a project definition.
            _ => bail!("Unsupported SCIP index field"),
        }
        Ok(())
    })
    .map_err(|e| anyhow::anyhow!("SCIP integrity check failed. {e}"))?;
    ensure!(!seen.is_empty(), "No SCIP documents");
    let mut report = evidence.merge(analysis);
    let facts = report
        .as_object_mut()
        .expect("merge always produces an object");
    facts.extend([
        ("verified".into(), json!(true)),
        ("tool".into(), json!(pin.tool.name)),
        ("version".into(), json!(pin.tool.version)),
        ("manifest_sha256".into(), json!(trusted_sha256)),
        ("scip_sha256".into(), json!(pin.scip_sha256)),
        (
            "build_profile_sha256".into(),
            json!(pin.build_profile_sha256),
        ),
        ("source_snapshot".into(), json!(scan.id)),
        ("sources".into(), json!(scan.files.len())),
        ("documents".into(), json!(seen.len())),
    ]);
    Ok(report)
}
