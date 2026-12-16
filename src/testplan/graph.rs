//! Static Java inputs for each test source. Work from the complete snapshot,
//! not the ranked, paginated paths in an impact query.
use crate::store::Snapshot;
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet, HashMap};

type Inputs = BTreeMap<String, BTreeSet<String>>;
type Catalog = BTreeMap<String, String>;

/// File granularity includes initializer bodies, helpers, and nested classes
/// even when only one member has an incoming call. Runtime dependencies and
/// sites with no known project targets need evidence outside this graph.
pub(super) fn dependencies(snapshot: &Snapshot, tests: &Catalog) -> Result<Inputs> {
    // A dense component shared by many tests can make the output quadratic.
    // Refuse the whole plan rather than returning any incomplete input sets.
    collect(snapshot, tests, 16_000_000, 64 * 1024 * 1024)
}

fn collect(
    snapshot: &Snapshot,
    tests: &Catalog,
    mut steps: usize,
    mut bytes: usize,
) -> Result<Inputs> {
    let files: Vec<_> = snapshot.hashes.keys().map(String::as_str).collect();
    let indexes: HashMap<_, usize> = files.iter().copied().zip(0..).collect();
    // A runner can identify tests in any indexed Java source, including
    // files outside standard test directories. Ignore external inputs and
    // sources absent from a previous snapshot used only for prioritization.
    let roots: BTreeSet<_> = tests
        .values()
        .filter_map(|path| indexes.get(path.as_str()).copied())
        .collect();
    let mut symbols = HashMap::with_capacity(snapshot.analysis.symbols.len());
    for symbol in &snapshot.analysis.symbols {
        let &file = indexes
            .get(symbol.file.as_str())
            .context("Missing source hash in test graph")?;
        ensure!(
            symbols.insert(symbol.id.as_str(), file).is_none(),
            "Duplicate symbol in test graph"
        );
    }
    let file_of = |id: &str| {
        symbols
            .get(id)
            .copied()
            .context("Missing symbol in test graph")
    };
    let mut edges = vec![Vec::new(); files.len()];
    for site in &snapshot.analysis.sites {
        let owner = file_of(&site.owner)?;
        // Keep even ambiguous candidates. Reads, writes and type references
        // carry dependencies just as calls and constructors do.
        for target in site.target.iter().chain(&site.candidates) {
            let target = file_of(target)?;
            if owner != target {
                edges[owner].push(target);
            }
        }
    }
    for relation in &snapshot.analysis.relations {
        let child = file_of(&relation.from)?;
        let parent = file_of(&relation.to)?;
        if child != parent {
            // A subtype depends on its base. A caller naming the base can
            // dispatch to any implementation, including one in another file.
            edges[child].push(parent);
            edges[parent].push(child);
        }
    }
    for links in &mut edges {
        links.sort_unstable();
        links.dedup();
    }

    // Mark files on discovery. Reuse the marks across roots without clearing
    // a project-sized vector for every single test.
    let mut seen = vec![usize::MAX; files.len()];
    let mut stack = Vec::new();
    let mut result = Inputs::new();
    for test in roots {
        let mut inputs = BTreeSet::new();
        stack.push(test);
        seen[test] = test;
        while let Some(file) = stack.pop() {
            bytes = bytes
                .checked_sub(files[file].len() + size_of::<String>())
                .context("Test dependency sets exceed the output budget")?;
            inputs.insert(files[file].to_owned());
            steps = steps
                .checked_sub(edges[file].len())
                .context("Test dependency traversal exceeds the work budget")?;
            for &next in &edges[file] {
                if seen[next] != test {
                    seen[next] = test;
                    stack.push(next);
                }
            }
        }
        result.insert(files[test].to_owned(), inputs);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn snapshot() -> Snapshot {
        let symbols = [
            ("test", "A_Test.java", true),
            ("helper", "A_Test.java", false),
            ("fixture", "Fixture.java", true),
            ("contract", "Contract.java", false),
            ("impl", "Impl.java", false),
            ("base", "Base.java", false),
            ("other", "Other.java", false),
            ("independent", "B_Test.java", true),
        ]
        .map(|(id, path, test)| {
            json!({"id":id,"file":path,"test":test,"kind":"method","name":id,"signature":id,
                "startLine":1,"endLine":1,"startByte":0,"endByte":1,"parent":"","entry":false,"summary":""})
        });
        let hashes: BTreeMap<_, _> = symbols
            .iter()
            .map(|s| (s["file"].as_str().unwrap(), "hash"))
            .collect();
        let site = |owner: &str, target: Option<&str>, candidates: &[&str]| {
            json!({"owner":owner,"target":target,"candidates":candidates,"name":"call","op":"CALL",
                "resolution":if target.is_some() {"resolved"} else {"ambiguous"},
                "line":1,"startByte":0,"endByte":1,"dispatch":"virtual","condition":""})
        };
        serde_json::from_value(json!({
            "id":"snapshot","hashes":hashes,
            "analysis":{"symbols":symbols,"limitations":[],"relations":[
                {"from":"impl","to":"contract","kind":"OVERRIDES"},
                {"from":"impl","to":"base","kind":"EXTENDS"}
            ],"sites":[
                site("helper", Some("fixture"), &["fixture"]),
                site("fixture", None, &["contract","other"]),
                site("other", Some("fixture"), &[]),
                site("independent", Some("other"), &[])
            ]}
        }))
        .unwrap()
    }

    fn catalog() -> Catalog {
        ["A_Test.java", "B_Test.java", "Fixture.java"]
            .map(|path| (path.to_owned(), path.to_owned()))
            .into()
    }

    #[test]
    fn follows_runner_roots_without_test_markers_and_skips_missing_sources() {
        let tests = Catalog::from([
            ("case-1".into(), "Other.java".into()),
            ("case-2".into(), "Other.java".into()),
            ("external".into(), "Tests.py".into()),
            ("new".into(), "NewTest.java".into()),
        ]);
        let deps = dependencies(&snapshot(), &tests).unwrap();
        assert_eq!(deps.len(), 1);
        assert!(deps["Other.java"].contains("Other.java"));
        assert!(deps["Other.java"].contains("Impl.java"));
    }

    #[test]
    fn combines_file_members_candidates_cycles_and_possible_dispatch() {
        let result = dependencies(&snapshot(), &catalog()).unwrap();
        let shared: BTreeSet<String> = [
            "Fixture.java",
            "Base.java",
            "Impl.java",
            "Contract.java",
            "Other.java",
        ]
        .map(String::from)
        .into();
        assert_eq!(result.len(), 3);
        assert_eq!(result["Fixture.java"], shared);
        for test in ["A_Test.java", "B_Test.java"] {
            let mut expected = shared.clone();
            expected.insert(test.into());
            assert_eq!(result[test], expected);
        }
    }

    #[test]
    fn never_returns_a_partial_dependency_set() {
        let mut graph = snapshot();
        assert!(collect(&graph, &catalog(), 1, usize::MAX).is_err());
        assert!(collect(&graph, &catalog(), usize::MAX, 1).is_err());
        graph.analysis.sites[1].candidates.push("absent".into());
        assert!(dependencies(&graph, &catalog()).is_err());
    }

    #[test]
    fn includes_an_isolated_test_without_inventing_links_for_external_calls() {
        let mut graph = snapshot();
        let site = graph.analysis.sites.last_mut().unwrap();
        site.target = None;
        site.resolution = "external".into();
        let result = dependencies(&graph, &catalog()).unwrap();
        assert_eq!(
            result["B_Test.java"],
            BTreeSet::from(["B_Test.java".into()])
        );
    }
}
