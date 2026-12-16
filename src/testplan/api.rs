//! Test runners own non-indexed inventory and environment digests. No reported
//! path is opened, resolved or used as a command by this endpoint.
use super::*;
use crate::files::{excluded, validate};

pub(crate) fn schema(record: bool) -> Value {
    let sha = json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
    let id = json!({"type":"string","minLength":1,"maxLength":512});
    let path = json!({"type":"string","minLength":1,"maxLength":4096});
    let mut schema = json!({"type":"object","additionalProperties":false,"required":[],"properties":{
        "context":{"type":"string","pattern":"^[0-9a-f]{64}$","description":"Runner SHA-256 over environment, runner configuration, dependencies and all relevant inputs outside the source index. Never guess. Omit for a preview without cache reuse."},
        "inputs":{"type":"object","maxProperties":1000,"additionalProperties":sha,"description":"Extra project-relative non-indexed input paths to SHA-256 digests. Changes invalidate the whole catalog."},
        "tests":{"type":"array","minItems":1,"maxItems":1000,"description":"Optional actual runner inventory instead of Java or TypeScript test source discovery. Use stable IDs. Each source must be indexed or in inputs.",
            "items":{"type":"object","additionalProperties":false,"required":["id","source"],"properties":{"id":id,"source":path}}}
    }});
    let props = &mut schema["properties"];
    if record {
        props["confirm"] = json!({"type":"boolean","enum":[true]});
        props["plan_id"] = sha;
        props["results"] = json!({"type":"array","minItems":1,"maxItems":100,
        "items":{"type":"object","additionalProperties":false,"required":["id","status"],
        "properties":{"id":id,"status":{"type":"string","enum":["passed","failed","skipped","error"]},
            "duration_ms":{"type":"integer","minimum":0,"maximum":86400000},
            "covered":{"type":"array","maxItems":1000,"uniqueItems":true,"items":path,
                "description":"Observed project-relative paths in the index or inputs for this test."},
            "complete":{"type":"boolean","description":"Only for a runner-certified exhaustive input set in covered. Runtime samples alone are insufficient."},
            "cacheable":{"type":"boolean","description":"Set false for flaky, stateful or time-dependent tests. Defaults to true."}
        }}});
        schema["required"] = json!(["context", "plan_id", "results", "confirm"]);
    } else {
        props["limit"] = json!({"type":"integer","minimum":1,"maximum":100,"default":25});
        props["cursor"] = json!({"type":"string","maxLength":128});
    }
    schema
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Test {
    pub id: String,
    pub source: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Outcome {
    pub id: String,
    pub status: Status,
    pub duration_ms: Option<u64>,
    pub covered: Option<Vec<String>>,
    #[serde(default)]
    pub complete: bool,
    pub cacheable: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub context: Option<String>,
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
    pub tests: Option<Vec<Test>>,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
    pub confirm: Option<bool>,
    pub plan_id: Option<String>,
    pub results: Option<Vec<Outcome>>,
}

fn sha(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Request {
    pub(super) fn parse(args: &Value, record: bool) -> Result<Self> {
        let req: Self = serde_json::from_value(args.clone())
            .map_err(|_| Rejected("Invalid test arguments. Check the tool schema"))?;
        ensure!(
            args.as_object()
                .is_some_and(|o| o.values().all(|v| !v.is_null()))
                && args["results"]
                    .as_array()
                    .is_none_or(|items| items.iter().all(|item| item
                        .as_object()
                        .is_some_and(|o| o.values().all(|v| !v.is_null())))),
            Rejected("Omit missing test arguments")
        );
        ensure!(
            req.context.as_deref().is_none_or(sha),
            Rejected("Expected a runner SHA-256 context")
        );
        if record {
            ensure!(
                req.confirm == Some(true)
                    && req.context.is_some()
                    && req.plan_id.as_deref().is_some_and(sha)
                    && req
                        .results
                        .as_ref()
                        .is_some_and(|r| (1..=100).contains(&r.len()))
                    && req.cursor.is_none()
                    && req.limit.is_none(),
                Rejected("Provide confirm=true, context, plan_id and 1 to 100 actual results")
            );
        } else {
            ensure!(
                req.confirm.is_none()
                    && req.results.is_none()
                    && req.plan_id.is_none()
                    && (1..=100).contains(&req.limit.unwrap_or(25))
                    && req.cursor.as_ref().is_none_or(|c| c.len() <= 128),
                Rejected("Invalid test plan arguments")
            );
        }
        ensure!(req.inputs.len() <= 1000, Rejected("Too many test inputs"));
        for (file, hash) in &req.inputs {
            validate(file)?;
            ensure!(
                !file.split('/').any(excluded) && sha(hash),
                Rejected("Expected non-indexed project inputs and SHA-256 digests")
            );
        }
        Ok(req)
    }

    pub(super) fn catalog(
        &self,
        scan: &Scan,
        snapshot: &Snapshot,
    ) -> Result<BTreeMap<String, String>> {
        ensure!(
            self.inputs.keys().all(|p| !snapshot.hashes.contains_key(p)),
            Rejected("Expected non-indexed project inputs and SHA-256 digests")
        );
        let mut tests = BTreeMap::new();
        if let Some(runner) = &self.tests {
            ensure!(
                (1..=1000).contains(&runner.len()),
                Rejected("Provide 1 to 1000 tests")
            );
            for test in runner {
                ensure!(
                    !test.id.trim().is_empty()
                        && test.id.chars().count() <= 512
                        && !test.id.chars().any(char::is_control)
                        && (snapshot.hashes.contains_key(&test.source)
                            || self.inputs.contains_key(&test.source)),
                    Rejected("Expected a test ID and a known source path")
                );
                ensure!(
                    tests.insert(test.id.clone(), test.source.clone()).is_none(),
                    Rejected("Duplicate test ID")
                );
            }
        } else {
            // Keep test sources without resolved symbols visible on syntax errors.
            for file in scan.files.iter().filter(|s| s.test) {
                tests.insert(file.path.clone(), file.path.clone());
            }
            for sym in snapshot.analysis.symbols.iter().filter(|s| s.test) {
                if !tests.contains_key(&sym.file) {
                    tests.insert(sym.file.clone(), sym.file.clone());
                }
            }
        }
        Ok(tests)
    }
}
