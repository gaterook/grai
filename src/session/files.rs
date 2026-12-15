//! Each file has one chain of assignments. Only chain heads compete for
//! available workers. A successor is issued after its predecessor commits.
use super::{Direct, random_id};
use crate::enrich::FILE_GROUP_BUDGET;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(super) struct Window {
    pub first: u32,
    pub last: u32,
    pub next: u32,
    pub reuse: bool,
}

pub(super) fn dispatch(
    page: &mut Value,
    workers: usize,
    direct: &mut Direct,
    groups: &mut BTreeMap<String, Vec<String>>,
) -> Result<()> {
    let tasks = page["tasks"].as_array().context("Missing file plan")?;
    let mut assignments = Vec::new();
    let mut files = 0;
    for file in tasks.chunk_by(|a, b| a["file"] == b["file"]) {
        files += 1;
        let mut ordered = file.iter().collect::<Vec<_>>();
        // A spanning declaration is described only after its final line. Keep
        // graph order within each part so live reads reconstruct the same refs.
        ordered.sort_by_key(|t| t["part"].as_u64());
        let mut previous = None;
        let mut covered = 0;
        let mut rest = ordered.as_slice();
        while let Some(head) = rest.first() {
            let part = head["part"].as_u64().context("Missing file part")? as u32;
            let mut budget = FILE_GROUP_BUDGET;
            let mut keys = Vec::new();
            for task in rest.iter().take(25) {
                let cost = task["cost"].as_u64().context("Missing task size")? as usize;
                if task["part"] != part || cost > budget {
                    break;
                }
                budget -= cost;
                keys.push(
                    task["ref"]
                        .as_str()
                        .context("Missing task reference")?
                        .to_owned(),
                );
            }
            ensure!(
                !keys.is_empty(),
                "Declaration metadata exceeds the group budget"
            );
            rest = &rest[keys.len()..];
            let last = if rest.is_empty() {
                head["parts"].as_u64().context("Missing part count")? as u32
            } else {
                part
            };
            let first = (covered + 1).min(part);
            let token = random_id()?;
            direct.windows.insert(
                token.clone(),
                Window {
                    first,
                    last,
                    next: first,
                    reuse: covered == first,
                },
            );
            covered = last;
            if let Some(parent) = previous {
                direct.continuations.insert(parent, (token.clone(), keys));
            } else if assignments.len() < workers {
                assignments.push(json!({"assignment":token, "count":keys.len()}));
                groups.insert(token.clone(), keys);
            } else {
                direct.waiting.push_back((token.clone(), keys));
            }
            previous = Some(token);
        }
    }
    page["files_assigned"] = json!(files);
    page["assignments"] = json!(assignments);
    page["queued_groups"] = json!(direct.queued());
    Ok(())
}
