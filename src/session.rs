//! Each open project owns a separate verified directory, engine and selection ID.
use crate::{engine::Engine, files::Root, mcp, worker::Worker, workspace};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

const MAX_PROJECTS: usize = 5;

/// Resolve automatic selection before opening a project, issuing an ID or
/// starting a watcher. Explicit paths always keep their exact meaning.
pub fn checkout_choice(path: &Path, grants: &[Root]) -> Result<Option<Value>> {
    let Some(linked) = workspace::linked(path, grants)? else {
        return Ok(None);
    };
    Ok(Some(json!({
        "selection_required": true, "reason":"linked_worktree", "recommended":"primary",
        "selected":false, "indexed":false, "watching":false,
        "primary":{"path":linked.primary, "branch":linked.primary_branch},
        "current":{"path":path, "branch":linked.current_branch},
        "next":"Ask which checkout to analyze. Recommend the primary checkout for shared maps. It excludes edits made only in this worktree. A null branch means detached HEAD. After the user chooses, pass that exact absolute path to grai_analyze with confirm=true, or to grai analyze. Review and commit .grai/src with matching .grai/evidence files to share it."
    })))
}

// Keep the latest assignment per selection. Only opaque identifiers live
// here, never source text or generated drafts. A retry uses the same binding.
struct Draft {
    batch: String,
    snapshot: String,
    until: Instant,
    refs: BTreeMap<String, (String, String)>,
    groups: BTreeMap<String, Vec<String>>,
}

impl Draft {
    fn start(page: &mut Value, compact: bool, workers: usize) -> Result<Self> {
        let batch = page["batch"].as_str().context("Missing batch")?.to_owned();
        let snapshot = page["snapshot"]
            .as_str()
            .context("Missing snapshot")?
            .to_owned();
        let mut refs = BTreeMap::new();
        if compact {
            for task in page["tasks"].as_array_mut().context("Missing tasks")? {
                let id = task["id"].as_str().context("Missing task ID")?.to_owned();
                let fingerprint = task["fingerprint"]
                    .as_str()
                    .context("Missing fingerprint")?
                    .to_owned();
                let key =
                    crate::files::digest(format!("{batch}/{id}/{fingerprint}"))[..12].to_owned();
                ensure!(
                    refs.insert(key.clone(), (id, fingerprint)).is_none(),
                    "Duplicate task reference"
                );
                Self::compact(task, &key, false)?;
            }
        }
        let mut groups = BTreeMap::new();
        if workers > 0 {
            let tasks = page["tasks"].as_array().context("Missing tasks")?;
            let count = workers.min(tasks.len());
            let mut assignments = Vec::with_capacity(count);
            for i in 0..count {
                let group = &tasks[i * tasks.len() / count..(i + 1) * tasks.len() / count];
                let keys = group
                    .iter()
                    .map(|t| {
                        t["ref"]
                            .as_str()
                            .map(String::from)
                            .context("Missing task reference")
                    })
                    .collect::<Result<Vec<_>>>()?;
                let token = random_id()?;
                assignments.push(json!({"assignment":token, "refs":keys}));
                groups.insert(token, keys);
            }
            page["assignments"] = json!(assignments);
        }
        Ok(Self {
            batch,
            snapshot,
            until: Instant::now() + Duration::from_secs(90),
            refs,
            groups,
        })
    }

    fn compact(task: &mut Value, key: &str, worker: bool) -> Result<()> {
        let row = task.as_object_mut().context("Invalid assigned task")?;
        row.insert("ref".into(), json!(key));
        if worker {
            row.remove("id");
            row.remove("source_sha256");
        }
        for field in ["fingerprint", "start_byte", "end_byte"] {
            row.remove(field);
        }
        for link in row["links"].as_array_mut().context("Missing links")? {
            let site = link.as_object_mut().context("Invalid link")?;
            site.remove("target_id");
            site.remove("start_byte");
            site.remove("end_byte");
        }
        Ok(())
    }

    // Workers receive no filesystem paths outside their own evidence and
    // cannot extend the signal by polling. Recheck the live graph and policy.
    fn assigned(&self, engine: &mut Engine, token: &str) -> Result<Value> {
        let keys = self
            .groups
            .get(token)
            .filter(|_| Instant::now() < self.until)
            .context("Unknown or expired assignment. Return to the coordinator")?;
        let ids: Vec<_> = keys.iter().map(|k| &self.refs[k].0).collect();
        let page = engine.call("grai_tasks", &json!({"ids":ids, "limit":keys.len()}))?;
        let mut tasks = page["tasks"].as_array().context("Missing tasks")?.clone();
        ensure!(
            self.snapshot == page["snapshot"]
                && tasks.len() == keys.len()
                && Instant::now() < self.until,
            "Assignment changed. Return to the coordinator"
        );
        for (task, key) in tasks.iter_mut().zip(keys) {
            let (id, fingerprint) = &self.refs[key];
            ensure!(
                task["id"] == *id && task["fingerprint"] == *fingerprint,
                "Assignment changed. Return to the coordinator"
            );
            Self::compact(task, key, true)?;
        }
        Ok(json!({"tasks":tasks,"language":page["language"]}))
    }

    // Restore the original evidence keys before the ordinary validator
    // recomputes the complete batch, snapshot and declaration fingerprints.
    fn expand(&self, args: &mut Value) -> Result<()> {
        ensure!(
            args["batch"] == self.batch && args["snapshot"] == self.snapshot,
            "Stale assignment. Request tasks again"
        );
        let items = args["items"].as_array_mut().context("Missing items")?;
        ensure!(
            items.len() == self.refs.len(),
            "Return the entire compact batch"
        );
        for item in items {
            let row = item.as_object_mut().context("Invalid task item")?;
            ensure!(
                !row.contains_key("id") && !row.contains_key("fingerprint"),
                "Use ref alone for compact assignments"
            );
            let (id, fingerprint) = row
                .remove("ref")
                .and_then(|key| self.refs.get(key.as_str()?))
                .context("Unknown task reference. Request tasks again")?;
            row.insert("id".into(), json!(id));
            row.insert("fingerprint".into(), json!(fingerprint));
        }
        Ok(())
    }
}

struct Project {
    handle: String,
    engine: Engine,
    draft: Option<Draft>,
}

impl Project {
    fn identify(&self, mut response: Value) -> Value {
        response["selected"] = json!(true);
        response["project_path"] = json!(self.engine.path());
        response["project_id"] = json!(self.handle);
        if response["policy_changed"] == true
            || (self.engine.watch && response["watch_approved"] == false)
        {
            response["next"] = json!(
                "Review permissions and exclusions. Request a new selection using grai_analyze before resuming updates."
            );
        }
        response
    }

    fn status(&self) -> Result<Value> {
        let mut status = self.identify(self.engine.status(false)?);
        if let Some(draft) = &self.draft
            && status["indexed"] == true
            && status["snapshot"] == draft.snapshot
            && status["stale"] == false
            && status["watch_error"] == false
            && status["policy_changed"] == false
            && (!self.engine.watch || status["watch_approved"] == true)
            && status["enrichment"]["pending"]
                .as_u64()
                .is_some_and(|n| n > 0)
        {
            let remaining = draft
                .until
                .saturating_duration_since(Instant::now())
                .as_millis();
            if remaining > 0 {
                status["ai_active_ms"] = json!(remaining as u64);
            }
        }
        Ok(status)
    }
}

pub struct Session {
    pub setup: bool,
    pub watch: bool,
    threads: usize,
    // None for a fixed server. An empty list selects the native approval flow.
    grants: Option<Vec<Root>>,
    pub multi: bool,
    // Most recently approved project is last. Queries never change the default.
    projects: Vec<Project>,
    schemas: Option<Value>,
}

impl Session {
    pub fn fixed(engine: Engine) -> Self {
        Self {
            setup: engine.setup,
            watch: engine.watch,
            threads: 0,
            grants: None,
            multi: false,
            projects: vec![Project {
                handle: String::new(),
                engine,
                draft: None,
            }],
            schemas: None,
        }
    }

    pub fn interactive(
        threads: usize,
        watch: bool,
        paths: &[PathBuf],
        multi: bool,
    ) -> Result<Self> {
        ensure!((1..=32).contains(&threads), "Use 1 to 32 workers");
        let grants = paths
            .iter()
            .map(|p| project_root(p))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            setup: true,
            watch,
            threads,
            grants: Some(grants),
            multi,
            projects: vec![],
            schemas: None,
        })
    }

    pub fn selectable(&self) -> bool {
        self.grants.is_some()
    }

    pub fn schemas(&mut self) -> Result<Value> {
        if let Some(schemas) = &self.schemas {
            return Ok(schemas.clone());
        }
        // Discovery is independent of project state and never scans the server's cwd.
        let schemas: Value = Worker::start()?.request(&json!({"op":"schemas"}))?;
        self.schemas = Some(schemas.clone());
        Ok(schemas)
    }

    pub fn poll(&mut self) {
        for p in &mut self.projects {
            let engine = &mut p.engine;
            engine.watch_error = engine.poll().is_err();
            if engine.watch_error {
                engine.forget();
            }
        }
    }

    fn empty_status(&self) -> Value {
        json!({"selected":false,"indexed":false,"watching":false,"threads":self.threads,
            "version":env!("CARGO_PKG_VERSION"),
            "next":"For the current Git repository call grai_analyze with confirm=true and workspace set to the chat's physical working directory. Use path for an explicit folder or choose_folder=true for the macOS picker."})
    }

    fn current(&self) -> Result<Value> {
        match self.projects.last() {
            Some(p) => p.status(),
            None => Ok(self.empty_status()),
        }
    }

    fn list(&self) -> Value {
        let projects: Vec<_> = self
            .projects
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let mut info = json!({"project_id":p.handle,"project_path":p.engine.path(),
                "active":i+1==self.projects.len(),"watching":false});
                match p.engine.status(false) {
                    Ok(status) => {
                        for k in [
                            "watching",
                            "indexed",
                            "stale",
                            "policy_changed",
                            "enrichment",
                            "watch_error",
                        ] {
                            info[k] = status[k].clone()
                        }
                    }
                    Err(_) => info["unavailable"] = json!(true),
                }
                info
            })
            .collect();
        json!({"projects":projects,"limit":MAX_PROJECTS,"schema":1})
    }

    fn position(&self, id: &str) -> Result<usize> {
        self.projects
            .iter()
            .position(|p| p.handle == id)
            .context("Missing or expired project_id. Verify the current folder with index_status")
    }

    fn analyze(&mut self, args: &Value) -> Result<Value> {
        let grants = self
            .grants
            .as_ref()
            .context("This server has a fixed project")?;
        let fields = args.as_object().context("Expected an arguments object")?;
        ensure!(
            fields.keys().all(|k| matches!(
                k.as_str(),
                "path" | "workspace" | "choose_folder" | "confirm"
            )) && fields.len() <= 2
                && args["confirm"] == true,
            "grai_analyze requires confirm=true and at most one of workspace, path or choose_folder"
        );
        let (requested, workspace) = if let Some(path) = fields.get("path") {
            (
                Some(PathBuf::from(path.as_str().context("Invalid path")?)),
                None,
            )
        } else if let Some(choose) = fields.get("choose_folder") {
            ensure!(
                *choose == true,
                "Use choose_folder=true for the native chooser"
            );
            (None, None)
        } else {
            let start = match fields.get("workspace") {
                Some(value) => Some(PathBuf::from(value.as_str().context("Invalid workspace")?)),
                None => workspace::launch_directory()?,
            };
            let discovered = start
                .as_deref()
                .map(|dir| {
                    check_path(dir)?;
                    workspace::discover(dir, grants)
                })
                .transpose()?;
            (discovered, start)
        };
        if workspace.is_some()
            && let Some(path) = requested.as_deref()
            && let Some(choice) = checkout_choice(path, grants)?
        {
            return Ok(choice);
        }
        let requested = requested.as_deref();
        let root = if grants.is_empty() {
            desktop_approval(requested, self.watch)?
        } else {
            let path = requested.context("Choose an explicitly authorized project path")?;
            check_path(path)?;
            let grant = grants
                .iter()
                .find(|g| g.path == path)
                .context("Project is outside the authorized selection")?;
            grant.verify()?;
            let root = project_root(path)?;
            ensure!(
                grant.identity()? == root.identity()?,
                "Project directory changed"
            );
            root
        };
        if let Some(start) = workspace {
            ensure!(
                workspace::discover(&start, grants)? == root.path,
                "Workspace changed during approval. Retry the command"
            );
        }
        ensure!(
            !self.multi
                || self.projects.len() < MAX_PROJECTS
                || self.projects.iter().any(|p| p.engine.path() == root.path),
            "Five projects already open. Use grai_close for a project before adding another"
        );
        // Always rotate the selection, including A -> B -> A and across processes.
        let handle = random_id()?;
        let mut candidate = Engine::from_root(root, self.threads, true, self.watch)?;
        candidate.selection = Some(handle.clone());
        let mut indexed = candidate.index(false, true)?;
        indexed["next"] = json!(
            "For semantic analysis immediately dispatch one grai_tasks page with generating=true, compact=true and workers=1..5 and submit grounded results with grai_submit in this session. No key required. Skip this step for structure only."
        );
        // A rejected selection or failed analysis leaves the previous engine untouched.
        self.projects
            .retain(|p| self.multi && p.engine.path() != candidate.path());
        // Never retain five JVM heaps or large graph images between operations.
        for p in &mut self.projects {
            p.engine.forget();
        }
        let project = Project {
            handle,
            engine: candidate,
            draft: None,
        };
        let response = project.identify(indexed);
        self.projects.push(project);
        Ok(response)
    }

    pub fn call(&mut self, name: &str, mut args: Value) -> Result<Value> {
        let interactive = self.selectable();
        let idx = if interactive {
            if name == "grai_analyze" {
                return self.analyze(&args);
            }
            if name == "grai_projects" && self.multi {
                ensure!(args == json!({}), "grai_projects takes no arguments");
                return Ok(self.list());
            }
            if name == "index_status" {
                if args == json!({}) {
                    return self.current();
                }
                ensure!(
                    args.as_object().is_some_and(|o| o.len() == 1),
                    "Invalid status arguments"
                );
                let id = args["project_id"].as_str().context("Missing project_id")?;
                return self.projects[self.position(id)?].status();
            }
            let fields = args
                .as_object_mut()
                .context("Expected an arguments object")?;
            let handle = fields.remove("project_id").context(
                "Missing or expired project_id. Verify the current folder with index_status",
            )?;
            let idx = self.position(handle.as_str().context("Invalid project_id")?)?;
            if name == "grai_close" {
                ensure!(fields.is_empty(), "grai_close takes only project_id");
                self.projects.remove(idx);
                return self.current().or_else(|_| {
                    let p = self.projects.last().context("No remaining project")?;
                    Ok(p.identify(json!({"unavailable":true,"watching":false})))
                });
            }
            idx
        } else {
            0
        };
        if self.multi {
            for (i, p) in self.projects.iter_mut().enumerate() {
                if i != idx {
                    p.engine.forget()
                }
            }
        }
        let project = &mut self.projects[idx];
        let mut generating = false;
        let mut compact = false;
        let mut workers = 0;
        if interactive && name == "grai_tasks" {
            let fields = args.as_object_mut().context("Expected task arguments")?;
            if let Some(value) = fields.get("assignment") {
                ensure!(
                    fields.len() == 1,
                    "Use only the assigned token and project_id"
                );
                let token = value.as_str().context("Invalid worker assignment")?;
                let draft = project
                    .draft
                    .as_ref()
                    .context("Missing worker assignment")?;
                return draft.assigned(&mut project.engine, token);
            }
            if let Some(batch) = fields.get("end_batch") {
                ensure!(
                    fields.len() == 1
                        && batch.as_str().is_some_and(
                            |s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
                        ),
                    "Expected only an assigned end_batch ID"
                );
                if project
                    .draft
                    .as_ref()
                    .is_some_and(|draft| batch == &draft.batch)
                {
                    project.draft = None;
                }
                return Ok(project.identify(json!({"tasks":[]})));
            }
            if let Some(value) = fields.remove("generating") {
                generating = value
                    .as_bool()
                    .context("Expected a boolean generating flag")?;
            }
            if let Some(value) = fields.remove("compact") {
                compact = value.as_bool().context("Expected a boolean compact flag")?;
                ensure!(
                    !compact || generating,
                    "Compact assignments require generating=true"
                );
            }
            if let Some(value) = fields.remove("workers") {
                workers = value
                    .as_u64()
                    .filter(|n| compact && (1..=5).contains(n))
                    .context("Use one to five workers with a compact assignment")?
                    as usize;
            }
        }
        if name == "grai_index" {
            project.draft = None;
        }
        if name == "grai_submit" {
            if let Some(draft) = &mut project.draft
                && args["batch"] == draft.batch
            {
                draft.until = Instant::now();
            }
            crate::enrich::worker_model(&args)?;
            if args["items"]
                .as_array()
                .is_some_and(|items| items.iter().any(|i| i.get("ref").is_some()))
            {
                project
                    .draft
                    .as_ref()
                    .context("Expired compact assignment. Request tasks again")?
                    .expand(&mut args)?;
            }
        }
        let engine = &mut project.engine;
        let answer = if interactive && name == "grai_index" {
            ensure!(
                args == json!({"confirm":true}),
                "Explicit refresh approval required"
            );
            engine.index(false, false)
        } else {
            mcp::scoped_query(
                engine,
                name,
                args,
                interactive.then_some(project.handle.as_str()),
            )
        };
        if answer.is_err() {
            engine.forget();
        }
        if interactive && matches!(name, "grai_index" | "grai_tasks" | "grai_submit") {
            let mut value = answer?;
            if generating
                && value["tasks"]
                    .as_array()
                    .is_some_and(|tasks| !tasks.is_empty())
            {
                project.draft = Some(Draft::start(&mut value, compact, workers)?);
            }
            return Ok(project.identify(value));
        }
        answer
    }
}

fn random_id() -> Result<String> {
    let mut token = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut token)?;
    Ok(format!("{:032x}", u128::from_be_bytes(token)))
}

fn check_path(path: &Path) -> Result<()> {
    let text = path.to_str().context("A UTF-8 directory is required")?;
    ensure!(
        path.is_absolute()
            && path.parent().is_some()
            && text.len() <= 4096
            && !text.starts_with("//")
            && !text
                .chars()
                .any(|c| c.is_control()
                    || matches!(c,'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
            && path
                .components()
                .all(|p| matches!(p, Component::RootDir | Component::Normal(_))),
        "Select a single absolute project folder without traversal or control characters"
    );
    Ok(())
}

fn project_root(path: &Path) -> Result<Root> {
    check_path(path)?;
    let root = Root::new(path)?;
    check_path(&root.path)?;
    let home = PathBuf::from(std::env::var_os("HOME").context("Missing HOME")?).canonicalize()?;
    ensure!(
        !home.starts_with(&root.path)
            && !root.path.starts_with(home.join(".local/state/grai"))
            && !root.path.starts_with(home.join(".grai")),
        "Choose a project outside private state, below a specific project directory"
    );
    Ok(root)
}

#[cfg(target_os = "macos")]
fn desktop_approval(requested: Option<&Path>, watch: bool) -> Result<Root> {
    approve_with(requested, |path| dialog(path, watch))
}

#[cfg(any(target_os = "macos", test))]
fn approve_with(
    requested: Option<&Path>,
    ask: impl FnOnce(Option<&Path>) -> Result<String>,
) -> Result<Root> {
    // A path supplied by a client is pinned before showing the resolved location.
    // No project source or configuration is read until the local decision.
    let candidate = requested.map(project_root).transpose()?;
    let answer = ask(candidate.as_ref().map(|root| root.path.as_path()))?;
    if let Some(root) = candidate {
        ensure!(answer == "approved", "Project approval required");
        root.verify()?;
        Ok(root)
    } else {
        project_root(Path::new(&answer))
    }
}

#[cfg(target_os = "macos")]
fn dialog(candidate: Option<&Path>, watch: bool) -> Result<String> {
    use std::{
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };
    let action = if watch {
        "Read Java files, write .grai/ and watch saved changes. Your assistant can use Java excerpts and your session allowance for descriptions. Review .grai/src before committing these maps to Git."
    } else {
        "Read Java files and write .grai/. Your assistant can use Java excerpts and your session allowance for descriptions. Review .grai/src before committing these maps to Git."
    };
    let mut command = Command::new("/usr/bin/osascript");
    command
        .current_dir("/")
        .arg("-e")
        .arg(include_str!("select.applescript"))
        .arg(action)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(path) = candidate {
        command.arg(path);
    }
    let mut child = command
        .spawn()
        .context("Cannot open the macOS project approval dialog")?;
    let start = Instant::now();
    while child.try_wait()?.is_none() {
        if start.elapsed() >= Duration::from_secs(90) {
            let _ = child.kill();
            let _ = child.wait();
            bail!("Project approval timed out");
        }
        thread::sleep(Duration::from_millis(75));
    }
    let result = child.wait_with_output()?;
    ensure!(
        result.status.success(),
        "Project selection canceled or unavailable. No project was opened"
    );
    let output = std::str::from_utf8(&result.stdout)?
        .strip_suffix('\n')
        .context("Invalid selection response")?;
    Ok(output.to_owned())
}

#[cfg(not(target_os = "macos"))]
fn desktop_approval(_: Option<&Path>, _: bool) -> Result<Root> {
    bail!(
        "Native approval requires macOS. Configure explicit --allow-root directories on this platform"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_decision_must_match_the_requested_folder() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let path = scratch.path().canonicalize()?.join("Demo \"shop\" $HOME");
        std::fs::create_dir(&path)?;
        assert!(approve_with(Some(&path), |_| bail!("canceled")).is_err());
        assert!(approve_with(Some(&path), |_| Ok("/elsewhere".into())).is_err());
        assert!(!path.join(".grai").exists());
        let verified = approve_with(Some(&path), |shown| {
            assert_eq!(shown, Some(path.as_path()));
            Ok("approved".into())
        })?;
        let picked = approve_with(None, |shown| {
            assert!(shown.is_none());
            Ok(format!("{}/", path.display()))
        })?;
        assert_eq!(verified.identity()?, picked.identity()?);
        assert!(
            approve_with(Some(&path), |_| {
                std::fs::rename(&path, scratch.path().join("old"))?;
                std::fs::create_dir(&path)?;
                Ok("approved".into())
            })
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn invalid_paths_never_prompt() {
        for path in [
            "/",
            "../app",
            "./app",
            "/tmp/app/../other",
            "/a\nb",
            "/ab\u{202e}c",
        ] {
            assert!(approve_with(Some(Path::new(path)), |_| panic!("unexpected prompt")).is_err());
        }
    }
}
