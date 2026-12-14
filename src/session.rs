//! Each open project owns a separate verified directory, engine and selection ID.
use crate::{engine::Engine, files::Root, mcp, worker::Worker, workspace};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::Read,
    path::{Component, Path, PathBuf},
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
        "next":"Ask which checkout to analyze. Recommend the primary checkout for shared maps. It excludes edits made only in this worktree. A null branch means detached HEAD. After the user chooses, pass that exact absolute path to grai_analyze with confirm=true, or to grai analyze. Review and commit .grai/src to share it."
    })))
}

struct Project {
    handle: String,
    engine: Engine,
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
        Ok(self.identify(self.engine.status(false)?))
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
        let mut token = [0u8; 16];
        File::open("/dev/urandom")?.read_exact(&mut token)?;
        let handle = format!("{:032x}", u128::from_be_bytes(token));
        let mut candidate = Engine::from_root(root, self.threads, true, self.watch)?;
        candidate.selection = Some(handle.clone());
        let mut indexed = candidate.index(false, true)?;
        indexed["next"] = json!(
            "For semantic analysis use grai_tasks and submit grounded results with grai_submit in this session. No key required. Skip this step for structure only."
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
        let engine = &mut project.engine;
        if name == "grai_submit" {
            crate::enrich::worker_model(&args)?;
        }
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
            return Ok(project.identify(answer?));
        }
        answer
    }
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
