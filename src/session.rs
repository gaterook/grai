//! A stdio connection has at most one live project. Arguments never grant filesystem authority.
use crate::{engine::Engine, files::Root, mcp, worker::Worker, workspace};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::Read,
    path::{Component, Path, PathBuf},
};

pub struct Session {
    pub setup: bool,
    pub watch: bool,
    threads: usize,
    // None for a fixed server. An empty list selects the native approval flow.
    grants: Option<Vec<Root>>,
    active: Option<Engine>,
    handle: Option<String>,
    schemas: Option<Value>,
}

impl Session {
    pub fn fixed(engine: Engine) -> Self {
        Self {
            setup: engine.setup,
            watch: engine.watch,
            threads: 0,
            grants: None,
            active: Some(engine),
            handle: None,
            schemas: None,
        }
    }

    pub fn interactive(threads: usize, watch: bool, paths: &[PathBuf]) -> Result<Self> {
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
            active: None,
            handle: None,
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
        if let Some(engine) = self.active.as_mut() {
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

    fn identify(&self, mut response: Value) -> Result<Value> {
        let engine = self
            .active
            .as_ref()
            .context("Select a project with grai_analyze")?;
        response["selected"] = json!(true);
        response["project_path"] = json!(engine.path());
        response["project_id"] = json!(self.handle);
        if response["policy_changed"] == true || (self.watch && response["watch_approved"] == false)
        {
            response["next"] = json!(
                "Review permissions and exclusions. Request a new selection using grai_analyze before resuming updates."
            );
        }
        Ok(response)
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
        // Always rotate the selection, including A -> B -> A and across processes.
        let mut token = [0u8; 16];
        File::open("/dev/urandom")?.read_exact(&mut token)?;
        let handle = format!("{:032x}", u128::from_be_bytes(token));
        let mut candidate = Engine::from_root(root, self.threads, true, self.watch)?;
        let indexed = candidate.index(false, true)?;
        // A rejected selection or failed analysis leaves the previous engine untouched.
        self.active = Some(candidate);
        self.handle = Some(handle);
        self.identify(indexed)
    }

    pub fn call(&mut self, name: &str, mut args: Value) -> Result<Value> {
        let interactive = self.selectable();
        if interactive {
            match name {
                "grai_analyze" => return self.analyze(&args),
                "index_status" => {
                    ensure!(args == json!({}), "index_status takes no arguments");
                    return match self.active.as_ref() {
                        Some(engine) => self.identify(engine.status(false)?),
                        None => Ok(self.empty_status()),
                    };
                }
                _ => (),
            }
            let id = self
                .handle
                .as_deref()
                .context("No project selected. Use grai_analyze first")?;
            let fields = args
                .as_object_mut()
                .context("Expected an arguments object")?;
            ensure!(
                fields.remove("project_id").as_ref().and_then(Value::as_str) == Some(id),
                "Missing or expired project_id. Verify the current folder with index_status"
            );
            if name == "grai_close" {
                ensure!(fields.is_empty(), "grai_close takes only project_id");
                self.active = None;
                self.handle = None;
                return Ok(self.empty_status());
            }
        }
        let engine = self.active.as_mut().context("No project selected")?;
        // A refresh cannot authorize new exclusions or restore a revoked watch.
        // Only a fresh grai_analyze selection can do that in interactive mode.
        let answer = if interactive && name == "grai_index" {
            ensure!(
                args == json!({"confirm":true}),
                "Explicit refresh approval required"
            );
            engine.index(false, false)
        } else {
            mcp::scoped_query(engine, name, args, self.handle.as_deref())
        };
        if answer.is_err() {
            engine.forget();
        }
        if interactive && name == "grai_index" {
            return self.identify(answer?);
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
        !home.starts_with(&root.path) && !root.path.starts_with(home.join(".local/state/grai")),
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
        "Read Java files, write .grai/ and watch saved changes. Tool results can be shared with your AI assistant."
    } else {
        "Read Java files and write .grai/. Tool results can be shared with your AI assistant."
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
