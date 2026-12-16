//! Repository-aware CLI shortcuts using the same analyzer and verified query path as MCP.
use crate::{engine::Engine, files::Root, mcp, store::Trust, worker::Worker, workspace};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{env, path::Path};

fn probe() -> Result<usize> {
    let schemas: Value = Worker::start()?.request(&json!({"op":"schemas"}))?;
    ensure!(
        mcp::QUERY
            .iter()
            .all(|&(name, _)| schemas[name]["type"] == "object"
                && schemas[name]["properties"].is_object()),
        "Incompatible Java worker schemas"
    );
    Ok(mcp::QUERY.len())
}

// Report counts only. Never interrupt a client or inspect another user's sessions.
#[cfg(target_os = "macos")]
fn stale_servers() -> Option<usize> {
    let codex = env::var_os("CODEX_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| Path::new(&h).join(".codex")))?;
    let cache = codex.join("plugins/cache/grai-local/grai");
    let uid = rustix::process::getuid().as_raw().to_string();
    let output = std::process::Command::new("/usr/sbin/lsof")
        .env_clear()
        .args([
            "-nP", "-a", "-c", "/^grai$/", "-u", &uid, "-d", "cwd", "-Fn",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let paths = std::str::from_utf8(&output.stdout).ok()?;
    Some(
        paths
            .lines()
            .filter_map(|line| line.strip_prefix('n'))
            .map(Path::new)
            .filter(|path| {
                path.parent() == Some(cache.as_path()) && !path.join("server/grai.jar").is_file()
            })
            .count(),
    )
}

pub fn progress(path: Option<&Path>) -> Result<Value> {
    let path = match path {
        Some(path) => path.to_path_buf(),
        None => workspace::discover(&env::current_dir()?, &[])?,
    };
    let root = Root::new(&path)?;
    let trust = Trust::for_root(&root)?;
    let file = trust.database_path().with_file_name("progress.html");
    let available = trust.has_progress()?;
    Ok(json!({"project_path":root.path,"progress_path":file,"available":available}))
}

pub fn doctor() -> Result<Value> {
    // This handshake needs neither a repository nor a trust receipt.
    let result = probe();
    let mut report = json!({
        "ok":result.is_ok(), "version":env!("CARGO_PKG_VERSION"),
        "platform":env::consts::OS, "architecture":env::consts::ARCH,
        "java_heap_mib":crate::worker::heap_mib(),
        "typescript_worker":crate::typescript::status(),
        "graph_cache":crate::cache::report(),
        "java_worker":if result.is_ok() {"ready"} else {"unavailable"},
        "query_tools":result.as_ref().copied().unwrap_or_default(),
        "selected":false, "indexed":false, "watching":false,
        "remote_requests":false, "model_spend_usd":0, "api_key_required":false,
        "next":"In a Java or TypeScript Git checkout run grai analyze --dry-run, or pass an exact directory to grai analyze."
    });
    report["worker_policy"] = crate::enrich::policy::status();
    #[cfg(target_os = "macos")]
    if let Some(count) = stale_servers() {
        report["stale_cache_servers"] = json!(count);
        if count > 0 {
            report["restart_required"] = json!(true);
            report["next"] = json!(
                "Completely quit and restart Codex and any older CLI sessions. Verify the live version via index_status before analyzing."
            );
        }
    }
    if let Err(err) = result {
        report["error"] = json!(err.to_string());
        report["next"] = json!(
            "Check that a full JDK 21+ is available and the matching grai.jar is beside grai."
        );
    }
    Ok(report)
}

pub fn analyze(path: Option<&Path>, threads: usize, dry_run: bool) -> Result<Value> {
    let path = match path {
        Some(path) => path.to_path_buf(),
        None => {
            let root = workspace::discover(&env::current_dir()?, &[])?;
            if let Some(choice) = crate::session::checkout_choice(&root, &[])? {
                return Ok(choice);
            }
            root
        }
    };
    let mut engine = Engine::new(&path, threads, true, false)?;
    let project = engine
        .path()
        .to_str()
        .context("Expected a UTF-8 project path")?
        .to_owned();
    let mut result = engine.index_with(false, true, None, dry_run)?;
    result["project_path"] = json!(project);
    result["threads"] = json!(threads);
    result["dry_run"] = json!(dry_run);
    result["remote_requests"] = json!(false);
    result["model_spend_usd"] = json!(0);
    result["next"] = json!(if dry_run {
        "Review project_path and planned changes. Repeat without --dry-run to publish the index."
    } else {
        "Use grai locate --mode behavior for saved descriptions, --mode code for a technical lookup or grai search for general search. Set --repo to project_path. For descriptions, pass that path to $grai:analyze in Codex, /grai:analyze in Claude Code or grai_analyze in Claude Desktop. Host usage limits apply."
    });
    Ok(result)
}

pub fn lookup(root: Option<&Path>, threads: usize, tool: &str, args: Value) -> Result<Value> {
    ensure!(matches!(tool, "search" | "locate"), "Invalid query tool");
    ensure!(
        args["query"].as_str().is_some_and(|q| !q.trim().is_empty()),
        "Invalid empty {tool} query"
    );
    let root = match root {
        Some(path) => Root::new(path)?,
        None => {
            let cwd = env::current_dir()?;
            match workspace::discover(&cwd, &[]) {
                Ok(path) => Root::new(&path)?,
                Err(error) => {
                    // Outside Git, only an existing local index in this exact
                    // directory is eligible. Never search siblings or children.
                    let current = Root::new(&cwd)?;
                    if Trust::for_root(&current)?.load()?.is_none() {
                        return Err(error);
                    }
                    current
                }
            }
        }
    };
    let mut engine = Engine::from_root(root, threads, false, false)?;
    let mut result = mcp::query(&mut engine, tool, args)?;
    result["project_path"] = json!(
        engine
            .path()
            .to_str()
            .context("Expected a UTF-8 project path")?
    );
    Ok(result)
}
