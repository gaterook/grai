//! TypeScript compilation runs against the scanned in-memory file set. Neither
//! the compiler nor its module resolver comes from the indexed repository.
use crate::{
    files::{MAX_GRAPH, Source},
    store::Analysis,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    env, fs,
    io::{BufWriter, Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{OnceLock, mpsc},
    thread,
    time::Duration,
};

const ANALYZER: &[u8] = include_bytes!("../typescript/analyzer.cjs");
const BUNDLE: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/ts_bundle.rs"));

pub(crate) fn identity() -> &'static str {
    static KEY: OnceLock<String> = OnceLock::new();
    KEY.get_or_init(|| {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(ANALYZER);
        for (name, data) in BUNDLE {
            h.update(name);
            h.update(data);
        }
        format!("{:x}", h.finalize())
    })
}

pub(crate) fn licenses() -> Result<()> {
    ensure!(
        !BUNDLE.is_empty(),
        "Compiler unavailable. Build GRAI with ./build.sh"
    );
    println!("TypeScript compiler and standard library. Copyright Microsoft Corporation.");
    for (name, data) in BUNDLE.iter().filter(|(name, _)| name.ends_with(".txt")) {
        println!("{name}");
        std::io::stdout()
            .lock()
            .write_all(&lz4_flex::block::decompress_size_prepended(data)?)?;
    }
    Ok(())
}

fn valid(path: &Path, project: Option<&Path>) -> Option<PathBuf> {
    if !path.is_absolute()
        || path.components().any(|p| p.as_os_str() == "node_modules")
        || project.is_some_and(|root| path.starts_with(root))
    {
        return None;
    }
    let real = path.canonicalize().ok()?;
    let meta = fs::metadata(&real).ok()?;
    (meta.is_file()
        && meta.permissions().mode() & 0o111 != 0
        && !real.components().any(|p| p.as_os_str() == "node_modules")
        && !project.is_some_and(|root| real.starts_with(root)))
    .then_some(real)
}

fn node(project: Option<&Path>) -> Option<PathBuf> {
    if let Some(explicit) = env::var_os("GRAI_NODE") {
        return valid(Path::new(&explicit), project);
    }
    let system = [
        "/opt/homebrew/bin/node",
        "/usr/local/bin/node",
        "/usr/bin/node",
    ];
    env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("node"))
        .chain(system.map(PathBuf::from))
        .find_map(|candidate| valid(&candidate, project))
}

pub(crate) fn status() -> &'static str {
    if BUNDLE.is_empty() {
        "compiler_missing"
    } else if node(None).is_none() {
        "node_missing"
    } else {
        "available"
    }
}

#[derive(Serialize)]
struct Request<'a> {
    files: &'a [&'a Source],
    configs: &'a BTreeMap<String, String>,
}

/// A new worker per changed snapshot. The temporary module tree contains
/// only embedded files. Environment hooks and project modules stay disabled.
pub(crate) fn analyze(
    root: &Path,
    files: &[&Source],
    configs: &BTreeMap<String, String>,
) -> Result<Analysis> {
    ensure!(
        !BUNDLE.is_empty(),
        "TypeScript compiler unavailable. Build GRAI with ./build.sh"
    );
    let binary = node(Some(root)).context(
        "TypeScript indexing requires Node.js 20+. Set GRAI_NODE to a trusted absolute Node executable outside the project",
    )?;
    let dir = tempfile::Builder::new().prefix("grai-ts-").tempdir()?;
    let compiler = dir.path().join("node_modules/typescript");
    fs::create_dir_all(&compiler)?;
    for (name, packed) in BUNDLE {
        let file = if *name == "typescript.js" {
            "index.js"
        } else {
            name
        };
        fs::write(
            compiler.join(file),
            lz4_flex::block::decompress_size_prepended(packed)?,
        )?;
    }
    fs::write(dir.path().join("analyzer.cjs"), ANALYZER)?;
    let mut child = Command::new(binary)
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "en_US.UTF-8")
        .args(["--no-global-search-paths", "--no-addons", "--no-warnings"])
        .arg(format!(
            "--max-old-space-size={}",
            crate::worker::heap_mib()
        ))
        .arg("analyzer.cjs")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("Unable to launch the bundled TypeScript analyzer with Node.js")?;
    let stdin = child
        .stdin
        .take()
        .context("Missing TypeScript worker input")?;
    let mut stdin = BufWriter::new(stdin);
    let stdout = child
        .stdout
        .take()
        .context("Missing TypeScript worker output")?;
    let (done, control) = mpsc::channel::<()>();
    let mut bytes = Vec::new();
    let (timed_out, read) = thread::scope(|scope| {
        let target = &mut child;
        let timer = scope.spawn(move || {
            let timeout = matches!(
                control.recv_timeout(Duration::from_secs(300)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            if timeout {
                let _ = target.kill();
            }
            timeout
        });
        let read = (|| -> Result<()> {
            serde_json::to_writer(&mut stdin, &Request { files, configs })?;
            stdin.flush()?;
            drop(stdin);
            stdout.take(MAX_GRAPH as u64 + 1).read_to_end(&mut bytes)?;
            Ok(())
        })();
        drop(done);
        (timer.join().unwrap_or(true), read)
    });
    if read.is_err() || bytes.len() > MAX_GRAPH {
        let _ = child.kill();
    }
    let status = child.wait()?;
    ensure!(
        !timed_out,
        "TypeScript analysis exceeded the five-minute time limit"
    );
    ensure!(
        bytes.len() <= MAX_GRAPH,
        "TypeScript analysis exceeds the graph size limit"
    );
    read.context("TypeScript compiler input failed")?;
    ensure!(
        status.success(),
        "TypeScript analysis failed. Check Node.js 20+ and the project size"
    );
    serde_json::from_slice(&bytes).context("Invalid TypeScript analyzer response")
}

pub(crate) fn scope(scan: &crate::files::Scan) -> &'static str {
    let has_ts = scan.files.iter().any(|f| crate::files::typescript(&f.path));
    if !has_ts {
        "indexed_java_sources"
    } else if scan
        .files
        .iter()
        .any(|f| !crate::files::typescript(&f.path))
    {
        "indexed_java_and_typescript_sources"
    } else {
        "indexed_typescript_sources"
    }
}
