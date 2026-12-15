use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{OnceLock, mpsc},
    thread,
    time::Duration,
};

pub struct Worker {
    child: Child,
    input: BufWriter<ChildStdin>,
    output: BufReader<ChildStdout>,
    _archive: Option<tempfile::NamedTempFile>,
    /// The analyzer this process runs, or `None` for an unknown JDK.
    pub identity: Option<String>,
}

fn java() -> Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let home = Command::new("/usr/libexec/java_home").output()?;
        ensure!(
            home.status.success(),
            "Install a full JDK 21+ to use the Java analyzer"
        );
        Ok(PathBuf::from(std::str::from_utf8(&home.stdout)?.trim()).join("bin/java"))
    }
    #[cfg(not(target_os = "macos"))]
    Ok(std::env::var_os("JAVA_HOME")
        .map(|s| PathBuf::from(s).join("bin/java"))
        .unwrap_or_else(|| PathBuf::from("/usr/bin/java")))
}

fn heap_for_memory(bytes: u64) -> u32 {
    if bytes >= (48 << 30) {
        8192
    } else if bytes >= (24 << 30) {
        4096
    } else {
        2048
    }
}

pub fn heap_mib() -> u32 {
    static HEAP: OnceLock<u32> = OnceLock::new();
    *HEAP.get_or_init(|| {
        #[cfg(target_os = "macos")]
        let bytes = Command::new("/usr/sbin/sysctl")
            .env_clear()
            .args(["-n", "hw.memsize"])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| std::str::from_utf8(&out.stdout).ok()?.trim().parse().ok())
            .unwrap_or_default();
        #[cfg(not(target_os = "macos"))]
        let bytes = 0;
        heap_for_memory(bytes)
    })
}

/// Identifies the analyzer that would run now: this build, its Java worker,
/// the JDK and the heap. A cached analysis is reused only for the same one.
pub fn identity() -> Result<String> {
    identity_of(&java()?)
}

fn identity_of(java: &Path) -> Result<String> {
    let jar = match SERVER_JAR.get() {
        Some(bytes) => crate::files::digest(bytes),
        None => crate::files::digest(std::fs::read(Worker::bundled_jar()?)?),
    };
    let home = java
        .parent()
        .and_then(Path::parent)
        .context("Unknown JDK home")?;
    let release = std::fs::read(home.join("release")).context("Missing JDK release file")?;
    Ok(crate::files::digest(format!(
        "{}\0{jar}\0{}\0{}",
        env!("CARGO_PKG_VERSION"),
        crate::files::digest(release),
        heap_mib()
    )))
}

// A plugin manager can evict or replace a package while stdio is still open.
// Preserve this binary's matching worker before accepting any requests.
static SERVER_JAR: OnceLock<Vec<u8>> = OnceLock::new();

impl Worker {
    fn bundled_jar() -> Result<PathBuf> {
        let mut jar = std::env::current_exe()?
            .canonicalize()?
            .with_file_name("grai.jar");
        if !jar.is_file()
            && matches!(
                jar.parent()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str()),
                Some("debug" | "release")
            )
        {
            jar = jar
                .parent()
                .context("Missing executable directory")?
                .with_file_name("grai.jar");
        }
        ensure!(
            jar.is_file(),
            "Build grai.jar first or reinstall the complete package"
        );
        Ok(jar)
    }

    pub fn pin_server_jar() -> Result<()> {
        let bytes = std::fs::read(Self::bundled_jar()?).context("Cannot read bundled grai.jar")?;
        ensure!(SERVER_JAR.set(bytes).is_ok(), "Server already initialized");
        Ok(())
    }

    pub fn start() -> Result<Self> {
        let archive = if let Some(bytes) = SERVER_JAR.get() {
            let mut file = tempfile::Builder::new()
                .prefix("grai-worker-")
                .suffix(".jar")
                .tempfile()?;
            file.write_all(bytes)?;
            Some(file)
        } else {
            None
        };
        let jar = match &archive {
            Some(file) => file.path().to_path_buf(),
            None => Self::bundled_jar()?,
        };
        let java = java()?;
        let identity = identity_of(&java).ok();
        let mut child = Command::new(java)
            .current_dir("/")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "en_US.UTF-8")
            .args([
                "-XX:-UsePerfData",
                &format!("-Xmx{}m", heap_mib()),
                "-Dfile.encoding=UTF-8",
                "-Djava.awt.headless=true",
                "-jar",
            ])
            .arg(jar)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("Cannot start the local Java worker")?;
        Ok(Self {
            input: BufWriter::new(child.stdin.take().context("Missing worker input")?),
            output: BufReader::new(child.stdout.take().context("Missing worker output")?),
            child,
            _archive: archive,
            identity,
        })
    }
    pub fn request<T: Serialize, R: DeserializeOwned>(&mut self, msg: &T) -> Result<R> {
        serde_json::from_slice(&self.request_bytes(msg)?).context("Invalid Java worker response")
    }

    /// The worker's response line, without parsing it.
    pub fn request_bytes<T: Serialize>(&mut self, msg: &T) -> Result<Vec<u8>> {
        let (mut buf, child) = (Vec::new(), &mut self.child);
        let (done, control) = mpsc::channel::<()>();
        // A broken compiler cannot keep the index lock forever. The OS child handle
        // belongs to this request until the guard returns.
        let (expired, read) = thread::scope(|scope| {
            let watchdog = scope.spawn(move || {
                let expired = matches!(
                    control.recv_timeout(LIMIT),
                    Err(mpsc::RecvTimeoutError::Timeout)
                );
                if expired {
                    let _ = child.kill();
                }
                expired
            });
            let read = (|| -> std::io::Result<usize> {
                serde_json::to_writer(&mut self.input, msg)?;
                self.input.write_all(b"\n")?;
                self.input.flush()?;
                (&mut self.output)
                    .take(crate::files::MAX_GRAPH as u64)
                    .read_until(b'\n', &mut buf)
            })();
            drop(done);
            (watchdog.join().unwrap_or(false), read)
        });
        // A kill also ends the read or the write. Report the time limit first.
        let n = match read {
            Err(e) if !expired => return Err(anyhow::Error::from(e).context(STOPPED)),
            read => read.unwrap_or(0),
        };
        check_reply(expired, n, buf.ends_with(b"\n"))?;
        if buf.starts_with(b"{\"worker_error\":") {
            return Err(rejected(&buf));
        }
        buf.pop();
        Ok(buf)
    }
}

/// The longest a single request may run before the worker is stopped.
const LIMIT: Duration = Duration::from_secs(300);
const STOPPED: &str = "Java worker stopped. Check JDK 21+, available memory and project size";

/// Names why a reply is unusable: the time limit, the response size limit, or
/// a worker that stopped without a complete line.
fn check_reply(expired: bool, n: usize, newline: bool) -> Result<()> {
    ensure!(
        !expired,
        "Java worker exceeds the five-minute time limit. Narrow the project with .graiignore or select a smaller module"
    );
    ensure!(
        newline || n < crate::files::MAX_GRAPH,
        "Java worker response exceeds the 768 MiB limit. Select a smaller module or narrow .graiignore"
    );
    ensure!(n > 0 && newline, STOPPED);
    Ok(())
}

/// A worker error names its exception class and never its message, which can
/// hold excerpts of project source. Only plain class names are shown.
fn rejected(reply: &[u8]) -> anyhow::Error {
    let class = serde_json::from_slice::<serde_json::Value>(reply)
        .ok()
        .and_then(|reply| reply["class"].as_str().map(str::to_owned))
        .filter(|class| {
            (1..=200).contains(&class.len())
                && class
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.$".contains(&b))
        });
    match class.as_deref() {
        Some("java.lang.OutOfMemoryError") => anyhow::anyhow!(
            "Java worker exceeds its {} MiB heap. Select a smaller module or narrow .graiignore",
            heap_mib()
        ),
        Some(class) => anyhow::anyhow!(
            "Java rejected this request ({class}). Verify the input parameters and project source"
        ),
        None => anyhow::anyhow!(
            "Java rejected this request. Verify the input parameters and project source"
        ),
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn heap_defaults_conservatively_and_caps_large_hosts() {
        assert_eq!(super::heap_for_memory(0), 2048);
        assert_eq!(super::heap_for_memory((24 << 30) - 1), 2048);
        assert_eq!(super::heap_for_memory(24 << 30), 4096);
        assert_eq!(super::heap_for_memory((48 << 30) - 1), 4096);
        assert_eq!(super::heap_for_memory(48 << 30), 8192);
        assert_eq!(super::heap_for_memory(u64::MAX), 8192);
    }

    #[test]
    fn worker_failures_name_their_cause() {
        let reply = |class: &str| {
            super::rejected(
                &serde_json::to_vec(&serde_json::json!({"worker_error":true,"class":class}))
                    .unwrap(),
            )
            .to_string()
        };
        let heap = reply("java.lang.OutOfMemoryError");
        assert!(heap.contains("heap") && heap.contains("exceeds"), "{heap}");
        assert!(
            reply("java.lang.IllegalStateException").contains("(java.lang.IllegalStateException)")
        );
        let generic = "Java rejected this request. Verify the input parameters and project source";
        for class in ["a\"b", "x\u{202e}y", &"A".repeat(201), ""] {
            assert_eq!(reply(class), generic);
        }
        assert_eq!(
            super::rejected(b"{\"worker_error\":true}\n").to_string(),
            generic
        );
        let message = |expired, n, newline| {
            super::check_reply(expired, n, newline)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default()
        };
        assert!(message(true, 0, false).contains("five-minute time limit"));
        assert!(message(true, 10, true).contains("five-minute time limit"));
        assert!(message(false, crate::files::MAX_GRAPH, false).contains("768 MiB limit"));
        assert!(message(false, 0, false).starts_with("Java worker stopped"));
        assert!(message(false, 10, false).starts_with("Java worker stopped"));
        assert_eq!(message(false, 10, true), "");
    }
}
