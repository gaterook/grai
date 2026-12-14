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
        let n = thread::scope(|scope| -> Result<usize> {
            scope.spawn(move || {
                if matches!(
                    control.recv_timeout(Duration::from_secs(300)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) {
                    let _ = child.kill();
                }
            });
            let _done = done;
            serde_json::to_writer(&mut self.input, msg)?;
            self.input.write_all(b"\n")?;
            self.input.flush()?;
            Ok((&mut self.output)
                .take(crate::files::MAX_GRAPH as u64)
                .read_until(b'\n', &mut buf)?)
        })?;
        ensure!(
            n > 0 && buf.ends_with(b"\n"),
            "Java worker stopped. Check JDK 21+, available memory and project size"
        );
        ensure!(
            !buf.starts_with(b"{\"worker_error\":"),
            "Java rejected this request. Verify the input parameters and project source"
        );
        buf.pop();
        Ok(buf)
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
}
