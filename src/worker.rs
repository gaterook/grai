use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

pub struct Worker {
    child: Child,
    input: BufWriter<ChildStdin>,
    output: BufReader<ChildStdout>,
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

impl Worker {
    pub fn start() -> Result<Self> {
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
        let mut child = Command::new(java()?)
            .current_dir("/")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "en_US.UTF-8")
            .args([
                "-XX:-UsePerfData",
                "-Xmx2048m",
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
        })
    }
    pub fn request<T: Serialize, R: DeserializeOwned>(&mut self, msg: &T) -> Result<R> {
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
                .take(512 * 1024 * 1024)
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
        serde_json::from_slice(&buf).context("Invalid Java worker response")
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
