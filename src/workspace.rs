//! Find a Git worktree using its metadata, without running commands from the project.
use crate::files::Root;
use anyhow::{Context, Result, bail, ensure};
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};

fn file(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_file())
}

fn directory(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_dir())
}

fn git_admin(path: &Path) -> bool {
    directory(path)
        && file(&path.join("HEAD"))
        && ((directory(&path.join("objects")) && directory(&path.join("refs")))
            || (file(&path.join("commondir")) && file(&path.join("gitdir"))))
}

fn checkout_marker(base: &Path) -> Result<bool> {
    let dot_git = base.join(".git");
    let meta = match dot_git.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => bail!("Cannot check repository metadata"),
    };
    let valid = if meta.is_file() {
        // Worktrees and submodules store a gitfile. Its target can identify the
        // checkout but must never become the directory we index.
        let marker = Root::new(base)?
            .read(".git", 8192)?
            .context("Missing Git marker")?;
        let path = std::str::from_utf8(&marker)?
            .trim_end_matches(['\r', '\n'])
            .strip_prefix("gitdir: ")
            .context("Invalid Git worktree marker")?;
        !path.is_empty() && !path.chars().any(char::is_control) && git_admin(&base.join(path))
    } else {
        meta.is_dir() && git_admin(&dot_git)
    };
    ensure!(
        valid,
        "Invalid Git marker. Select the intended project explicitly"
    );
    Ok(true)
}

pub fn discover(start: &Path, allowed: &[Root]) -> Result<PathBuf> {
    let physical = start
        .canonicalize()
        .context("Current workspace is unavailable")?;
    ensure!(
        physical == start && directory(&physical),
        "Use the physical absolute workspace directory"
    );
    let home = PathBuf::from(std::env::var_os("HOME").context("Missing HOME")?).canonicalize()?;
    ensure!(
        !physical.components().any(|part| part.as_os_str() == ".git"),
        "Cannot analyze Git metadata"
    );
    for base in physical.ancestors() {
        if home.starts_with(base)
            || (!allowed.is_empty() && !allowed.iter().any(|root| base.starts_with(&root.path)))
        {
            break;
        }
        if checkout_marker(base)? {
            return Ok(base.to_owned());
        }
        ensure!(
            !git_admin(base),
            "A working tree is required. Bare repositories are unsupported"
        );
    }
    bail!("No Git working tree found. Specify a project path or request the folder chooser")
}

/// An unpacked desktop server runs from its installation folder. Only the
/// standalone executable may use its actual launch directory as a fallback.
pub fn launch_directory() -> Result<Option<PathBuf>> {
    let binary = std::env::current_exe()?;
    if binary
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|name| name == "server")
    {
        return Ok(None);
    }
    Ok(Some(std::env::current_dir()?))
}
