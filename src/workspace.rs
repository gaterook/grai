//! Find a Git worktree using its metadata, without running commands from the project.
use crate::files::Root;
use anyhow::{Context, Result, bail, ensure};
use std::{
    io::ErrorKind,
    path::{Component, Path, PathBuf},
};

/// An opaque token for what the repository holding `root` has checked out:
/// its branch, or its commit when detached. None outside Git. Sync compares
/// it with the last publication to tell a branch switch from a pull or edit.
pub fn head(root: &Path) -> Option<String> {
    let small = |path: &Path| -> Option<String> {
        let meta = std::fs::symlink_metadata(path).ok()?;
        if !meta.is_file() || meta.len() > 4096 {
            return None;
        }
        String::from_utf8(std::fs::read(path).ok()?).ok()
    };
    for dir in root.ancestors() {
        let marker = dir.join(".git");
        let Ok(meta) = std::fs::symlink_metadata(&marker) else {
            continue;
        };
        let admin = if meta.is_dir() {
            marker
        } else {
            dir.join(small(&marker)?.strip_prefix("gitdir: ")?.trim_end())
        };
        let head = small(&admin.join("HEAD"))?;
        return Some(crate::files::digest(head.trim_end()));
    }
    None
}

pub struct Linked {
    pub primary: PathBuf,
    pub primary_branch: Option<String>,
    pub current_branch: Option<String>,
}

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

fn metadata_line(root: &Root, name: &str) -> Result<String> {
    let bytes = root.read(name, 8192)?.context("Missing Git metadata")?;
    let text = std::str::from_utf8(&bytes)?.trim_end_matches(['\r', '\n']);
    ensure!(
        !text.is_empty()
            && !text.chars().any(|c| c.is_control()
                || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')),
        "Invalid Git metadata"
    );
    Ok(text.to_owned())
}

// Resolve Git's relative pointers lexically before touching the target. Git
// emits parent components first, so no symlink can hide behind a later "..".
fn pointer(base: &Path, text: &str) -> Result<PathBuf> {
    let mut path = base.to_owned();
    let mut descending = false;
    ensure!(!text.is_empty(), "Missing Git pointer");
    for part in Path::new(text).components() {
        match part {
            Component::RootDir => path = PathBuf::from("/"),
            Component::CurDir => {}
            Component::ParentDir if !descending && path.pop() => {}
            Component::Normal(name) => {
                path.push(name);
                descending = true;
            }
            _ => bail!("Invalid Git pointer"),
        }
    }
    Ok(path)
}

fn administration(root: &Root) -> Result<PathBuf> {
    let marker = metadata_line(root, ".git")?;
    pointer(
        &root.path,
        marker
            .strip_prefix("gitdir: ")
            .context("Invalid Git worktree marker")?,
    )
}

fn branch(root: &Root, path: &str) -> Result<Option<String>> {
    let head = metadata_line(root, path)?;
    if matches!(head.len(), 40 | 64) && head.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let name = head
        .strip_prefix("ref: refs/heads/")
        .context("Invalid Git branch")?;
    ensure!(
        !name.contains([' ', '~', '^', ':', '?', '*', '[', '\\'])
            && !name.contains("..")
            && !name.contains("@{")
            && !name.ends_with('.')
            && !name
                .split('/')
                .any(|part| part.is_empty() || part.starts_with('.') || part.ends_with(".lock")),
        "Invalid Git branch"
    );
    Ok(Some(name.to_owned()))
}

fn permitted(path: &Path, grants: &[Root]) -> Result<Option<Root>> {
    let grant = grants.iter().find(|root| root.path == path);
    if !grants.is_empty() && grant.is_none() {
        return Ok(None);
    }
    let root = Root::new(path)?;
    ensure!(root.path == path, "Expected a physical checkout path");
    if let Some(grant) = grant {
        grant.verify()?;
        ensure!(
            grant.identity()? == root.identity()?,
            "Project directory changed"
        );
    }
    Ok(Some(root))
}

/// A suggestion only. The user still selects and approves the exact checkout.
/// Bare and separate Git directories have no inferable primary checkout.
pub fn linked(root: &Path, grants: &[Root]) -> Result<Option<Linked>> {
    let Some(current) = permitted(root, grants)? else {
        return Ok(None);
    };
    if !file(&root.join(".git")) {
        return Ok(None);
    }
    let admin = administration(&current)?;
    let Some(primary) = admin.ancestors().nth(3) else {
        return Ok(None);
    };
    if admin.parent() != Some(primary.join(".git/worktrees").as_path()) {
        return Ok(None);
    }
    let home = PathBuf::from(std::env::var_os("HOME").context("Missing HOME")?).canonicalize()?;
    if home.starts_with(primary)
        || primary.starts_with(home.join(".grai"))
        || primary.starts_with(home.join(".local/state/grai"))
        || primary.components().any(|part| part.as_os_str() == ".git")
    {
        return Ok(None);
    }
    let Some(main) = permitted(primary, grants)? else {
        return Ok(None);
    };
    let common = primary.join(".git");
    let entry = admin
        .strip_prefix(primary)?
        .to_str()
        .context("Invalid Git path")?;
    ensure!(
        directory(&common)
            && directory(&common.join("objects"))
            && directory(&common.join("refs"))
            && pointer(
                &admin,
                &metadata_line(&main, &format!("{entry}/commondir"))?
            )? == common
            && pointer(&admin, &metadata_line(&main, &format!("{entry}/gitdir"))?)?
                == root.join(".git"),
        "Expected reciprocal Git worktree metadata. Select a project explicitly"
    );
    let primary_branch = branch(&main, ".git/HEAD")?;
    let current_branch = branch(&main, &format!("{entry}/HEAD"))?;
    main.verify()?;
    current.verify()?;
    ensure!(
        administration(&current)? == admin,
        "Git worktree changed during discovery"
    );
    Ok(Some(Linked {
        primary: main.path,
        primary_branch,
        current_branch,
    }))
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
        git_admin(&administration(&Root::new(base)?)?)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    fn fixture(base: &Path) -> Result<(PathBuf, PathBuf, PathBuf)> {
        let primary = base.join("Primary project");
        let current = base.join("Edits");
        let admin = primary.join(".git/worktrees/Edits");
        fs::create_dir_all(&admin)?;
        fs::create_dir_all(primary.join(".git/objects"))?;
        fs::create_dir_all(primary.join(".git/refs"))?;
        fs::create_dir_all(current.join("src/main"))?;
        fs::write(primary.join(".git/HEAD"), "ref: refs/heads/develop\n")?;
        fs::write(
            current.join(".git"),
            format!("gitdir: {}\n", admin.display()),
        )?;
        fs::write(admin.join("HEAD"), "ref: refs/heads/update/topics\n")?;
        fs::write(admin.join("commondir"), "../..\n")?;
        fs::write(
            admin.join("gitdir"),
            format!("{}/.git\n", current.display()),
        )?;
        Ok((primary, current, admin))
    }

    #[test]
    fn suggests_real_branches_and_supports_detached_relative_worktrees() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (primary, current, admin) = fixture(&dir.path().canonicalize()?)?;
        let root = discover(&current.join("src/main"), &[])?;
        let choice = linked(&root, &[])?.unwrap();
        assert_eq!(choice.primary, primary);
        assert_eq!(choice.primary_branch.as_deref(), Some("develop"));
        assert_eq!(choice.current_branch.as_deref(), Some("update/topics"));
        assert!(linked(&primary, &[])?.is_none());

        fs::write(
            current.join(".git"),
            "gitdir: ../Primary project/.git/worktrees/Edits\n",
        )?;
        fs::write(admin.join("gitdir"), "../../../../Edits/.git\n")?;
        fs::write(admin.join("HEAD"), "f".repeat(40))?;
        fs::write(primary.join(".git/HEAD"), "0".repeat(64))?;
        let choice = linked(&current, &[])?.unwrap();
        assert_eq!(choice.primary, primary);
        assert_eq!(choice.current_branch, None);
        assert_eq!(choice.primary_branch, None);
        assert!(!current.join(".grai").exists() && !primary.join(".grai").exists());
        Ok(())
    }

    #[test]
    fn requires_exact_grants_for_both_checkouts_including_identity() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (primary, current, admin) = fixture(&dir.path().canonicalize()?)?;
        let grants = [Root::new(&current)?, Root::new(&primary)?];
        assert!(linked(&current, &grants)?.is_some());
        fs::remove_file(admin.join("HEAD"))?;
        assert!(linked(&current, &grants[..1])?.is_none());
        assert!(linked(&current, &grants[1..])?.is_none());
        fs::write(admin.join("HEAD"), "ref: refs/heads/topic")?;
        fs::rename(&primary, primary.with_extension("old"))?;
        fs::create_dir(&primary)?;
        assert!(linked(&current, &grants).is_err());
        Ok(())
    }

    #[test]
    fn refuses_forged_links_unsafe_metadata_and_malformed_heads() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (primary, current, admin) = fixture(&dir.path().canonicalize()?)?;
        fs::write(admin.join("gitdir"), "../../../../Wrong/.git")?;
        assert!(linked(&current, &[]).is_err());
        fs::write(admin.join("gitdir"), "../../../../Edits/.git")?;
        fs::write(admin.join("commondir"), "../../elsewhere")?;
        assert!(linked(&current, &[]).is_err());
        fs::write(admin.join("commondir"), "../..")?;
        for invalid in [
            "not a SHA",
            "ref: refs/heads/dev\nextra",
            "ref: refs/heads/dev\u{202e}",
        ] {
            fs::write(admin.join("HEAD"), invalid)?;
            assert!(linked(&current, &[]).is_err());
        }
        fs::remove_file(admin.join("HEAD"))?;
        symlink(primary.join(".git/HEAD"), admin.join("HEAD"))?;
        assert!(linked(&current, &[]).is_err());
        fs::remove_file(admin.join("HEAD"))?;
        fs::hard_link(primary.join(".git/HEAD"), admin.join("HEAD"))?;
        assert!(linked(&current, &[]).is_err());
        fs::remove_file(admin.join("HEAD"))?;
        fs::write(admin.join("HEAD"), "ref: refs/heads/topic")?;
        let worktrees = primary.join(".git/worktrees");
        fs::rename(&worktrees, primary.join("redirected"))?;
        symlink(primary.join("redirected"), &worktrees)?;
        assert!(linked(&current, &[]).is_err());
        fs::write(
            current.join(".git"),
            "gitdir: ../Primary project/.git/modules/Edits",
        )?;
        assert!(linked(&current, &[])?.is_none());
        Ok(())
    }
}
