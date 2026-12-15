//! The worker policy: which self-reported worker models may write
//! descriptions. GRAI ships the built-in families in `workers.json`. Only the
//! user's private `~/.grai/workers.json` adds families. A repository's
//! configuration never widens the policy, and the policy checks only what the
//! host declares, never which model actually ran.
use crate::engine::Rejected;
use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::Read;
use std::path::Path;

/// The hosts a worker can be declared for. `other` is any other MCP client.
pub const HOSTS: [&str; 3] = ["codex", "claude", "other"];

const BUILT_IN: &str = include_str!("workers.json");
/// The largest user file, in bytes.
const MAX_FILE: usize = 64 * 1024;
const MAX_FAMILIES: usize = 16;
const MAX_PATTERN: usize = 200;
const MAX_NAME: usize = 40;
/// The compiled size of one user pattern. The regex crate matches in linear
/// time, so this bounds memory, not time.
const PATTERN_SIZE: usize = 1 << 20;
/// Words main.rs maps to exit codes 4 and 5. A reason that echoes the file
/// must not contain them.
const EXIT_WORDS: [&str; 9] = [
    "budget",
    "exceeds",
    "integrity",
    "conflict",
    "unverified",
    "tamper",
    "digest",
    "mismatch",
    "altered",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuiltIn {
    version: u32,
    normalize: Vec<String>,
    families: Vec<Declared>,
}

/// The user file: the built-in schema without normalization rules.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct User {
    version: u32,
    families: Vec<Declared>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declared {
    host: String,
    name: String,
    pattern: String,
    #[serde(default)]
    minimum: Option<String>,
    example: String,
}

struct Family {
    host: String,
    name: String,
    pattern: regex::Regex,
    /// The lowest (major, minor) the family accepts, and its text.
    minimum: Option<((u64, u64), String)>,
    example: String,
    user: bool,
}

/// The built-in families plus those of the user's file.
pub struct Policy {
    normalize: Vec<regex::Regex>,
    families: Vec<Family>,
}

/// Marks every worker-policy error. A refusal repeats the reported model ID
/// and family names, so main.rs gives it exit code 2 before matching words.
#[derive(Debug)]
pub struct Refused;
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Worker policy refused the request")
    }
}

/// A worker-policy error. It is raised before any state is read, so a
/// session keeps its Java worker and verified image.
fn rejected(message: String) -> anyhow::Error {
    anyhow::Error::new(Rejected("Worker policy refused the request"))
        .context(Refused)
        .context(message)
}

/// An error of the user file. `reason` never quotes a regex error.
fn invalid(reason: &str) -> anyhow::Error {
    rejected(format!(
        "Invalid ~/.grai/workers.json: {reason}. Fix or remove the file"
    ))
}

/// Echoes a JSON error only when it is short, printable and free of the
/// words that would change the exit code.
fn format_error(e: &serde_json::Error) -> String {
    let text = e.to_string();
    let lower = text.to_ascii_lowercase();
    if text.len() <= 160
        && text.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
        && !EXIT_WORDS.iter().any(|w| lower.contains(w))
    {
        text
    } else {
        format!(
            "the file does not match the documented format at line {} column {}",
            e.line(),
            e.column()
        )
    }
}

/// A version such as `6` or `5.5`.
fn version(text: &str) -> Option<(u64, u64)> {
    let (major, minor) = text.split_once('.').unwrap_or((text, "0"));
    let number = |s: &str| {
        (!s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten()
    };
    Some((number(major)?, number(minor)?))
}

fn safe_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=MAX_NAME).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && !name.ends_with(' ')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b" .-_+".contains(b))
}

/// The characters provenance accepts in a model ID, without spaces.
fn safe_example(example: &str) -> bool {
    let bytes = example.as_bytes();
    (1..=80).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/+@-".contains(b))
}

impl Family {
    fn compile(declared: Declared, user: bool) -> std::result::Result<Self, String> {
        if !HOSTS.contains(&declared.host.as_str()) {
            return Err("has an unknown host; use codex, claude or other".into());
        }
        if !safe_name(&declared.name) {
            return Err(format!(
                "needs a name of 1 to {MAX_NAME} letters, digits, spaces, dots, dashes, underscores or plus signs"
            ));
        }
        let pattern = &declared.pattern;
        if pattern.chars().count() > MAX_PATTERN {
            return Err(format!(
                "has a pattern longer than {MAX_PATTERN} characters"
            ));
        }
        if pattern.len() < 2 || !pattern.starts_with('^') || !pattern.ends_with('$') {
            return Err("has a pattern that is not anchored with ^ and $".into());
        }
        // The group keeps an alternation such as ^a$|b anchored as a whole.
        let compiled = regex::RegexBuilder::new(&format!("^(?:{pattern})$"))
            .size_limit(PATTERN_SIZE)
            .dfa_size_limit(PATTERN_SIZE)
            .build()
            .map_err(|_| "has a pattern that does not compile".to_owned())?;
        let minimum = match declared.minimum {
            None => None,
            Some(text) => {
                let parsed =
                    version(&text).ok_or("has a minimum that is not N or N.M, such as 6 or 5.5")?;
                if !compiled.capture_names().any(|n| n == Some("major")) {
                    return Err("sets a minimum without a group named major".into());
                }
                Some((parsed, text))
            }
        };
        Ok(Self {
            host: declared.host,
            name: declared.name,
            pattern: compiled,
            minimum,
            example: declared.example,
            user,
        })
    }

    /// Whether the family accepts a normalized ID.
    fn accepts(&self, id: &str) -> bool {
        let Some(captures) = self.pattern.captures(id) else {
            return false;
        };
        let Some((floor, _)) = &self.minimum else {
            return true;
        };
        let number = |name| captures.name(name).map(|m| m.as_str().parse::<u64>().ok());
        match (number("major"), number("minor")) {
            (Some(Some(major)), None) => (major, 0) >= *floor,
            (Some(Some(major)), Some(Some(minor))) => (major, minor) >= *floor,
            _ => false,
        }
    }

    fn describe(&self) -> String {
        match &self.minimum {
            Some((_, text)) => format!("{} {text} or newer, such as {}", self.name, self.example),
            None => format!("{}, such as {}", self.name, self.example),
        }
    }
}

impl Policy {
    /// The built-in policy plus the user's file, if any. Pure: it reads no
    /// file. Any violation of the user file refuses the whole policy.
    pub fn parse(user: Option<&[u8]>) -> Result<Self> {
        let built_in: BuiltIn =
            serde_json::from_str(BUILT_IN).expect("valid built-in worker policy");
        assert_eq!(built_in.version, 1, "built-in worker policy version");
        let normalize = built_in
            .normalize
            .iter()
            .map(|rule| regex::Regex::new(rule).expect("valid built-in normalization"))
            .collect();
        let mut families = built_in
            .families
            .into_iter()
            .map(|f| Family::compile(f, false).expect("valid built-in worker family"))
            .collect::<Vec<_>>();
        let mut policy = Self {
            normalize,
            families: Vec::new(),
        };
        if let Some(bytes) = user {
            if bytes.len() > MAX_FILE {
                return Err(invalid("the file is larger than 64 KiB"));
            }
            let file: User =
                serde_json::from_slice(bytes).map_err(|e| invalid(&format_error(&e)))?;
            if file.version != 1 {
                return Err(invalid("version must be 1"));
            }
            if file.families.len() > MAX_FAMILIES {
                return Err(invalid("list at most 16 families"));
            }
            for (i, declared) in file.families.into_iter().enumerate() {
                let family = Family::compile(declared, true)
                    .map_err(|reason| invalid(&format!("family {} {reason}", i + 1)))?;
                if !safe_example(&family.example) || !policy.admits(&family, &family.example) {
                    return Err(invalid(&format!(
                        "family {} needs an example model ID that its own pattern and minimum accept",
                        i + 1
                    )));
                }
                families.push(family);
            }
        }
        policy.families = families;
        Ok(policy)
    }

    /// The built-in policy plus `~/.grai/workers.json` when it exists.
    pub fn load() -> Result<Self> {
        let home = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .and_then(|home| home.canonicalize().ok());
        let user = match home {
            Some(home) => read_user(&home).map_err(|reason| invalid(&reason))?,
            None => None,
        };
        Self::parse(user.as_deref())
    }

    /// The copy of an ID used only for matching. Provenance keeps the ID the
    /// host reported.
    fn normalized(&self, model: &str) -> String {
        let mut id = model.to_owned();
        for rule in &self.normalize {
            id = rule.replace(&id, "").into_owned();
        }
        id
    }

    /// Whether a family accepts the reported ID or its normalized copy, so a
    /// pattern may spell out a provider form or leave it out.
    fn admits(&self, family: &Family, model: &str) -> bool {
        family.accepts(model) || family.accepts(&self.normalized(model))
    }

    /// Accepts a worker model ID that a family of `host` allows.
    pub fn check(&self, host: &str, model: &str) -> Result<()> {
        let own = || self.families.iter().filter(|f| f.host == host);
        if own().any(|f| self.admits(f, model)) {
            return Ok(());
        }
        let allowed = own().map(Family::describe).collect::<Vec<_>>();
        let allowed = if allowed.is_empty() {
            "none configured for this host".to_owned()
        } else {
            allowed.join("; ")
        };
        Err(rejected(format!(
            "Worker model {model} is not allowed for host {host}. Allowed: {allowed}. Report the actual worker ID. Without an allowed model, leave descriptions pending; graph tools and locate with mode=code still work. To allow another small model, add a family to ~/.grai/workers.json"
        )))
    }

    /// The families, as index_status and doctor report them.
    pub fn summary(&self) -> Value {
        let families = self
            .families
            .iter()
            .map(|f| {
                json!({"host":f.host,"name":f.name,"minimum":f.minimum.as_ref().map(|(_, text)| text),
                    "example":f.example,"source":if f.user {"user"} else {"built-in"}})
            })
            .collect::<Vec<_>>();
        json!({"version":1,"families":families})
    }
}

/// The summary of the current policy, or the error that refuses it.
pub fn status() -> Value {
    match Policy::load() {
        Ok(policy) => policy.summary(),
        Err(e) => json!({"error":e.to_string()}),
    }
}

/// The user file below a canonical home directory, or None when it does not
/// exist. The directory must pass the private state check, and the file must
/// be a single-link regular file of this user that others cannot write.
/// Neither may carry an access control entry that allows access.
fn read_user(home: &Path) -> std::result::Result<Option<Vec<u8>>, String> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::fs::MetadataExt;
    let dir = home.join(".grai");
    let path = dir.join("workers.json");
    match path.symlink_metadata() {
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None);
        }
        Err(_) => return Err("the file cannot be read".into()),
        Ok(m) if m.file_type().is_symlink() => {
            return Err("use a regular file, not a symbolic link".into());
        }
        Ok(_) => {}
    }
    let state = crate::store::Trust::open_private(&dir)
        .map_err(|_| "the ~/.grai directory must be yours and private (0700)".to_owned())?;
    // An entry that allows others to add or delete files there can swap the file.
    if state
        .acl_allows()
        .map_err(|_| "the ~/.grai directory cannot be read")?
    {
        return Err(
            "the ~/.grai directory must have no access control entry that allows access. \
             Run chmod -N on it"
                .into(),
        );
    }
    let file = rustix::fs::open(
        &path,
        OFlags::NOFOLLOW | OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(|e| {
        if e == rustix::io::Errno::LOOP {
            "use a regular file, not a symbolic link".to_owned()
        } else {
            "the file cannot be read".to_owned()
        }
    })?;
    let meta = file.metadata().map_err(|_| "the file cannot be read")?;
    if !meta.is_file() {
        return Err("use a regular file".into());
    }
    if meta.uid() != rustix::process::getuid().as_raw() {
        return Err("the file must be owned by you".into());
    }
    if meta.mode() & 0o022 != 0 {
        return Err("the file must not be writable by group or others".into());
    }
    // Another name of the same file may lie where others can write.
    if meta.nlink() != 1 {
        return Err("use a regular file, not a hard link".into());
    }
    if crate::files::acl_allows(&file).map_err(|_| "the file cannot be read")? {
        return Err(
            "the file must have no access control entry that allows access. Run chmod -N on it"
                .into(),
        );
    }
    let mut data = Vec::new();
    (&file)
        .take(MAX_FILE as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| "the file cannot be read")?;
    if data.len() > MAX_FILE {
        return Err("the file is larger than 64 KiB".into());
    }
    Ok(Some(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn family(host: &str, pattern: &str, minimum: Option<&str>, example: &str) -> Value {
        let mut f = json!({"host":host,"name":"Test Mini","pattern":pattern,"example":example});
        if let Some(m) = minimum {
            f["minimum"] = json!(m);
        }
        f
    }

    fn user(families: Vec<Value>) -> Vec<u8> {
        serde_json::to_vec(&json!({"version":1,"families":families})).unwrap()
    }

    fn message(result: Result<Policy>) -> String {
        let err = result.err().expect("refused");
        assert!(Rejected::marks(&err), "{err}");
        err.to_string()
    }

    #[test]
    fn built_in_policy_accepts_current_small_models_and_provider_ids() -> Result<()> {
        let policy = Policy::parse(None)?;
        for model in [
            "gpt-6-luna",
            "gpt-6.1-luna",
            "gpt-7-luna",
            "gpt-6-luna-2026-11-01",
        ] {
            policy.check("codex", model)?;
        }
        for model in [
            "claude-haiku-5-5",
            "claude-haiku-5-5-20261001",
            "claude-haiku-6",
            "claude-haiku-5-5@20261001",
            "us.anthropic.claude-haiku-5-5-20261001-v1:0",
            "anthropic.claude-haiku-5-5-v1:0",
            "global.anthropic.claude-haiku-5-5-20261001-v1:0",
            "us-gov.anthropic.claude-haiku-5-5-20261001-v1:0",
        ] {
            policy.check("claude", model)?;
            // Provenance keeps the reported ID.
            let declared = json!({"host":"claude","model":model});
            assert_eq!(super::super::provenance(&declared)?.1, model);
        }
        Ok(())
    }

    #[test]
    fn built_in_policy_rejects_old_large_foreign_and_cross_host_models() -> Result<()> {
        let policy = Policy::parse(None)?;
        for (host, model) in [
            ("codex", "gpt-5.6-luna"),
            ("codex", "gpt-6-astra"),
            ("claude", "claude-haiku-4-5"),
            ("claude", "claude-haiku-5"),
            ("claude", "claude-sonnet-5-5"),
            ("codex", "claude-haiku-5-5"),
            ("claude", "gpt-6-luna"),
            ("other", "gpt-6-luna"),
            ("other", "claude-haiku-5-5"),
            (
                "claude",
                "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-haiku-5-5-20261001-v1:0",
            ),
            ("claude", "claude-haiku-5-5 @20261001"),
        ] {
            let err = policy.check(host, model).expect_err(model);
            assert!(Rejected::marks(&err), "{err}");
        }
        // A space before @ never reaches the policy.
        let spaced = json!({"host":"claude","model":"claude-haiku-5-5 @20261001"});
        assert!(super::super::provenance(&spaced).is_err());
        let foreign = json!({"host":"cursor","model":"claude-haiku-5-5"});
        assert!(super::super::provenance(&foreign).is_err());
        Ok(())
    }

    #[test]
    fn user_families_extend_the_built_in_policy() -> Result<()> {
        let file = user(vec![family(
            "other",
            "^mini-(?P<major>[0-9]+)(?:\\.(?P<minor>[0-9]+))?$",
            Some("2.1"),
            "mini-2.1",
        )]);
        let policy = Policy::parse(Some(&file))?;
        for model in ["mini-2.1", "mini-3", "mini-2.10"] {
            policy.check("other", model)?;
        }
        for model in ["mini-2", "mini-2.0", "mini-1.9", "gpt-6-luna"] {
            assert!(policy.check("other", model).is_err(), "{model}");
        }
        policy.check("codex", "gpt-6-luna")?;
        policy.check("claude", "claude-haiku-5-5")?;
        assert!(policy.check("codex", "mini-3").is_err());
        let summary = policy.summary();
        assert_eq!(summary["version"], 1);
        let sources = summary["families"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| (f["host"].as_str().unwrap(), f["source"].as_str().unwrap()))
            .collect::<Vec<_>>();
        assert_eq!(
            sources,
            [
                ("codex", "built-in"),
                ("claude", "built-in"),
                ("other", "user")
            ]
        );
        assert_eq!(summary["families"][2]["minimum"], "2.1");
        // A family without a minimum accepts every match.
        let any = user(vec![family("other", "^local-[a-z]+$", None, "local-small")]);
        Policy::parse(Some(&any))?.check("other", "local-tiny")?;
        Ok(())
    }

    #[test]
    fn invalid_user_policy_fails_closed() {
        let valid = family("other", "^m-(?P<major>[0-9]+)$", Some("1"), "m-1");
        let with = |key: &str, value: Value| {
            let mut f = valid.clone();
            f[key] = value;
            user(vec![f])
        };
        let mut oversized = user(vec![valid.clone()]);
        oversized.extend(std::iter::repeat_n(b' ', MAX_FILE));
        let cases = [
            serde_json::to_vec(&json!({"version":1,"families":[valid],"extra":true})).unwrap(),
            serde_json::to_vec(&json!({"version":2,"families":[]})).unwrap(),
            serde_json::to_vec(&json!({"version":1,"normalize":[],"families":[]})).unwrap(),
            with("host", json!("cursor")),
            with("name", json!("")),
            with("name", json!("x".repeat(41))),
            with("name", json!("bad\nname")),
            with("pattern", json!("m-(?P<major>[0-9]+)")),
            with("pattern", json!(format!("^{}$", "a".repeat(200)))),
            with("pattern", json!("^m-[0-9]+$")),
            with("pattern", json!("^m-([0-9]+$")),
            with("pattern", json!("^(?:a{1000}){1000}$")),
            with("minimum", json!("one")),
            with("minimum", json!("1.2.3")),
            with("example", json!("m-0")),
            with("example", json!("other-1")),
            with("example", json!("m 1")),
            user(vec![valid.clone(); 17]),
            oversized,
            b"{\"version\":1,\"families\":[],\"budget\":1}".to_vec(),
            b"{\"version\":1,\"families\":[{\"host\":\"other\"".to_vec(),
            b"not json".to_vec(),
        ];
        for bytes in cases {
            let text = message(Policy::parse(Some(&bytes)));
            assert!(text.starts_with("Invalid ~/.grai/workers.json: "), "{text}");
            assert!(text.ends_with(". Fix or remove the file"), "{text}");
            let lower = text.to_lowercase();
            for word in EXIT_WORDS {
                assert!(!lower.contains(word), "{word} in {text}");
            }
        }
        // Sixteen valid families are accepted.
        assert!(Policy::parse(Some(&user(vec![valid; 16]))).is_ok());
    }

    #[test]
    fn user_file_must_be_private_regular_and_owned() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let read = |home: &Path| read_user(home).map_err(anyhow::Error::msg);
        let refused = |home: &Path| read_user(home).expect_err("refused");
        let temp = tempfile::tempdir()?;
        let home = temp.path().canonicalize()?;
        assert!(read(&home)?.is_none());
        let dir = home.join(".grai");
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        assert!(read(&home)?.is_none());
        let path = dir.join("workers.json");
        let body = user(vec![family("other", "^m-[0-9]+$", None, "m-1")]);
        std::fs::write(&path, &body)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        assert_eq!(read(&home)?.as_deref(), Some(&body[..]));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664))?;
        assert!(refused(&home).contains("writable by group or others"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))?;
        assert!(refused(&home).contains("private (0700)"));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        // A second name of the file may lie where others can write.
        let other = home.join("other.json");
        std::fs::hard_link(&path, &other)?;
        assert!(refused(&home).contains("not a hard link"));
        std::fs::remove_file(&other)?;
        assert_eq!(read(&home)?.as_deref(), Some(&body[..]));
        // Access control entries that allow access widen the private modes.
        #[cfg(target_os = "macos")]
        {
            let chmod = |args: &[&str], target: &Path| -> Result<()> {
                let status = std::process::Command::new("/bin/chmod")
                    .args(args)
                    .arg(target)
                    .status()?;
                anyhow::ensure!(status.success(), "chmod failed");
                Ok(())
            };
            let cases = [
                (&path, "everyone allow write,append", "the file"),
                (
                    &dir,
                    "everyone allow add_file,delete_child",
                    "the ~/.grai directory",
                ),
            ];
            for (target, entry, subject) in cases {
                // A deny entry only narrows the mode.
                chmod(&["+a", "everyone deny delete"], target)?;
                assert_eq!(read(&home)?.as_deref(), Some(&body[..]));
                chmod(&["+a", entry], target)?;
                let error = refused(&home);
                assert!(
                    error.starts_with(subject) && error.ends_with("Run chmod -N on it"),
                    "{error}"
                );
                chmod(&["-N"], target)?;
                assert_eq!(read(&home)?.as_deref(), Some(&body[..]));
            }
        }
        let target = home.join("elsewhere.json");
        std::fs::rename(&path, &target)?;
        std::os::unix::fs::symlink(&target, &path)?;
        assert!(refused(&home).contains("symbolic link"));
        std::fs::remove_file(&path)?;
        std::fs::write(&path, vec![b' '; MAX_FILE + 1])?;
        assert!(refused(&home).contains("larger than 64 KiB"));
        Ok(())
    }

    #[test]
    fn refusal_names_families_and_fallback() -> Result<()> {
        let policy = Policy::parse(None)?;
        let text = policy.check("codex", "gpt-5-luna").unwrap_err().to_string();
        assert!(
            text.starts_with("Worker model gpt-5-luna is not allowed for host codex. "),
            "{text}"
        );
        assert!(
            text.contains("Allowed: GPT Luna 6 or newer, such as gpt-6-luna."),
            "{text}"
        );
        for phrase in [
            "locate with mode=code",
            "~/.grai/workers.json",
            "Report the actual worker ID",
        ] {
            assert!(text.contains(phrase), "{phrase} missing in {text}");
        }
        let other = policy
            .check("other", "local-small")
            .unwrap_err()
            .to_string();
        assert!(
            other.contains("Allowed: none configured for this host."),
            "{other}"
        );
        let claude = policy
            .check("claude", "claude-haiku-4-5")
            .unwrap_err()
            .to_string();
        assert!(
            claude.contains("Claude Haiku 5.5 or newer, such as claude-haiku-5-5"),
            "{claude}"
        );
        // The exit code stays 2: no word maps the refusal to codes 4 or 5.
        for word in EXIT_WORDS {
            assert!(!text.to_lowercase().contains(word));
        }
        Ok(())
    }

    #[test]
    fn user_patterns_match_the_reported_or_the_normalized_id() -> Result<()> {
        // A pattern may spell out a provider form that normalization strips.
        let spelled = "meta.llama4-scout-17b-instruct-v1:0";
        let file = user(vec![family(
            "other",
            "^meta\\.llama4-scout-17b-instruct-v1:0$",
            None,
            spelled,
        )]);
        let policy = Policy::parse(Some(&file))?;
        policy.check("other", spelled)?;
        assert!(
            policy
                .check("other", "meta.llama4-scout-17b-instruct")
                .is_err()
        );
        // A pattern for the normalized ID still accepts provider forms.
        let file = user(vec![family(
            "other",
            "^mini-(?P<major>[0-9]+)$",
            Some("2"),
            "mini-2-v1:0",
        )]);
        let policy = Policy::parse(Some(&file))?;
        for model in ["mini-2", "mini-3@20261001", "mini-2-v1:0"] {
            policy.check("other", model)?;
        }
        assert!(policy.check("other", "mini-1-v1:0").is_err());
        Ok(())
    }

    #[test]
    fn every_policy_error_keeps_exit_code_2_and_the_warm_state() {
        let policy = Policy::parse(None).unwrap();
        let file = user(vec![family(
            "other",
            "^budget-mini-(?P<major>[0-9]+)$",
            Some("2"),
            "budget-mini-2",
        )]);
        let errors = [
            // The reported ID and family names can contain any word.
            policy
                .check("claude", "conflict-digest-budget")
                .unwrap_err(),
            Policy::parse(Some(&file))
                .unwrap()
                .check("other", "budget-mini-1")
                .unwrap_err(),
            Policy::parse(Some(b"{")).err().unwrap(),
            Policy::parse(Some(&user(vec![family("cursor", "^m$", None, "m")])))
                .err()
                .unwrap(),
        ];
        for err in errors {
            assert!(err.is::<Refused>(), "{err}");
            assert!(Rejected::marks(&err), "{err}");
        }
    }
}
