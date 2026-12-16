mod behavior;
mod cache;
mod embedding;
mod engine;
mod enrich;
mod eval;
mod files;
mod host_roots;
mod markdown;
mod mcp;
mod progress;
mod quick;
mod scip;
mod session;
mod source;
mod staged;
mod store;
mod testplan;
mod typescript;
mod worker;
mod workspace;

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use engine::Engine;
use serde_json::{Value, json};
use std::io::Read;
use std::{
    path::{Path, PathBuf},
    thread,
};

#[derive(Parser)]
#[command(
    name = "grai",
    version,
    about = "Local Java and TypeScript source maps and code navigation"
)]
struct Cli {
    /// Fixed project for CLI commands and fixed-root servers.
    #[arg(long, global = true)]
    repo: Option<PathBuf>,
    /// Concurrent source readers and Java syntax workers.
    #[arg(long, global = true, default_value_t = 5)]
    threads: usize,
    /// Print a concise terminal view instead of the JSON contract.
    #[arg(long, global = true)]
    text: bool,
    #[command(subcommand)]
    command: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Analyze the current Git checkout or one explicit Java or TypeScript directory.
    Analyze {
        #[arg(conflicts_with = "repo")]
        path: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Search the current source index using plain text.
    Search { query: String },
    /// Find likely edit locations with callers, dependencies and related tests.
    Locate {
        /// Describe the desired behavior or name an indexed declaration.
        query: String,
        /// Search saved descriptions only, search code, or (auto) list exact code matches before description matches.
        #[arg(long, value_parser = ["auto", "behavior", "code"], default_value = "auto")]
        mode: String,
        /// Add a short paraphrase in the description language. Repeat up to three times.
        #[arg(long, value_name = "TEXT")]
        alternative: Vec<String>,
        /// Restrict candidate files to this project-relative prefix.
        #[arg(long)]
        path_prefix: Option<String>,
        /// Exclude test files from both candidates and related locations.
        #[arg(long)]
        no_tests: bool,
        /// Return up to this many candidates (default 3).
        #[arg(long, value_parser=clap::value_parser!(u8).range(1..=10))]
        limit: Option<u8>,
        /// Adjust the response budget (default 4000).
        #[arg(long, value_parser=clap::value_parser!(u16).range(200..=8000))]
        max_tokens: Option<u16>,
        /// Continue the same query using a cursor from the previous page.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Locate the private, auto-refreshing progress dashboard. No project scan.
    Progress {
        #[arg(conflicts_with = "repo")]
        path: Option<PathBuf>,
    },
    /// Check the local CLI and Java query worker without opening a project.
    Doctor,
    /// Show the license and third-party notices for the bundled TypeScript compiler.
    Licenses,
    /// Start a local multi-project MCP server on stdio. Open nothing until approved.
    Mcp {
        #[arg(long)]
        no_watch: bool,
        #[arg(long, value_name = "ABSOLUTE_PATH")]
        allow_root: Vec<PathBuf>,
    },
    /// Serve local MCP over standard input and output. Read only unless --setup is present.
    Serve {
        #[arg(long)]
        setup: bool,
        #[arg(long, requires = "setup")]
        watch: bool,
        /// Start without a project. Select one with grai_analyze.
        #[arg(long, requires = "setup", conflicts_with = "repo")]
        interactive: bool,
        /// Keep up to five independently approved projects open.
        #[arg(long, requires = "interactive")]
        multi: bool,
        /// Restrict interactive selection to this exact preapproved directory (repeatable).
        #[arg(long, requires = "interactive", value_name = "ABSOLUTE_PATH")]
        allow_root: Vec<PathBuf>,
    },
    /// Local Java and TypeScript analysis. Optional SCIP input must be pinned independently.
    #[command(alias = "init")]
    Index {
        #[arg(long)]
        structure: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, requires_all=["scip_manifest","scip_trust"])]
        scip: Option<PathBuf>,
        #[arg(long, requires = "scip")]
        scip_manifest: Option<PathBuf>,
        #[arg(long, requires = "scip")]
        scip_trust: Option<String>,
    },
    /// Refresh saved sources, or analyze the staged Git view in isolation.
    Sync {
        #[arg(long)]
        staged: bool,
        #[arg(long)]
        dry_run: bool,
        /// Project-relative hints. The resolver also checks dependencies.
        paths: Vec<PathBuf>,
    },
    /// Regenerate missing Markdown using a current index.
    Export {
        #[arg(long, required = true)]
        markdown: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Discard an untrusted index and rebuild from source, keeping human edits.
    Rebuild {
        #[arg(long)]
        dry_run: bool,
    },
    /// Preview pending tasks or accept reviewed JSON from the active host on stdin.
    Describe {
        #[arg(long, value_parser=clap::value_parser!(u8).range(1..=25))]
        limit: Option<u8>,
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long, conflicts_with_all=["file","symbol","limit","tests","bodyless"])]
        submit: bool,
        #[arg(long, requires = "submit")]
        dry_run: bool,
        /// Offer test declarations. Defaults to descriptions.tests.
        #[arg(long)]
        tests: Option<bool>,
        /// Offer body-less methods. Defaults to descriptions.bodyless.
        #[arg(long)]
        bodyless: Option<bool>,
    },
    /// Run reproducible isolated Java controls.
    Eval {
        #[arg(value_parser=["graph","markdown","describe","search","agent","security"])]
        suite: String,
    },
    /// Estimate local scope and host work without writing or contacting a model.
    Estimate,
    /// Show current state and coverage.
    Status,
    /// Verify source hashes, the database receipt and generated maps.
    Check,
    /// Execute a named read-only tool with JSON arguments.
    Query {
        tool: String,
        #[arg(default_value = "{}")]
        arguments: String,
    },
    /// Plan tests or record runner results using the MCP JSON contract on stdin.
    Test {
        #[command(subcommand)]
        action: TestAction,
    },
    /// Index now and keep the mirror updated while the process runs.
    Watch,
    /// Revoke the stored watch approval. Connected servers stop automatic refreshes until a new approved selection.
    Unwatch,
}

#[derive(Subcommand)]
enum TestAction {
    /// Read a JSON plan request from stdin. An empty input previews Java and TypeScript test sources.
    Plan,
    /// Read a confirmed JSON result batch from stdin. Never executes project code.
    Record,
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match &cli.command {
        Action::Mcp {
            no_watch,
            allow_root,
        } => {
            ensure!(
                cli.repo.is_none() && !cli.text,
                "Invalid options. Use grai mcp with --allow-root for an exact directory"
            );
            return mcp::serve(session::Session::interactive(
                cli.threads,
                !no_watch,
                allow_root,
                true,
            )?);
        }
        Action::Analyze { path, dry_run } => {
            return report(
                quick::analyze(
                    path.as_deref().or(cli.repo.as_deref()),
                    cli.threads,
                    *dry_run,
                )?,
                cli.text,
            );
        }
        Action::Search { query } => {
            return report(
                quick::lookup(
                    cli.repo.as_deref(),
                    cli.threads,
                    "search",
                    json!({"query":query}),
                )?,
                cli.text,
            );
        }
        Action::Locate {
            query,
            mode,
            alternative,
            path_prefix,
            no_tests,
            limit,
            max_tokens,
            cursor,
        } => {
            ensure!(
                alternative.len() <= 3,
                "Use at most three --alternative values"
            );
            let mut args = json!({"query":query, "mode":mode});
            if !alternative.is_empty() {
                args["alternatives"] = json!(alternative);
            }
            if let Some(prefix) = path_prefix {
                args["path_prefix"] = json!(prefix);
            }
            if *no_tests {
                args["include_tests"] = json!(false);
            }
            if let Some(limit) = limit {
                args["limit"] = json!(limit);
            }
            if let Some(tokens) = max_tokens {
                args["max_tokens"] = json!(tokens);
            }
            if let Some(cursor) = cursor {
                args["cursor"] = json!(cursor);
            }
            return report(
                quick::lookup(cli.repo.as_deref(), cli.threads, "locate", args)?,
                cli.text,
            );
        }
        Action::Progress { path } => {
            let report_data = quick::progress(path.as_deref().or(cli.repo.as_deref()))?;
            if cli.text {
                println!(
                    "{}",
                    report_data["progress_path"].as_str().unwrap_or_default()
                );
                return Ok(());
            }
            return report(report_data, false);
        }
        Action::Licenses => return typescript::licenses(),
        Action::Doctor => return report(quick::doctor()?, cli.text),
        Action::Eval { suite } => return report(eval::run(suite)?, cli.text),
        _ => (),
    }
    let root = cli.repo.as_deref().unwrap_or(Path::new("."));
    if let Action::Sync {
        staged: true,
        ref paths,
        dry_run,
    } = cli.command
    {
        return report(staged::sync(root, cli.threads, paths, dry_run)?, cli.text);
    }
    let setup = matches!(
        cli.command,
        Action::Serve { setup: true, .. }
            | Action::Watch
            | Action::Describe { submit: true, .. }
            | Action::Test {
                action: TestAction::Record
            }
    );
    let watch = matches!(
        cli.command,
        Action::Serve { watch: true, .. } | Action::Watch
    );
    if let Action::Serve {
        interactive,
        multi,
        ref allow_root,
        ..
    } = cli.command
    {
        if interactive {
            ensure!(cli.repo.is_none(), "Use either --repo or --interactive");
            return mcp::serve(session::Session::interactive(
                cli.threads,
                watch,
                allow_root,
                multi,
            )?);
        }
        ensure!(
            cli.repo.as_deref().is_some_and(Path::is_absolute),
            "Use --repo with one absolute project path or --interactive --setup"
        );
    }
    let mut e = Engine::new(
        cli.repo.as_deref().unwrap_or(Path::new(".")),
        cli.threads,
        setup,
        watch,
    )?;
    let result = match cli.command {
        Action::Serve { .. } => return mcp::serve(session::Session::fixed(e)),
        Action::Index {
            scip,
            scip_manifest,
            scip_trust,
            dry_run,
            ..
        } => {
            let import = scip
                .as_deref()
                .zip(scip_manifest.as_deref())
                .zip(scip_trust.as_deref())
                .map(|((a, b), c)| (a, b, c));
            e.index_with(false, true, import, dry_run)?
        }
        Action::Sync { paths, dry_run, .. } => {
            for path in &paths {
                files::validate(
                    path.to_str()
                        .ok_or_else(|| anyhow::anyhow!("Invalid path"))?,
                )?;
            }
            let mut report = e.index_with(false, true, None, dry_run)?;
            report["requested_paths"] = json!(paths.len());
            report["scope"] = json!("working_tree_with_dependencies");
            report
        }
        Action::Export { dry_run, .. } => e.export(dry_run)?,
        Action::Rebuild { dry_run } => e.index_with(true, true, None, dry_run)?,
        Action::Status => e.status(false)?,
        Action::Estimate => {
            let mut report = e.status(false)?;
            let bytes = report["source_bytes"].as_u64().unwrap_or_default();
            let total = report["files"].as_u64().unwrap_or_default()
                + report["skipped"].as_u64().unwrap_or_default();
            // Whole files with pending declarations, read once by direct workers.
            let current = report["indexed"] == true
                && report["stale"] == false
                && report["policy_changed"] == false;
            let descriptions = if current {
                e.tasks(&json!({}), enrich::Tasks::Estimate)?["estimate"].take()
            } else {
                Value::Null
            };
            report["estimate"] = json!({"skip_fraction":report["skipped"].as_f64().unwrap_or_default()/total.max(1) as f64,
                "grai_spend_usd":[0,0],"host_usage":"unmetered_by_grai","raw_source_token_range":[bytes/5,bytes.div_ceil(2)],
                "assumptions":"2 to 5 bytes per token. raw_source_token_range reads every indexed file once. descriptions reads each file with pending declarations once and adds writing rules per file and metadata and output per declaration. Both exclude host prompts, tool definitions, reasoning and retries.",
                "descriptions":descriptions});
            report
        }
        Action::Describe {
            limit,
            file,
            symbol,
            submit,
            dry_run,
            tests,
            bodyless,
        } => {
            if submit {
                let mut bytes = Vec::new();
                std::io::stdin().take(131073).read_to_end(&mut bytes)?;
                ensure!(bytes.len() <= 131072, "Submission budget exceeded");
                let args = mcp::parse(&bytes)?;
                e.submit(&args, dry_run)?
            } else {
                let mut args = json!({"limit":limit.unwrap_or(5)});
                if let Some(f) = file {
                    args["file"] = json!(f)
                }
                if let Some(s) = symbol {
                    args["symbol"] = json!(s)
                }
                if let Some(t) = tests {
                    args["tests"] = json!(t)
                }
                if let Some(b) = bodyless {
                    args["bodyless"] = json!(b)
                }
                e.call("grai_tasks", &args)?
            }
        }
        Action::Eval { .. }
        | Action::Analyze { .. }
        | Action::Doctor
        | Action::Licenses
        | Action::Progress { .. }
        | Action::Search { .. }
        | Action::Locate { .. }
        | Action::Mcp { .. } => unreachable!(),
        Action::Check => e.status(true)?,
        Action::Test { action } => {
            use std::io::IsTerminal;
            let mut bytes = Vec::new();
            if !std::io::stdin().is_terminal() {
                std::io::stdin().take(131073).read_to_end(&mut bytes)?;
            }
            ensure!(bytes.len() <= 131072, "Test request exceeds 128 KiB");
            let args = if bytes.iter().all(u8::is_ascii_whitespace) {
                json!({})
            } else {
                mcp::parse(&bytes)?
            };
            let tool = match action {
                TestAction::Plan => testplan::PLAN,
                TestAction::Record => testplan::RECORD,
            };
            e.call(tool, &args)?
        }
        Action::Query { tool, arguments } => {
            mcp::query(&mut e, &tool, mcp::parse(arguments.as_bytes())?)?
        }
        Action::Watch => {
            println!("{}", e.index(false, true)?);
            let mut shown = None;
            loop {
                thread::sleep(e.pause());
                match e.poll() {
                    // Report a failure once, until its cause changes or it clears.
                    Err(err) => {
                        let cause = err.to_string();
                        if shown.as_ref() != Some(&cause) {
                            eprintln!("Auto-update paused: {err}");
                            shown = Some(cause);
                        }
                    }
                    Ok(()) if !e.failing() => shown = None,
                    Ok(()) => (),
                }
            }
        }
        Action::Unwatch => e.unwatch()?,
    };
    report(result, cli.text)
}

fn plain(value: &Value) -> String {
    value.as_str().unwrap_or("").replace(
        |c: char| c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'),
        " ",
    )
}

fn print_context(hit: &Value) {
    if hit["match_text"].is_string() {
        let kind = plain(&hit["match_kind"]);
        let label = if hit["basis"] == "derived_rationale" {
            "Call"
        } else {
            "Description"
        };
        println!("   {label} [{kind}] {}", plain(&hit["match_text"]));
        if hit["match_symbol"].is_string() {
            println!("   In {}", plain(&hit["match_symbol"]));
        }
        if hit["match_target"].is_string() {
            println!(
                "   Line {} → {}  {}:{}",
                hit["match_line"],
                plain(&hit["match_target"]),
                plain(&hit["match_file"]),
                hit["match_target_line"]
            );
        }
    } else if let Some(signals) = hit["signals"].as_array().filter(|s| !s.is_empty()) {
        let exact = matches!(
            hit["basis"].as_str(),
            Some("identifier" | "exact_signature")
        );
        println!(
            "   Matched {}",
            signals
                .iter()
                .filter(|v| !exact || *v != "identifier_parts")
                .map(|v| plain(v).replace('_', " "))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    println!("   Map {}", plain(&hit["map"]));
    for (field, label) in [
        ("callers", "Caller"),
        ("dependencies", "Calls"),
        ("tests", "Test"),
    ] {
        if let Some(rows) = hit[field].as_array() {
            for row in rows {
                if field == "dependencies"
                    && row["symbol"] == hit["match_target"]
                    && row["file"] == hit["match_file"]
                    && row["call_line"] == hit["match_line"]
                {
                    continue;
                }
                let via = if row["via"].is_string() {
                    format!(" via {}", plain(&row["via"]))
                } else {
                    String::new()
                };
                let binding = if row["binding"] == "possible_dispatch" {
                    format!(", possible dispatch of {}", plain(&row["declared_target"]))
                } else {
                    String::new()
                };
                println!(
                    "   {label}  {}:{}  {}{via}  [{}{binding}]",
                    plain(&row["file"]),
                    row["line"],
                    plain(&row["symbol"]),
                    plain(&row["resolution"])
                );
                if row["derived_rationale"].is_string() {
                    println!("      [derived] {}", plain(&row["derived_rationale"]));
                }
            }
        }
    }
}

fn print_matches(report: &Value) {
    let locate = report["tool"] == "locate";
    if locate {
        let fallback = report["strategy"] == "code"
            && report["limitations"].as_array().is_some_and(|terms| {
                terms.iter().any(|term| {
                    matches!(
                        term.as_str(),
                        Some("no_behavior_match" | "behavior_unavailable")
                    )
                })
            });
        println!(
            "Potential edit locations · {} · {}{}",
            report["matches"],
            plain(&report["strategy"]),
            if fallback { " fallback" } else { "" }
        );
        let coverage = &report["coverage"];
        if let (Some(done), Some(total)) = (
            coverage["completed"].as_u64(),
            coverage["eligible"].as_u64(),
        ) {
            println!(
                "Descriptions {done}/{total} · {} explained calls{}",
                coverage["links"],
                if done < total {
                    " · partial coverage"
                } else {
                    ""
                }
            );
        }
    } else {
        println!(
            "{} matches · snapshot {}",
            report["matches"],
            plain(&report["snapshot"])
        );
    }
    if let Some(rows) = report["results"].as_array() {
        for hit in rows {
            let suffix = if locate {
                String::new()
            } else {
                format!("  [{}]", plain(&hit["basis"]))
            };
            println!(
                "{}  {}  {}:{}{suffix}",
                hit["rank"],
                plain(&hit["symbol"]),
                plain(&hit["file"]),
                hit["line"]
            );
            if !hit["match_text"].is_string()
                && let Some(reason) = hit
                    .get("derived_rationale")
                    .or_else(|| hit.get("derived_summary"))
            {
                println!("   [derived] {}", plain(reason))
            }
            if locate {
                print_context(hit);
            }
        }
    }
    if locate {
        if report["truncated"] == true {
            println!("Partial results. Narrow the query or increase --limit or --max-tokens.");
        }
        if let Some(terms) = report["limitations"].as_array().filter(|s| !s.is_empty()) {
            println!(
                "Limits · {}",
                terms
                    .iter()
                    .map(|v| plain(v).replace('_', " "))
                    .collect::<Vec<_>>()
                    .join(" · ")
            );
        }
        println!("Verify the source before editing.");
    } else {
        println!(
            "Coverage {} · freshness {} · limits {} · truncated {}",
            report["coverage"], report["freshness"], report["limitations"], report["truncated"]
        );
    }
    if let Some(cursor) = report["cursor"].as_str() {
        println!("Cursor {cursor}")
    }
}

fn report(mut result: Value, text: bool) -> Result<()> {
    if result.get("schema").is_none() {
        result["schema"] = json!(1);
    }
    if text
        && matches!(result["tool"].as_str(), Some("search" | "locate"))
        && result.get("error").is_none()
    {
        print_matches(&result);
    } else if text {
        if let Some(obj) = result.as_object() {
            for (key, v) in obj {
                if let Some(rows) = v.as_array() {
                    println!("{key} ({})", rows.len());
                    for row in rows {
                        println!("  {row}");
                    }
                } else {
                    println!("{key}  {v}");
                }
            }
        }
    } else {
        println!("{}", serde_json::to_string_pretty(&result)?);
    }

    if result.get("error").is_some() {
        std::process::exit(3)
    }
    Ok(())
}
fn main() {
    if let Err(err) = run() {
        eprintln!("grai: {err}");
        let reason = err.to_string().to_lowercase();
        // Only cards from a newer GRAI are held: upgrading resolves them.
        let code = if err.is::<markdown::compact::NewerLayout>() {
            6
        } else if err.is::<enrich::policy::Refused>() {
            // A policy refusal repeats the reported model ID and family names.
            2
        } else if [
            "integrity",
            "conflict",
            "unverified",
            "tamper",
            "digest",
            "mismatch",
            "altered",
        ]
        .iter()
        .any(|p| reason.contains(p))
        {
            5
        } else if reason.contains("budget") || reason.contains("exceeds") {
            4
        } else if err.is::<serde_json::Error>()
            || engine::Rejected::marks(&err)
            || [
                "invalid ",
                "unsupported ",
                "unsafe path",
                "use descriptions.",
                "use a lowercase",
                "only java",
                "expected a mapping",
                "expected a language",
                "expected an object",
                "expected nonempty",
                "duplicate ",
                "missing purpose",
                "explain missing",
                "use plain ",
                "expected host ",
                "submit 1 to",
                "expected descriptions.",
                "expected boolean ",
                "worker model ",
            ]
            .iter()
            .any(|p| reason.starts_with(p))
        {
            2
        } else {
            3
        };
        std::process::exit(code);
    }
}
