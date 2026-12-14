mod engine;
mod files;
mod host_roots;
mod markdown;
mod mcp;
mod session;
mod store;
mod worker;
mod workspace;

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use engine::Engine;
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

#[derive(Parser)]
#[command(
    name = "grai",
    version,
    about = "Local Java source maps and code navigation"
)]
struct Cli {
    /// Fixed project for CLI commands and fixed-root servers.
    #[arg(long, global = true)]
    repo: Option<PathBuf>,
    /// Concurrent source readers and Java syntax workers.
    #[arg(long, global = true, default_value_t = 5)]
    threads: usize,
    #[command(subcommand)]
    command: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Serve local MCP over standard input and output. Read only unless --setup is present.
    Serve {
        #[arg(long)]
        setup: bool,
        #[arg(long, requires = "setup")]
        watch: bool,
        /// Start without a project. Select one with grai_analyze.
        #[arg(long, requires = "setup", conflicts_with = "repo")]
        interactive: bool,
        /// Restrict interactive selection to this exact preapproved directory (repeatable).
        #[arg(long, requires = "interactive", value_name = "ABSOLUTE_PATH")]
        allow_root: Vec<PathBuf>,
    },
    /// Index or synchronize local Java sources. No network or project build.
    #[command(alias = "init", alias = "sync")]
    Index {
        /// Perform structural indexing. This is also the default.
        #[arg(long)]
        structure: bool,
        /// Show the source inventory and change counts without writing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Regenerate missing Markdown using a current index.
    Export {
        #[arg(long, required = true)]
        markdown: bool,
    },
    /// Discard an untrusted or damaged index and rebuild from source, keeping human edits.
    Rebuild,
    /// Show current state and coverage.
    #[command(alias = "estimate")]
    Status,
    /// Verify source hashes, the database receipt and generated maps.
    Check,
    /// Execute a named read-only tool with JSON arguments.
    Query {
        tool: String,
        #[arg(default_value = "{}")]
        arguments: String,
    },
    /// Index now and keep the mirror updated while the process runs.
    Watch,
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let setup = matches!(
        cli.command,
        Action::Serve { setup: true, .. } | Action::Watch
    );
    let watch = matches!(
        cli.command,
        Action::Serve { watch: true, .. } | Action::Watch
    );
    if let Action::Serve {
        interactive,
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
        Action::Index { dry_run: true, .. } => e.status(false)?,
        Action::Index { .. } => e.index(false, true)?,
        Action::Export { .. } => e.export()?,
        Action::Rebuild => e.index(true, true)?,
        Action::Status => e.status(false)?,
        Action::Check => e.status(true)?,
        Action::Query { tool, arguments } => {
            mcp::query(&mut e, &tool, serde_json::from_str::<Value>(&arguments)?)?
        }
        Action::Watch => {
            println!("{}", e.index(false, true)?);
            loop {
                thread::sleep(Duration::from_secs(5));
                if let Err(err) = e.poll() {
                    e.forget();
                    eprintln!("Auto-update paused: {err}");
                }
            }
        }
    };
    println!("{}", serde_json::to_string_pretty(&result)?);
    if result.get("error").is_some() {
        std::process::exit(3)
    }
    Ok(())
}
fn main() {
    if let Err(err) = run() {
        eprintln!("grai: {err}");
        std::process::exit(3);
    }
}
