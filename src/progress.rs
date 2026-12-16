//! Per-request MCP events and a local, aggregate-only view. Neither is a source of authority.
use crate::{files::Root, store::Trust};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    io::Write,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const URI: &str = "ui://grai/progress.html";
pub const MIME: &str = "text/html;profile=mcp-app";
pub const HTML: &str = include_str!("progress.html");
const FILE: &str = "progress.html";

thread_local! {
    static TOKEN: RefCell<Option<Value>> = const { RefCell::new(None) };
}

// Session dispatch is serial. Never inherit a progress token in a watcher or another RPC.
pub fn request<T>(token: &Value, call: impl FnOnce() -> T) -> T {
    let valid = token.is_number() || token.as_str().is_some_and(|s| s.len() <= 512);
    let old = TOKEN.replace(valid.then(|| token.clone()));
    let result = call();
    TOKEN.replace(old);
    result
}

fn notify(step: f64, message: &str) {
    TOKEN.with_borrow(|token| {
        if let Some(token) = token {
            let event = json!({"jsonrpc":"2.0","method":"notifications/progress",
                "params":{"progressToken":token,"progress":step,"total":6,"message":message}});
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{event}").and_then(|_| out.flush());
        }
    })
}

pub struct Progress {
    dir: Option<Root>,
    live: bool,
    data: Value,
    saved: Option<Instant>,
}

impl Progress {
    pub fn start(trust: &Trust, enabled: bool, previous: Option<Value>) -> Self {
        let batch = previous.is_some();
        let dir = enabled.then(|| trust.progress_dir().ok()).flatten();
        let mut state = Self {
            dir,
            live: enabled,
            data: json!({"batch":batch,"enrichment":previous}),
            saved: None,
        };
        state.stage(
            0.,
            if batch {
                "Preparing verified descriptions"
            } else {
                "Scanning Java and TypeScript sources"
            },
        );
        state
    }

    pub fn scan(&mut self, scan: &crate::files::Scan) {
        self.data["files"] = json!(scan.files.len());
        self.data["skipped"] = json!(scan.skipped);
        self.stage(1., "Verifying the local index");
    }

    pub fn stage(&mut self, step: f64, message: &str) {
        self.show(step, message, false);
    }

    fn show(&mut self, step: f64, message: &str, last: bool) {
        if self.live {
            notify(step, message);
            self.data["step"] = json!(step);
            self.data["message"] = json!(message);
            self.save(last);
        }
    }

    /// Writes each stage at once and progress within a stage at most once a
    /// second, without a flush to stable storage: the page is an optional
    /// view, not a record.
    fn save(&mut self, last: bool) {
        let partial = self.data["step"].as_f64().is_some_and(|s| s.fract() != 0.);
        if !last
            && partial
            && self
                .saved
                .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        if let Some(dir) = &self.dir {
            self.data["updated"] = json!(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
            );
            let html = HTML.replace(
                "/*GRAI_STATE*/null",
                &self.data.to_string().replace('<', "\\u003c"),
            );
            // Losing the optional view must never interrupt a verified publication.
            if dir.write_view(FILE, html.as_bytes()).is_err() {
                self.dir = None;
            }
            self.saved = Some(Instant::now());
        }
    }

    pub fn finish(&mut self, mut result: Value) -> Value {
        if !self.live {
            return result;
        }
        let coverage = &result["enrichment"];
        for key in ["completed", "eligible", "pending", "links", "opted_out"] {
            self.data["enrichment"][key] = json!(coverage[key].as_u64());
        }
        self.data["syntax_only"] = json!(result["limitations"].as_array().is_some_and(|v| {
            v.iter()
                .any(|s| s.as_str().is_some_and(|s| s.starts_with("syntax_only_")))
        }));
        self.data["indexed"] = json!(true);
        let message = format!(
            "Index ready. {} of {} AI descriptions saved",
            coverage["completed"], coverage["eligible"]
        );
        self.show(6., &message, true);
        self.live = false;
        if let Some(dir) = &self.dir {
            result["progress_path"] = json!(dir.path.join(FILE));
        }
        result
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        if self.live {
            self.data["failed"] = json!(true);
            self.data["message"] = json!("Operation stopped. Check index_status before resuming.");
            self.save(true);
        }
    }
}
