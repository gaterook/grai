//! Resolve a single client workspace on demand. Discovery never grants access.
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

pub enum Route {
    Forward(Value),
    Send(Value),
    Ignore,
}

struct Pending {
    id: String,
    request: Value,
    deadline: Instant,
}

#[derive(Default)]
pub struct HostRoots {
    offered: bool,
    serial: u64,
    pending: Option<Pending>,
}

fn reject(req: &Value, reason: &str) -> Value {
    let error = json!({"error":reason,"next":"Supply a verified workspace, an explicit path, or choose_folder=true."});
    json!({"jsonrpc":"2.0","id":req["id"],"result":{"isError":true,
           "structuredContent":error,"content":[{"type":"text","text":error.to_string()}]}})
}

fn workspace(response: &Value) -> Option<String> {
    if response["jsonrpc"] != "2.0"
        || response.get("error").is_some()
        || response.get("params").is_some()
        || response["result"].get("nextCursor").is_some()
    {
        return None;
    }
    let [root] = response["result"]["roots"].as_array()?.as_slice() else {
        return None;
    };
    let path = root["uri"].as_str()?.strip_prefix("file://")?;
    if !path.starts_with('/') || path.starts_with("//") || path.contains(['?', '#']) {
        return None;
    }
    for escape in path.split('%').skip(1) {
        let digits = escape.get(..2)?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) || digits.eq_ignore_ascii_case("2f") {
            return None;
        }
    }
    let decoded = percent_decode_str(path).decode_utf8().ok()?;
    if decoded.chars().any(char::is_control) || decoded.split('/').any(|s| matches!(s, "." | ".."))
    {
        return None;
    }
    Some(decoded.into_owned())
}

impl HostRoots {
    pub fn wait(&self, limit: Duration) -> Duration {
        self.pending.as_ref().map_or(limit, |p| {
            limit.min(p.deadline.saturating_duration_since(Instant::now()))
        })
    }

    pub fn expire(&mut self) -> Option<Value> {
        if self.pending.as_ref()?.deadline <= Instant::now() {
            return Some(reject(
                &self.pending.take()?.request,
                "Workspace discovery timed out",
            ));
        }
        None
    }

    pub fn route(&mut self, req: Value) -> Route {
        if req.get("method").is_none()
            && (req.get("result").is_some() || req.get("error").is_some())
        {
            let Some(pending) = &self.pending else {
                return Route::Ignore;
            };
            if req["id"].as_str() != Some(&pending.id) {
                return Route::Ignore;
            }
            let Some(mut pending) = self.pending.take() else {
                return Route::Ignore;
            };
            if pending.deadline <= Instant::now() {
                return Route::Send(reject(&pending.request, "Workspace discovery timed out"));
            }
            let Some(folder) = workspace(&req) else {
                return Route::Send(reject(
                    &pending.request,
                    "Expected one local workspace from the client",
                ));
            };
            pending.request["params"]["arguments"]["workspace"] = Value::String(folder);
            return Route::Forward(pending.request);
        }
        if req["jsonrpc"] != "2.0" || req.get("result").is_some() || req.get("error").is_some() {
            return Route::Send(
                json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid request"}}),
            );
        }
        let params = &req["params"];
        if req.get("id").is_none() {
            if req["method"] == "notifications/cancelled"
                && self
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.request["id"] == params["requestId"])
            {
                self.pending = None;
            }
            if req["method"] == "notifications/roots/list_changed"
                && let Some(p) = self.pending.take()
            {
                return Route::Send(reject(
                    &p.request,
                    "The client changed workspaces during discovery",
                ));
            }
            return Route::Forward(req);
        }
        if !(req["id"].is_string() || req["id"].is_i64() || req["id"].is_u64()) {
            return Route::Forward(req);
        }
        // Serialize selection changes. A delayed roots reply must not reopen a
        // project after a newer close or silently replace an explicit selection.
        if self.pending.is_some()
            && req["method"] == "tools/call"
            && matches!(params["name"].as_str(), Some("grai_analyze" | "grai_close"))
        {
            return Route::Send(reject(&req, "Workspace discovery already in progress"));
        }
        if req["method"] == "initialize" {
            self.offered = params["capabilities"]["roots"].is_object()
                && matches!(
                    params["protocolVersion"].as_str(),
                    Some("2025-11-25" | "2025-06-18" | "2025-03-26" | "2024-11-05")
                );
        }
        if !self.offered
            || req["method"] != "tools/call"
            || params["name"] != "grai_analyze"
            || params["arguments"] != json!({"confirm":true})
            || params["_meta"]
                .get("io.modelcontextprotocol/protocolVersion")
                .is_some()
        {
            return Route::Forward(req);
        }
        self.serial += 1;
        let id = format!("grai-roots-{}", self.serial);
        let lookup = json!({"jsonrpc":"2.0","id":id,"method":"roots/list"});
        self.pending = Some(Pending {
            id,
            request: req,
            deadline: Instant::now() + Duration::from_secs(5),
        });
        Route::Send(lookup)
    }
}
