//! Deterministic local regression controls. No user repository is read or executed.
use crate::files::{MAX_DB, Root, digest};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
};

const BUY: &str = "shop.Basket#buy(shop.Order)";
const CONTRACT: &str = "shop.OrderManager#addOrder(shop.Order)";
const ADD: &str = "shop.Checkout#addOrder(shop.Order)";
const RESERVE: &str = "shop.Checkout#reserve(shop.Order)";
const MAIN: &str = "shop.BasketTest#main(java.lang.String[])";
const ROUTE: &str = "shop.Dates#route(java.sql.Date,java.util.Date)";
const CARD: &str = ".grai/src/src/shop/Basket.java.grai";
const BASKET_SHA: &str = "80d20f28ce89ecb60272346f2d40755d9f03e4bf291e9f84614abea5f06a23bf";
const BASKET: &str = r#"package shop;

final class Basket {
    private final OrderManager manager;

    Basket(OrderManager manager) {
        this.manager = manager;
    }

    void buy(Order order) {
        if (order == null) return;
        manager.addOrder(order);
    }
}
"#;

const DATES: &str = concat!(
    "package shop;\r\nfinal class Dates {\r\n",
    "    static void f(java.sql.Date date) {}\r\n",
    "    static void f(java.util.Date date) {}\r\n",
    "    static void choose(Object o) {}\r\n",
    "    static void route(java.sql.Date sql, java.util.Date util) {\r\n",
    "        /* 🛒 */ f(sql); f(sql); f(util); choose(\"tea\");\r\n",
    "        java.util.function.Consumer<java.sql.Date> ref = Dates::f;\r\n",
    "    }\r\n}\r\n",
);
const CHECKOUT: &str = r#"package shop;
final class Checkout implements OrderManager {
    private Order pending;
    public void addOrder(Order order) { reserve(order); }
    private void reserve(Order order) { pending = order; }
}
"#;

const FILES: &[(&str, &str)] = &[
    ("Root.java", "final class Root {}\n"),
    (
        "one/src/Marker.java",
        "package one; final class Marker {}\n",
    ),
    (
        "two/src/Marker.java",
        "package two; final class Marker {}\n",
    ),
    ("src/shop/Basket.java", BASKET),
    ("src/shop/Dates.java", DATES),
    (
        "src/shop/Order.java",
        "package shop; record Order(String id) {}\n",
    ),
    ("src/shop/Checkout.java", CHECKOUT),
    (
        "src/shop/OrderManager.java",
        "package shop; interface OrderManager { void addOrder(Order order); }\n",
    ),
    (
        "src/test/java/shop/BasketTest.java",
        "package shop; class BasketTest { public static void main(String[] args) {\n    new Basket(new Checkout()).buy(new Order(\"tea\"));\n} }\n",
    ),
];

struct Trial {
    root: PathBuf,
    child: Child,
    reader: BufReader<ChildStdout>,
    checks: Vec<Value>,
    requests: usize,
    metrics: Value,
}

impl Drop for Trial {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

impl Trial {
    fn start(base: &Path) -> Result<Self> {
        let root = base.join("Java control");
        for (file, text) in FILES {
            let path = root.join(file);
            fs::create_dir_all(path.parent().context("Missing control directory")?)?;
            fs::write(path, text)?;
        }
        // The server has a private receipt directory. Do not change process-wide
        // HOME or copy environment variables that could inject JVM options.
        let mut child = Command::new(env::current_exe()?)
            .arg("--repo")
            .arg(&root)
            .args(["--threads", "5", "serve", "--setup"])
            .env_clear()
            .env("HOME", base)
            .env("TMPDIR", base)
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "en_US.UTF-8")
            .current_dir(base)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let reader = BufReader::new(child.stdout.take().context("Missing MCP stdout")?);
        let mut trial = Self {
            root,
            child,
            reader,
            checks: vec![],
            requests: 0,
            metrics: json!({}),
        };
        trial.rpc(
            "initialize",
            json!({"protocolVersion":"2025-11-25","capabilities":{},
            "clientInfo":{"name":"grai-eval","version":env!("CARGO_PKG_VERSION")}}),
        )?;
        writeln!(
            trial.child.stdin.as_mut().context("Closed MCP stdin")?,
            "{}",
            json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})
        )?;
        Ok(trial)
    }

    fn rpc(&mut self, method: &str, params: Value) -> Result<Value> {
        self.requests += 1;
        let msg = json!({"jsonrpc":"2.0","id":self.requests,"method":method,"params":params});
        writeln!(
            self.child.stdin.as_mut().context("Closed MCP stdin")?,
            "{msg}"
        )?;
        let mut line = String::new();
        ensure!(
            self.reader.read_line(&mut line)? > 0,
            "MCP server exited during {method}"
        );
        let mut reply: Value = serde_json::from_str(&line)?;
        ensure!(
            reply["id"] == self.requests && reply["result"].is_object(),
            "Unexpected reply to {method}"
        );
        Ok(reply["result"].take())
    }

    fn call(&mut self, tool: &str, args: Value) -> Result<Value> {
        let mut reply = self.rpc("tools/call", json!({"name":tool,"arguments":args}))?;
        ensure!(
            reply["structuredContent"].is_object(),
            "Missing result for {tool}"
        );
        Ok(reply["structuredContent"].take())
    }

    fn rows(&mut self, tool: &str, mut args: Value) -> Result<Vec<Value>> {
        args["max_tokens"] = json!(8000);
        let data = self.call(tool, args)?;
        ensure!(
            data["error"].is_null() && data["cursor"].is_null(),
            "Incomplete {tool} reply"
        );
        data["results"]
            .as_array()
            .cloned()
            .context("Missing result rows")
    }

    fn check(&mut self, name: &str, passed: bool) {
        self.checks.push(json!({"name":name,"passed":passed}));
    }

    fn index(&mut self) -> Result<Value> {
        let result = self.call("grai_index", json!({"confirm":true}))?;
        ensure!(
            result["indexed"] == true,
            "Control indexing failed. Check the matching JAR and a full JDK 21+"
        );
        Ok(result)
    }

    fn graph(&mut self) -> Result<()> {
        let sql = "shop.Dates#f(java.sql.Date)";
        let util = "shop.Dates#f(java.util.Date)";
        let mut expected = Vec::new();
        for (owner, text, token, target) in [
            (BUY, BASKET, "manager.addOrder(order)", CONTRACT),
            (ADD, CHECKOUT, "reserve(order)", RESERVE),
            (ROUTE, DATES, "f(sql)", sql),
            (ROUTE, DATES, "f(util)", util),
            (
                ROUTE,
                DATES,
                "choose(\"tea\")",
                "shop.Dates#choose(java.lang.Object)",
            ),
        ] {
            for (start, _) in text.match_indices(token) {
                expected.push(json!([owner, start, start + token.len(), target]));
            }
        }
        let required = expected.len();
        let mut extras = Vec::new();
        let mut correct = 0;
        for owner in [BUY, ADD, ROUTE] {
            let rows = self.rows("get_calls", json!({"symbol":owner,"direction":"out"}))?;
            for r in rows
                .iter()
                .filter(|r| r["operation"] == "CALL" && r["resolution"] == "resolved")
            {
                let pair = json!([r["caller"], r["span"][0], r["span"][1], r["target"]]);
                if let Some(i) = expected.iter().position(|x| x == &pair) {
                    expected.swap_remove(i);
                    correct += 1;
                } else {
                    extras.push(pair);
                }
            }
            if owner == BUY {
                self.check(
                    "Interface call at line 12 keeps runtime dispatch unknown",
                    rows.len() == 1
                        && rows[0]["line"] == 12
                        && rows[0]["runtime_target"] == "unknown",
                );
            } else if owner == ROUTE {
                self.check(
                    "Method reference stays distinct from calls",
                    rows.iter()
                        .filter(|r| {
                            r["operation"] == "REFERENCE" && r["target"] == sql && r["line"] == 8
                        })
                        .count()
                        == 1,
                );
            }
        }
        let predicted = correct + extras.len();
        self.metrics = json!({"required":required,"predicted":predicted,"correct":correct,
            "precision":correct as f64 / predicted.max(1) as f64,"recall":correct as f64 / required as f64,
            "missing":expected, "unexpected":extras});
        self.check(
            "All explicit call sites resolve to exactly the expected declarations",
            expected.is_empty() && extras.is_empty(),
        );
        let sym = self.rows("get_symbol", json!({"symbol":ADD}))?;
        let overrides: Vec<_> = sym
            .first()
            .and_then(|s| s["relations"].as_array())
            .into_iter()
            .flatten()
            .filter(|r| r["kind"] == "OVERRIDES" && r["direction"] == "out")
            .collect();
        self.check(
            "Checkout overrides exactly the interface declaration",
            overrides.len() == 1 && overrides[0]["symbol"] == CONTRACT,
        );
        let change = DATES.replace(
            "static void route",
            "static void choose(String s) {}\r\n    static void route",
        );
        fs::write(self.root.join("src/shop/Dates.java"), change)?;
        self.index()?;
        let updated = self.rows("get_calls", json!({"symbol":ROUTE,"direction":"out"}))?;
        self.check(
            "Unchanged call text rebinds after adding the String overload",
            updated.iter().any(|r| {
                r["target"] == "shop.Dates#choose(java.lang.String)"
                    && r["resolution"] == "resolved"
            }) && !updated
                .iter()
                .any(|r| r["target"] == "shop.Dates#choose(java.lang.Object)"),
        );
        Ok(())
    }

    fn search(&mut self) -> Result<()> {
        let queries = [
            ("reserve", RESERVE),
            ("order manager", "shop.OrderManager"),
            ("basket buy", BUY),
            ("pending", "shop.Checkout#pending"),
            ("Test main", MAIN),
            ("shop.Dates#f(java.sql.Date)", "shop.Dates#f(java.sql.Date)"),
            (
                "shop.Dates#f(java.util.Date)",
                "shop.Dates#f(java.util.Date)",
            ),
            ("basket", "shop.Basket"),
            (ADD, ADD),
            ("Checkout", "shop.Checkout"),
        ];
        let mut ranking = Vec::new();
        let mut hits = 0;
        let mut reciprocal = 0.0;
        for (q, expected) in queries {
            let rows = self.rows("search", json!({"query":q,"limit":10}))?;
            let rank = rows
                .iter()
                .position(|r| r["symbol"] == expected)
                .map(|i| i + 1);
            if let Some(n) = rank {
                hits += 1;
                reciprocal += 1.0 / n as f64;
            }
            ranking.push(json!({"query":q,"expected":expected,"rank":rank}));
        }
        let recall = hits as f64 / queries.len() as f64;
        let mrr = reciprocal / queries.len() as f64;
        let absent = self.rows("search", json!({"query":"nonexistentwidgetxyz"}))?;
        self.check(
            "Recall at ten reaches 0.85 on control queries",
            recall >= 0.85,
        );
        self.check("MRR at ten reaches 0.60 on control queries", mrr >= 0.60);
        self.check("Unanswerable control returns no hits", absent.is_empty());
        self.metrics = json!({"queries":queries.len(),"hits":hits,"recall_at_10":recall,
            "mrr_at_10":mrr,"ranking":ranking,"unanswerable_queries":1,"false_hits":absent.len()});
        Ok(())
    }

    fn markdown(&mut self) -> Result<()> {
        let mut maps = 0;
        let mut links = 0;
        let mut broken = Vec::new();
        let link = regex::Regex::new(r"\]\(([^)]+)\)")?;
        let mut dirs = vec![self.root.join(".grai")];
        while let Some(dir) = dirs.pop() {
            for item in fs::read_dir(dir)? {
                let item = item?;
                if item.file_type()?.is_dir() {
                    dirs.push(item.path());
                    continue;
                }
                let path = item.path();
                if !item.file_type()?.is_file() || !path.to_string_lossy().ends_with(".grai") {
                    continue;
                }
                maps += 1;
                for entry in link.captures_iter(&fs::read_to_string(&path)?) {
                    links += 1;
                    let dest = percent_encoding::percent_decode_str(&entry[1]).decode_utf8()?;
                    let parent = path.parent().context("Missing map parent")?;
                    if Path::new(dest.as_ref()).is_absolute()
                        || !parent
                            .join(dest.as_ref())
                            .canonicalize()
                            .is_ok_and(|p| p.starts_with(&self.root) && p.is_file())
                    {
                        broken.push(entry[1].to_owned());
                    }
                }
            }
        }
        for (file, text) in FILES {
            let card = self.root.join(format!(".grai/src/{file}.grai"));
            self.check(
                &format!("Mirrored path and source hash for {file}"),
                fs::read_to_string(card).is_ok_and(|s| {
                    s.lines().last().is_some_and(|footer| {
                        footer.starts_with("<!-- grai-md/3 ")
                            && footer.contains(&digest(text)[..12])
                    })
                }) && !self.root.join(format!("{file}.grai")).exists(),
            );
        }
        let basket = fs::read_to_string(self.root.join(CARD))?;
        self.check(
            "Pending card keeps one line per declaration and no unexplained call",
            basket
                .lines()
                .filter(|line| line.starts_with('#'))
                .eq(["# `shop.Basket` class"])
                && basket
                    .lines()
                    .filter(|line| line.starts_with("- "))
                    .eq(["- `Basket(OrderManager)`", "- `buy(Order)`"])
                && !basket.contains(" -> ")
                && !basket.contains("[static]")
                && !basket.contains("Referenced by"),
        );
        let card = |file: &str| {
            fs::read_to_string(self.root.join(format!(".grai/src/src/shop/{file}.grai")))
        };
        let (checkout, contract, order, dates) = (
            card("Checkout.java")?,
            card("OrderManager.java")?,
            card("Order.java")?,
            card("Dates.java")?,
        );
        self.check(
            "Type headings show the kind and project supertypes",
            checkout.starts_with(
                "# `shop.Checkout` class implements [`shop.OrderManager`](OrderManager.java.grai)\n",
            ) && contract.starts_with("# `shop.OrderManager` interface\n")
                && order.starts_with("# `shop.Order` record\n"),
        );
        self.check(
            "Clashing simple type names stay qualified within a card",
            [
                "- `f(java.sql.Date)`",
                "- `f(java.util.Date)`",
                "- `route(java.sql.Date,java.util.Date)`",
            ]
            .iter()
            .all(|wanted| dates.lines().any(|line| line == *wanted)),
        );
        let calls = self.rows("get_calls", json!({"symbol":BUY,"direction":"out"}))?;
        self.check(
            "The graph retains full call evidence",
            calls.len() == 1 && calls[0]["line"] == 12 && calls[0]["target"] == CONTRACT,
        );
        self.check(
            "All Markdown links resolve inside the control project",
            links > FILES.len() && broken.is_empty(),
        );
        self.check(
            "Directory indexes stay outside the mirror",
            self.root.join(".grai/_index.grai").is_file()
                && self.root.join(".grai/index/src/shop/_index.grai").is_file()
                && !self.root.join(".grai/src/src/shop/_index.grai").exists(),
        );
        let again = self.index()?;
        self.check(
            "No duplicate or nested output on repeat",
            again["maps_written"] == 0 && !self.root.join(".grai/src/.grai").exists(),
        );
        self.metrics = json!({"markdown_files":maps,"links":links,"broken_links":broken});
        Ok(())
    }

    fn describe(&mut self) -> Result<()> {
        let page = self.call("grai_tasks", json!({"symbol":BUY}))?;
        let task = &page["tasks"][0];
        let site = &task["links"][0];
        let summary = "Returns for a null order. Otherwise attempts to pass it to the manager.";
        let rationale = "Forwards the non-null order to the configured manager.";
        self.check(
            "Task provides verified source and the interface call",
            task["source_sha256"] == BASKET_SHA
                && task["source"]
                    .as_str()
                    .is_some_and(|s| s.contains("order == null"))
                && site["line"] == 12
                && site["target"] == CONTRACT,
        );
        let packet = json!({"snapshot":page["snapshot"],"host":"codex","model":"gpt-6-luna","confirm":true,
            "batch":page["batch"],"language":page["language"],
            "items":[{"id":task["id"],"fingerprint":task["fingerprint"],"purpose":null,"unknown":[],
            "facts":[{"text":summary,"lines":[11,12]},{"text":rationale,"sites":[site["site_id"]]}]}]});
        let mut wrong = packet.clone();
        wrong["items"][0]["facts"][1]["sites"][0] = json!("s0");
        let rejected = self.call("grai_submit", wrong)?;
        self.check("Unlisted call rejected", rejected["error"].is_string());
        let submit = self.call("grai_submit", packet.clone())?;
        self.check(
            "One summary and one rationale accepted",
            submit["accepted"] == 1 && submit["enrichment"]["links"] == 1,
        );
        let repeat = self.call("grai_submit", packet.clone())?;
        self.check(
            "Identical replay has no new writes",
            repeat["accepted"] == 0 && repeat["maps_written"] == 0,
        );
        let card = fs::read_to_string(self.root.join(CARD))?;
        self.check(
            "The method and explained call each appear once without raw analysis",
            card.matches(summary).count() == 1
                && card.matches(rationale).count() == 1
                && !card.contains("[static]")
                && !card.contains("AI evidence")
                && !card
                    .lines()
                    .any(|line| line.contains(" -> ") && !line.contains(" — "))
                && card
                    .lines()
                    .any(|line| line == format!("- `buy(Order)` — {summary}"))
                && card.lines().any(|line| {
                    line.starts_with("  - `buy` -> ")
                        && line.contains("OrderManager.addOrder(")
                        && line.contains(rationale)
                }),
        );
        // A callee is named as its own card names it, so one text search over
        // the shared maps lists each explained call to it with the reason.
        let hits = map_lines(&self.root.join(".grai/src"), "OrderManager.addOrder(Order)")?;
        let contract =
            fs::read_to_string(self.root.join(".grai/src/src/shop/OrderManager.java.grai"))?;
        self.check(
            "Searching the maps for a method finds each explained call to it",
            hits.len() == 1
                && hits[0].starts_with("  - `buy` -> ")
                && hits[0].ends_with(&format!(" — {rationale}"))
                && contract.lines().any(|line| line == "- `addOrder(Order)`"),
        );
        fs::write(
            self.root.join("src/shop/Basket.java"),
            BASKET.replace("order == null", "null == order"),
        )?;
        let updated = self.index()?;
        let stale = self.call("grai_submit", packet)?;
        self.check(
            "Changed method drops old text and rejects a late answer",
            updated["enrichment"]["completed"] == 0
                && stale["error"].is_string()
                && !fs::read_to_string(self.root.join(CARD))?.contains(summary),
        );
        self.metrics = json!({"scripted_descriptions":1,"scripted_link_rationales":1,"model_generated":0,
            "accepted":submit["accepted"],"human_quality_judgments":0});
        Ok(())
    }

    fn agent(&mut self) -> Result<()> {
        let baseline = self.requests;
        let search = self.rows("search", json!({"query":"reserve","limit":1}))?;
        let hit = search.first().context("No reserve hit")?;
        self.check(
            "Locate the stock reservation method",
            hit["symbol"] == RESERVE,
        );
        let symbols = self.rows("get_symbol", json!({"symbol":hit["id"]}))?;
        let sym = symbols.first().context("No declaration")?;
        let source = self.rows("get_source", source_args(sym))?;
        self.check(
            "Read the exact assignment in the same snapshot",
            sym["snapshot"] == hit["snapshot"]
                && sym["source_sha256"] == digest(CHECKOUT)
                && source.first().is_some_and(|r| {
                    r["source"]
                        .as_str()
                        .is_some_and(|s| s.contains("pending = order;"))
                }),
        );
        let closed = self.rows("find_path", json!({"from":BUY,"to":sym["id"]}))?;
        self.check("No assumed runtime dispatch", closed.is_empty());
        let routes = self.rows(
            "find_path",
            json!({"from":BUY,"to":sym["id"],"expand_dispatch":true}),
        )?;
        self.check(
            "Explicit dispatch expansion marks the implementation as possible",
            routes.first().is_some_and(|r| {
                let steps = &r["steps"];
                steps[0]["declared_target"] == CONTRACT
                    && steps[0]["binding"] == "possible_dispatch"
                    && steps[0]["target"] == ADD
                    && steps[1]["target"] == RESERVE
            }),
        );
        let impact = self.rows("impact", json!({"symbol":sym["id"]}))?;
        let tests: Vec<_> = impact
            .iter()
            .filter(|r| r["test"] == true)
            .map(|r| &r["symbol"])
            .collect();
        self.check(
            "Impact suggests the single expected test entry point",
            tests.len() == 1 && tests[0] == MAIN,
        );
        self.metrics = json!({"scripted_flows":1,"tool_calls_after_index":self.requests-baseline,"suggested_tests":tests,
            "model_runs":0,"baseline_comparisons":0});
        Ok(())
    }

    fn security(&mut self) -> Result<()> {
        let row = self
            .rows("get_symbol", json!({"symbol":BUY}))?
            .into_iter()
            .next()
            .context("Missing control declaration")?;
        let mut stale = source_args(&row);
        stale["source_sha256"] = json!("0".repeat(64));
        let bad = self.call("get_source", stale)?;
        self.check(
            "Wrong source digest returns no source",
            bad["error"].is_string() && bad["results"].as_array().is_none_or(Vec::is_empty),
        );
        let unconfirmed = self.call("grai_index", json!({}))?;
        self.check(
            "Indexing still requires confirmation",
            unconfirmed["error"].is_string(),
        );
        let path = self.root.join("src/shop/Basket.java");
        fs::write(&path, format!("{BASKET}\n"))?;
        let changed = self.call("get_source", source_args(&row))?;
        self.check(
            "Changed source refuses prior evidence",
            changed["error"].is_string() && changed["results"].as_array().is_none_or(Vec::is_empty),
        );
        fs::write(path, BASKET)?;
        let excluded = "class ExcludedMarker {}\n";
        fs::write(self.root.join(".graiignore"), "ExcludedMarker.java\n")?;
        fs::write(self.root.join("ExcludedMarker.java"), excluded)?;
        fs::write(
            self.root.join("SensitiveMarker.java"),
            "class SensitiveMarker { String password = \"example-only\"; }\n",
        )?;
        let updated = self.index()?;
        self.check(
            "Exclusions and literal screening keep both controls out of the index",
            updated["files"] == FILES.len()
                && !self
                    .root
                    .join(".grai/src/ExcludedMarker.java.grai")
                    .exists()
                && !self
                    .root
                    .join(".grai/src/SensitiveMarker.java.grai")
                    .exists(),
        );
        let notes = self.root.join(CARD);
        let original = fs::read(&notes)?;
        fs::write(&notes, "Local notes\n")?;
        // The refresh holds only the edited card and publishes the rest.
        let conflict = self.call("grai_index", json!({"confirm":true}))?;
        self.check(
            "Local edits survive a conflicting refresh",
            conflict["error"].is_null()
                && conflict["held_cards"]["count"] == 1
                && conflict["held_cards"]["cards"][0]["path"] == CARD
                && fs::read_to_string(&notes)? == "Local notes\n",
        );
        fs::write(notes, original)?;
        // Derive the target independently. Never write to an arbitrary path from a tool reply.
        let home = self.root.parent().context("Missing isolated home")?;
        let state = Root::new(&home.join(".grai"))?;
        let id = Root::new(&self.root)?.identity()?;
        let file = format!("db/{id}/index.db");
        ensure!(
            updated["database_path"] == json!(state.path.join(&file))
                && !self.root.join(".grai/index.db").try_exists()?
                && state
                    .read(&file, MAX_DB)?
                    .is_some_and(|bytes| bytes.starts_with(b"SQLite format 3\0")),
            "Expected a private SQLite database outside the project"
        );
        state.write(&file, b"Damaged control database")?;
        let damaged = self.call("get_symbol", json!({"symbol":BUY}))?;
        self.check(
            "Tampered private database cannot supply answers",
            damaged["error"].is_string() && damaged["results"].is_null(),
        );
        self.metrics = json!({"negative_controls":self.checks.len()-2});
        Ok(())
    }
}

/// The lines of the cards under `dir` that contain `needle`, as a text search lists them.
fn map_lines(dir: &Path, needle: &str) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for item in fs::read_dir(dir)? {
            let item = item?;
            if item.file_type()?.is_dir() {
                dirs.push(item.path());
            } else if item.path().extension().is_some_and(|e| e == "grai") {
                let text = fs::read_to_string(item.path())?;
                lines.extend(
                    text.lines()
                        .filter(|l| l.contains(needle))
                        .map(str::to_owned),
                );
            }
        }
    }
    Ok(lines)
}

fn source_args(row: &Value) -> Value {
    json!({"source_id":row["source_id"],"source_sha256":row["source_sha256"],"snapshot":row["snapshot"]})
}

pub fn run(suite: &str) -> Result<Value> {
    let (evaluate, scope): (fn(&mut Trial) -> Result<()>, _) = match suite {
        "graph" => (
            Trial::graph,
            "Explicit Java calls in three methods, plus separate reference, override and overload checks.",
        ),
        "markdown" => (
            Trial::markdown,
            "Generated paths, source hashes, local links and a repeat index.",
        ),
        "describe" => (
            Trial::describe,
            "Fixed prose tests the submission contract. No model or human quality grading.",
        ),
        "search" => (
            Trial::search,
            "Hand-selected lexical queries with one expected result each. No semantic baseline.",
        ),
        "agent" => (
            Trial::agent,
            "Scripted tool flow only. No model, correctness study, token or cost comparison.",
        ),
        "security" => (
            Trial::security,
            "Local negative controls on a disposable fixture. No independent security audit.",
        ),
        _ => anyhow::bail!("Unknown evaluation suite"),
    };
    let scratch = tempfile::Builder::new().prefix("grai-eval-").tempdir()?;
    let mut trial = Trial::start(&scratch.path().canonicalize()?)?;
    let indexed = trial.index()?;
    trial.check("Exact Basket source control", digest(BASKET) == BASKET_SHA);
    trial.check("All fixture files indexed", indexed["files"] == FILES.len());
    if let Err(e) = evaluate(&mut trial) {
        trial.check(&format!("Suite could not finish: {e}"), false);
    }
    let count = trial.checks.len();
    let successes = trial.checks.iter().filter(|c| c["passed"] == true).count();
    let mut report = json!({"schema":"grai-eval/1","suite":suite,"version":env!("CARGO_PKG_VERSION"),
        "passed":count==successes,"checks_passed":successes,"checks_total":count,
        "checks":trial.checks,"metrics":trial.metrics,"scope":scope,
        "conditions":{"fixture":"shop-control-v1","fixture_sha256":digest(serde_json::to_vec(FILES)?),
            "basket_sha256":digest(BASKET),"files":FILES.len(),"snapshot":indexed["snapshot"],
            "platform":env::consts::OS,"architecture":env::consts::ARCH,
            "threads":indexed["threads"],"transport":"MCP stdio","model_requests":0,
            "reproduce":format!("grai eval {suite}")},
        "limitations":["One embedded Java control, independent of --repo. No population estimates or release acceptance."]});
    if successes < count {
        report["error"] = json!("One or more evaluation checks failed");
    }
    Ok(report)
}
