#!/usr/bin/env python3
"""Compare direct dispatch modes with real local MCP writes and simulated model latency."""
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from direct import DIRECT, Direct, draft, payload


def run(workers, pooled):
    case = Direct()
    case.setUp()
    try:
        methods = "".join(f"    int n{i}() {{ return {i}; }}\n" for i in range(100))
        case.source.write_text("package demo;\nclass Invoice {\n" + methods + "}\n")
        with case.server() as call, ThreadPoolExecutor(max_workers=workers) as agents:
            # Writers share a stdio connection. Only the simulated model work overlaps.
            lock = threading.Lock()

            def worker(group):
                count, token = 0, group["assignment"]
                while token:
                    with lock:
                        page = call("grai_tasks", assignment=token)
                    tasks = page["tasks"]
                    # Every fifth group costs more, with the same workload in every run.
                    time.sleep(0.65 if tasks[0]["start_line"] % 25 == 2 else 0.10)
                    items = [draft(t) for t in tasks]
                    with lock:
                        receipt = call("grai_submit", assignment=token, confirm=True, items=items)
                    assert receipt["accepted"] == len(tasks)
                    count += receipt["accepted"]
                    token = receipt.get("next_assignment")
                return count

            opts = dict(DIRECT, workers=workers, file="src/Invoice.java")
            if pooled:
                del opts["limit"]
                opts["run_limit"] = 100
            start = time.perf_counter()
            total = dispatches = received = 0
            while total < 100:
                page = call("grai_tasks", **opts)
                assert page["assigned"] > 0 and "tasks" not in page
                received += len(payload(page))
                dispatches += len(page["assignments"])
                total += sum(agents.map(worker, page["assignments"]))
            elapsed = time.perf_counter() - start
            assert total == call("index_status")["enrichment"]["completed"] == 100
            return dict(workers=workers, pooled=pooled, tasks=total, seconds=round(elapsed, 3),
                        native_dispatches=dispatches, coordinator_page_bytes=received)
    finally:
        case.doCleanups()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    print(json.dumps({"model_latency": "simulated", "mcp_and_disk": "real",
                      "runs": [run(1, True), run(5, False), run(5, True)]}, indent=2))
