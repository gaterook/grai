Start each `grai-worker` with only this prompt, filled in for its assignment:

> GRAI assignment. project_id: <project ID>. assignment: <token>.

The agent carries the worker steps, follows `next_assignment` itself and can call only `grai_tasks` and `grai_submit`. It returns only the final `worker_result` or a brief error.
