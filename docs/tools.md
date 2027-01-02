# Tools and approvals

What an AI app may do at once, what waits for you, and the limits of each environment.

## Four modes

Each tool of each connection has a mode. You set it in GRAI, under **Tools and rules** of the connection.

| Mode | What happens |
| --- | --- |
| Read only | Runs at once. This is the default for tools that only read. A call that would change something waits for you or is refused. |
| Approval | Waits for you, every time. This is the default for tools that change something. |
| Bypass | Runs without asking you, also when it changes something. The limits below still apply. |
| Off | The AI app does not see the tool. |

An AI app can make a mode stricter on its own. For more freedom it has to ask, and you decide.

## When something waits for you

1. The AI app says what it wants to do. In some apps a card shows the request.
2. Open it in GRAI. You see the exact action, the connection and the time left.
3. Press **Approve** or **Decline**. An approval counts for this action, once.

If you do nothing, nothing runs: the request ends after 5 minutes in development and after 10 in stage and production. A request from a [shared connection](https://grai.gaterook.com/docs/sharing/) ends after 100 seconds. To see everything that waits:

```
grai open approvals
```

## Development, stage and production

You choose the environment when you add a connection. Its limits can be made stricter, but not looser.

| Limit | dev | stage | prod |
| --- | --- | --- | --- |
| Rows of a query | 1,000 | 1,000 | 100 |
| Time for a query | 5 s | 5 s | 3 s |
| Changes of the schema | With approval | Refused | Refused |
| Size of an answer | 512 KB | 512 KB | 256 KB |
| Lines of a log | 1,000 | 1,000 | 200 |
| Emails, phones, cards, IBANs | Shown | Shown | Masked |
| Time to approve | 5 min | 10 min | 10 min |
| Comment with an approval | Optional | Optional | Required |

GRAI checks each query of a SQL database before it runs it as a read, and rolls its transaction back.

## Fewer questions, still safe

- Use an account that can only read where you need no changes. Then nothing has to wait.
- Let a tool run without approval for a while instead of for good. An AI app can ask for up to 24 hours.
- Keep **Approval** in production. A database account with few rights is the stronger lock, see [Security](https://grai.gaterook.com/docs/security/#approve).

## Stop everything

The overview has two switches for all connections: **Read only** blocks every change, and **Access** pauses every call. Your modes stay as they are.

```
grai ui
```
