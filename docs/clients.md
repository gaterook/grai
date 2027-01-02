# AI apps

One command connects an app. All apps use the same connections and the same rules.

Is GRAI not installed yet? The [quickstart](https://grai.gaterook.com/docs/quickstart/) has one command for both.

## Codex

```
grai clients connect codex
```

Then restart Codex. If the codex command is not installed, use grai clients connect codex --mode toml instead.

## Claude Desktop

```
grai clients connect claude-desktop
```

Claude Desktop opens and asks whether to install the extension. On Windows and Linux it holds its own copy of GRAI, which you update yourself. See how to [update the extension](https://grai.gaterook.com/docs/updates/#claude).

## Claude Code

```
grai clients connect claude-code
```

Then restart Claude Code. If the claude command is not installed, GRAI prints what to do instead.

## Antigravity

```
agy mcp add grai -- ~/.local/bin/grai mcp --client antigravity
```

Then restart Antigravity. Your other MCP servers stay as they are. On Windows, write grai instead of ~/.local/bin/grai.

Is there no `agy` command? Then add this to `~/.gemini/config/mcp_config.json`, with the full path of `grai` on your computer:

```
{
  "mcpServers": {
    "grai": {
      "command": "/home/you/.local/bin/grai",
      "args": ["mcp", "--client", "antigravity"]
    }
  }
}
```

## Grok Build (Formerly Cursor)

```
grai clients connect grok-build
```

Then restart Grok Build. Your other MCP servers stay as they are.

## Another app

Any app that starts MCP servers on your computer can use GRAI. Add this to its MCP settings, with the full path of `grai` on your computer and a name of your choice for the app:

```
{
  "mcpServers": {
    "grai": {
      "command": "/home/you/.local/bin/grai",
      "args": ["mcp", "--client", "my-app"]
    }
  }
}
```

## Is it connected?

Ask the app: “Open GRAI settings.” Your browser opens the overview of GRAI, and the app stands under **AI apps**.

## Take access back

Open **AI apps** in GRAI and turn the app off, or use the terminal:

```
grai clients list
grai clients revoke <id>
```

An app chooses its own name, and a program can come back under another one. To stop every app at once, switch off **Access** on the overview. See [what GRAI cannot protect](https://grai.gaterook.com/docs/security/#limits).
