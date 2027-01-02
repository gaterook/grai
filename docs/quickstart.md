# Quickstart

Three steps to the first answer.

## 1. Install GRAI and connect your AI app

```
curl -fsSL https://raw.githubusercontent.com/gaterook/grai/v0.7.7/scripts/install.sh | sh
```

Then [add GRAI to the MCP settings](https://grai.gaterook.com/docs/clients/#other) of your app.

([Read the script](https://raw.githubusercontent.com/gaterook/grai/v0.7.7/scripts/install.sh) first if you like. It checks the signature of GRAI and needs no admin rights.)

```
irm https://raw.githubusercontent.com/gaterook/grai/v0.7.7/scripts/install.ps1 | iex
```

Then [add GRAI to the MCP settings](https://grai.gaterook.com/docs/clients/#other) of your app.

([Read the script](https://raw.githubusercontent.com/gaterook/grai/v0.7.7/scripts/install.ps1) first if you like. It checks the signature of GRAI and needs no admin rights.)

Paste the command into the terminal. It is done when you see the version of GRAI and a word about your app. The connectors download in the background, so you can go on.

## 2. Add a connection

Ask your AI app: **“Connect my PostgreSQL database through GRAI.”** GRAI opens a form. Fill in the address and the sign-in, press **Test connection** and add it. The AI app never sees the password.

Start with a development system and an account that can only read. In a project you can also say: “Analyze this repository and add the needed connectors to GRAI.”

## 3. Ask

Use the name that you gave the connection. For a database, try:

- “Which tables does shop-db have?” Runs at once
- “How many orders came in this week in shop-db?” Runs at once
- “Set order 48213 in shop-db to cancelled.” Waits for you

Say “Open GRAI settings” and look under **Activity** to see each call. The page of each [connector](https://grai.gaterook.com/docs/connectors/) has more questions to try.

## Use grai in the terminal

Windows finds `grai` by itself. On a Mac, run this once. On Linux, write `~/.bashrc` instead of `~/.zshrc`.

```
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc
```

Then these commands work in every window:

- Add a connection `grai open connect`
- Open the overview `grai ui`
- Connect Codex `grai clients connect codex`
- Connect Claude Desktop `grai clients connect claude-desktop`
- Connect Claude Code `grai clients connect claude-code`
- Connect Grok Build `grai clients connect grok-build`

## If something does not work

| What you see | What to do |
| --- | --- |
| `command not found: grai` | Let the [terminal find it](https://grai.gaterook.com/docs/quickstart/#terminal). |
| `openssl is required` | Install `openssl` with the package manager of your Linux, then run the command again. |
| `Codex CLI not found on PATH` | Run `grai clients connect codex --mode toml` and restart Codex. |
| `no route to host` on a Mac | Allow GRAI in **System Settings → Privacy & Security → Local Network**. |
| Something else | Run `grai ui` once, then `grai doctor`. It checks the installation and says how to fix it. `grai logs` shows the last connection tests. |
