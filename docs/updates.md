# Updates and removal

How GRAI stays current, what macOS may ask you, and how to remove it.

## Automatic updates

From version 0.7.6 on, GRAI updates itself while nobody uses it. It installs only releases with its signature. If the new version does not start, it goes back, unless your data was already converted. **Settings → Updates** shows what happened last.

```
grai update --automatic off
```

You can turn it on again with `on`. AI apps have no tool for this. What is new stands in the notes of the [newest release](https://github.com/gaterook/grai/releases/latest).

## Update by hand

```
grai update --apply
```

Coming from 0.7.2 or earlier? Run the [installer](https://grai.gaterook.com/docs/quickstart/#install) instead, because these versions cannot check the signature.

## The extension of Claude Desktop

On macOS the extension starts the GRAI that you installed. If your extension is older than 0.7.7, update it once. After that you can leave it as it is.

On Windows and Linux it holds its own copy of GRAI, which only you can update. While it has the same version as GRAI, GRAI does not update itself. Then run both:

```
grai update --apply
grai clients connect claude-desktop
```

## When macOS asks about grai

GRAI does not use the permissions of the app that started it. When a connector or an MCP server needs something that macOS protects, macOS asks you about **grai**. What you allow counts for everything that GRAI runs.

| Needed for | In System Settings → Privacy & Security |
| --- | --- |
| A server in your local network | Local Network. Until you allow it, connections fail with `no route to host`. |
| A file in Documents, Desktop or Downloads, or on another drive | Files & Folders |
| An MCP server that controls another app | Automation |
| An MCP server that uses the screen, mouse or keyboard | Screen & System Audio Recording, and Accessibility |

## Remove GRAI

### Keep the data for later

```
grai uninstall
```

This stops GRAI and removes the program, the connectors, its Java and its entries in the AI apps. Connections, encrypted passwords and the activity log stay in `~/.grai`.

### Remove everything

Do you use sharing? Then first leave your groups and sign out under **Connection sharing**. The command does not reach our service.

This deletes all connections, passwords and the activity log at once, without another question. Backups of `~/.grai` may no longer open, because their key goes too.

```
grai uninstall --purge
```

Remove the extension in Claude Desktop yourself, in its settings. A Java of your own and other files stay.

## Go back to an earlier version

```
grai update --apply --version vX.Y.Z --allow-downgrade
```

Read the [notes about the stored data](https://github.com/gaterook/grai/blob/v0.7.7/internal/vault/UPGRADE.md) first. This works back to 0.7.3, because GRAI refuses older releases without a signature. All versions are on [GitHub](https://github.com/gaterook/grai/releases).
