# Security

Where your secrets are, what leaves your computer, who may change something, and what GRAI cannot protect.

- Your passwords: Encrypted on your computer. AI apps never get them.
- Changes: Wait until you approve them on GRAI's page, unless you let a tool run without that.
- Usage data: GRAI sends none.
- Outside audit: None so far. The [source code](https://github.com/gaterook/grai/tree/v0.7.7) is public.

## What is stored where

| What | Where |
| --- | --- |
| Passwords, keys and tokens | In `~/.grai` on your computer, encrypted with XChaCha20-Poly1305. |
| The key to them | macOS Keychain, Windows DPAPI or the Secret Service on Linux. Where there is none, a file that only your account can read. |
| Connections, rules and activity | In `~/.grai` on your computer. |
| Groups and what is shared in them | On our sharing service, only if you use [sharing](https://grai.gaterook.com/docs/sharing/). It gets names, roles and tool descriptions, never passwords. |

## What leaves your computer

| What | To whom | When |
| --- | --- | --- |
| Queries and sign-ins | The systems that you connect | With each call and each connection test |
| Results, masked | Your AI app, and through it the company behind its model | With each call |
| A look for a new version | This site, or GitHub if it does not answer. The request holds GRAI's version and nothing about you. | Every six hours. `GRAI_NO_AUTO_UPDATE=1` turns it off. |
| Downloads of GRAI and its connectors | GitHub, and Azul for Java | After the installation, on first use and with an update |
| Group sign-in and shared calls | teams.gaterook.com, and turn.gaterook.com, which helps the two computers to find each other and passes the call on if there is no direct way. Calls are encrypted between the two computers. | Only with sharing |

## Who can approve a change

Only you, on GRAI's signed-in page. An AI app can ask, and it can decline. It cannot approve, not in the chat and not on the command line.

The page shows the exact action and marks invisible or look-alike characters in it. GRAI runs what you saw. If the connection changes in between, or a rule now forbids the action, nothing runs.

GRAI reads a query to decide whether it changes something. If it cannot tell, it refuses the call. An account that can only read is still the stronger lock.

## What the AI app sees

Results with `‹masked›` in place of secrets: the passwords that GRAI keeps, fields with names such as password or token, and values that look like keys. In production also email addresses, phone numbers, card numbers and IBANs.

Masking looks for patterns. It can miss a secret in free text.

## What is recorded

Every call and every change of the setup, with the query and the start of the answer. Both are masked, but not encrypted, and they stay until you remove GRAI with its data. Each entry is linked to the one before, so a later edit shows.

```
grai activity --verify-chain
```

On Windows, and where the key is a file, somebody who puts back an older copy of the whole folder can go unnoticed.

## What GRAI cannot protect

- ### Programs under your own account

  A program that runs as you can use your files and your browser. That includes an AI app that may run commands. GRAI protects against other accounts. It protects a copied folder only if the key to it lies in the key store of your system.

- ### Ways around GRAI

  An AI app can still use a password that it finds in a file or a cloud sign-in in your terminal. Move such secrets into GRAI and remove them from the project.

- ### Instructions hidden in data

  A row, a ticket or a log line can contain text that tries to steer the AI app. Approval and limits reduce the damage. They do not prevent it.

- ### A change that you approve by mistake

  GRAI shows the exact action, but it cannot judge it for you.

- ### MCP servers on your computer

  An MCP server that GRAI starts has all rights of your account, on every system. Add only servers that you trust.

- ### Connectors on Windows and Linux

  Each connector runs as a separate program. On macOS it also runs in a sandbox. On Windows and Linux it does not.

## Check a download

The installers and `grai update` check the signature of every release and stop if it is wrong. The programs for macOS are also signed and notarized by Apple. To check a file yourself, follow the [verification guide](https://github.com/gaterook/grai/blob/v0.7.7/docs/release-verification.md). This is the fingerprint of the key:

```
618c4ca853df48159c0c8c945734f978342a4e2fb9f86d4b434cd898a85a6451
```

## Report a problem

Write to [support@gaterook.com](mailto:support@gaterook.com). Please leave out real passwords and data.
