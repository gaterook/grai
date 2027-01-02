# Give AI apps your databases, not your passwords

Ask Codex, Claude or Grok Build about your real data, logs and servers. GRAI signs in for them on your computer. Reads run at once. Changes wait for you.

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

Free No account needed [Easy to remove](https://grai.gaterook.com/docs/updates/)

## Three steps to the first answer

One command, one form, one question. [Open the quickstart](https://grai.gaterook.com/docs/quickstart/)

1. ### Run one command

   It installs GRAI and connects your AI app.

2. ### Add a connection

   Ask your AI app: “Connect my PostgreSQL database through GRAI.” GRAI opens a form for the address and the password.

3. ### Ask

   “Which tables does shop-db have?” The answer comes at once, because it only reads.

## Ask in plain words

Your AI app picks the tools and brings the answer, so you copy nothing back and forth.

- ### Find the cause of an error

  “Why did checkout fail last night? Look at the logs, the metrics and the database.”

- ### Get numbers without SQL

  “How many customers came back this month, by country?”

- ### Understand a database

  “Explain the tables of shop-db and how they belong together.”

- ### Look after your servers

  “Which pod restarts again and again, and what does its log say?”

- ### Check your cloud

  “Which functions had errors today, and since when?”

- ### Change something, with your OK

  “Set the failed orders of yesterday back to open.”

## Connect once, use it in every AI app

Enter a password in GRAI, not in the settings of each app. All apps follow the same rules, and you can switch off a service or an app at any time.

## You see the exact change before it runs

An AI app can ask for a change, but only you can approve it, on GRAI's own page. GRAI runs what you saw, once.

In production the limits are tighter: 100 rows, 3 seconds for a query and no schema changes.

[Tools and approvals](https://grai.gaterook.com/docs/tools/)

## Emails and phone numbers stay hidden in production

GRAI masks them, and card numbers and IBANs too, before the AI app sees the answer. It masks passwords and keys in every environment.

[What the AI app sees](https://grai.gaterook.com/docs/security/#masking)

## Every call is on record

See which app asked what, when, and what GRAI decided. The record stays on your computer.

## Works with what you have

53 connectors with 469 tools. [See all](https://grai.gaterook.com/docs/connectors/)

- [SQL databases](https://grai.gaterook.com/docs/connectors/#sql-relational)
- [NoSQL and graph](https://grai.gaterook.com/docs/connectors/#nosql-graph)
- [Data warehouses](https://grai.gaterook.com/docs/connectors/#data-warehouses)
- [Search and vector](https://grai.gaterook.com/docs/connectors/#search-vector)
- [Clouds and storage](https://grai.gaterook.com/docs/connectors/#cloud-storage)
- [Kubernetes and servers](https://grai.gaterook.com/docs/connectors/#kubernetes-hosts)
- [Logs and metrics](https://grai.gaterook.com/docs/connectors/#logs-metrics)
- [HTTP and MCP](https://grai.gaterook.com/docs/connectors/#http-mcp)

## Share a connection, keep the password

Your colleagues ask through your connection. The calls run on your computer, and the password stays there. [How sharing works](https://grai.gaterook.com/docs/sharing/)

- ### Invite by email

  Make a group and invite the people you work with.

- ### Choose what they may use

  Pick the connections and tools, and for how long.

- ### Stay in control

  You see each call, and you can end the access at any time.

## Is it safe?

What GRAI does for you, and what it cannot do. [Security in detail](https://grai.gaterook.com/docs/security/)

### What GRAI does

- Encrypts passwords and keys. The key to them lies in the key store of your system, or in a file that only you can read if there is none.
- Never hands a password to an AI app.
- Sends no usage data to us.
- Checks the signature of every update.

### What GRAI cannot do

- Keep results from the AI provider. Your AI app reads them, so its provider can too.
- Stop other programs that run under your own account.
- Undo a change that you approved.
- Find every secret in free text. Use an account with few rights as well.

## Start with one question

Connect one development database, and ask what is in it.

[Get the command](https://grai.gaterook.com/#install)[Open the quickstart](https://grai.gaterook.com/docs/quickstart/)
