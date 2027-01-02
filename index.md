# The ultra-fast gateway from AI to all your infrastructure

Databases, AWS, Google Cloud, Azure, Kubernetes, and even logs over SSH. Your AI app asks, GRAI signs in, and your passwords stay with you.

## Install with one command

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

- Codex
- Claude
- Grok Build
- Any MCP app

**GRAI** Runs on your computer

[Adds about 10 ms](https://grai.gaterook.com/#speed)

- [AWS, Google Cloud, Azure](https://grai.gaterook.com/docs/connectors/#cloud-storage)
- [Databases](https://grai.gaterook.com/docs/connectors/#sql-relational)
- [Kubernetes](https://grai.gaterook.com/docs/connectors/#kubernetes-hosts)
- [Servers and logs over SSH](https://grai.gaterook.com/docs/connectors/#kubernetes-hosts)
- [Logs and metrics](https://grai.gaterook.com/docs/connectors/#logs-metrics)
- [Any HTTP API or MCP server](https://grai.gaterook.com/docs/connectors/#http-mcp)

## Three steps to the first answer

One command, one form, one question. [Open the quickstart](https://grai.gaterook.com/docs/quickstart/)

1. ### Run one command

   It installs GRAI and connects your AI app.

2. ### Add a connection

   Ask your AI app: “Connect our staging database through GRAI.” GRAI opens a form for the sign-in. Clouds, clusters and servers work the same way.

3. ### Ask

   “Which tables does shop-db have?” The answer comes at once, because it only reads.

## Connect everything you run

53 connectors with 469 tools. [See all](https://grai.gaterook.com/docs/connectors/)

- [AWS Resources, metrics, logs, costs, and any AWS API. “Which Lambda functions had errors today?”](https://grai.gaterook.com/docs/connectors/aws/)
- [Google Cloud Cloud Run, Cloud Logging, metrics, storage, and any Google Cloud API. “Why does the latest Cloud Run revision not start?”](https://grai.gaterook.com/docs/connectors/gcp/)
- [Azure Resources, Azure Monitor, Service Bus, Key Vault and storage. “Which messages are stuck in the dead-letter queue, and why?”](https://grai.gaterook.com/docs/connectors/azure/)
- [Kubernetes Pods, logs, events and rollouts. Also EKS, GKE, AKS, OpenShift and k3s. “Which pod restarts again and again, and what does its log say?”](https://grai.gaterook.com/docs/connectors/kubernetes/)
- [Servers and logs over SSH Log files, Docker containers, services and disks. Nothing to install on the server. “Which requests ended with 502 today?”](https://grai.gaterook.com/docs/connectors/ssh-logs/)
- [Databases SQL, NoSQL, warehouses, search and vector databases. “How many customers came back this month, by country?”](https://grai.gaterook.com/docs/connectors/#sql-relational)
- [Logs and metrics Loki, CloudWatch, Cloud Logging, Azure Monitor, OpenSearch and Prometheus. “Since when does the checkout answer more slowly?”](https://grai.gaterook.com/docs/connectors/#logs-metrics)
- [Everything else Cloudflare, any HTTP API, and any MCP server. “What does our API return for order 48213?”](https://grai.gaterook.com/docs/connectors/#http-mcp)

## Ask in plain words

Your AI app picks the tools and brings the answer, so you copy nothing back and forth.

Reads run at once. Changes wait for you.

## Ultra-fast, because it runs next to you

GRAI is one program on your computer. It keeps connections open, and all your AI apps share them. Your calls go straight to your systems. Only sharing uses our service.

(Measured with GRAI 0.7.7: the median of 400 PostgreSQL queries, compared with the same queries sent directly. The first call after a break, a large answer and a search through a big log file take longer.)

- added to a query: About 10 ms
- to install GRAI. The connectors follow in the background.: A few seconds
- servers of ours between you and your systems: 0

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

## Install it and ask your first question

Start with a development system. You can remove GRAI with one command.

[Get the command](https://grai.gaterook.com/#install)[Open the quickstart](https://grai.gaterook.com/docs/quickstart/)
