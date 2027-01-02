# Commands

The commands of grai. Add --help to any of them for its options.

## Every day

- `grai ui`: Opens the overview.
- `grai status`: Says whether GRAI runs, its version and what the last update did.
- `grai doctor`: Checks the installation and says how to fix it.
- `grai stop`: Stops GRAI. It starts again when an AI app needs it.

## Connections

- `grai open connect`: Opens the form that adds a connection.
- `grai connections list`: Lists the connections and their state.
- `grai connections test <name>`: Tests a connection.
- `grai connections disable <name>`: Turns a connection off at once.
- `grai connections delete <name>`: Turns it off and opens the page that deletes it.
- `grai logs`: Shows the last connection tests.

## From a project

- `grai scan <folder>`: Finds the databases and services of a project. It shows no secrets.
- `grai connections draft --name <name> --type <type> --env dev --config <json>`: Prepares a connection without its password.
- `grai secret set --draft <id> --field /credentials/password`: Asks for the password in the terminal.
- `grai secret import --draft <id> --from-file </full/path/.env> --dotenv DATABASE_URL --parse-dsn --apply`: Takes the address and the password from a file and asks you to save the connection.

## Tools and requests

- `grai tools list`: Lists the tools and their modes.
- `grai tools mode --connection <name> --tool <tool> --mode APPROVAL`: Changes a mode. A stricter one counts at once, a freer one opens for approval.
- `grai open approvals`: Opens the requests that wait for you.
- `grai approvals reject <id>`: Declines a request.
- `grai activity`: Shows the last calls.
- `grai activity --verify-chain`: Checks the log for later changes.

## AI apps and sharing

- `grai clients connect <app>`: Connects codex, claude-desktop, claude-code or grok-build.
- `grai clients list`: Lists the connected apps.
- `grai clients revoke <id>`: Turns an app off.
- `grai open sharing`: Opens Connection sharing.

## GRAI itself

- `grai packages prefetch`: Downloads all connectors, for work without the internet.
- `grai update --apply`: Installs the newest version.
- `grai update --automatic off`: Turns automatic updates off.
- `grai uninstall`: Removes GRAI and keeps your data.
- `grai version`: Shows the version.

## What needs GRAI's page

A command cannot approve a request, turn a connection back on, delete one for good or allow a tool more. It opens GRAI's page, where you decide. So an AI app gets no command for this. One that controls your browser still could do it.
