# External MCP server

Any MCP server, local or remote. GRAI keeps its sign-in, pins its tools and asks you before calls that change something.

## Connect

1. Ask your AI app: **“Connect an MCP server through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **External MCP server**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

The tools come from the server, and each of them waits for your approval at first. Only for the [servers that GRAI knows](https://grai.gaterook.com/docs/connectors/mcp-server/#known), tools that the server declares as reading run at once. GRAI remembers the description of each tool. If the server changes one, GRAI blocks the tool. To accept the new description, delete the connection and add it again.

## Servers that GRAI knows

GRAI signs in with a token that you enter in the form. A sign-in in the browser is not possible yet.

| Server | Address | Sign-in |
| --- | --- | --- |
| [AWS Knowledge](https://github.com/awslabs/mcp) | `https://knowledge-mcp.global.api.aws` | None, the server is public |
| [Cloudflare API](https://github.com/cloudflare/mcp) | `https://mcp.cloudflare.com/mcp` | A Cloudflare API token |
| [DigitalOcean](https://github.com/digitalocean-labs/mcp-digitalocean) | `https://{service}.mcp.digitalocean.com/mcp` | A DigitalOcean API token |
| [Vercel](https://vercel.com/docs/agent-resources/vercel-mcp) | `https://mcp.vercel.com` | Not possible yet: this server wants a sign-in in the browser |
| [Firebase](https://firebase.google.com/docs/ai-assistance/mcp-server) | `npx -y firebase-tools@15.35.0 mcp` | The sign-in of the Firebase CLI on your computer |
| [Supabase](https://supabase.com/docs/guides/getting-started/mcp) | `https://mcp.supabase.com/mcp?project_ref={project_ref}&read_only=true` | A personal access token |
| [Netlify](https://docs.netlify.com/welcome/build-with-ai/netlify-mcp-server/) | `https://mcp.netlify.com/mcp?verbose=true` | A personal access token |
| [Azure DevOps](https://learn.microsoft.com/en-us/azure/devops/mcp-server/remote-mcp-server) | `https://mcp.dev.azure.com/{organization}` | Not possible yet: this server wants a sign-in in the browser |
| [Azure DevOps (local)](https://github.com/microsoft/azure-devops-mcp) | `npx -y @azure-devops/mcp@2.11.0 {organization} --authentication azcli` | The sign-in of the Azure CLI on your computer |

## Settings

MCP Server (6)

| Setting | Default | What it does |
| --- | --- | --- |
| Transport (Required) | streamable-http | Choices: stdio, streamable-http |
| Server URL |  | Streamable HTTP MCP endpoint URL (https://...) |
| Command (stdio) |  | Local executable to spawn for stdio transport |
| Arguments |  |  |
| Tool prefix |  | Optional prefix for exposed tools (e.g. github_) |
| Verified profile ID |  |  |

Authentication (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Bearer token / API key (Secret) |  |  |
| Custom Authorization header value (Secret) |  |  |
