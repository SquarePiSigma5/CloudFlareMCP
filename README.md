# cloudflare-dns-mcp-server

A Model Context Protocol (MCP) server for the **Cloudflare API**. It gives any MCP-compatible LLM client (Claude Code, Claude Desktop, claude.ai custom connectors, ChatGPT connectors, Cursor, and others) eight typed convenience tools for common DNS operations, **plus** `cloudflare_api_request` — a guarded passthrough that can reach any Cloudflare v4 API endpoint the token is scoped for — **plus** two opt-in Workers tools (`cloudflare_set_worker_secret_from_env`, `cloudflare_deploy_worker`) that are off by default (see [Workers](#workers-secrets-and-deploys)). What the server can actually do is set entirely by the API token's scope: a DNS-scoped token keeps it to DNS, while a broader token unlocks more of the v4 surface (reads by default, writes behind an explicit opt-in). It does not add anything outside Cloudflare's own API.

Connect over **stdio** (for clients that launch a local subprocess) or over **streamable HTTP** in stateless JSON mode (the current MCP standard for remote servers). See [Connecting MCP clients](#connecting-mcp-clients).

## Tools

| Tool | What it does |
| --- | --- |
| `cloudflare_verify_token` | Confirm the API token is valid and active |
| `cloudflare_list_zones` | List domains the token can manage |
| `cloudflare_list_dns_records` | List/filter records in a zone (source of record IDs) |
| `cloudflare_get_dns_record` | Fetch one record by ID |
| `cloudflare_create_dns_record` | Create A/AAAA/CNAME/MX/TXT/SRV/CAA/etc. records |
| `cloudflare_update_dns_record` | Partial update; returns before/after so edits can be reverted |
| `cloudflare_delete_dns_record` | Delete (requires `confirm=true`); returns a snapshot for recreation |
| `cloudflare_export_zone` | Export the zone as a BIND file — take a backup before bulk changes |
| `cloudflare_api_request` | Guarded raw passthrough to any Cloudflare v4 endpoint the token can reach (reads on by default — see [Beyond DNS](#beyond-dns-raw-api-passthrough)) |
| `cloudflare_set_worker_secret_from_env` | Set a Worker secret from the **server's own env** — value never passes through the model (opt-in; see [Workers](#workers-secrets-and-deploys)) |
| `cloudflare_deploy_worker` | Upload/deploy a Worker bundle and static assets via multipart (opt-in, off by default; see [Workers](#workers-secrets-and-deploys)) |

## Setup

Requires Node.js 20+.

**1. Create a scoped Cloudflare API token.** The token is the real security boundary — what the server can do is exactly what the token is scoped for. For DNS work, in the Cloudflare dashboard go to My Profile → API Tokens → Create Token → use the **Edit zone DNS** template, and under Zone Resources limit it to the specific zone(s) you want the model to manage. Do not use the Global API Key. Grant only the permissions the task needs: a DNS-scoped token means the worst-case blast radius is DNS on those zones, even though `cloudflare_api_request` can reach any endpoint the token permits (see [Beyond DNS](#beyond-dns-raw-api-passthrough)).

**2. Install and build:**

```bash
npm install
npm run build
```

**3. Configure and run:**

```bash
cp .env.example .env   # fill in tokens, then either export them or use a loader
export CLOUDFLARE_API_TOKEN="cfat_..."
export MCP_AUTH_TOKEN="$(openssl rand -hex 24)"   # protects the MCP endpoint itself
npm start
```

The MCP endpoint is now at `http://127.0.0.1:8787/mcp` (health check at `/healthz`). Environment knobs: `HOST` (default `127.0.0.1`), `PORT` (default `8787`), `TRANSPORT` (`http` default, or `stdio`), `ALLOWED_ORIGINS` (extra browser origins, comma-separated).

**4. Smoke-test it:**

```bash
MCP_AUTH_TOKEN="<same token>" npm run smoke
```

This connects with a real MCP client, lists the 11 tools, and calls `cloudflare_verify_token`. You can also point MCP Inspector at the URL: `npx @modelcontextprotocol/inspector`.

## Connecting MCP clients

The server speaks the two standard MCP transports; pick by how your client connects. A client that **launches a local subprocess** uses stdio. A client that **connects to a URL** uses HTTP. The same eleven tools are exposed either way.

### Local (stdio)

For clients that launch a local subprocess server — Claude Desktop, Cursor, Cline, and similar. The client runs `dist/index.js` with `TRANSPORT=stdio` and passes the Cloudflare token in its own `env` block. There is no network surface, so **no `MCP_AUTH_TOKEN` is needed**.

```json
{
  "mcpServers": {
    "cloudflare": {
      "command": "node",
      "args": ["/absolute/path/to/cloudflare-dns-mcp-server/dist/index.js"],
      "env": {
        "CLOUDFLARE_API_TOKEN": "cfat_...",
        "TRANSPORT": "stdio",
        "CLOUDFLARE_API_PASSTHROUGH": "read"
      }
    }
  }
}
```

The token can live in this `env` block or in the shell that launches the client. After `npm install -g .`, the `cloudflare-dns-mcp-server` bin is on your `PATH`, so you can set `"command": "cloudflare-dns-mcp-server"` (dropping `args`) instead of `node` plus the absolute path.

### Remote (HTTP)

For clients that connect to a URL — ChatGPT custom connectors / MCP, Claude Code, claude.ai custom connectors, and any streamable-HTTP client.

1. **Run the server** (`npm start`, or [Docker](#running-with-docker)) and set `MCP_AUTH_TOKEN` so the `/mcp` endpoint requires a bearer token.
2. **Put it behind HTTPS** — a reverse proxy, your platform's TLS, or a Cloudflare Tunnel (`cloudflared tunnel --url http://127.0.0.1:8787`). Remote clients can't reach `localhost`.
3. **Add it in the client** as a custom MCP server / connector pointing at `https://<host>/mcp` with header `Authorization: Bearer <MCP_AUTH_TOKEN>`.

Claude Code:

```bash
claude mcp add --transport http cloudflare https://<host>/mcp \
  --header "Authorization: Bearer $MCP_AUTH_TOKEN"
```

Generic JSON config (any streamable-HTTP client that supports custom headers):

```json
{
  "mcpServers": {
    "cloudflare": {
      "url": "https://<host>/mcp",
      "headers": { "Authorization": "Bearer <MCP_AUTH_TOKEN>" }
    }
  }
}
```

**ChatGPT** connects to remote MCP servers by URL — add it under its connectors / MCP settings (typically requires developer mode). It needs a public HTTPS URL. As with the claude.ai connector UI, exact auth-field support (a static bearer header vs OAuth) varies by client version, so check the client's current MCP docs. If the client can't send a static `Authorization` header, terminate auth upstream instead (e.g. Cloudflare Access) — as described in the next paragraph.

**claude.ai / Claude mobile custom connectors** need a public HTTPS URL — they can't reach `localhost`. The quickest path is a Cloudflare Tunnel from the machine running the server:

```bash
cloudflared tunnel --url http://127.0.0.1:8787
```

Important caveat: the claude.ai custom-connector UI authenticates via OAuth or not at all — it has no field for a static bearer header. That leaves two options for remote use: put the tunnel behind Cloudflare Access (service auth) and terminate auth there, or run with `MCP_AUTH_TOKEN` unset and rely on the tunnel URL staying secret — which is meaningfully weaker protection for something that can change your Cloudflare account. With a Cloudflare Tunnel the server still binds `127.0.0.1`, so no opt-in is needed; but if you expose the port directly instead of tunnelling, an unauthenticated non-localhost bind requires `ALLOW_UNAUTHENTICATED=true`. Check the current connector auth options before choosing; this changes over time.

## Running with Docker

The image is self-contained and stateless, and **no secret is ever built into it** — tokens are passed at run time. Because a container must bind `0.0.0.0` to be reachable through a published port, `MCP_AUTH_TOKEN` is **required**: the server fails closed without it (unless `ALLOW_UNAUTHENTICATED=true`, for when auth is terminated upstream). This is the correct behavior for a network-exposed server.

```bash
docker build -t cloudflare-mcp .

docker run --rm -p 8787:8787 \
  -e CLOUDFLARE_API_TOKEN=cfat_... \
  -e MCP_AUTH_TOKEN="$(openssl rand -hex 24)" \
  cloudflare-mcp
# add -e CLOUDFLARE_API_PASSTHROUGH=full to also allow passthrough writes (see Beyond DNS)
```

Or with Compose, which reads secrets from a gitignored `.env` you create (copy `.env.example`) or from your shell — never from the compose file:

```bash
docker compose up --build
```

Either way the endpoint is at `http://<host>:8787/mcp` (health check at `/healthz`). Put HTTPS in front of the published port and add it to a client per [Remote (HTTP)](#remote-http) above.

## Security notes

The server binds to `127.0.0.1` by default and refuses to start without `CLOUDFLARE_API_TOKEN`. If you bind to any other address without `MCP_AUTH_TOKEN` set, it refuses to start — anyone who can reach the port can edit your DNS — unless you set `ALLOW_UNAUTHENTICATED=true`, which is only appropriate when auth is terminated upstream (e.g. Cloudflare Access). Browser-origin requests are rejected unless from localhost or `ALLOWED_ORIGINS` (DNS-rebinding protection). Tokens are read from the environment, never logged, and never returned by any tool.

On the model-safety side: deletion requires an explicit `confirm=true` argument, updates return before/after states so any change can be reverted, and `cloudflare_export_zone` gives a one-call BIND backup — worth asking your model to run before bulk edits. DNS edits propagate to the real internet; a wrong record can take a site or mail offline, so review what the model proposes before letting it loose on production zones.

The ninth tool, `cloudflare_api_request`, reaches past DNS: by default (`read` mode) it lets the model `GET` any endpoint the configured token can reach — not just DNS — while writes require `CLOUDFLARE_API_PASSTHROUGH=full` plus `confirm=true` (see [Beyond DNS](#beyond-dns-raw-api-passthrough)). The Cloudflare token's own scope is the real boundary here, so keep it narrow — or set `CLOUDFLARE_API_PASSTHROUGH=off` for a strictly DNS-only server.

## Beyond DNS: raw API passthrough

The eight typed tools above only touch DNS. `cloudflare_api_request` is a guarded passthrough that can call **any** Cloudflare v4 API endpoint the configured token is scoped for — zones, cache, Workers, R2, members, tokens, and so on. It exists so one server can use whatever permissions the token holds — reads are available by default, and writes sit behind an explicit opt-in plus per-call confirmation.

It is controlled entirely by one environment variable, `CLOUDFLARE_API_PASSTHROUGH`, read fresh on every call:

| Value | Behaviour |
| --- | --- |
| _unset_ / `read` / anything unrecognized | **`read` — the default.** `GET`/`HEAD` allowed; mutating methods (`POST`/`PUT`/`PATCH`/`DELETE`) refused. Only an exact `full` or `off` changes this, so a typo can never enable writes. |
| `full` | Reads allowed, and mutating methods allowed **only when the call includes `confirm=true`**. |
| `off` | **Disabled.** Every call is refused. Use this for a strictly DNS-only server. |

The tool is compiled in unconditionally and always appears in `tools/list`. By default it serves reads; set `CLOUDFLARE_API_PASSTHROUGH=full` to allow writes, or `=off` to disable it entirely. If you want a strictly DNS-only server, set `=off` and rely on the typed tools above.

Read this first — and especially before setting `full`:

- **The default `read` is scoped by the token, not by DNS.** The model can `GET` anything the token can reach — `/user` (your account email), `/accounts/{id}/members`, audit logs, Workers script metadata, Access/Zero Trust config, API-token metadata, and more. If you want a strictly DNS-only server, set `CLOUDFLARE_API_PASSTHROUGH=off`. The token's own scope is the real boundary — keep it as narrow as the work allows.
- **`full` grants whole-account power to every holder of `MCP_AUTH_TOKEN`.** Authorization on this server is a single shared bearer token for the whole `/mcp` endpoint, with no per-caller identity or per-tool scoping (and it may sit behind an upstream proxy, or run with `ALLOW_UNAUTHENTICATED=true`). `CLOUDFLARE_API_PASSTHROUGH` is one process-wide switch, and the per-request `confirm` flag narrows nothing. So `full` means **anyone who can reach this endpoint gets read/write over the entire Cloudflare account the token permits** — including irreversible actions like `DELETE /zones/{id}` (deletes a zone with all its records and settings), API token creation/revocation, and member/Access changes. If you need graduated trust, run a **separate server instance per trust boundary** — its own `MCP_AUTH_TOKEN`, its own Cloudflare token, its own `CLOUDFLARE_API_PASSTHROUGH` — rather than assuming `confirm` provides caller-level authorization it cannot provide.
- **`confirm=true` is set by the model, not by a human.** It is the model asserting intent in its own tool-call JSON, exactly like `cloudflare_delete_dns_record` — but here the blast radius is the whole account, with no snapshot and no undo. Against the realistic threat (a prompt-injected instruction hidden in content the model reads — a DNS TXT record, a fetched web page, an email — telling it to call this tool with `confirm=true`), the flag offers essentially no protection once `full` is set; it only guards against the model calling a write *by accident*. Treat enabling `full` as equivalent to granting root Cloudflare account access to anything that can influence the model's context.
- **JSON endpoints only.** Non-JSON / binary responses (cert or PEM downloads, raw BIND zone-file exports, Worker script source, other binary assets) are out of scope; use the typed tools or the dashboard for those.

The passthrough never returns or logs the token; host pinning restricts every request to `https://api.cloudflare.com/client/v4/…` (absolute URLs, other hosts, protocol-relative `//host`, userinfo, backslashes, and `..` traversal are all rejected before any network call).

## Workers: secrets and deploys

Two account-scoped Workers tools sit alongside the DNS tools. Both are **off by default** and each has its own operator opt-in (env vars), read fresh on every call, mirroring the passthrough's "operator switch + per-call `confirm`" model. Workers endpoints are account-scoped, so they need an account ID: pass `account_id` per call, set `CLOUDFLARE_ACCOUNT_ID`, or let the tool fall back to the token's sole visible account (it errors and lists the accounts if the token can see more than one).

### `cloudflare_set_worker_secret_from_env`

Sets a Worker secret whose **value is read from this server's own environment**. The security property is that **the secret value never passes through the model**: the model only names *which* allowlisted env var to read, and the value is never included in the tool call, the text output, `structuredContent`, or any log line — on success or on any error path. (`structuredContent` is built from a fixed field list — `account_id`, `script_name`, `secret_name`, `source_env_var` — never by spreading Cloudflare's response, and the tool scrubs any exact occurrence of the value out of a Cloudflare-forwarded error as defense-in-depth.)

It is gated by **two** allowlists, both empty by default (⇒ the tool refuses every call):

| Env var | Purpose |
| --- | --- |
| `CLOUDFLARE_WORKER_SECRET_ENV_ALLOWLIST` | Comma-separated env var **names** the tool may read (e.g. `MY_SERVICE_API_KEY`). Exact, **case-sensitive** match; entries are trimmed. |
| `CLOUDFLARE_WORKER_SECRET_SCRIPT_ALLOWLIST` | Comma-separated Worker script **names** that may *receive* a secret (e.g. `my-worker`). Exact, case-sensitive match. |

A **hard denylist** — `CLOUDFLARE_API_TOKEN`, `MCP_AUTH_TOKEN`, `ALLOW_UNAUTHENTICATED`, `GATEWAY_MASTER_PASSPHRASE`, `ADMIN_PASSWORD` — can **never** be exposed as a secret, even if one is mistakenly added to the env allowlist (a name on both lists is denied). The last two are gateway mode's process-wide trust secrets (the master passphrase decrypts every tenant's stored token; `ADMIN_PASSWORD` is full admin-panel access) and are denied unconditionally. If the named env var is unset or empty, the tool errors without ever printing a value (there is none).

### `cloudflare_deploy_worker`

Version 1.1 adds multi-module bundles and static assets to the existing tool. Old single-script
calls still work. The entrypoint can be supplied as `script`, or included in `modules`:

```json
{
  "script_name": "my-worker",
  "main_module": "index.js",
  "modules": [
    {"name": "index.js", "content_type": "application/javascript+module", "content_base64": "..."},
    {"name": "ssr/chunk.js", "content_type": "application/javascript+module", "content_base64": "..."}
  ],
  "assets": {
    "files": [{"path": "/logo.png", "content_type": "image/png", "content_base64": "..."}],
    "config": {"html_handling": "none"}
  },
  "confirm": true
}
```

Supply **every required asset path**, including unchanged assets, when replacing the asset set.
The server creates the manifest, uploads only the missing buckets, and attaches the completion JWT
to the Worker upload. Session/completion JWTs stay in server memory. If no assets are provided,
existing assets are retained by default (`keep_assets: true`); explicitly use `false` to remove them.
Nested relative module names and binary files are supported. Duplicate names, traversal, invalid
base64 and payloads over 20 MiB decoded are rejected before remote writes. Limits: 256 modules,
1000 assets, 32 MiB authenticated HTTP request body. The transport authenticates before parsing.
The existing deploy opt-in, per-call confirmation and secret-script exclusion remain unchanged.
The tool uploads the Worker only; it does not edit routes, custom domains, DNS or the audience.

A checked Wrangler build can be converted to tool input without loading credentials:

```bash
node scripts/build-worker-payload.mjs /path/to/dist/server /path/to/dist/client my-worker ACCOUNT_ID /tmp/worker-input.json
```

For the existing macOS background service, after pulling the updated source:

```bash
npm ci
npm run build
npm test
launchctl kickstart -k "gui/$(id -u)/com.squarepi.mcp.cloudflare-server"
```

Keep the existing service runner, Keychain credentials and tunnel settings. Refresh the connector's
tool list after the server restarts. This update does not enable deployment if it was disabled.


Uploads/deploys a Worker script via `multipart/form-data` (metadata part + script module part). Deploying a Worker runs arbitrary JavaScript with outbound network egress inside the Cloudflare account, so it is disabled unless the operator sets `CLOUDFLARE_WORKERS_DEPLOY_ENABLE=true` (the exact string; a typo or wrong case never enables it) **and** each call sends `confirm=true`. Do **not** embed secrets in the deployed code — anyone who can read the Worker can read them.

**Separation of duties:** a script listed in `CLOUDFLARE_WORKER_SECRET_SCRIPT_ALLOWLIST` — i.e. one that may *receive* an env-sourced secret — is **refused** by `cloudflare_deploy_worker`. The same Worker can never be both authored by the model here and handed an allowlisted secret. Deploy secret-bearing Workers out-of-band (Cloudflare dashboard or `wrangler`); then set their secrets with `cloudflare_set_worker_secret_from_env`. See [Residual risk](#residual-risk-read-this) below.

The multipart format is verified against Cloudflare's current docs: `PUT /accounts/{account_id}/workers/scripts/{script_name}` with a `metadata` part (`application/json`) plus a script part. For ES modules the metadata is `{ main_module, … }` and the script part (field name = `main_module`) uses `application/javascript+module`; for the service-worker format the metadata is `{ body_part, … }` and the script part uses `application/javascript`. The multipart `Content-Type` boundary is set by the runtime (undici), never by hand.

### Residual risk (read this)

`confirm=true` is set by the **model** in its own tool call — it is **not** a verified human approval, and it provides **no** protection against a model that is itself compromised or prompt-injected. Only the operator opt-ins limit the blast radius:

- **Separation of duties is the structural invariant.** The obvious attack is a model that can both deploy Workers and set secrets: it deploys attacker-authored code, binds an allowlisted secret to it, and lets that Worker exfiltrate the value over its own network egress. This is blocked by making the two capabilities mutually exclusive on any one script:
  - A script listed in `CLOUDFLARE_WORKER_SECRET_SCRIPT_ALLOWLIST` **can receive** an env-sourced secret (via `cloudflare_set_worker_secret_from_env`) but **cannot be deployed** by `cloudflare_deploy_worker` — the deploy tool refuses that script name up front, regardless of `confirm`.
  - A script the model **can deploy** is, by that same refusal, never in the secret allowlist, so it **can never receive** an allowlisted secret.

  Therefore the model can never both author a Worker's code **and** bind an allowlisted secret to it. Operationally this means: deploy secret-bearing Workers **out-of-band** (Cloudflare dashboard or `wrangler`), then use `cloudflare_set_worker_secret_from_env` to set their secrets — a secret only ever lands on code the operator deployed, never on code the model wrote. The **env allowlist** additionally limits *which* secrets exist at all, and the **deploy opt-in** keeps arbitrary-code deployment off unless the operator turns it on.
- The Cloudflare **token scope remains the real boundary.** Keep it as narrow as the work allows: a token without Workers permissions makes both tools inert regardless of the env vars, and a narrow token caps the worst case even if every opt-in is enabled. Treat enabling `CLOUDFLARE_WORKERS_DEPLOY_ENABLE` as equivalent to granting the ability to run arbitrary code within whatever the token permits.

## Gateway mode: per-agent keys + admin panel

Everything above is **single-tenant**: one process, one `CLOUDFLARE_API_TOKEN`, one shared `MCP_AUTH_TOKEN`. **Gateway mode** (`GATEWAY_ENABLE=true`, HTTP transport only) turns the same server into a **multi-tenant** front door: many agents share one process, but each agent authenticates with its **own bearer token** and acts with its **own Cloudflare token**. No agent can see or use another's credentials, and there is no process-wide Cloudflare token at all. A small **localhost-only admin panel** manages the agents and keys.

Two concepts:

- **Key** — a named Cloudflare API token, stored **encrypted at rest** (never in `agents.json`, never returned by any API, never logged). One key can back several agents.
- **Agent** — a bearer-authenticated caller bound to one key. The bearer is 256 random bits; only its `sha256` is persisted, and the plaintext is shown **exactly once** (at creation or rotation).

A request to `/mcp` presents `Authorization: Bearer <agent bearer>`. The server resolves it to an enabled agent (constant-time hash comparison; unknown/disabled → `401`), decrypts that agent's key, and runs the tool call with that token bound to an `AsyncLocalStorage` context — so `apiToken()` **fails closed** to the per-request token and **never** falls back to any global env token.

### Environment variables

| Var | Purpose |
| --- | --- |
| `GATEWAY_ENABLE` | Exactly `true` enables gateway mode (HTTP only). Any other value stays single-tenant. |
| `ADMIN_PORT` | Port for the admin panel, bound to `127.0.0.1` only. Default `8788`. **Never** the `/mcp` port. |
| `ADMIN_PASSWORD` | Password for the admin panel (sent in the `Authorization` header, compared in constant time). If unset, a strong random one is generated and printed **once** to stderr at startup. If you set one shorter than 16 characters, a one-time weakness warning is logged to stderr (never the value itself) — prefer a long random password or leave it unset. |
| `GATEWAY_DATA_DIR` | Directory holding `agents.json` (key/agent metadata, mode `0600`) and, with the file secret store, `secrets.enc.json` + `secrets.salt`. **Required** in gateway mode. The directory itself is tightened to mode `0700` (best-effort) at every startup, so even a pre-existing dir left world-readable by a lax umask is locked down. |
| `GATEWAY_SECRET_STORE` | `file` forces the portable AES-256-GCM encrypted-file backend. Otherwise the macOS login keychain is used when available, falling back to the file store. |
| `GATEWAY_MASTER_PASSPHRASE` | Passphrase for the encrypted-file store; an AES-256 key is derived via `scrypt(N=2¹⁵,r=8,p=1)` with a persisted random 16-byte salt. **Required** whenever the file store is used. |
| `GATEWAY_PUBLIC_URL` | Optional public base URL of this `/mcp` server (e.g. `https://cf.example.com`). Used only to fill in the ready-to-paste connector snippet; a placeholder host is emitted when unset. |

### Secret storage

Keys are encrypted at rest by one of two interchangeable backends, chosen automatically:

- **macOS keychain** (default on macOS): each token is a generic-password item managed by the OS. Residual risk: the `security add-generic-password -w <secret>` CLI passes the value as an argv element, so for the brief life of that child process it is visible in the process table (`ps`) to other processes of the same user. This is minimized (no shell, single short-lived call, never logged) but cannot be eliminated with that CLI. Operators who can't accept the `ps` window should set `GATEWAY_SECRET_STORE=file`.
- **Encrypted file** (`GATEWAY_SECRET_STORE=file`, or non-macOS): AES-256-GCM with a random 12-byte IV per secret and a verified auth tag (tampering throws rather than returning corrupt data). The key is derived from `GATEWAY_MASTER_PASSPHRASE` + a persisted random salt. `secrets.enc.json`, `secrets.salt`, and `agents.json` are all created with mode `0600` at open time (never a post-hoc `chmod`), and the enclosing `GATEWAY_DATA_DIR` is tightened to mode `0700` (best-effort) at startup.

### Running it

```bash
GATEWAY_ENABLE=true \
GATEWAY_SECRET_STORE=file \
GATEWAY_MASTER_PASSPHRASE="a-strong-passphrase" \
GATEWAY_DATA_DIR=/var/lib/cloudflare-mcp \
ADMIN_PORT=8788 \
ADMIN_PASSWORD="$(openssl rand -hex 24)" \
PORT=8787 \
npm start
```

`/mcp` serves the tenants on `PORT` (put HTTPS in front, e.g. a Cloudflare Tunnel). The admin panel is at `http://127.0.0.1:8788` — reachable **only** from the machine itself.

### Per-agent connector flow

1. Open `http://127.0.0.1:<ADMIN_PORT>` on the server machine and unlock with `ADMIN_PASSWORD` (held in the tab's memory only).
2. **Add a key**: give it a name and paste a scoped Cloudflare token (tick *validate* to probe it without echoing it back).
3. **Create an agent** bound to that key. The panel shows the bearer **once** plus a ready-to-paste connector config:

   ```json
   {
     "mcpServers": {
       "cloudflare-<agent>": {
         "url": "https://<your-mcp-host>/mcp",
         "headers": { "Authorization": "Bearer <one-time-bearer>" }
       }
     }
   }
   ```
4. Hand that snippet to the agent's operator. **Disable** or **rotate** the agent at any time; a disabled or rotated bearer stops working immediately.

### Security notes (honest)

- **Admin panel is localhost-only, by binding and by check.** It binds `127.0.0.1` (never `0.0.0.0`), requires `ADMIN_PASSWORD` on every `/api/*` call via the `Authorization` header (not cookies), and refuses any request whose `Host` — or `Origin`, when present — is not loopback (anti DNS-rebinding / anti-CSRF). It is never served on the `/mcp` port. To reach it remotely, tunnel it yourself (e.g. SSH port-forward) — do not expose it.
- **No secret is ever returned or logged.** Not by any admin endpoint, not by any MCP tool. Key secrets live only in the secret store; bearers are stored only as `sha256` and revealed once at mint time.
- **A bearer is account-level power over one key.** Anyone holding an agent's bearer can do whatever that agent's Cloudflare token permits. Scope each Cloudflare token narrowly — the token is still the real blast-radius boundary — and rotate bearers you suspect are exposed.
- **The `security` CLI `ps` window** (keychain backend) is the one residual exposure of a secret to same-user processes; use the file store to avoid it.
- **stdio is single-tenant only.** Over `TRANSPORT=stdio`, gateway mode does not apply and the admin server is not started; setting `GATEWAY_ENABLE=true` with stdio is refused at startup (a local subprocess has one token, selected the single-tenant way).
- **Single-tenant behavior is unchanged.** With `GATEWAY_ENABLE` unset, the server behaves exactly as documented above — same tools, same `MCP_AUTH_TOKEN` auth, same env token.

## Development

```bash
npm run build    # compile TypeScript → dist/
npm start        # run HTTP server
npm test         # unit tests: passthrough guards (SSRF path validator + mode resolver), the Worker-secret env/script allowlist resolvers, the deploy opt-in, the multipart metadata builder, and the gateway crypto/store/agents/admin helpers
npm run smoke    # end-to-end client test against the running server
```

Source layout: `src/index.ts` (transports, auth middleware, gateway wiring), `src/cloudflare.ts` (API client, per-tenant zone resolution, formatting), `src/tools.ts` (tool registrations), `src/gateway/` (multi-tenant mode: `context.ts` request-scoped token, `store.ts` encrypted secret backends, `agents.ts` key/agent metadata, `admin.ts` localhost admin panel).

## License

[MIT](LICENSE)
