# Bitwarden MCP Server

A read-only [Model Context Protocol](https://modelcontextprotocol.io) server for the [Bitwarden Public (Organization) API](https://bitwarden.com/help/public-api/). It gives an MSP the admin view of a client's Bitwarden organization: who is a member, which groups and collections exist, which security policies are on, what happened (event log), and how many seats are licensed.

Every tool is a `GET` against a fixed Bitwarden cloud host. Nothing here can invite, change, revoke, or delete anything, and nothing here can read vault items or passwords (the Public API does not expose them).

## Why not the official Bitwarden MCP server?

[`bitwarden/mcp-server`](https://github.com/bitwarden/mcp-server) is stdio-only and its README says it "is designed exclusively for local use and must never be hosted publicly or exposed over a network". Its vault tools also need a user's unlocked `BW_SESSION`, and it bundles write and delete admin tools. This server is a thin read-only alternative built for a multi-tenant gateway.

## Tools

| # | Tool | Endpoint |
| --- | --- | --- |
| 1 | `bitwarden_members_list` | `GET /public/members` |
| 2 | `bitwarden_members_get` | `GET /public/members/{memberId}` |
| 3 | `bitwarden_members_list_group_ids` | `GET /public/members/{memberId}/group-ids` |
| 4 | `bitwarden_groups_list` | `GET /public/groups` |
| 5 | `bitwarden_groups_get` | `GET /public/groups/{groupId}` |
| 6 | `bitwarden_groups_list_member_ids` | `GET /public/groups/{groupId}/member-ids` |
| 7 | `bitwarden_collections_list` | `GET /public/collections` (metadata only) |
| 8 | `bitwarden_collections_get` | `GET /public/collections/{collectionId}` |
| 9 | `bitwarden_policies_list` | `GET /public/policies` |
| 10 | `bitwarden_policies_get` | `GET /public/policies/{policyType}` (PolicyType integer 0-23) |
| 11 | `bitwarden_events_list` | `GET /public/events` |
| 12 | `bitwarden_subscription_get` | `GET /public/organization/subscription` |

The whole catalog is one table in [`src/tools/catalog.ts`](src/tools/catalog.ts). Routes were checked against the official controllers in `bitwarden/server`.

**Not wrapped, on purpose.** The same API key can also invite, update, revoke, restore, and remove members; create, update, and delete groups and collections; change policies (for example, turn off required 2FA); change billed seats; and bulk-import members. None of those routes exist in this server.

**Pagination.** Members, groups, collections, and policies come back as one full list (`{object: "list", data, continuationToken: null}`); the API does not page them. `bitwarden_events_list` takes the vendor's `continuationToken` and returns the next one unchanged; the server never pages automatically. With no dates the event log covers the last 30 days, and Bitwarden rejects ranges over 367 days.

**Parameters.** IDs must be GUIDs and are percent-encoded into the path; anything else (traversal, separators, encoded characters) is refused before any request. Event filters keep the vendor's names (`start`, `end`, `actingUserId`, `itemId`, `secretId`, `projectId`, `continuationToken`); at most one of the four ID filters may be given, because Bitwarden would silently ignore the others. No read route takes an array parameter.

**Errors.** Vendor errors come back as tool errors (`isError: true`) with the HTTP status, a hint, Bitwarden's `message` and validation `errors`, and a request ID when the response has an `x-request-id` or `request-id` header. A 429 includes `Retry-After` and `x-rate-limit-reset`.

**Personal data.** Event logs and member lists contain emails, IP addresses, and device details.

## Authentication

The Public API uses an **organization API key**: a `client_id` that starts with `organization.` and a `client_secret`. Only an organization owner can view or rotate it (Admin Console > Settings > Organization info > View API key), and only Teams and Enterprise organizations have the Public API. Personal `user.` keys are refused before any request.

The server exchanges the key for a 1-hour bearer token (`POST {identity}/connect/token`, `grant_type=client_credentials`, `scope=api.organization`), caches it, refreshes it 60 seconds before expiry, and on a 401 refreshes and retries once. The cache key is a SHA-256 of (region, client_id, client_secret), so a token is never reused for a caller who knows only another tenant's `client_id`.

| Region | API | Identity |
| --- | --- | --- |
| `us` (default) | `https://api.bitwarden.com` | `https://identity.bitwarden.com` |
| `eu` | `https://api.bitwarden.eu` | `https://identity.bitwarden.eu` |

Self-hosted Bitwarden is **not supported**. A base URL (the `X-Bitwarden-Base-Url` header) is refused with a clear error and no request is made, so a self-hosted key is never sent to Bitwarden cloud.

| Mode | Where credentials come from |
| --- | --- |
| stdio | `BITWARDEN_CLIENT_ID`, `BITWARDEN_CLIENT_SECRET`, `BITWARDEN_REGION` |
| HTTP, `AUTH_MODE=env` | The same env vars (startup refuses a missing or unusable key or region) |
| HTTP, `AUTH_MODE=gateway` (container default) | **Only** the request headers `X-Bitwarden-Client-Id`, `X-Bitwarden-Client-Secret`, and optionally `X-Bitwarden-Region` (`us`/`eu`). The environment is never read, and the process stays locked to gateway mode once started. Without both key headers `/mcp` answers 401. |

Every API request sends exactly `authorization: Bearer <token>`, `accept: application/json`, and `user-agent: bitwarden-mcp/<version>`.

## Tool tiers

All tools are tier `read`, and `read` is the default (`BITWARDEN_TOOL_TIERS=read`). Conduit's `X-Conduit-Tool-Tiers` header can only narrow the set, and a present-but-empty (or non-`read`) header exposes zero tools.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `BITWARDEN_CLIENT_ID` | unset | Organization `client_id` for stdio and `AUTH_MODE=env`. Ignored in gateway mode. |
| `BITWARDEN_CLIENT_SECRET` | unset | Organization `client_secret`. Ignored in gateway mode. Never logged. |
| `BITWARDEN_REGION` | `us` | `us` or `eu`. Ignored in gateway mode. |
| `BITWARDEN_TOOL_TIERS` | `read` | Comma-separated tiers. Only `read` is valid. |
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http`. The image sets `http`. |
| `AUTH_MODE` | `env` | `env` or `gateway`. The image sets `gateway`. |
| `MCP_HTTP_HOST` | `127.0.0.1` | HTTP bind address. The image sets `0.0.0.0`. |
| `MCP_HTTP_PORT` | `8080` | HTTP port. |
| `MCP_ALLOWED_HOSTS` | unset | Optional `Host` header allowlist for `/mcp`. |
| `CONDUIT_S2S_SECRET` | unset | Required for HTTP. 32+ characters, not a placeholder (`openssl rand -hex 32`). Never logged. |
| `MCP_ALLOW_INSECURE_DEV` | unset | `1` = local development without S2S; binds 127.0.0.1 only. |
| `BITWARDEN_REQUEST_TIMEOUT_MS` | `30000` | Upstream request timeout (max 120000). |
| `BITWARDEN_MAX_RESPONSE_CHARS` | `60000` | Tool output cap (redacted first, then truncated; list pages drop items from the end and keep `continuationToken`). |
| `BITWARDEN_MAX_UPSTREAM_BYTES` | `4194304` (4 MiB) | Upstream body cap, enforced while streaming (max 128 MiB). |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. Logs go to stderr and are redacted. |

See [`.env.example`](.env.example).

## Running

### stdio

```bash
npm ci --ignore-scripts && npm run build
BITWARDEN_CLIENT_ID=organization.... BITWARDEN_CLIENT_SECRET=... node dist/index.js
```

### HTTP behind the Conduit gateway

```bash
export CONDUIT_S2S_SECRET="$(openssl rand -hex 32)"
docker compose up --build
```

`GET /health` is unauthenticated liveness only and reads no credentials. `POST /mcp` requires a valid `X-Gateway-S2S` header and, in gateway mode, the `X-Bitwarden-Client-Id` and `X-Bitwarden-Client-Secret` headers.

## Security

- Fixed upstream hosts per region; no base-URL override exists. Every built URL is checked to stay on the region's API origin at the expected `/public/...` path.
- Redirects are never followed on the token or API request; any 3xx is an error.
- Only `organization.` keys are accepted; key values are restricted to visible ASCII.
- The client secret is redacted from tool output, tool errors, and logs by exact match (env and per-request gateway secret). Bearer tokens and JWTs are redacted by pattern, in linear time. Unexpected internal errors are reported generically.
- HTTP fails closed without a real `CONDUIT_S2S_SECRET`; S2S verification is the fleet's shared `s2s-verify.ts`.
- Only arguments declared in a tool's schema reach the handler.
- If an organization API key is exposed, the organization owner should rotate it under Admin Console > Settings > Organization info. The key's scope (`api.organization`) is full organization admin; there is no read-only scope.

## Development

```bash
npm ci --ignore-scripts
npm run build
npm test
npm run lint
npm run lint:destructive
npm run typecheck
npm run smoke
```

Tests mock `fetch`; nothing calls a Bitwarden host. `npm run smoke` starts the built stdio server and checks the 12-tool read-only surface, personal-key refusal, and traversal refusal without any network call.

## Verifying the image

Release images on `ghcr.io/wyre-ai/bitwarden-mcp` are signed with
[cosign](https://docs.sigstore.dev/cosign/overview/) keyless signing (Sigstore,
GitHub OIDC) by the shared
[release workflow](https://github.com/WYRE-AI/reusable-workflows#verifying-the-image).
Releases published before signing was turned on are not signed.

**cosign v3 or later is required.** Images are signed with cosign v3, which uses
the new Sigstore bundle format; cosign v2 does not find the signature.

Resolve the tag to a digest, then verify the digest:

```bash
IMAGE=ghcr.io/wyre-ai/bitwarden-mcp
DIGEST=$(docker buildx imagetools inspect "$IMAGE:latest" --format '{{json .Manifest.Digest}}' | tr -d '"')

cosign verify "$IMAGE@$DIGEST" \
  --certificate-identity-regexp '^https://github\.com/WYRE-AI/reusable-workflows/\.github/workflows/mcp-server-release\.yml@.+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository WYRE-AI/bitwarden-mcp \
  --certificate-github-workflow-ref refs/heads/main \
  --certificate-github-workflow-trigger push
```

Deploy by the `@sha256:...` digest, not a tag. Each release's workflow summary
prints the digest and this command with the values filled in.

## License

[Apache-2.0](LICENSE)
