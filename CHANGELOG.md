# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Released versions are appended by semantic-release from Conventional Commits.

## [Unreleased]

### Added

- Read-only MCP server for the Bitwarden Public (Organization) API (WYREAI-436): stdio and stateless streamable HTTP (Conduit gateway) transports.
- 12 read-tier tools, one per Public API read endpoint: members (list, get, group IDs), groups (list, get, member IDs), collections (list, get), policies (list, get by PolicyType), event log, and organization subscription.
- OAuth2 client_credentials exchange (`scope=api.organization`) against the region's identity host, with an in-memory token cache, refresh 60 seconds before expiry, and one refresh-and-retry on a 401.
- US and EU cloud regions (`BITWARDEN_REGION` / `X-Bitwarden-Region`).
- `bitwarden_events_list` passes `continuationToken` through and returns the next one unchanged; no automatic paging. At most one of `actingUserId`, `itemId`, `secretId`, `projectId` is accepted.
- Vendor errors surface as tool errors with HTTP status, hint, Bitwarden's message and validation errors, and request ID when present; 429 includes `Retry-After` and the rate-limit reset time.

### Security

- Fixed upstream hosts per region; no base-URL setting or field exists. `X-Bitwarden-Base-Url` (self-hosted) is refused before any request, so a key is never sent to the wrong host. Built URLs are checked to stay on the region's API origin and path.
- Path IDs must be GUIDs and are percent-encoded; traversal, separators, encoded characters, and control characters are refused. `policyType` must be a known PolicyType integer.
- Redirects are never followed (`redirect: "manual"`; any 3xx is an error) on both the token and API requests.
- Only `organization.` client IDs are accepted; personal `user.` keys are refused with a clear error before any request.
- The token cache key is a SHA-256 of (region, client_id, client_secret), so knowing another tenant's `client_id` never yields their cached token.
- Gateway mode (`AUTH_MODE=gateway`) reads credentials only from `X-Bitwarden-Client-Id`, `X-Bitwarden-Client-Secret`, and `X-Bitwarden-Region`, never from the environment; the process is locked to gateway mode once the HTTP server starts.
- The client secret is redacted from tool output, tool errors, and logs (exact match on the env and per-request secret); bearer tokens and JWTs are redacted by pattern.
- Upstream bodies are capped at 4 MiB by default (`BITWARDEN_MAX_UPSTREAM_BYTES`).
- CI installs dependencies with `npm ci --ignore-scripts`, and checkouts use `persist-credentials: false`.
- HTTP transport keeps the fleet contract: `X-Gateway-S2S` verification, fail-closed `CONDUIT_S2S_SECRET` (32+ characters, no placeholders), `X-Conduit-Tool-Tiers` can only narrow the tool set (empty header = zero tools), 1 MiB request cap.
