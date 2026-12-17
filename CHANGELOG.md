# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Released versions are appended by semantic-release from Conventional Commits.

## [Unreleased]

### Fixed

- JWT redaction runs in linear time. The previous pattern was quadratic on runs such as `-eyJ-eyJ…`: a 256K-character field took about 17 seconds and blocked the event loop. A 4M-character field now takes about 10 ms.
- JWTs glued to preceding text (`abc<jwt>`) or to the previous token's signature (`<jwt><jwt>`) are now fully redacted.
- An oversized list page now drops `data` items from the end and keeps `continuationToken` whole, instead of cutting the JSON text (which could cut the cursor). If not even the first item fits, the page returns an empty `data` and a clearly marked text cut of that item in `first_item_truncated`.
- An unparseable HTTP request target (e.g. `//h:99999/`) now gets a 400 response. It used to cause an unhandled promise rejection, which can end the process.

### Added

- Read-only MCP server for the Bitwarden Public (Organization) API (WYREAI-436): stdio and stateless streamable HTTP (Conduit gateway) transports.
- 12 read-tier tools, one per Public API read endpoint: members (list, get, group IDs), groups (list, get, member IDs), collections (list, get), policies (list, get by PolicyType), event log, and organization subscription.
- OAuth2 client_credentials exchange (`scope=api.organization`) against the region's identity host, with an in-memory token cache, refresh 60 seconds before expiry, and one refresh-and-retry on a 401.
- US and EU cloud regions (`BITWARDEN_REGION` / `X-Bitwarden-Region`).
- `bitwarden_events_list` passes `continuationToken` through and returns the next one unchanged; no automatic paging. At most one of `actingUserId`, `itemId`, `secretId`, `projectId` is accepted.
- Vendor errors surface as tool errors with HTTP status, hint, Bitwarden's message and validation errors, and request ID when present; 429 includes `Retry-After` and the rate-limit reset time.

### Security


- Bump vite to 7.3.8 (via lockfile refresh) to fix CVE-2026-140097 / GHSA-p4f5-76q4-ffq7 in the dev server (WYREAI-2194).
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

### Changed

- Release images are now signed with cosign keyless signing (Sigstore, GitHub OIDC), by digest. The release workflow pin moves to `WYRE-AI/reusable-workflows@4c8ca03`, and the caller grants `actions: read` where it was missing. See "Verifying the image" in the README.

