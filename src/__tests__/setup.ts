import { afterEach } from 'vitest';
import { resetTokenCache } from '../token.js';

// Never let a developer's real credentials or mode leak into the suite.
for (const key of ['BITWARDEN_CLIENT_ID', 'BITWARDEN_CLIENT_SECRET', 'BITWARDEN_REGION', 'AUTH_MODE', 'BITWARDEN_TOOL_TIERS', 'CONDUIT_S2S_SECRET']) {
  delete process.env[key];
}

// Tokens are cached per process; every test starts with an empty cache.
afterEach(() => resetTokenCache());
