/** Bitwarden cloud regions this server talks to. Each maps to fixed hosts (auth.ts). */
export type Region = 'us' | 'eu';

/**
 * A Bitwarden organization API key as it arrives (env or gateway headers),
 * before validation. `baseUrl` exists only so a self-hosted request can be
 * refused explicitly; it is never used to build a URL.
 */
export interface BitwardenCredentials {
  clientId: string;
  clientSecret: string;
  region?: string;
  baseUrl?: string;
}

/** Credentials after validateCredentials(): an `organization.` key and a known region. */
export interface ValidCredentials {
  clientId: string;
  clientSecret: string;
  region: Region;
}

/** Caller-supplied arguments failed validation. Never reaches Bitwarden. */
export class ArgumentError extends Error {}

/** The API key or region is missing, malformed, or unsupported. Messages never contain the secret. */
export class CredentialError extends Error {}

/** Any non-2xx, redirect, oversized, malformed, or unreachable upstream response (token or API). */
export class BitwardenApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly requestId?: string,
  ) {
    super(message);
  }
}
