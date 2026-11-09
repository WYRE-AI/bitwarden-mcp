import { CredentialError, type BitwardenCredentials, type Region, type ValidCredentials } from './types.js';

/**
 * Fixed Bitwarden cloud hosts (https://bitwarden.com/help/public-api/). The
 * region only ever selects one of these entries; no caller-supplied URL is
 * used anywhere, so there is no SSRF surface. Self-hosted is not supported.
 */
export const REGIONS: Readonly<Record<Region, { api: string; identity: string }>> = {
  us: { api: 'https://api.bitwarden.com', identity: 'https://identity.bitwarden.com' },
  eu: { api: 'https://api.bitwarden.eu', identity: 'https://identity.bitwarden.eu' },
};

export const ORG_CLIENT_ID_PREFIX = 'organization.';

const VISIBLE_ASCII = /^[\x21-\x7e]+$/;

/** Unset or blank means us (Bitwarden's default cloud). Anything other than us/eu is refused, and never echoed. */
export function parseRegion(raw: string | undefined): Region {
  const value = (raw ?? '').trim().toLowerCase() || 'us';
  if (value !== 'us' && value !== 'eu') throw new CredentialError('Invalid Bitwarden region. Allowed values: us, eu.');
  return value;
}

/**
 * Accepts only Bitwarden organization API keys (client_id "organization.<id>")
 * for the US or EU cloud. Personal "user." keys cannot call the Public API and
 * are refused up front. Both values are restricted to visible ASCII so they
 * can never inject header lines or form fields. No message here ever includes
 * the secret.
 */
export function validateCredentials(creds: BitwardenCredentials): ValidCredentials {
  if (creds.baseUrl?.trim()) {
    throw new CredentialError(
      'Self-hosted Bitwarden is not supported: this server only talks to Bitwarden cloud (region us or eu). Remove the base URL; no request was made.',
    );
  }
  const clientId = creds.clientId.trim();
  const clientSecret = creds.clientSecret.trim();
  if (!clientId) throw new CredentialError('No Bitwarden organization client_id was provided.');
  if (!clientSecret) throw new CredentialError('No Bitwarden organization client_secret was provided.');
  if (clientId.length > 256 || !VISIBLE_ASCII.test(clientId)) throw new CredentialError('The Bitwarden client_id contains invalid characters.');
  if (!clientId.startsWith(ORG_CLIENT_ID_PREFIX)) {
    throw new CredentialError(
      `This is not a Bitwarden organization API key. The client_id must start with "${ORG_CLIENT_ID_PREFIX}" (Admin Console > Settings > Organization info > View API key); personal "user." keys do not work with the Public API.`,
    );
  }
  if (clientSecret.length > 1024 || !VISIBLE_ASCII.test(clientSecret)) throw new CredentialError('The Bitwarden client_secret contains invalid characters.');
  return { clientId, clientSecret, region: parseRegion(creds.region) };
}
