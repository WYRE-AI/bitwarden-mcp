import { ArgumentError } from './types.js';

/**
 * Validators for the only value kinds the Bitwarden Public API read routes
 * take. Each returns the exact string to put on the wire, or throws an
 * ArgumentError naming the argument. Anything that is not the expected shape
 * (traversal, separators, encoded characters, control characters, query
 * fragments) is rejected rather than escaped.
 */

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** ISO 8601 date or date-time, as ASP.NET binds it into DateTime. */
const ISO_DATE = /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d{1,7})?)?(Z|[+-]\d{2}:\d{2})?)?$/;

/** Bitwarden PolicyType enum (bitwarden/server src/Core/AdminConsole/Enums/PolicyType.cs). */
export const POLICY_TYPES: Readonly<Record<number, string>> = {
  0: 'TwoFactorAuthentication',
  1: 'MasterPassword',
  2: 'PasswordGenerator',
  3: 'SingleOrg',
  4: 'RequireSso',
  5: 'OrganizationDataOwnership',
  6: 'DisableSend',
  7: 'SendOptions',
  8: 'ResetPassword',
  9: 'MaximumVaultTimeout',
  10: 'DisablePersonalVaultExport',
  11: 'ActivateAutofill',
  12: 'AutomaticAppLogIn',
  13: 'FreeFamiliesSponsorshipPolicy',
  14: 'RemoveUnlockWithPin',
  15: 'RestrictedItemTypesPolicy',
  16: 'UriMatchDefaults',
  17: 'AutotypeDefaultSetting',
  18: 'AutomaticUserConfirmation',
  19: 'BlockClaimedDomainAccountCreation',
  20: 'OrganizationUserNotification',
  21: 'SendControls',
  22: 'FillAssist',
  23: 'AutotypeGaPolicy',
};

export const MAX_CURSOR = 4096;

export function guid(value: unknown, key: string): string {
  const s = typeof value === 'string' ? value.trim() : '';
  if (!GUID.test(s)) throw new ArgumentError(`Invalid "${key}": must be a GUID such as 3f2504e0-4f89-41d3-9a0c-0305e82c3301.`);
  return s;
}

export function isoDate(value: unknown, key: string): string {
  const s = typeof value === 'string' ? value.trim() : '';
  if (!ISO_DATE.test(s) || Number.isNaN(Date.parse(s))) {
    throw new ArgumentError(`Invalid "${key}": must be an ISO 8601 date or date-time, e.g. 2026-10-01 or 2026-10-01T00:00:00Z.`);
  }
  return s;
}

export function policyType(value: unknown, key: string): string {
  const s = typeof value === 'number' ? String(value) : typeof value === 'string' ? value.trim() : '';
  if (!/^\d{1,2}$/.test(s) || !(Number(s) in POLICY_TYPES)) {
    throw new ArgumentError(`Invalid "${key}": must be a Bitwarden PolicyType integer 0-${Object.keys(POLICY_TYPES).length - 1}.`);
  }
  return String(Number(s));
}

/** Opaque continuation token from a previous response: passed back verbatim (URL-encoded by URLSearchParams). */
export function cursor(value: unknown, key: string): string {
  // eslint-disable-next-line no-control-regex
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_CURSOR || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new ArgumentError(`Invalid "${key}": pass the continuationToken from the previous response unchanged (1-${MAX_CURSOR} characters).`);
  }
  return value;
}
