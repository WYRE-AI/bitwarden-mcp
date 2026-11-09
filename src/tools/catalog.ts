/**
 * The 12 Bitwarden Public API read endpoints this server exposes, one tool
 * each, all GET and all read tier. Routes are verified against the official
 * controllers in bitwarden/server (src/Api/AdminConsole/Public/Controllers,
 * src/Api/Dirt/Public/Controllers/EventsController.cs,
 * src/Api/Billing/Public/Controllers/OrganizationController.cs).
 *
 * Deliberately NOT wrapped (write/delete routes on the same API key):
 * POST/PUT/DELETE /public/members..., /public/groups..., /public/collections/{id},
 * PUT /public/policies/{type}, PUT /public/organization/subscription,
 * POST /public/organization/import.
 */
import { POLICY_TYPES } from '../validate.js';
import { endpointTool, type Endpoint, type Param } from './endpoint.js';
import type { ToolDef } from './types.js';

const FULL_LIST = 'Returns the full list in one response ({object: "list", data: [...]}); the API does not paginate it.';

const memberId: Param = { kind: 'guid', description: 'Organization member ID (GUID), from bitwarden_members_list.' };
const groupId: Param = { kind: 'guid', description: 'Group ID (GUID), from bitwarden_groups_list.' };

const POLICY_TYPE_LIST = Object.entries(POLICY_TYPES)
  .map(([n, name]) => `${n}=${name}`)
  .join(', ');

const ENDPOINTS: Endpoint[] = [
  {
    name: 'bitwarden_members_list',
    description: `List every member of the Bitwarden organization with role (type: 0 Owner, 1 Admin, 2 User, 4 Custom), status (-1 Revoked, 0 Invited, 1 Accepted, 2 Confirmed, 3 Staged), twoFactorEnabled, email, externalId and collection access. Use it to audit who has access and who lacks 2FA. ${FULL_LIST}`,
    path: '/public/members',
  },
  {
    name: 'bitwarden_members_get',
    description: "Get one organization member's details, including role, status, 2FA and the collections they can access.",
    path: '/public/members/{memberId}',
    pathParams: { memberId },
  },
  {
    name: 'bitwarden_members_list_group_ids',
    description: 'List the IDs of the groups an organization member belongs to.',
    path: '/public/members/{memberId}/group-ids',
    pathParams: { memberId },
  },
  {
    name: 'bitwarden_groups_list',
    description: `List every group in the organization with its collection access. ${FULL_LIST}`,
    path: '/public/groups',
  },
  {
    name: 'bitwarden_groups_get',
    description: "Get one group's details and the collections it can access.",
    path: '/public/groups/{groupId}',
    pathParams: { groupId },
  },
  {
    name: 'bitwarden_groups_list_member_ids',
    description: 'List the member IDs in a group.',
    path: '/public/groups/{groupId}/member-ids',
    pathParams: { groupId },
  },
  {
    name: 'bitwarden_collections_list',
    description: `List the organization's collections (shared vault folders) and their group access. Metadata only: this API never returns vault items, passwords or other secrets. ${FULL_LIST}`,
    path: '/public/collections',
  },
  {
    name: 'bitwarden_collections_get',
    description: "Get one collection's details and group assignments. Metadata only: never returns vault items, passwords or other secrets.",
    path: '/public/collections/{collectionId}',
    pathParams: { collectionId: { kind: 'guid', description: 'Collection ID (GUID), from bitwarden_collections_list.' } },
  },
  {
    name: 'bitwarden_policies_list',
    description: `List the organization's security policies (2FA required, master password rules, single org, vault timeout, and so on) with enabled flag and settings. Use it for compliance posture checks. ${FULL_LIST}`,
    path: '/public/policies',
  },
  {
    name: 'bitwarden_policies_get',
    description: 'Get one organization policy by type. Answers 404 when that policy has never been configured.',
    path: '/public/policies/{policyType}',
    pathParams: { policyType: { kind: 'policyType', description: `PolicyType integer: ${POLICY_TYPE_LIST}.` } },
  },
  {
    name: 'bitwarden_events_list',
    description:
      "Read the organization's audit event log (logins, item access, member and policy changes). With no dates it returns the last 30 days; ranges over 367 days are rejected by Bitwarden. Paged: pass the response's continuationToken back to get the next page, until it is null; this tool never pages automatically. Filter by at most one of actingUserId, itemId, secretId, projectId. Events contain personal data (emails, IP addresses, device info): handle the output accordingly.",
    path: '/public/events',
    query: {
      start: { kind: 'datetime', description: 'Start of the range (ISO 8601, e.g. 2026-10-01 or 2026-10-01T00:00:00Z). Defaults to 30 days before end.' },
      end: { kind: 'datetime', description: 'End of the range (ISO 8601). Defaults to now.' },
      actingUserId: { kind: 'guid', description: 'Only events performed by this user ID (GUID).' },
      itemId: { kind: 'guid', description: 'Only events about this vault item ID (GUID).' },
      secretId: { kind: 'guid', description: 'Only events about this Secrets Manager secret ID (GUID).' },
      projectId: { kind: 'guid', description: 'Only events about this Secrets Manager project ID (GUID).' },
      continuationToken: { kind: 'cursor', description: 'Cursor: the continuationToken from the previous page, passed back unchanged. Omit for the first page.' },
    },
    exclusive: ['actingUserId', 'itemId', 'secretId', 'projectId'],
  },
  {
    name: 'bitwarden_subscription_get',
    description:
      "Get the organization's subscription: Password Manager seats, max autoscale seats and storage, plus Secrets Manager seats and service accounts. Use it for license reconciliation and billing.",
    path: '/public/organization/subscription',
  },
];

export const CATALOG_TOOLS: ToolDef[] = ENDPOINTS.map(endpointTool);
