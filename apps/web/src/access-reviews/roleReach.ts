import knownRoles from "./role-reach.json";
import type { AccessReview, AccessReviewAccount } from "./transport";

/**
 * How far a role reaches: `high` where the system's own role model says it can change everything or who has access,
 * `usual` where it names a role that cannot, and `unknown` where a name is all there is (a group, a custom role, a
 * pasted list). A name is never called high for words such as "admin": "Read-only administrators" would count as high.
 */
export type RoleReach = "high" | "usual" | "unknown";

/**
 * The names each connector reports whose reach is known; every other system reports group or project names only. The
 * server reads the same file for the list of accounts under People. Where the names come from:
 * - Entra: the built-in roles Microsoft labels as privileged, by their names in
 *   learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference (read 22 December 2026).
 * - Sentry: docs.sentry.io/accounts/membership. An "admin" cannot change members or settings, but can remove projects.
 * - Zendesk also reports "agent" for the custom roles of its Enterprise plans, which can hold admin permissions.
 * - Anthropic: platform.claude.com/docs/en/manage-claude/admin-api. Only an admin manages users.
 * - Doppler: docs.doppler.com/docs/workplace-team. Owners and admins have every project and environment.
 * - Google Cloud: the basic roles, and the Resource Manager and Security Admin roles that set allow policies, in
 *   docs.cloud.google.com/iam/docs/roles-overview and /iam/docs/roles-permissions/resourcemanager.
 * - Azure: the built-in roles Microsoft lists as privileged, in
 *   learn.microsoft.com/azure/role-based-access-control/built-in-roles/privileged.
 */
const KNOWN_ROLES: Readonly<Record<string, { high: readonly string[]; usual: readonly string[] }>> = knownRoles;

/** This workspace's own roles; a custom role follows them behind a marker and its reach is not known here. */
const WORKSPACE_ROLES = {
  high: ["Administrator"],
  usual: ["Compliance manager", "Control owner", "Contributor", "Approver", "Reviewer", "Tester", "Participant"],
};
const CUSTOM_ROLE = ", custom: ";

export function roleReach(account: AccessReviewAccount, source: AccessReview["source"]): RoleReach {
  const isWorkspace = source === "workspace_members" && !account.serviceAccount;
  const known = isWorkspace ? WORKSPACE_ROLES : account.provider ? KNOWN_ROLES[account.provider] : undefined;
  const names = isWorkspace
    ? (account.role ?? "").split(CUSTOM_ROLE)[0]!.split(", ").filter(Boolean)
    : [account.role, ...(account.groups ?? [])].filter((name): name is string => Boolean(name));
  if (!known || names.length === 0) return "unknown";
  if (names.some((name) => known.high.includes(name))) return "high";
  if (isWorkspace && account.role?.includes(CUSTOM_ROLE)) return "unknown";
  return names.every((name) => known.usual.includes(name)) ? "usual" : "unknown";
}

/**
 * Words a name carries when its role may reach far, in the app's languages. They settle nothing about the role, and an
 * account they catch by mistake is only decided on its own.
 */
const FAR_REACHING_WORDS = new RegExp([
  "adm[iİ]n", "amministrat", "verwalter", "beheer", "yönet", "管理",
  "owner", "eigent[üu]mer", "inhaber", "besitzer", "propri[eé]t", "propiet", "eigenaar", "\\bdono\\b", "sahi[pb]", "オーナー", "所有者",
  "privil[eé]g", "bevoorrecht", "ayrıcalık", "特権",
  "power[-_ ]?user", "s[uü]per[-_ ]?(user|usu|util|utente|gebruiker|kullanıcı)", "スーパーユーザー",
  "full[-_ ]?(access|control)", "vollzugriff", "acceso total", "acc[eè]s complet", "accesso completo", "acesso total",
  "volledige toegang", "tam erişim", "フルアクセス",
  "root", "sudo", "wheel", "break[-_ ]?glass",
].join("|"), "i");

/**
 * Whether a role whose reach is unknown reads like one that can change everything, such as an AWS group "admins". The
 * screen never says so, because a name proves nothing: it only keeps the account out of a decision for several. A
 * custom role of this workspace can hold any permission, whatever its name.
 */
export function mayReachFar(account: AccessReviewAccount, source: AccessReview["source"]): boolean {
  return roleReach(account, source) === "unknown"
    && [account.role, ...(account.groups ?? [])].some((name) => name != null
      && (FAR_REACHING_WORDS.test(name) || (source === "workspace_members" && name.includes(CUSTOM_ROLE))));
}
