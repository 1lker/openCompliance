import type { AccessReview, AccessReviewAccount } from "./transport";

/**
 * How far a role reaches: `high` where the system's own role model says it can change everything or who has access,
 * `usual` where it names a role that cannot, and `unknown` where a name is all there is (a group, a custom role, a
 * pasted list). A name is never called high for words such as "admin": "Read-only administrators" would count as high.
 */
export type RoleReach = "high" | "usual" | "unknown";

/**
 * The Microsoft Entra built-in roles Microsoft labels as privileged, by their names in
 * learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference (read 22 December 2026).
 */
const ENTRA_PRIVILEGED = [
  "Agent ID Administrator", "AI Administrator", "AI Reader", "Application Administrator", "Application Developer",
  "Attribute Provisioning Administrator", "Attribute Provisioning Reader", "Authentication Administrator",
  "Authentication Extensibility Administrator", "Authentication Extensibility Password Administrator",
  "B2C IEF Keyset Administrator", "Cloud Application Administrator", "Cloud Device Administrator",
  "Conditional Access Administrator", "Directory Writers", "Domain Name Administrator", "Entra SOC Identity Responder",
  "External Identity Provider Administrator", "Global Administrator", "Global Reader", "Helpdesk Administrator",
  "Hybrid Identity Administrator", "Identity Governance Administrator", "Intune Administrator",
  "Lifecycle Workflows Administrator", "Partner Tier1 Support", "Partner Tier2 Support", "Password Administrator",
  "Privileged Authentication Administrator", "Privileged Role Administrator", "Security Administrator",
  "Security Operator", "Security Reader", "Tenant Governance Administrator", "User Administrator",
] as const;

/** The names each connector reports whose reach is known; every other system reports group or project names only. */
const KNOWN_ROLES: Readonly<Record<string, { high: readonly string[]; usual: readonly string[] }>> = {
  github: { high: ["Owner"], usual: ["Member", "Outside collaborator"] },
  google_workspace: { high: ["Super admin"], usual: ["User"] },
  slack: { high: ["Owner", "Admin"], usual: ["Member"] },
  // docs.sentry.io/accounts/membership: an "admin" cannot change members or settings, but can remove projects.
  sentry: { high: ["owner", "manager"], usual: ["member", "billing"] },
  // Zendesk also reports "agent" for the custom roles of its Enterprise plans, which can hold admin permissions.
  zendesk: { high: ["admin"], usual: [] },
  // platform.claude.com/docs/en/manage-claude/admin-api: only an admin manages users.
  anthropic: { high: ["admin"], usual: ["user", "claude_code_user", "developer", "billing"] },
  // docs.doppler.com/docs/workplace-team: owners and admins have every project and environment.
  doppler: { high: ["owner", "admin"], usual: ["collaborator"] },
  entra: { high: ENTRA_PRIVILEGED, usual: ["Member", "Guest"] },
};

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
