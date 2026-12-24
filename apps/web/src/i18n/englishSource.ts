/**
 * The English messages the workspace compares the server's own English with, or shows and saves in English, in whatever
 * language it is read. `[namespace, where the messages sit]`, where a `*` at the end takes every key that starts so.
 * The build packs them in one small file (`englishSource` in `vite.config.ts`), so a reader of another language does
 * not download every English word. A message left out reads all of English the first time it is asked for, and shows its
 * key until then, so list what the workspace saves.
 */
export const ENGLISH_SOURCE: readonly (readonly [namespace: string, path: string])[] = [
  ["common", "status"],
  ["evidence-connectors", "providers.cloudflare"],
  ["evidence-connectors", "providers.netlify"],
  ["evidence-connectors", "providers.supabase"],
  ["evidence-connectors", "providers.vercel"],
  ["incidents-actions-registers", "criteria_critical"],
  ["incidents-actions-registers", "criteria_high"],
  ["incidents-actions-registers", "criteria_medium"],
  ["incidents-actions-registers", "criteria_low"],
  ["incidents-actions-registers", "critical"],
  ["incidents-actions-registers", "high"],
  ["incidents-actions-registers", "medium"],
  ["incidents-actions-registers", "lowSecurityEvent"],
  ["people", "options"],
  ["people", "trainingLessons"],
  ["policies-risks-checks", "policies.profileFill"],
  ["policies-risks-checks", "risks.commonHint"],
  ["policies-risks-checks", "risks.draftsAdded*"],
  ["privacy", "cookies.default*"],
  ["privacy", "hipaa.catalogue"],
  ["security-operations", "permissions.organizationAuditKey"],
  ["security-operations", "permissions.reportingApi"],
  ["security-operations", "permissions.view*"],
  ["security-operations", "probeHints"],
  ["security-operations", "tests.expected"],
  ["security-operations", "vulnerabilities.csv*"],
  ["shell-home", "headline"],
  ["test-titles", "*"],
  ["workspace-admin", "connections"],
  ["workspace-admin", "grants"],
  ["workspace-admin", "migrations.labels"],
  ["workspace-admin", "myWork.setup.detail"],
  ["workspace-admin", "retention.blockerKind"],
  ["workspace-admin", "retention.blockerReasons"],
  ["workspace-admin", "retention.preview"],
];

/** Whether `ENGLISH_SOURCE` holds every English message there is at `path`. */
export function isEnglishSource(namespace: string, path: string): boolean {
  return ENGLISH_SOURCE.some(([listed, at]) => listed === namespace
    && (at.endsWith("*") ? path.startsWith(at.slice(0, -1)) : path === at || path.startsWith(`${at}.`)));
}

type Messages = { [key: string]: string | Messages };

/** The part of the English catalogues that `ENGLISH_SOURCE` names, by namespace. Fails on a path that holds nothing. */
export function pickEnglishSource(read: (namespace: string) => Messages): Record<string, Messages> {
  const picked: Record<string, Messages> = {};
  for (const [namespace, path] of ENGLISH_SOURCE) {
    let from: Messages = read(namespace);
    let to: Messages = (picked[namespace] ??= {});
    const steps = path.split(".");
    const last = steps.pop() ?? "";
    for (const step of steps) {
      // Reviewed: the paths come only from `ENGLISH_SOURCE` above, at build time.
      from = from[step] as Messages; // nosemgrep
      if (typeof from !== "object") throw new Error(`English has no ${namespace}:${path}`);
      to = (to[step] ??= {}) as Messages;
    }
    const keys = Object.keys(from).filter((key) => last.endsWith("*") ? key.startsWith(last.slice(0, -1)) : key === last);
    if (keys.length === 0) throw new Error(`English has no ${namespace}:${path}`);
    for (const key of keys) to[key] = from[key]!;
  }
  return picked;
}
