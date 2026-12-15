import type { Page } from "@playwright/test";
import type { WorkspaceAccess } from "../../src/api";
import type {
  DigestCadence, MyChoice, NotificationCategory, NotificationChoice, WorkspaceDefault,
} from "../../src/notifications/choicesTransport";

const productDefaults: Record<NotificationCategory, NotificationChoice> = {
  assignments: "immediate",
  approvals: "immediate",
  due_reminders: "immediate",
  auditor_follow_ups: "immediate",
  failed_checks: "digest",
  connector_health: "immediate",
  engagement_access: "immediate",
};

/** The kinds of events each role is asked about, as the API lists them for a fully privileged operator. */
const roleCategories: Record<WorkspaceAccess["role"], NotificationCategory[]> = {
  operator: ["assignments", "approvals", "due_reminders", "auditor_follow_ups", "failed_checks", "connector_health"],
  reviewer: ["due_reminders", "auditor_follow_ups", "engagement_access"],
  tester: ["assignments", "due_reminders"],
  participant: ["assignments", "due_reminders"],
};

export type NotificationChoicesMock = {
  /** Every PUT body, in order, with the path it went to. */
  saved: { path: string; body: unknown }[];
};

/**
 * Answers Settings, Notifications' own reads: the signed-in member's choices and, for administrators, the
 * workspace defaults. Saves are echoed back, as the API does, so the page shows what was chosen.
 */
export async function mockNotificationChoices(
  page: Page,
  access: () => WorkspaceAccess | null,
  options: { emailConfigured?: boolean } = {},
): Promise<NotificationChoicesMock> {
  const mock: NotificationChoicesMock = { saved: [] };
  const chosen = new Map<NotificationCategory, NotificationChoice>();
  const defaults = new Map<NotificationCategory, NotificationChoice>();
  const chosenInApp = new Map<NotificationCategory, boolean>();
  const defaultsInApp = new Map<NotificationCategory, boolean>();
  let digest: DigestCadence = "daily";

  const mine = (current: WorkspaceAccess) => ({
    access: current,
    categories: roleCategories[current.role].map((category): MyChoice => {
      const defaultChoice = defaults.get(category) ?? productDefaults[category];
      const own = chosen.get(category);
      const defaultInApp = defaultsInApp.get(category) ?? true;
      return {
        category,
        choice: own ?? defaultChoice,
        source: own ? "member" : defaults.has(category) ? "workspace" : "role",
        defaultChoice,
        inApp: chosenInApp.get(category) ?? defaultInApp,
        defaultInApp,
      };
    }),
    digest,
    digestHourUtc: 8,
    weeklyDigestDay: 1,
    emailConfigured: options.emailConfigured ?? true,
    hasContactEmail: true,
  });
  const workspaceDefaults = (current: WorkspaceAccess) => ({
    access: current,
    categories: (Object.keys(productDefaults) as NotificationCategory[]).map((category): WorkspaceDefault => ({
      category,
      choice: defaults.get(category) ?? productDefaults[category],
      productDefault: productDefaults[category],
      inApp: defaultsInApp.get(category) ?? true,
    })),
  });

  await page.route(/\/api\/me\/notifications\/preferences(?:\?|$)/, (route) => {
    const current = access();
    if (!current) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as {
        categories: { category: NotificationCategory; choice: NotificationChoice; inApp: boolean }[];
        digest: DigestCadence;
      };
      mock.saved.push({ path: "/api/me/notifications/preferences", body });
      for (const { category, choice, inApp } of body.categories) {
        const fallback = defaults.get(category) ?? productDefaults[category];
        if (choice === fallback) chosen.delete(category);
        else chosen.set(category, choice);
        if (inApp === (defaultsInApp.get(category) ?? true)) chosenInApp.delete(category);
        else chosenInApp.set(category, inApp);
      }
      digest = body.digest;
    }
    return route.fulfill({ json: mine(current) });
  });
  await page.route(/\/api\/notifications\/defaults(?:\?|$)/, (route) => {
    const current = access();
    if (!current) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    if (current.role !== "operator") return route.fulfill({ status: 403, json: { error: "forbidden" } });
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as {
        categories: { category: NotificationCategory; choice: NotificationChoice; inApp: boolean }[];
      };
      mock.saved.push({ path: "/api/notifications/defaults", body });
      for (const { category, choice, inApp } of body.categories) {
        if (choice === productDefaults[category]) defaults.delete(category);
        else defaults.set(category, choice);
        if (inApp) defaultsInApp.delete(category);
        else defaultsInApp.set(category, false);
      }
    }
    return route.fulfill({ json: workspaceDefaults(current) });
  });
  return mock;
}
