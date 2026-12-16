import type { Page } from "@playwright/test";
import type { WorkspaceAccess } from "../../src/api";
import { person } from "./people";

export const activityPath = /\/api\/workspace\/activity(?:\?|$)/;

export const operator = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
} satisfies WorkspaceAccess;

export const priya = person(operator.memberId, "Priya Shah");
export const omar = person("omar-haddad", "Omar Haddad");

export type MockMemberRow = {
  memberId: string;
  displayName: string;
  contactEmail: string;
  role: string;
  deactivatedAt: string | null;
  identityLinked: boolean;
  codeExpiresAt: string | null;
  lastSignedInAt: string | null;
  exampleRoster: boolean;
};

export const defaultMockMembers: MockMemberRow[] = [
  {
    memberId: priya.id,
    displayName: priya.displayName,
    contactEmail: "priya@northwind.example",
    role: "operator",
    deactivatedAt: null,
    identityLinked: false,
    codeExpiresAt: null,
    lastSignedInAt: "2026-12-07T08:00:00Z",
    exampleRoster: false,
  },
  {
    memberId: omar.id,
    displayName: omar.displayName,
    contactEmail: "omar@northwind.example",
    role: "operator",
    deactivatedAt: null,
    identityLinked: false,
    codeExpiresAt: null,
    lastSignedInAt: "2026-12-07T07:00:00Z",
    exampleRoster: false,
  },
];

/** The members as `GET /api/members` lists them: every mock member holds a role, so a sign-in makes them active. */
function listedMockMembers(members: MockMemberRow[]) {
  const listed = members.map((member) => ({ ...member, standing: member.lastSignedInAt ? "active" : "needsAction" }));
  const count = (standing: string) => listed.filter((member) => member.standing === standing).length;
  return {
    members: listed,
    totals: listed.length ? { needsAction: count("needsAction"), active: count("active"), deactivated: 0 } : null,
  };
}

export function activityEvent(
  id: string,
  kind: string,
  recordedAt: string,
  member: ReturnType<typeof person>,
  extra: Record<string, unknown> = {},
) {
  return {
    id,
    kind,
    memberId: member.id,
    member,
    actor: null,
    previousMember: null,
    reviewer: null,
    recordedAt,
    checkId: null,
    externalFindingId: null,
    auditEngagementId: null,
    auditItemId: null,
    controlId: null,
    controlRevision: null,
    ...extra,
  };
}

export async function mockSession(
  page: Page,
  options: {
    access?: WorkspaceAccess | (() => WorkspaceAccess | undefined);
    members?: MockMemberRow[];
    onSessionRequest?: () => void;
  } = {},
) {
  const resolveAccess = () =>
    typeof options.access === "function" ? options.access() : (options.access ?? operator);
  await page.route("**/api/session", (route) => {
    options.onSessionRequest?.();
    const current = resolveAccess();
    return current
      ? route.fulfill({ json: current })
      : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/members*", (route) => {
    const current = resolveAccess() ?? operator;
    return route.fulfill({
      json: {
        access: current,
        signInMethod: "accessCode",
        nextAfter: null,
        ...listedMockMembers(options.members ?? defaultMockMembers),
      },
    });
  });
}
