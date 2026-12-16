import type { Locator, Page } from "@playwright/test";
import type { components } from "../../src/generated/schema";

/** The Members section on Settings > Members, which holds the member list and its group labels. */
function membersSection(scope: Page | Locator): Locator {
  return scope.getByRole("region", { name: "Workspace members" });
}

/**
 * The member list's tables: one per group ("Needs action", "Active" and "Deactivated"). Use `.first()` to wait for
 * the list itself.
 */
export function memberList(scope: Page | Locator): Locator {
  return membersSection(scope).getByRole("table");
}

/** Opens the Deactivated group, which starts folded; does nothing when it is open or absent. */
export async function showDeactivated(page: Page): Promise<void> {
  const fold = membersSection(page).getByRole("button", { name: /^Deactivated \d+$/ });
  await fold.or(memberList(page).first()).first().waitFor();
  if (await fold.count() && await fold.getAttribute("aria-expanded") !== "true") await fold.click();
}

/** The fold of the Deactivated group. */
export function deactivatedFold(page: Page): Locator {
  return membersSection(page).getByRole("button", { name: /^Deactivated \d+$/ });
}

type MemberRow = components["schemas"]["MemberRow"];
type MemberStanding = components["schemas"]["MemberStanding"];
/** A member fixture before the API adds where the member stands. */
export type MemberFixture = Omit<MemberRow, "standing">;

const standingRanks: Record<MemberStanding, number> = { needsAction: 0, active: 1, deactivated: 2 };

/** Where the API says a member stands: no role is deactivated, a role with no sign-in yet (outside the example roster) needs an action. */
export function listedMember(member: MemberFixture): MemberRow {
  const standing: MemberStanding = member.role === null ? "deactivated"
    : member.lastSignedInAt === null && !member.exampleRoster ? "needsAction" : "active";
  return { ...member, standing };
}

/** The member list's cursor after `member`, as the API writes it. */
export function memberCursor(member: MemberFixture): string {
  return `${standingRanks[listedMember(member).standing]}:${member.memberId}`;
}

/** The body of `GET /api/members` for these members, counted as the whole list unless `totals` says otherwise. */
export function memberDirectory(
  access: unknown,
  members: readonly MemberFixture[],
  { nextAfter = null, signInMethod = "accessCode", totals }: {
    nextAfter?: string | null;
    signInMethod?: "accessCode" | "oidc";
    totals?: Record<MemberStanding, number>;
  } = {},
) {
  const rows = members.map(listedMember);
  const count = (standing: MemberStanding) => rows.filter((row) => row.standing === standing).length;
  return {
    access,
    signInMethod,
    members: rows,
    totals: rows.length === 0 ? null : (totals ?? { needsAction: count("needsAction"), active: count("active"), deactivated: count("deactivated") }),
    nextAfter,
  };
}
