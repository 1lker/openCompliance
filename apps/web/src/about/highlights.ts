import type { WorkspaceAccess } from "../api";
import { meets } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";

/** Who reads release notes: the workspace's own people, never an outside auditor, tester or participant. */
const READ_RELEASE_NOTES = "any_internal_member";

/** How many highlights the Help menu shows. */
const SHOWN = 3;

/**
 * What a release brought, newest first, for the Help menu. The name is `help.news.<id>` in `shell-home`, in every
 * language. A release's lines are merged just before the release (docs/maintainers.md, "Make a release"), so a server
 * only ever names what it already has.
 */
const HIGHLIGHTS = [
  { id: "laterEdition", release: "0.7.0", day: "2026-12-30", view: "frameworks" },
  { id: "chooseMenu", release: "0.6.0", day: "2026-12-28", view: "setup-check" },
  { id: "knownExploited", release: "0.5.0", day: "2026-12-26", view: "vulnerabilities" },
  { id: "ownData", release: "0.5.0", day: "2026-12-26", view: "tests" },
  { id: "reuseControls", release: "0.5.0", day: "2026-12-26", view: "frameworks" },
  { id: "policyPdf", release: "0.4.0", day: "2026-12-25", view: "policies" },
  { id: "allAccounts", release: "0.4.0", day: "2026-12-25", view: "people" },
  { id: "auditFromEarlier", release: "0.4.0", day: "2026-12-25", view: "engagements" },
  { id: "questionnaireFiles", release: "0.3.0", day: "2026-12-24", view: "questionnaires" },
  { id: "testTickets", release: "0.3.0", day: "2026-12-24", view: "tests" },
] as const satisfies readonly { id: string; release: string; day: string; view: WorkspaceView }[];

export type Highlight = (typeof HIGHLIGHTS)[number];

export function seesReleaseNotes(access: WorkspaceAccess): boolean {
  return meets(access, READ_RELEASE_NOTES);
}

/** The newest highlights on pages this member can open. */
export function highlightsFor(access: WorkspaceAccess): readonly Highlight[] {
  return HIGHLIGHTS.filter(({ view }) => !isRoleRestricted(access, view)).slice(0, SHOWN);
}
