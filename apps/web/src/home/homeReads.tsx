import { i18n } from "../i18n";
import { Fragment, type ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { createPageReads } from "../ui/states/pageReads";

const t = i18n.getFixedT(null, "shell-home");

/** How many rows a Home preview lists before its `View all` (DESIGN.md pattern 4): Needs attention and Recent activity. */
export const HOME_PREVIEW_LIMIT = 5;

/**
 * The parts of Home that read on their own, in the order the page banner names them, with the name it gives each. A
 * part never draws its own banner: a failed read is the page's one banner, with the part's heading row carrying the
 * time of what it still shows.
 */
const homeReads = createPageReads({
  get queue() { return t("home.theQueue"); },
  get checklist() { return t("home.theSetupChecklist"); },
  get counts() { return t("home.theFrameworkCounts"); },
  get activity() { return t("home.recentActivityLabel"); },
  get overduePolicies() { return t("home.theOverduePolicyAcknowledgements"); },
  get githubCoverage() { return t("home.theRecordedGitHubCoverage"); },
  get githubSchedule() { return t("home.theGitHubSchedule"); },
});

/** Collects how each part of Home stands, so the page can say it once. */
export const HomeReads = homeReads.Provider;
/** Tells Home how this part stands. */
export const useHomeRead = homeReads.useRead;
/** The one banner of Home (DESIGN.md 4.5). */
export const HomeReadsBanner = homeReads.Banner;

/** What a heading row says about a part whose last read failed: when the results it still shows were loaded. */
export function LoadedAt({ value, label = t("home.loaded") }: { value: string; label?: string }) {
  return <>{label} <DateText value={value} withTime /></>;
}

/** The pieces of a heading row's one supporting line, set apart by middots; nothing when there are none. */
export function metaLine(pieces: Array<ReactNode | false | null | undefined>): ReactNode {
  const present = pieces.filter((piece): piece is ReactNode => piece !== false && piece !== null && piece !== undefined && piece !== "");
  if (present.length === 0) return undefined;
  return present.map((piece, index) => <Fragment key={index}>{index > 0 && " · "}{piece}</Fragment>);
}
