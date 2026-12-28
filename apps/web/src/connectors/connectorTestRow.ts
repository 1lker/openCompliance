import type { ReactNode } from "react";
import type { CoverageReason } from "../test-catalog/transport";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";

/** What a connector's own page knows about one of its tests. */
export type ConnectorTestRow = {
  /** Domain results repeat the same rule for each domain. */
  id?: string;
  ruleId: string;
  /** The one target this row is about, where a page lists a test once for each. */
  targetId?: string;
  /** Each target's own result, where the row sums up several of them. */
  checks?: readonly { checkId: string; result: CheckResult }[];
  finding?: string;
  openRecords?: () => void;
  menu?: ReactNode;
  title: string;
  summary?: string | null;
  /** Further facts under the title, before the summary (what the test runs on, its counts). */
  facts?: readonly (string | null)[];
  status?: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  /** The page has more tests than its rows show yet, so their number says nothing. */
  isPartOfList?: boolean;
  /** The test ran, but its result is too old or from an earlier connection, so it stands without one (`not_run`). */
  isLapsed?: boolean;
  /** The workspace does not follow the test, because no active framework needs it: its result counts nowhere. */
  isUncounted?: boolean;
  /** Why the result is what it is, where the page works it out itself (`rowReason`). */
  reason?: string | null;
  coverage?: Coverage | null;
  /** The provider permissions the test reads with, where the page's notice speaks of some of them. */
  permissions?: readonly string[];
  coverageReasons?: readonly CoverageReason[];
  unsetSettings?: readonly string[];
  overlappingSettings?: readonly string[];
  /** Settings a pass rests on that the source does not report. */
  enteredSettings?: readonly string[];
  checkedAt: string | null;
  /** The oldest day among the results a row sums up, and the day it shows: not every target is read in every run. */
  oldestCheckedAt?: string | null;
  checkId: string | null;
  /** A visible coverage fact supplied by the source, even alongside an insufficient result. */
  explicitCoverage?: { detail?: string };
  /** Accessible name for a check link when many targets have the same action. */
  checkLabel?: string;
};
