import type { ReactNode } from "react";
import type { CoverageReason } from "../test-catalog/transport";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";

/** What a connector's own page knows about one of its tests. */
export type ConnectorTestRow = {
  /** Domain results repeat the same rule for each domain. */
  id?: string;
  ruleId: string;
  finding?: string;
  openRecords?: () => void;
  menu?: ReactNode;
  title: string;
  summary?: string | null;
  /** Further facts under the title, before the summary (what the test runs on, its counts). */
  facts?: readonly (string | null)[];
  status?: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  coverage?: Coverage | null;
  coverageReasons?: readonly CoverageReason[];
  unsetSettings?: readonly string[];
  overlappingSettings?: readonly string[];
  /** Settings a pass rests on that the source does not report. */
  enteredSettings?: readonly string[];
  checkedAt: string | null;
  checkId: string | null;
  /** A visible coverage fact supplied by the source, even alongside an insufficient result. */
  explicitCoverage?: { detail?: string };
  /** Accessible name for a check link when many targets have the same action. */
  checkLabel?: string;
};
