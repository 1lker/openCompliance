import type { ConnectorTestRow } from "../connectors/connectorTestRow";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { WebsiteResult } from "./transport";

/** One website's result of a test, to be judged by what the test catalogue counts. */
export const websiteResultRow = (website: string, result: WebsiteResult): ConnectorTestRow => ({
  ruleId: result.ruleId,
  targetId: website,
  title: result.title,
  result: result.outcome as CheckResult,
  checkedAt: result.checkedAt,
  checkId: null,
});
