import type { ConnectorTestRow } from "../connectors/connectorTestRow";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { EmailDomainResult } from "./transport";

/** One domain's result of a test, to be judged by what the test catalogue counts. */
export const domainResultRow = (domain: string, result: EmailDomainResult): ConnectorTestRow => ({
  ruleId: result.ruleId,
  targetId: domain,
  title: result.title,
  result: result.outcome as CheckResult,
  checkedAt: result.checkedAt,
  checkId: null,
});
