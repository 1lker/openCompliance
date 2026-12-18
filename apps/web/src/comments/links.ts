import { controlRecordHref } from "../controls/links";
import { evidenceRequestHref } from "../overdue-evidence/transport";
import { policyRecordHref } from "../policies/policyRoute";
import { riskRecordHref } from "../risk-register/route";
import { testRecordHref } from "../test-catalog/route";
import { vendorHref } from "../vendors/route";
import { views } from "../workspace-nav";
import type { RecordKind } from "../activity/transport";

/**
 * Where a record's comments are read: its Comments tab, or for an evidence request the request under its control.
 * An evidence request whose control is not known opens My work.
 */
export function recordCommentsHref(kind: RecordKind, recordId: string, controlId: string | null): string {
  switch (kind) {
    case "control":
      return controlRecordHref(recordId, { tab: "comments" });
    case "policy":
      return policyRecordHref(recordId, { tab: "comments" });
    case "risk":
      return riskRecordHref(recordId, "comments");
    case "vendor":
      return vendorHref(recordId, null, "comments");
    case "test":
      // A test has no comments tab: an older comment on one opens the test.
      return testRecordHref(recordId);
    case "evidence_request":
      return controlId ? evidenceRequestHref(controlId, recordId) : views["my-work"].href;
  }
}
