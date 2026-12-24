import { reportFromWork } from "../incidents/reporting/words";
import { i18n } from "../i18n";
import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { vendorSignalSummary } from "../vendors/signalSummary";
import type { WorkItem, WorkKind } from "./transport";

export function workKindFilterLabel(kind: WorkKind): string {
  return kind === "vendor_agreement_renewal"
    ? i18n.t("myWork.vendorAgreementRenewal")
    : translate(`myWork.kind.${kind}`);
}

/** How the API starts the detail of an audit request that is past its first answer, and the text that says so. */
const AUDIT_REQUEST_STATES = {
  "Returned · ": "myWork.auditRequestReturned",
  "Ready to send · ": "myWork.auditRequestReadyToSend",
  "Answer to review · ": "myWork.auditRequestToReview",
} as const;

// The setup queue uses stable step IDs, with parent IDs selecting an alternate action.
function setupKey({ id, parentId }: WorkItem) {
  switch (id) {
    case "requirements_mapped": return parentId === "starter" ? "starter" : id;
    case "policies_in_force": return parentId === "link" ? "link" : id;
    case "vendors_tiered": return parentId === "none" ? "vendors" : id;
    case "auditor_invited": return parentId === "none" ? "engagement" : id;
    case "connectors_working": return parentId === "none" ? "connect" : id;
    case "frameworks_active":
    case "scope_recorded":
    case "applicability_recorded":
    case "responsibilities_assigned":
    case "reviews_scheduled":
    case "evidence_collected":
    case "policies_acknowledged":
    case "risks_assessed":
      return id;
  }
}

export function setupTitle(item: WorkItem): string {
  const key = setupKey(item);
  return key ? translate(`myWork.setup.title.${key}`) : item.title;
}

/** The names the server gives the onboarding steps it reads from its own records. */
const NEW_HIRE_STEPS: Record<string, "policies" | "trainings" | "screening" | "device"> = {
  "Policies acknowledged": "policies",
  "Trainings completed": "trainings",
  "Background screening": "screening",
  "Device set up": "device",
};

/** Only translate known server-generated summaries. Leave record text and unknown formats intact. */
export function generatedDetail(item: WorkItem, detail: string): string {
  if (item.kind === "remediation_task" && item.parentId?.startsWith("dsr:")) {
    return translate("myWork.kind.data_subject_request");
  }
  if (item.kind === "policy_acknowledgements_overdue" || item.kind === "offboarding_overdue") {
    const match = /^(\d+) overdue$/.exec(detail);
    if (match) {
      const count = Number(match[1]);
      const key = item.kind === "offboarding_overdue" ? "myWork.overdueOffboardingItems" : "myWork.overdueAcknowledgements";
      return translate(key, { count, value: formatInlineCount(count) });
    }
  }
  if (item.kind === "vendor_review" && detail === "Relationship to end") {
    return translate("myWork.vendorRelationshipToEnd");
  }
  if (item.kind === "vendor_signal_change") return vendorSignalSummary(detail);
  if (item.kind === "new_hire_step") {
    const steps = /^(\d+) steps$/.exec(detail);
    if (steps) {
      const count = Number(steps[1]);
      return translate("myWork.newHireSteps", { count, value: formatInlineCount(count) });
    }
    const name = NEW_HIRE_STEPS[detail];
    return name ? translate(`myWork.newHireStep.${name}`) : detail;
  }
  if (item.kind === "access_review") {
    if (detail === "Ready to sign off") return translate("myWork.accessReviewReady");
    if (detail === "Needs somebody else to decide an account") return translate("myWork.accessReviewSoleDecider");
    if (detail === "Needs another manager to sign off") return translate("myWork.accessReviewNoSigner");
    const left = /^(\d+) accounts? left$/.exec(detail);
    if (left) {
      const count = Number(left[1]);
      return translate("myWork.accessReviewLeft", { count, value: formatInlineCount(count) });
    }
  }
  if (item.kind === "audit_request") {
    const unassigned = /^(\d+) requests?$/.exec(detail);
    if (unassigned) {
      const count = Number(unassigned[1]);
      return translate("myWork.auditRequestsUnassigned", { count, value: formatInlineCount(count) });
    }
    const [prefix, key] = Object.entries(AUDIT_REQUEST_STATES).find(([known]) => detail.startsWith(known)) ?? [];
    return prefix && key ? translate(key, { engagement: detail.slice(prefix.length) }) : detail;
  }
  if (item.kind === "incident_report") return reportFromWork(detail);
  if (item.kind === "vulnerability_decision") {
    return translate(item.primaryAction === "confirm_false_positive"
      ? "myWork.vulnerabilityFalsePositive"
      : "myWork.vulnerabilityAcceptance");
  }
  if (item.kind === "privacy_approval") {
    return translate(`myWork.privacyApproval.${item.id.split(":", 1)[0]}`);
  }
  if (item.kind !== "setup_step") return detail;
  const key = setupKey(item);
  if (!key) return detail;

  // The setup API supplies progress as a sentence, with no separate counters.
  const progress = /^(\d+) of (\d+) /.exec(detail);
  const candidates = item.id === "requirements_mapped" ? ["requirements_mapped", "frameworks_mapped"]
    : item.id === "risks_assessed" && !progress ? ["risks"] : [key];
  for (const candidate of candidates) {
    const path = `myWork.setup.detail.${candidate}`;
    const done = progress?.[1];
    const total = progress?.[2];
    if (translate(path, { lng: "en", done, total }) !== detail) continue;
    if (!done || !total) return translate(path);
    return translate(path, { done: formatInlineCount(Number(done)), total: formatInlineCount(Number(total)) });
  }
  return detail;
}
