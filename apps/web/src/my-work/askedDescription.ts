import type { WorkspaceAccess } from "../api";
import type { WorkKind } from "./transport";

/** How an empty queue names each kind of work its member can be asked for. */
const askedPhrases: Record<WorkKind, string> = {
  control_review: "control reviews",
  evidence_request: "evidence requests",
  remediation_task: "remediation tasks",
  exception_decision: "exception decisions",
  expired_exception: "expired exceptions",
  policy_acknowledgement: "policies to acknowledge",
  finding: "findings assigned to you",
  engagement: "audit engagements",
  vendor_review: "reviews of vendors you own",
  vendor_certificate: "reviews of vendors you own",
  failed_check: "failed checks",
  insufficient_evidence: "checks with insufficient evidence",
  policy_approval: "policy approvals",
  control_owner: "records without an owner",
  risk_owner: "records without an owner",
  connector_attention: "connections that need attention",
  risk_acceptance_decision: "risk acceptances to decide",
  risk_acceptance_review: "risk acceptances due for review",
  risk_owner_acceptance: "residual risks to accept",
  management_review: "management reviews",
  internal_audit: "internal audits",
  corrective_action: "corrective actions",
  review_follow_up: "auditor follow-ups",
  setup_evidence: "required evidence",
  setup_policy: "required policies",
  setup_step: "setup steps",
  processing_activity: "processing activities",
  data_subject_request: "data subject requests",
  vulnerability: "vulnerabilities",
  change_record: "change records",
  security_incident: "security incidents",
  incident_follow_up: "incident follow-ups",
};

/** Who sends an external member their work, said after what arrives in an empty queue. */
const askedBy: Partial<Record<WorkspaceAccess["role"], string>> = {
  reviewer: "An operator of this workspace invites you to an audit.",
  tester: "An operator of this workspace assigns them to you.",
  participant: "Your compliance team assigns them.",
};

const askedList = new Intl.ListFormat("en-GB", { type: "conjunction" });

/** Shared subject used when a member's permissions map to no queue work kinds. */
const FALLBACK_ASKED_PHRASE = "items that need your action";

/** What an empty queue of a member asked for many kinds of work says: one plain sentence, never the list of kinds. */
const TEAM_QUEUE_DESCRIPTION = "Your reviews, requests and checks appear here.";

/**
 * What an empty queue says will appear in it. An external member is asked for one or two kinds of
 * work, which it names and says who sends. Everyone else is asked for many kinds, so it says so
 * in one plain sentence instead of listing them.
 */
export function askedDescription(asked: readonly WorkKind[], role: WorkspaceAccess["role"]): string {
  const sender = askedBy[role];
  if (!sender) return TEAM_QUEUE_DESCRIPTION;
  const phrases = [...new Set(asked.map((kind) => askedPhrases[kind]).filter(Boolean))];
  const subject = phrases.length > 0 ? askedList.format(phrases) : FALLBACK_ASKED_PHRASE;
  return `${subject.charAt(0).toUpperCase()}${subject.slice(1)} appear here. ${sender}`;
}
