import { i18n } from "../i18n";
import type { RecordEvent } from "./transport";

const t = i18n.getFixedT(null, "shell-home");

export const recordLabels: Record<RecordEvent, string> = {
  get "evidence.submitted"() { return t("destinations.evidence_submitted"); },
  get "evidence.decided"() { return t("destinations.evidence_decided"); },
  get "control.created"() { return t("destinations.control_created"); },
  get "control.updated"() { return t("destinations.control_updated"); },
  get "risk.updated"() { return t("destinations.risk_updated"); },
  get "policy.published"() { return t("destinations.policy_published"); },
  get "vendor.updated"() { return t("destinations.vendor_updated"); },
  get "task.completed"() { return t("destinations.task_completed"); },
  get "connector.health_changed"() { return t("destinations.connector_health_changed"); },
  get "check.result_changed"() { return t("destinations.check_result_changed"); },
  get "audit.phase_changed"() { return t("destinations.audit_phase_changed"); },
};
