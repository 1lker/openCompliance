import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { lifecycleEntry, type LifecycleKind, type LifecycleState } from "../ui/status/LifecycleText";
import { StatusMark, type StatusTextSize } from "../ui/status/StatusMark";

const labels: Partial<Record<LifecycleKind, Record<string, string>>> = {
  engagement_at_export: { open: "openAtExport", completed: "completedAtExport", revoked: "revokedAtExport" },
  asset: { active: "active", not_seen: "notSeen", removed: "removed", retired: "retiredStatus" },
  record: { draft: "draft", approved: "approvedStatus", active: "active", retired: "retiredStatus" },
  remediation: { needs_owner: "ownerNeeded", open: "open", closed: "closed" },
  follow_up: { resolved: "resolved" },
  register_approval: { approved: "approvedStatus", not_approved: "register_approval_not_approved", changed: "register_approval_changed" },
  treatment_item: { open: "open", in_progress: "inProgress", completed: "treatment_item_completed" },
  risk_acceptance: { pending: "risk_acceptance_pending", approved: "risk_acceptance_approved", review_due: "risk_acceptance_review_due", rejected: "risk_acceptance_rejected", withdrawn: "risk_acceptance_withdrawn", lapsed: "risk_acceptance_lapsed", superseded: "risk_acceptance_superseded" },
  finding: { awaiting_report: "finding_awaiting_report", finding_confirmed: "finding_finding_confirmed", still_open: "finding_still_open", inconclusive: "finding_inconclusive", resolved: "finding_resolved" },
};

export function RegisterLifecycle<K extends LifecycleKind>({ kind, state, detail, size }: {
  kind: K;
  state: LifecycleState<K>;
  detail?: ReactNode;
  size?: StatusTextSize;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const entry = lifecycleEntry(kind, state);
  const key = labels[kind]?.[state];
  const label = key ? t(key) : entry.label;
  return entry.form === "plain"
    ? <StatusMark form="plain" label={label} icon={entry.icon} detail={detail} size={size} />
    : <StatusMark form={entry.form} label={label} detail={detail} size={size} />;
}
