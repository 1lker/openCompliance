import { englishMessage } from "../i18n";
import { translate } from "../i18n/workspaceAdmin";
import { blockerKindLabel, type RetentionBlocker } from "./types";

const english = (path: string) => englishMessage("workspace-admin", `retention.${path}`);

// The API supplies fixed explanations for system blockers. Hold reasons are workspace text.
export function blockerReason({ kind, reason }: RetentionBlocker): string {
  if (kind === "legal_hold") return reason;
  const key = Object.entries(englishMessage<Record<string, string>>("workspace-admin", "retention.blockerReasons") ?? {}).find(([, message]) => message === reason)?.[0];
  return key ? translate(`retention.blockerReasons.${key}`) : reason;
}

export function blockerLabel({ kind, id, label }: RetentionBlocker): string {
  if (kind === "active_member") {
    if (label === english("blockerKind.active_member")) return blockerKindLabel(kind);
    if (label === english("preview.expectedAdmin")) return translate("retention.preview.expectedAdmin");
  }
  if (kind === "open_remediation") {
    const prefix = english("preview.remediation")?.split("{{title}}")[0];
    if (prefix && label.startsWith(prefix)) {
      return translate("retention.preview.remediation", { title: label.slice(prefix.length) });
    }
    if (label === english("preview.remediationId")?.replace("{{id}}", id)) {
      return translate("retention.preview.remediationId", { id });
    }
  }
  return label;
}
