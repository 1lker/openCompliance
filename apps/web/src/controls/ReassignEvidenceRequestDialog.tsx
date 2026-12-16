import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { FormDialog } from "../ui/overlay/Dialogs";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  ASSIGNABLE_OPERATOR_CAPABILITY,
  ASSIGNABLE_OPERATOR_REACH,
  ASSIGNABLE_ROLES,
} from "./evidenceRequestRoles";
import type { EvidenceRequest } from "./evidenceRequestTransport";

/**
 * Moves a request that waits for a submission to another member; the reason is kept with the request and in Activity.
 * The register moves several at once: it names them in `controlTitle` and passes each one's active assignee (an empty
 * string for one with none). A member who already holds every one of them is refused; one who holds some of them is not,
 * and the API leaves those as they were. For every matching request on every page it passes only their `count`, and the
 * run's `progress`; once the run stopped part of the way (`resume`), the fields keep what it ran with and the button
 * continues it.
 */
export default function ReassignEvidenceRequestDialog({
  access, request, busy, error, progress, resume = false, onCancel, onConfirm, onAuthFailure,
}: {
  access: WorkspaceAccess;
  request: Pick<EvidenceRequest, "controlTitle" | "assigneeMemberId"> & { assigneeMemberIds?: readonly string[]; count?: number };
  busy: boolean;
  error: string;
  progress?: ReactNode;
  resume?: boolean;
  onCancel: () => void;
  onConfirm: (input: { assigneeMemberId: string; reason: string }) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const [assigneeMemberId, setAssignee] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const trimmed = trimProgramText(reason);
  const current = request.assigneeMemberIds ?? [request.assigneeMemberId];
  const count = request.count ?? current.length;
  const several = count > 1;
  const assigneeError = !returned.has(assigneeMemberId) ? t("selectAnActiveOperatorOrParticipant")
    : current.length > 0 && current.every((held) => held === assigneeMemberId)
      ? several ? t("selectSomeoneOtherThanTheMemberWhoHolds") : t("selectSomeoneOtherThanTheCurrentAssignee")
      : "";
  const reasonError = !trimmed || trimmed.includes("\0")
    ? several ? t("enterTheReasonForReassigningTheseRequests") : t("enterTheReasonForReassigningThisRequest")
    : codePointLength(trimmed) > TEXT_MAX ? t("useUpTo1Characters", { value: formatCount(TEXT_MAX) }) : "";

  function submit() {
    setSubmitted(true);
    if (!busy && !assigneeError && !reasonError) onConfirm({ assigneeMemberId, reason: trimmed });
  }

  return (
    <FormDialog
      title={several ? t("reassignEvidenceRequests") : t("reassignEvidenceRequest")}
      subtitle={request.controlTitle}
      onClose={onCancel}
      onSubmit={submit}
      submitLabel={resume ? t("continue") : several ? t("reassign1Requests", { value: count }) : t("reassignRequest")}
      isSubmitting={busy}
      error={error || undefined}
    >
      <PersonPicker access={access} roles={ASSIGNABLE_ROLES} capability={ASSIGNABLE_OPERATOR_CAPABILITY}
        reach={ASSIGNABLE_OPERATOR_REACH} label={t("newAssignee")} value={assigneeMemberId}
        onChange={setAssignee} onReturnedIdsChange={setReturned} onAuthFailure={onAuthFailure} isDisabled={busy || resume}
        status={submitted && assigneeError ? { type: "error", message: assigneeError } : undefined} />
      <TextArea label={t("reason")} value={reason} onChange={setReason} isDisabled={busy || resume}
        status={submitted && reasonError ? { type: "error", message: reasonError } : undefined} />
      {progress}
    </FormDialog>
  );
}
