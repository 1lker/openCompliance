import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { FormDialog } from "../ui/overlay/Dialogs";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { ASSIGNABLE_ROLES, type AssignableRole } from "./evidenceRequestRoles";
import type { EvidenceRequest } from "./evidenceRequestTransport";

const ROLE_LABELS: Record<AssignableRole, string> = { operator: "An operator", participant: "A participant" };

/**
 * Moves a request that waits for a submission to another member; the reason is kept with the request and in Activity.
 * The register moves several at once: it names them in `controlTitle` and passes each one's active assignee (an empty
 * string for one with none). A member who already holds every one of them is refused; one who holds some of them is not,
 * and the API leaves those as they were.
 */
export default function ReassignEvidenceRequestDialog({ access, request, busy, error, onCancel, onConfirm, onAuthFailure }: {
  access: WorkspaceAccess;
  request: Pick<EvidenceRequest, "controlTitle" | "assigneeMemberId"> & { assigneeMemberIds?: readonly string[] };
  busy: boolean;
  error: string;
  onCancel: () => void;
  onConfirm: (input: { assigneeMemberId: string; reason: string }) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [role, setRole] = useState<AssignableRole>("operator");
  const [assigneeMemberId, setAssignee] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const trimmed = trimProgramText(reason);
  const current = request.assigneeMemberIds ?? [request.assigneeMemberId];
  const several = current.length > 1;
  const assigneeError = !returned.has(assigneeMemberId) ? `Select an active ${role}.`
    : current.length > 0 && current.every((held) => held === assigneeMemberId)
      ? several ? "Select someone other than the member who holds them all." : "Select someone other than the current assignee."
      : "";
  const reasonError = !trimmed || trimmed.includes("\0")
    ? several ? "Enter the reason for reassigning these requests." : "Enter the reason for reassigning this request."
    : codePointLength(trimmed) > TEXT_MAX ? "Use up to 2,000 characters." : "";

  function submit() {
    setSubmitted(true);
    if (!busy && !assigneeError && !reasonError) onConfirm({ assigneeMemberId, reason: trimmed });
  }

  return (
    <FormDialog
      title={several ? "Reassign evidence requests" : "Reassign evidence request"}
      subtitle={request.controlTitle}
      onClose={onCancel}
      onSubmit={submit}
      submitLabel={several ? `Reassign ${current.length} requests` : "Reassign request"}
      isSubmitting={busy}
      error={error || undefined}
    >
      <RadioList label="Ask" value={role} isDisabled={busy} orientation="horizontal"
        onChange={(value) => { setRole(value as AssignableRole); setAssignee(""); setReturned(new Set()); }}>
        {ASSIGNABLE_ROLES.map((option) => <RadioListItem key={option} value={option} label={ROLE_LABELS[option]} />)}
      </RadioList>
      <PersonPicker key={role} access={access} role={role} label="New assignee" value={assigneeMemberId}
        onChange={setAssignee} onReturnedIdsChange={setReturned} onAuthFailure={onAuthFailure} isDisabled={busy}
        status={submitted && assigneeError ? { type: "error", message: assigneeError } : undefined} />
      <TextArea label="Reason" value={reason} onChange={setReason} isDisabled={busy}
        status={submitted && reasonError ? { type: "error", message: reasonError } : undefined} />
    </FormDialog>
  );
}
