import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { trimProgramText } from "../program-scope/transport";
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
    : [...trimmed].length > 2000 ? "Use up to 2,000 characters." : "";

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    if (!busy && !assigneeError && !reasonError) onConfirm({ assigneeMemberId, reason: trimmed });
  }

  return (
    <Dialog isOpen onOpenChange={(open) => { if (!open && !busy) onCancel(); }} purpose="form">
      <form noValidate onSubmit={submit}>
        <Layout
          header={<DialogHeader title={several ? "Reassign evidence requests" : "Reassign evidence request"}
            subtitle={request.controlTitle} />}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {error && <Banner status="error" role="alert" title={error} />}
                <RadioList label="Ask" value={role} isDisabled={busy} orientation="horizontal"
                  onChange={(value) => { setRole(value as AssignableRole); setAssignee(""); setReturned(new Set()); }}>
                  {ASSIGNABLE_ROLES.map((option) => <RadioListItem key={option} value={option} label={ROLE_LABELS[option]} />)}
                </RadioList>
                <PersonPicker key={role} access={access} role={role} label="New assignee" value={assigneeMemberId}
                  onChange={setAssignee} onReturnedIdsChange={setReturned} onAuthFailure={onAuthFailure} isDisabled={busy} width="100%"
                  status={submitted && assigneeError ? { type: "error", message: assigneeError } : undefined} />
                <TextArea label="Reason" value={reason} onChange={setReason} isDisabled={busy}
                  status={submitted && reasonError ? { type: "error", message: reasonError } : undefined} />
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" wrap="wrap">
                <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
                <Button type="submit" label={several ? `Reassign ${current.length} requests` : "Reassign request"}
                  variant="primary" isLoading={busy} />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}
