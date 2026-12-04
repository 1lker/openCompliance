import type { ISODateString } from "@astryxdesign/core/Calendar";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { trimProgramText } from "../program-scope/transport";
import { DateField } from "../ui/DateField";
import { useServerError } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { firstProblem } from "./formProblems";
import { ASSIGNABLE_ROLES, type AssignableRole } from "./evidenceRequestRoles";
import type { RequestDraft } from "./evidenceRequestTransport";
import { isControlDate, type Control } from "./transport";

const ROLE_LABELS: Record<AssignableRole, string> = { operator: "An operator", participant: "A participant" };

export default function EvidenceRequestForm({ access, control, busy, error, onCancel, onSend, onAuthFailure }: {
  access: WorkspaceAccess;
  control: Control;
  busy: boolean;
  error: string;
  onCancel: () => void;
  onSend: (draft: RequestDraft) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [role, setRole] = useState<AssignableRole>("operator");
  const [assigneeMemberId, setAssignee] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  const [prompt, setPrompt] = useState("");
  const [dueOn, setDueOn] = useState<ISODateString>();
  const [problems, setProblems] = useState<Partial<Record<"assignee" | "prompt" | "dueOn", string>>>({});
  const serverError = useServerError(error, firstProblem(problems));

  function submit() {
    const text = trimProgramText(prompt);
    const next: typeof problems = {};
    if (!returned.has(assigneeMemberId)) next.assignee = `Select an active ${role}.`;
    if (!text || text.includes("\0") || [...text].length > 2000) next.prompt = "Enter a request of up to 2,000 characters.";
    if (!isControlDate(dueOn)) next.dueOn = "Enter a valid UTC due date.";
    setProblems(next);
    if (Object.keys(next).length || !dueOn) return;
    serverError.submitted();
    onSend({ assigneeMemberId, prompt: text, dueOn });
  }

  const status = (key: keyof typeof problems) => problems[key] ? { type: "error" as const, message: problems[key] } : undefined;
  return (
    <FormDrawer title="Request evidence" subtitle={`${control.title} · Revision ${control.revision}`} onClose={onCancel}
      onSubmit={submit} submitLabel="Send request" isSubmitting={busy} isDirty={Boolean(assigneeMemberId || prompt || dueOn)}
      error={serverError.shown} onFormChange={serverError.edited}>
      <RadioList label="Ask" value={role} isDisabled={busy} orientation="horizontal"
        onChange={(value) => { setRole(value as AssignableRole); setAssignee(""); setReturned(new Set()); }}>
        {ASSIGNABLE_ROLES.map((option) => <RadioListItem key={option} value={option} label={ROLE_LABELS[option]} />)}
      </RadioList>
      <AssignmentMemberSelector key={role} access={access} role={role} label="Assignee" value={assigneeMemberId}
        onChange={setAssignee} onReturnedIdsChange={setReturned} onAuthFailure={onAuthFailure} status={status("assignee")}
        isDisabled={busy} width="100%" />
      <TextArea label="Evidence requested" value={prompt} onChange={setPrompt} status={status("prompt")} isDisabled={busy} />
      <DateField label="Due date (UTC)" value={dueOn} onChange={setDueOn} status={status("dueOn")} isDisabled={busy} />
    </FormDrawer>
  );
}
