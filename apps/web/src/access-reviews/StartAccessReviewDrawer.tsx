import type { ISODateString } from "@astryxdesign/core/Calendar";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { firstProblem } from "../controls/formProblems";
import { ControlScopeError, isControlDate } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { codePointLength, isValidText, trimProgramText } from "../shared/decoders";
import { EMAIL_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast, useServerError } from "../ui/feedback";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { parsePastedAccounts, startAccessReview, type AccessReviewDetail, type AccessReviewSource } from "./transport";

type Field = "system" | "accounts" | "sourceNote" | "reviewer" | "dueOn";

/**
 * DESIGN.md pattern 2 (create form) and pattern 9 (member picker): starts a dated access review. The
 * accounts are frozen when it starts, either this workspace's members or a list pasted from the system.
 */

/** The first pasted row with a part longer than the server keeps, named by its row and the limit; else undefined. */
function longPastedRow({ accounts, lines }: ReturnType<typeof parsePastedAccounts>): string | undefined {
  const parts = [
    { key: "account", label: "account", max: TEXT_MAX },
    { key: "displayName", label: "name", max: EMAIL_MAX },
    { key: "role", label: "role", max: TITLE_MAX },
  ] as const;
  for (const [index, row] of accounts.entries()) {
    for (const { key, label, max } of parts) {
      const value = row[key];
      if (value != null && codePointLength(value) > max) {
        return `Row ${lines[index]}: the ${label} is longer than ${max.toLocaleString("en-US")} characters.`;
      }
    }
  }
  return undefined;
}
export default function StartAccessReviewDrawer({
  access,
  onClose,
  onStarted,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  onClose: () => void;
  onStarted: (detail: AccessReviewDetail) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [systemName, setSystemName] = useState("");
  const [source, setSource] = useState<AccessReviewSource>("workspace_members");
  const [pasted, setPasted] = useState("");
  const [sourceNote, setSourceNote] = useState("");
  const [reviewer, setReviewer] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  const [dueOn, setDueOn] = useState<ISODateString>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problems, setProblems] = useState<Partial<Record<Field, string>>>({});
  const serverError = useServerError(error, firstProblem(problems));
  const toast = useActionToast();
  const mutation = useRef<AbortController | null>(null);
  const requestKey = useRef<{ key: string; id: string } | undefined>(undefined);

  useEffect(() => () => mutation.current?.abort(), []);

  function refuse(failure?: ApiError) {
    onAuthFailure(failure);
    onClose();
  }

  function submit() {
    if (mutation.current) return;
    const system = trimProgramText(systemName);
    const note = trimProgramText(sourceNote);
    const parsed = parsePastedAccounts(pasted);
    const next: Partial<Record<Field, string>> = {};
    if (!isValidText(system, TITLE_MAX) || system.includes("\n")) next.system = "Name the system in one line.";
    if (source === "pasted_list") {
      const tooLong = longPastedRow(parsed);
      if (parsed.repeated) next.accounts = `${parsed.repeated} is listed more than once.`;
      else if (parsed.accounts.length === 0) next.accounts = "Paste at least one account.";
      else if (tooLong) next.accounts = tooLong;
      if (!isValidText(note, TEXT_MAX) || note.includes("\n")) next.sourceNote = "Say where the list came from.";
    }
    if (!returned.has(reviewer)) next.reviewer = "Choose a reviewer.";
    if (!isControlDate(dueOn)) next.dueOn = "Enter a valid UTC due date.";
    setProblems(next);
    if (Object.keys(next).length || !dueOn) return;

    const input = source === "pasted_list"
      ? { systemName: system, source, sourceNote: note, accounts: parsed.accounts, reviewerMemberId: reviewer, dueOn }
      : { systemName: system, source, reviewerMemberId: reviewer, dueOn };
    const key = JSON.stringify(input);
    if (requestKey.current?.key !== key) requestKey.current = { key, id: createRequestId() };
    const { id } = requestKey.current;
    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    serverError.submitted();

    void startAccessReview(access, input, id, withRequestTimeout(controller.signal)).then(
      (detail) => {
        if (controller.signal.aborted) return;
        requestKey.current = undefined;
        toast.done("Access review started.");
        onStarted(detail);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) refuse(failure);
        else if (failure instanceof ControlScopeError) refuse();
        else if (code === "access_review_reviewer_not_eligible") {
          setProblems({ reviewer: "Choose an active member of your team." });
        } else if (code === "request_id_reused") {
          requestKey.current = undefined;
          setError("A review was already started with these details changed. Check them and start again.");
        } else if (failure instanceof ApiError && failure.status === 400) {
          setError("Check the system, the accounts and the due date, then start again.");
        } else {
          setError("Could not start the review. Try again.");
        }
      },
    ).finally(() => {
      if (mutation.current === controller) mutation.current = null;
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  const status = (field: Field) => problems[field] ? { type: "error" as const, message: problems[field] } : undefined;
  return (
    <FormDrawer
      title="Start access review"
      size="wide"
      onClose={() => { if (!mutation.current) onClose(); }}
      onSubmit={submit}
      submitLabel="Start review"
      isSubmitting={busy}
      isDirty={Boolean(systemName || pasted || sourceNote || reviewer || dueOn || source !== "workspace_members")}
      error={serverError.shown}
      onFormChange={serverError.edited}
    >
      <FormSection title="Scope">
      <TextInput
        label="System"
        description="The system whose accounts are reviewed, such as Production AWS or GitHub."
        value={systemName}
        onChange={setSystemName}
        status={status("system")}
        isDisabled={busy}
      />
      <RadioList
        label="Accounts"
        value={source}
        isDisabled={busy}
        onChange={(value) => setSource(value === "pasted_list" ? "pasted_list" : "workspace_members")}
      >
        <RadioListItem value="workspace_members" label="Members of this workspace" />
        <RadioListItem value="pasted_list" label="A list exported from the system" />
      </RadioList>
      {source === "pasted_list" && (
        <>
          <TextArea
            label="Accounts list"
            description="One account per line: account, name, role. The name and role are optional."
            value={pasted}
            onChange={setPasted}
            status={status("accounts")}
            isDisabled={busy}
          />
          <TextInput
            label="Where the list came from"
            description="The export and when it was taken, so an auditor can trace it."
            value={sourceNote}
            onChange={setSourceNote}
            status={status("sourceNote")}
            isDisabled={busy}
          />
        </>
      )}
      </FormSection>
      <FormSection title="Review">
      <FieldPair>
      <PersonPicker
        access={access}
        role="operator"
        label="Reviewer"
        description="Decides whether each account keeps its access. Nobody decides on their own account."
        value={reviewer}
        onChange={setReviewer}
        onReturnedIdsChange={setReturned}
        onAuthFailure={(failure) => refuse(failure)}
        status={status("reviewer")}
        isDisabled={busy}
      />
      <DateField label="Due date (UTC)" value={dueOn} onChange={setDueOn} status={status("dueOn")} isDisabled={busy} />
      </FieldPair>
      </FormSection>
    </FormDrawer>
  );
}
