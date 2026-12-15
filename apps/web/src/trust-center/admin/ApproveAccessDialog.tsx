import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { TRUST_CENTER_ACCESS_DAYS_MAX, type TrustCenterAccessRequest } from "../types";

/**
 * DESIGN.md §1.6 FormDialog: approve a visitor's access request for a number of days. The
 * documents' current versions are pinned; a newer version published later does not change them.
 */
export default function ApproveAccessDialog({
  request,
  defaultDays,
  ndaSet,
  busy,
  error,
  onClose,
  onSubmit,
}: {
  request: TrustCenterAccessRequest;
  defaultDays: number;
  ndaSet: boolean;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: (days: number) => void;
}) {
  const [days, setDays] = useState(String(defaultDays));
  const [problem, setProblem] = useState("");
  const titles = request.documents.filter((doc) => doc.published).map((doc) => doc.title);

  function submit() {
    if (busy) return;
    const value = Number(days.trim());
    if (!Number.isInteger(value) || value < 1 || value > TRUST_CENTER_ACCESS_DAYS_MAX) {
      setProblem(`Enter a whole number of days from 1 to ${TRUST_CENTER_ACCESS_DAYS_MAX}.`);
      return;
    }
    setProblem("");
    onSubmit(value);
  }

  return (
    <FormDialog
      isOpen
      title={`Approve access for ${request.requesterName}?`}
      subtitle={`${request.organisation}, ${request.requesterEmail}`}
      submitLabel="Approve and create link"
      isSubmitting={busy}
      error={error || undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      <Text color="secondary">
        They can download {titles.join(", ")} through a private link
        {ndaSet ? " after accepting your confidentiality agreement" : ""}. The current versions are shared.
      </Text>
      <TextInput
        label="Days the link stays open"
        inputMode="numeric"
        value={days}
        hasAutoFocus
        isDisabled={busy}
        onChange={(value) => {
          setDays(value);
          if (problem) setProblem("");
        }}
        status={problem ? { type: "error", message: problem } : undefined}
      />
    </FormDialog>
  );
}
