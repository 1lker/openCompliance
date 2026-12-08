import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  listAllActiveAudiencePeople,
  reassignPolicyRecipient,
  type PolicyDirectoryPerson,
  type PolicyDistributionRecipient,
  type PolicyDistributionRoundDetail,
} from "./transport";

export default function ReassignRecipientDialog({
  access,
  policyId,
  roundId,
  recipient,
  isOpen,
  onClose,
  onSaved,
  onScopeError,
}: {
  access: WorkspaceAccess;
  policyId: string;
  roundId: string;
  recipient: PolicyDistributionRecipient;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (detail: PolicyDistributionRoundDetail) => void;
  onScopeError: (failure: unknown) => void;
}) {
  const toast = useActionToast();
  const [dueOn, setDueOn] = useState<ISODateString | undefined>(recipient.dueOn as ISODateString);
  const [dueDateRejected, setDueDateRejected] = useState(false);
  const [replacementPersonId, setReplacementPersonId] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [people, setPeople] = useState<PolicyDirectoryPerson[]>([]);
  const [loadingPeople, setLoadingPeople] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const requestRef = useRef<{ key: string; id: string } | undefined>(undefined);
  const submitAbortRef = useRef<AbortController | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const onScopeErrorRef = useRef(onScopeError);
  onScopeErrorRef.current = onScopeError;

  useEffect(() => {
    if (!isOpen) {
      submitAbortRef.current?.abort();
      submitAbortRef.current = null;
      setSubmitting(false);
    }
  }, [isOpen]);

  useEffect(() => () => {
    submitAbortRef.current?.abort();
    submitAbortRef.current = null;
  }, []);

  useEffect(() => {
    if (!isOpen) return undefined;
    const controller = new AbortController();
    setDueOn(recipient.dueOn as ISODateString);
    setDueDateRejected(false);
    setReplacementPersonId(null);
    setReason("");
    setError("");
    setLoadingPeople(true);
    requestRef.current = undefined;

    void listAllActiveAudiencePeople(access, withRequestTimeout(controller.signal)).then(
      (loaded) => {
        if (controller.signal.aborted) return;
        setPeople(loaded.filter((person) => person.id !== recipient.personId));
        setLoadingPeople(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        setLoadingPeople(false);
        if (isScopeFailure(failure)) {
          onScopeErrorRef.current(failure);
          onCloseRef.current();
        }
      },
    );
    return () => controller.abort();
  }, [access, isOpen, recipient.id, recipient.dueOn, recipient.personId]);

  const replacementOptions = useMemo(
    () =>
      people.map((person) => ({
        value: person.id,
        label: person.displayName,
        description: [person.email, person.department].filter(Boolean).join(" · ") || undefined,
      })),
    [people],
  );

  const disabledReason = dueDateRejected || !dueOn ? "Enter a valid UTC due date." : undefined;
  const isDirty =
    dueOn !== (recipient.dueOn as ISODateString) ||
    replacementPersonId !== null ||
    reason.trim().length > 0;

  async function handleSubmit() {
    if (submitting || disabledReason || !dueOn) return;
    const trimmedReason = reason.trim();
    const input = {
      dueOn,
      reason: trimmedReason || null,
      replacementPersonId: replacementPersonId || null,
    };
    const key = JSON.stringify([policyId, roundId, recipient.id, input]);
    if (requestRef.current?.key !== key) {
      requestRef.current = { key, id: createRequestId() };
    }
    const { id: requestId } = requestRef.current;

    submitAbortRef.current?.abort();
    const controller = new AbortController();
    submitAbortRef.current = controller;
    setSubmitting(true);
    setError("");
    try {
      const updated = await reassignPolicyRecipient(
        access,
        policyId,
        roundId,
        recipient.id,
        input,
        requestId,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      requestRef.current = undefined;
      setSubmitting(false);
      toast.done(
        replacementPersonId
          ? `Reassigned acknowledgement from ${recipient.displayName}.`
          : `Updated due date for ${recipient.displayName}.`,
      );
      onSaved(updated);
      onCloseRef.current();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      setSubmitting(false);
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        onCloseRef.current();
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "policy_recipient_closed") {
        setError("This recipient is already closed or acknowledged and can no longer be reassigned.");
      } else {
        setError("Could not save changes. Check the due date and try again.");
      }
    } finally {
      if (submitAbortRef.current === controller) submitAbortRef.current = null;
    }
  }

  return (
    <FormDrawer
      title="Reassign or change due date"
      subtitle={recipient.displayName}
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel="Save changes"
      isSubmitting={submitting}
      isDirty={isDirty}
      disabledReason={disabledReason}
      error={error || undefined}
    >
      <Text color="secondary">
        Update the due date for this recipient, or transfer the open acknowledgement to a replacement person.
      </Text>
      <DateField
        label="Due date (UTC)"
        presentation="popover"
        value={dueOn}
        isDisabled={submitting}
        onChange={setDueOn}
        onEntryErrorChange={(entry) => setDueDateRejected(entry !== null)}
      />
      <Selector
        label="Reassign to another person"
        isOptional
        description="Closes this person's open entry as not required and opens a pending entry for the replacement."
        placeholder={loadingPeople ? "Loading active people" : "Keep current recipient"}
        options={replacementOptions}
        value={replacementPersonId}
        onChange={setReplacementPersonId}
        hasClear
        hasSearch
        searchPlaceholder="Search active people"
        emptyText="No other active people in directory"
        isDisabled={submitting || loadingPeople}
      />
      <TextInput
        label="Reason"
        isOptional
        description="Recorded in the round snapshot history and workspace activity."
        placeholder="For example Extended due window or Role transfer"
        value={reason}
        isDisabled={submitting}
        onChange={setReason}
      />
    </FormDrawer>
  );
}
