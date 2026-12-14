import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { Actions, PageFailure, TightStack } from "../ui/layout";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  reassignPolicyRecipient,
  type PolicyDistributionRecipient,
  type PolicyDistributionRoundDetail,
} from "./transport";
import { useAudiencePeoplePicker } from "./useAudiencePeoplePicker";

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
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const requestRef = useRef<{ key: string; id: string } | undefined>(undefined);
  const submitAbortRef = useRef<AbortController | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const onSavedRef = useRef(onSaved);
  onSavedRef.current = onSaved;
  const onScopeErrorRef = useRef(onScopeError);
  onScopeErrorRef.current = onScopeError;

  const handlePickerScopeError = useCallback((failure: unknown) => {
    onScopeErrorRef.current(failure);
    onCloseRef.current();
  }, []);

  const peoplePicker = useAudiencePeoplePicker({
    access,
    enabled: isOpen,
    activeOnly: true,
    onScopeError: handlePickerScopeError,
  });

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
    if (!isOpen) return;
    setDueOn(recipient.dueOn as ISODateString);
    setDueDateRejected(false);
    setReplacementPersonId(null);
    setReason("");
    setError("");
    requestRef.current = undefined;
  }, [isOpen, recipient.id, recipient.dueOn]);

  const replacementOptions = useMemo(() => {
    const options: Array<{ value: string; label: string; description?: string }> = [];
    const seen = new Set<string>();
    for (const person of peoplePicker.people) {
      if (person.id === recipient.personId) continue;
      seen.add(person.id);
      options.push({
        value: person.id,
        label: person.displayName,
        description: [person.email, person.department].filter(Boolean).join(" · ") || undefined,
      });
    }
    if (replacementPersonId && replacementPersonId !== recipient.personId && !seen.has(replacementPersonId)) {
      const known = peoplePicker.knownById.get(replacementPersonId);
      options.push({
        value: replacementPersonId,
        label: known ? known.displayName : `Person ${replacementPersonId}`,
        description: known ? [known.email, known.department].filter(Boolean).join(" · ") || undefined : undefined,
      });
    }
    return options;
  }, [peoplePicker.knownById, peoplePicker.people, recipient.personId, replacementPersonId]);

  const showServerSearch =
    peoplePicker.hasMultiplePages || peoplePicker.hasMore || peoplePicker.searchQuery.length > 0;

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
      onSavedRef.current(updated);
      onCloseRef.current();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      setSubmitting(false);
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        // A refused reassignment stays in the drawer with what was chosen while the drawer holds the refusal.
        if (isAuthError(failure)) stopUnlessDeferred(() => onCloseRef.current());
        else onCloseRef.current();
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "policy_recipient_closed") {
        setError("This recipient is already closed or acknowledged and can no longer be reassigned.");
      } else if (code === "request_id_reused") {
        requestRef.current = undefined;
        setError("This request conflicted with a prior reassignment. Review your changes and try again.");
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
      size="wide"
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
      <TightStack>
        {showServerSearch && (
          <TextInput
            label="Search directory people"
            isOptional
            type="search"
            startIcon="search"
            hasClear
            placeholder="Search directory by name, email, or department"
            value={peoplePicker.searchQuery}
            isDisabled={submitting}
            onChange={peoplePicker.setSearchQuery}
          />
        )}
        <Selector
          label="Reassign to another person"
          isOptional
          description="Closes this person's open entry as not required and opens a pending entry for the replacement."
          placeholder={!peoplePicker.hasLoaded && peoplePicker.loading ? "Loading active people" : "Keep current recipient"}
          options={replacementOptions}
          value={replacementPersonId}
          onChange={setReplacementPersonId}
          hasClear
          hasSearch
          searchPlaceholder="Search active people"
          emptyText={
            peoplePicker.hasMore
              ? "No other loaded people match. Search or load more people."
              : "No other active people in directory"
          }
          isLoading={peoplePicker.loading}
          isDisabled={submitting}
        />
        {peoplePicker.error && (
          <PageFailure
            kind="load"
            title={peoplePicker.error}
            onRetry={peoplePicker.retry}
          />
        )}
        {peoplePicker.hasMore && (
          <Actions>
            <Button
              type="button"
              label="Load more people"
              variant="ghost"
              isLoading={peoplePicker.loadingMore}
              isDisabled={submitting}
              onClick={peoplePicker.loadMore}
            />
          </Actions>
        )}
      </TightStack>
      <TextInput
        label="Reason"
        isOptional
        description="Recorded in round history and workspace activity."
        placeholder="For example Extended due window or Role transfer"
        value={reason}
        isDisabled={submitting}
        onChange={setReason}
      />
    </FormDrawer>
  );
}
