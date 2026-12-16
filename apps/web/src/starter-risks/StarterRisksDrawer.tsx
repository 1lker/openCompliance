import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { riskRegisterKeys } from "../risk-register/queries";
import { riskRatingCompact } from "../risk-register/riskStatus";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { ContentStack, EmptyState, InlineFacts, InlineRow, PageFailure, TightStack } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { starterRiskKeys, starterRisksQuery } from "./queries";
import { adoptStarterRisks, type OfferedRisk } from "./transport";

/** "1 risk" or "3 risks". */
function riskCount(count: number): string {
  return count === 1 ? "1 risk" : `${count} risks`;
}

/** How many of the controls the entry names are already in the register. */
function controlsFact(entry: OfferedRisk): string {
  const inRegister = entry.controls.filter((control) => control.controlId !== null).length;
  const total = entry.controls.length;
  if (inRegister === 0) return total === 1 ? "Its control is not in the register yet" : `None of its ${total} controls in the register yet`;
  return `Links ${inRegister} of ${total} ${total === 1 ? "control" : "controls"}`;
}

const conflicts: Record<string, string> = {
  library_changed: "The list of common risks changed since you opened it. Nothing was added. Close this and open it again.",
  entry_unavailable: "Some of these risks were added in the meantime. Nothing was added. Close this and open it again.",
};

/**
 * Adds common risks from the starter library as drafts: each with suggested likelihood, impact and a mitigation,
 * linked to the starter controls that are already in the register.
 */
export default function StarterRisksDrawer({ access, isOpen, onClose, onAccessChange, onAdded }: {
  access: WorkspaceAccess;
  isOpen: boolean;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
  /** The risks were created; the register shows them as drafts. */
  onAdded: (count: number) => void;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const libraryRead = useQuery({ ...starterRisksQuery(access), enabled: isOpen });
  const [selected, setSelected] = useState<string[]>([]);
  const [owner, setOwner] = useState(access.memberId);
  const [error, setError] = useState("");
  const requestId = useRef(createRequestId("starter-risks"));

  useEffect(() => {
    if (!isOpen) return;
    setSelected([]);
    setOwner(access.memberId);
    setError("");
    requestId.current = createRequestId("starter-risks");
  }, [isOpen, access.memberId]);

  const library = libraryRead.data;
  const offered = useMemo(() => library?.entries.filter((entry) => entry.riskId === null) ?? [], [library]);
  const adoptedCount = (library?.entries.length ?? 0) - offered.length;
  const groups = useMemo(() => (library?.categories ?? [])
    .map((category) => ({ ...category, entries: offered.filter((entry) => entry.category === category.id) }))
    .filter((group) => group.entries.length > 0), [library, offered]);

  const adopt = useMutation({
    mutationFn: (input: { entryIds: string[]; ownerMemberId: string; libraryVersion: number }) =>
      adoptStarterRisks(access, { ...input, requestId: requestId.current }, withRequestTimeout()),
    onSuccess: (adoption) => {
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
      void queryClient.invalidateQueries({ queryKey: starterRiskKeys.library(access), exact: true });
      toast.done(`${riskCount(adoption.created.length)} added as drafts.`);
      onAdded(adoption.created.length);
      onClose();
    },
    onError: (failure) => {
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      const code = apiErrorCode(failure);
      const conflict = code ? conflicts[code] : undefined;
      setError(conflict ?? "Could not add the risks. Nothing was added. Try again.");
      if (conflict) {
        requestId.current = createRequestId("starter-risks");
        void queryClient.invalidateQueries({ queryKey: starterRiskKeys.library(access), exact: true });
      }
    },
  });

  const busy = adopt.isPending;
  // A retry of the same choice replays its request; a different choice is a new request.
  const changed = () => {
    requestId.current = createRequestId("starter-risks");
    if (error) setError("");
  };
  const submit = () => {
    if (!library || selected.length === 0) return;
    adopt.mutate({ entryIds: selected, ownerMemberId: owner, libraryVersion: library.version });
  };

  const content = !library ? (
    libraryRead.isError ? (
      <PageFailure kind="load" title="Could not load the common risks." onRetry={() => void libraryRead.refetch()} />
    ) : (
      <RegionSkeleton label="Loading common risks" rows={3} />
    )
  ) : offered.length === 0 ? (
    <EmptyState
      variant="first-use"
      hint="Every common risk is already in the register."
    >
      Nothing left to add
    </EmptyState>
  ) : (
    <FormSection title="Risks"
      description="Each risk starts as a draft with a suggested likelihood, impact and treatment, linked to the controls already in your register. Reassess a draft to make it yours.">
      <PersonPicker access={access} role="operator" label="Owner" value={owner}
        description="Owns every added risk. You can change the owner of each risk later."
        onChange={(value) => { setOwner(value); changed(); }} onAuthFailure={onAccessChange} isRequired isDisabled={busy} />
      <InlineRow>
        <Text role="status" hasTabularNumbers>{selected.length} of {offered.length} selected</Text>
        <Button label="Select all" variant="ghost" isDisabled={busy || selected.length === offered.length}
          onClick={() => { setSelected(offered.map((entry) => entry.id)); changed(); }} />
        <Button label="Clear" variant="ghost" isDisabled={busy || selected.length === 0}
          onClick={() => { setSelected([]); changed(); }} />
      </InlineRow>
      {adoptedCount > 0 && (
        <Text color="secondary">
          {adoptedCount === 1 ? "1 common risk is already in the register and is not offered again."
            : `${adoptedCount} common risks are already in the register and are not offered again.`}
        </Text>
      )}
      {groups.map((group) => {
        const ids = group.entries.map((entry) => entry.id);
        return (
          <ContentStack key={group.id}>
            <Heading level={3}>{group.name}</Heading>
            <CheckboxList label={`${group.name} risks`} isLabelHidden hasDividers isDisabled={busy}
              value={selected.filter((id) => ids.includes(id))}
              onChange={(value) => {
                setSelected((current) => [...current.filter((id) => !ids.includes(id)), ...value]);
                changed();
              }}>
              {group.entries.map((entry) => (
                <CheckboxListItem key={entry.id} value={entry.id} label={entry.title}
                  description={(
                    <TightStack>
                      <Text color="secondary">{entry.riskStatement}</Text>
                      <InlineFacts items={[riskRatingCompact(entry) ?? undefined, controlsFact(entry)]} />
                    </TightStack>
                  )} />
              ))}
            </CheckboxList>
          </ContentStack>
        );
      })}
    </FormSection>
  );

  return (
    <FormDrawer isOpen={isOpen} title="Add common risks" size="wide"
      isDirty={selected.length > 0} onClose={onClose} onSubmit={offered.length > 0 ? submit : undefined}
      submitLabel={selected.length > 0 ? `Add ${riskCount(selected.length)}` : "Add risks"}
      cancelLabel={offered.length === 0 && library ? "Close" : "Cancel"}
      isSubmitting={busy} isSubmitDisabled={!library}
      disabledReason={library && offered.length > 0 && selected.length === 0 ? "Select at least one risk." : undefined}
      error={error || undefined}>
      {content}
    </FormDrawer>
  );
}
