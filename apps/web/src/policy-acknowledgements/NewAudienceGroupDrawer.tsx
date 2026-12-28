import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { Actions, PageFailure, TightStack } from "../ui/layout";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { createAudienceGroup, type PolicyAudienceGroup } from "./transport";
import { useAudiencePeoplePicker } from "./useAudiencePeoplePicker";

/** The form for a new audience group, from the people directory and from the form that assigns a policy. */
export default function NewAudienceGroupDrawer({ access, cancelIsBack, isParentDirty, onClose, onCreated, onScopeError, onLeave }: {
  access: WorkspaceAccess;
  /** The form was opened from another form, which holds its input until this one closes. */
  cancelIsBack?: boolean;
  isParentDirty?: boolean;
  onClose: () => void;
  onCreated: (group: PolicyAudienceGroup) => void;
  onScopeError: (failure: unknown) => void;
  /** Closes the drawer this form was opened from as well: the session may no longer show it. */
  onLeave: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const toast = useActionToast();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [personIds, setPersonIds] = useState<string[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  const request = useRef<{ key: string; id: string } | undefined>(undefined);
  const active = useRef<AbortController | null>(null);
  const leave = useRef({ onScopeError, onLeave });
  leave.current = { onScopeError, onLeave };
  useEffect(() => () => active.current?.abort(), []);

  const onPickerScopeError = useCallback((failure: unknown) => {
    leave.current.onScopeError(failure);
    leave.current.onLeave();
  }, []);
  const people = useAudiencePeoplePicker({ access, enabled: true, activeOnly: true, onScopeError: onPickerScopeError });
  const options = useMemo(() => {
    const listed = new Set(people.people.map(({ id }) => id));
    // Someone picked before the search changed keeps an option, or the field would drop their name.
    const picked = personIds.filter((id) => !listed.has(id)).map((id) => ({ id, person: people.knownById.get(id) }));
    return [...people.people.map((person) => ({ id: person.id, person })), ...picked].map(({ id, person }) => ({
      value: id,
      label: !person ? t("ack.personId", { id })
        : person.email ? t("ack.nameAndEmail", { name: person.displayName, email: person.email }) : person.displayName,
    }));
  }, [people.people, people.knownById, personIds, t]);

  async function submit() {
    if (submitting) return;
    const input = { name: name.trim(), description: description.trim() || null, personIds };
    const key = JSON.stringify(input);
    if (request.current?.key !== key) request.current = { key, id: createRequestId() };
    const controller = new AbortController();
    active.current = controller;
    setSubmitting(true);
    setErrorKey("");
    try {
      const group = await createAudienceGroup(access, input, request.current.id, withRequestTimeout(controller.signal));
      if (controller.signal.aborted) return;
      toast.done(t("ack.groupCreated", { name: input.name }));
      onCreated(group);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      setSubmitting(false);
      if (isScopeFailure(failure)) {
        onScopeError(failure);
        // A refused save stays in the drawer with what was typed while the drawer holds the refusal.
        if (isAuthError(failure)) stopUnlessDeferred(() => leave.current.onLeave());
        else onLeave();
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "request_id_reused") request.current = undefined;
      setErrorKey(code === "policy_audience_group_exists" ? "ack.duplicateGroup"
        : code === "request_id_reused" ? "ack.submissionConflict" : "ack.saveDirectoryFailed");
    }
  }

  const { showMissing, missingStatus } = useMissingInput(name.trim() ? null : ["groupName", t("ack.groupNameRequired")], true);
  return (
    <FormDrawer
      title={t("ack.newAudienceGroup")}
      size="wide"
      cancelIsBack={cancelIsBack}
      cancelLabel={cancelIsBack ? t("common:dialog.back") : undefined}
      isParentDirty={isParentDirty}
      onClose={() => { if (!submitting) onClose(); }}
      onSubmit={() => void submit()}
      submitLabel={t("ack.createGroup")}
      isSubmitting={submitting}
      isDirty={Boolean(name.trim() || description.trim() || personIds.length > 0)}
      onMissing={showMissing}
      error={errorKey ? t(errorKey) : undefined}
    >
      <TextInput
        label={t("ack.groupName")}
        status={missingStatus("groupName")}
        placeholder={t("ack.groupPlaceholder")}
        value={name}
        isDisabled={submitting}
        onChange={setName}
      />
      <TextInput
        label={t("ack.description")}
        isOptional
        placeholder={t("ack.descriptionPlaceholder")}
        value={description}
        isDisabled={submitting}
        onChange={setDescription}
      />
      <TightStack>
        {(people.hasMultiplePages || people.hasMore || people.searchQuery.length > 0) && (
          <TextInput
            label={t("ack.searchDirectoryPeople")}
            isOptional
            type="search"
            startIcon="search"
            hasClear
            placeholder={t("ack.searchDirectoryHint")}
            value={people.searchQuery}
            isDisabled={submitting}
            onChange={people.setSearchQuery}
          />
        )}
        <MultiSelector
          triggerDisplay="labels"
          label={t("ack.initialMembers")}
          isOptional
          placeholder={!people.hasLoaded && people.loading ? t("ack.loadingPeople") : t("ack.selectPeople")}
          options={options}
          value={personIds}
          onChange={setPersonIds}
          hasSearch
          searchPlaceholder={t("ack.searchPeople")}
          hasClear
          emptyText={people.searchQuery.trim() ? t("ack.noMatchingActive") : t("ack.noActivePeople")}
          isLoading={people.loading}
          isDisabled={submitting}
        />
        {people.error && <PageFailure kind="load" title={people.error} onRetry={people.retry} />}
        {people.hasMore && (
          <Actions>
            <Button
              type="button"
              label={t("ack.loadMorePeople")}
              variant="ghost"
              isLoading={people.loadingMore}
              isDisabled={submitting}
              onClick={people.loadMore}
            />
          </Actions>
        )}
      </TightStack>
    </FormDrawer>
  );
}
