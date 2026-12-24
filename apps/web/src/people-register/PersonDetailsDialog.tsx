import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ApiError, apiErrorCode, isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { peopleKeys } from "./queries";
import { correctPersonDetails, type RegisterPerson } from "./transport";
import { useMissingInput } from "../ui/forms/useMissingInput";

/** Corrects the name, email and department of a person who was added by hand. */
export default function PersonDetailsDialog({ access, person, onClose, onScopeError }: {
  access: WorkspaceAccess;
  person: Pick<RegisterPerson, "id" | "displayName" | "email" | "department">;
  onClose: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  // The details as they were when the form opened: a refresh behind it must not pass for having been seen.
  const [previous] = useState({ displayName: person.displayName, email: person.email, department: person.department });
  const [name, setName] = useState(previous.displayName);
  const [email, setEmail] = useState(previous.email ?? "");
  const [department, setDepartment] = useState(previous.department ?? "");
  const client = useQueryClient();
  const toast = useActionToast();
  const details = { displayName: name.trim(), email: email.trim() || null, department: department.trim() || null };
  const isUnchanged = details.displayName === previous.displayName && details.email === previous.email
    && details.department === previous.department;
  const save = useMutation({
    mutationFn: () => correctPersonDetails(access, person.id, previous, details, withRequestTimeout(new AbortController().signal)),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: peopleKeys.all(access) });
      toast.done(t("detailsDialog.saved"));
      onClose();
    },
    onError: (error) => {
      if (isAuthError(error)) onScopeError(error);
      // The form is opened again to see what somebody else saved, so the list must hold it by then.
      if (apiErrorCode(error) === "person_changed") void client.invalidateQueries({ queryKey: peopleKeys.all(access) });
    },
  });
  const { error } = save;
  const code = error ? apiErrorCode(error) : undefined;
  const isEmailTaken = code === "person_email_taken";
  const failure = isEmailTaken ? undefined
    : code === "person_changed" ? t("detailsDialog.changed")
      : code === "person_managed_elsewhere" ? t("detailsDialog.managedElsewhere")
        : isNotFoundError(error) ? t("detailsDialog.unavailable")
          : error instanceof ApiError && error.status === 400 ? t("detailsDialog.invalid")
            : error ? t("detailsDialog.couldNotSave") : undefined;
  const { showMissing, missingStatus } = useMissingInput(details.displayName ? null : ["name", t("detailsDialog.nameRequired")]);
  return (
    <FormDialog title={t("detailsDialog.editDetails")} onClose={onClose} onSubmit={() => save.mutate()}
      submitLabel={t("detailsDialog.save")} isSubmitting={save.isPending} isDirty={!isUnchanged}
      onMissing={showMissing} disabledReason={isUnchanged ? t("detailsDialog.nothingChanged") : undefined}
      error={failure}>
      <TextInput label={t("detailsDialog.name")} status={missingStatus("name")} value={name} isDisabled={save.isPending}
        onChange={(value) => { save.reset(); setName(value); }} />
      <TextInput label={t("detailsDialog.workEmail")} isOptional value={email} isDisabled={save.isPending}
        status={isEmailTaken ? { type: "error", message: t("detailsDialog.emailTaken") } : undefined}
        onChange={(value) => { save.reset(); setEmail(value); }} />
      <TextInput label={t("detailsDialog.department")} isOptional value={department} isDisabled={save.isPending}
        onChange={(value) => { save.reset(); setDepartment(value); }} />
    </FormDialog>
  );
}
