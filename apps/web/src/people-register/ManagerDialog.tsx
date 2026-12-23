import { useTranslation } from "react-i18next";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { describedItem, SearchPicker } from "../ui/pickers/SearchPicker";
import { personName } from "../ui/Person";
import { peopleKeys } from "./queries";
import { listPeople, setManager, type RegisterPerson } from "./transport";

type Manager = NonNullable<RegisterPerson["manager"]>;

function option(person: Manager) {
  return describedItem(person.id, personName(person), person.email ?? "");
}

export default function ManagerDialog({ access, person, onClose, onScopeError }: {
  access: WorkspaceAccess;
  person: Pick<RegisterPerson, "id" | "displayName" | "manager">;
  onClose: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const [manager, select] = useState<Manager | null>(person.manager ?? null);
  const client = useQueryClient();
  const toast = useActionToast();
  const save = useMutation({
    mutationFn: () => setManager(access, person.id, manager?.id ?? null, withRequestTimeout(new AbortController().signal)),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: peopleKeys.people(access) });
      void client.invalidateQueries({ queryKey: peopleKeys.chart(access) });
      toast.done(manager ? t("managerDialog.managerUpdated") : t("managerDialog.managerRemoved"));
      onClose();
    },
    onError: (error) => { if (isAuthError(error)) onScopeError(error); },
  });
  const error = save.error;
  return (
    <FormDialog title={t("managerDialog.changeManager")} subtitle={personName(person)} onClose={onClose}
      onSubmit={() => save.mutate()} submitLabel={t("managerDialog.save")} isSubmitting={save.isPending}
      disabledReason={manager?.id === person.manager?.id ? t("common:field.changeToSave") : undefined}
      error={isNotFoundError(error) ? t("managerDialog.managerUnavailable")
        : error instanceof ApiError && error.status === 400 ? t("managerDialog.managerCycle")
          : error ? t("managerDialog.couldNotSaveTheManagerTryAgain") : undefined}>
      <SearchPicker<Manager> access={access} label={t("managerDialog.manager")} isOptional isDisabled={save.isPending}
        value={manager ? option(manager) : null} toItem={option}
        onChange={(next) => { save.reset(); select(next); }}
        onAccessError={onScopeError}
        unavailableReason={(id) => id === person.id ? t("managerDialog.aPersonCannotManageThemselves") : undefined}
        search={async (scope, q, signal) => {
          const result = await listPeople(scope, { q, page: 1, status: "active", overdue: false, group: null }, signal);
          return { items: result.people, hasMore: result.total > result.people.length };
        }}
        words={{
          placeholder: t("managerDialog.searchByNameOrEmail"), emptyList: t("managerDialog.noActivePeople"), noMatch: t("managerDialog.noMatchingPeople"),
          moreMatch: t("managerDialog.narrowYourSearchToSeeMorePeople"), moreOnOpen: t("managerDialog.searchToFindMorePeople"),
          loadFailed: t("managerDialog.couldNotLoadPeople"),
        }} />
    </FormDialog>
  );
}
