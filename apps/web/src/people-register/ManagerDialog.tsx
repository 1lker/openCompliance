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
  person: RegisterPerson;
  onClose: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const [manager, select] = useState<Manager | null>(person.manager ?? null);
  const client = useQueryClient();
  const toast = useActionToast();
  const save = useMutation({
    mutationFn: () => setManager(access, person.id, manager?.id ?? null, withRequestTimeout(new AbortController().signal)),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: peopleKeys.all(access) });
      toast.done(manager ? "Manager updated." : "Manager removed.");
      onClose();
    },
    onError: (error) => { if (isAuthError(error)) onScopeError(error); },
  });
  const error = save.error;
  return (
    <FormDialog title="Change manager" subtitle={personName(person)} onClose={onClose}
      onSubmit={() => save.mutate()} submitLabel="Save" isSubmitting={save.isPending}
      isSubmitDisabled={manager?.id === person.manager?.id}
      error={isNotFoundError(error) ? "The person or manager is no longer available. Refresh the register."
        : error instanceof ApiError && error.status === 400 ? "Choose someone outside this person’s reporting chain."
          : error ? "Could not save the manager. Try again." : undefined}>
      <SearchPicker<Manager> access={access} label="Manager" isOptional isDisabled={save.isPending}
        value={manager ? option(manager) : null} toItem={option}
        onChange={(next) => { save.reset(); select(next); }}
        onAccessError={onScopeError}
        unavailableReason={(id) => id === person.id ? "A person cannot manage themselves." : undefined}
        search={async (scope, q, signal) => {
          const result = await listPeople(scope, { q, page: 1, status: "active", overdue: false, group: null }, signal);
          return { items: result.people, hasMore: result.total > result.people.length };
        }}
        words={{
          placeholder: "Search by name or email", emptyList: "No active people", noMatch: "No matching people",
          moreMatch: "Narrow your search to see more people.", moreOnOpen: "Search to find more people.",
          loadFailed: "Could not load people.",
        }} />
    </FormDialog>
  );
}
