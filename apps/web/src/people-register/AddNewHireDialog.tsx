import { useTranslation } from "react-i18next";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { apiErrorCode, isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { personName } from "../ui/Person";
import { describedItem, SearchPicker } from "../ui/pickers/SearchPicker";
import { addNewHire, type NewHireRecord } from "./newHiresTransport";
import { rememberNewHires } from "./queries";
import { listPeople, type RegisterPerson } from "./transport";
import { useMissingInput } from "../ui/forms/useMissingInput";

function option(person: RegisterPerson) {
  return describedItem(person.id, personName(person), person.email ?? "");
}

/** Tracks someone of the directory as a new hire by hand: a person no connected source of people lists. */
export default function AddNewHireDialog({ access, onClose, onAdded, onScopeError }: {
  access: WorkspaceAccess;
  onClose: () => void;
  onAdded: (record: NewHireRecord) => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [person, setPerson] = useState<RegisterPerson | null>(null);
  const [startOn, setStartOn] = useState<ISODateString | undefined>();
  const save = useMutation({
    mutationFn: (input: { personId: string; startOn: string }) =>
      addNewHire(access, input, withRequestTimeout(new AbortController().signal)),
    onSuccess: (record) => {
      rememberNewHires(queryClient, access, { record });
      toast.done(t("newHires.added"));
      onAdded(record);
    },
    onError: (failure) => { if (failure instanceof ControlScopeError || isAuthError(failure)) onScopeError(failure); },
  });
  const code = apiErrorCode(save.error);
  const { showMissing, missingStatus } = useMissingInput(!person ? ["person", t("newHires.choosePerson")] : !startOn ? ["startOn", t("newHires.enterStartDate")] : null);
  return (
    <FormDialog
      title={t("newHires.add")}
      onClose={onClose}
      onSubmit={() => person && startOn && save.mutate({ personId: person.id, startOn })}
      submitLabel={t("newHires.add")}
      isSubmitting={save.isPending}
      onMissing={showMissing}
      error={!save.error ? undefined
        : code === "new_hire_already_tracked" ? t("newHires.alreadyTracked")
          : code === "new_hire_date_invalid" ? t("newHires.invalidStartDate")
            : isNotFoundError(save.error) ? t("newHires.personGone") : t("newHires.couldNotAdd")}
    >
      <SearchPicker<RegisterPerson>
        access={access}
        label={t("newHires.person")} status={missingStatus("person")}
        isDisabled={save.isPending}
        value={person ? option(person) : null}
        toItem={option}
        onChange={(next) => {
          save.reset();
          setPerson(next);
          // The directory's first day, which the operator can correct.
          if (next?.joinedOn) setStartOn(next.joinedOn as ISODateString);
        }}
        onAccessError={onScopeError}
        search={async (scope, q, signal) => {
          const result = await listPeople(scope, { q, page: 1, status: "active", overdue: false, group: null }, signal);
          return { items: result.people, hasMore: result.total > result.people.length };
        }}
        words={{
          placeholder: t("managerDialog.searchByNameOrEmail"), emptyList: t("managerDialog.noActivePeople"), noMatch: t("managerDialog.noMatchingPeople"),
          moreMatch: t("managerDialog.narrowYourSearchToSeeMorePeople"), moreOnOpen: t("managerDialog.searchToFindMorePeople"),
          loadFailed: t("managerDialog.couldNotLoadPeople"),
        }}
      />
      <DateField label={t("newHires.startDate")} status={missingStatus("startOn")} value={startOn} isDisabled={save.isPending}
        onChange={(day) => { save.reset(); setStartOn(day); }} />
    </FormDialog>
  );
}
