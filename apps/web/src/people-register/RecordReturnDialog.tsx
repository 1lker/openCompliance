import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { memberKeys } from "../members/queries";
import { myWorkKeys } from "../my-work/queries";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField, toDateValue } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { FormDialog } from "../ui/overlay/Dialogs";
import { peopleKeys } from "./queries";
import { todayUtc } from "./today";
import { recordPersonReturn } from "./transport";

/** Lists somebody who left as working here again from a day. Unlike an undone departure, theirs stays on record. */
export default function RecordReturnDialog({ access, person, leftOn, since, onClose, onScopeError }: {
  access: WorkspaceAccess;
  person: { id: string; displayName: string };
  /** Their last day here. */
  leftOn: string;
  /** The first day the HR system states; null when it states none after the last day. */
  since: string | null;
  onClose: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const client = useQueryClient();
  const toast = useActionToast();
  const name = person.displayName;
  const [returnedOn, setReturnedOn] = useState(toDateValue(since ?? ""));
  const [isRejected, setIsRejected] = useState(false);
  const isPossible = returnedOn !== undefined && returnedOn <= todayUtc() && returnedOn > leftOn;
  const { showMissing, missingStatus } = useMissingInput(
    isRejected || !isPossible ? ["returnedOn", t("recordReturn.chooseDay", { leftOn: formatDate(leftOn) })] : null,
  );
  const record = useMutation({
    mutationFn: (day: string) => recordPersonReturn(access, person.id, day, withRequestTimeout(new AbortController().signal)),
    onSuccess: (_, day) => {
      void client.invalidateQueries({ queryKey: peopleKeys.all(access) });
      void client.invalidateQueries({ queryKey: memberKeys.all(access) });
      void client.invalidateQueries({ queryKey: myWorkKeys.all(access) });
      toast.done(t("recordReturn.done", { name, date: formatDate(day) }));
      onClose();
    },
    onError: (failure) => { if (isAuthError(failure)) onScopeError(failure); },
  });
  return (
    <FormDialog
      title={t("recordReturn.question", { name })}
      isOpen
      onClose={onClose}
      onSubmit={() => { if (returnedOn) record.mutate(returnedOn); }}
      submitLabel={t("recordReturn.recordReturn")}
      isSubmitting={record.isPending}
      onMissing={showMissing}
      error={!record.error ? undefined
        : t(apiErrorCode(record.error) === "person_email_taken" ? "undoDeparture.emailTaken" : "recordReturn.failed")}
    >
      <Text color="secondary">{t("recordReturn.consequence")}</Text>
      <DateField
        label={t("recordReturn.returnedOn")}
        isRequired
        value={returnedOn}
        isDisabled={record.isPending}
        onChange={setReturnedOn}
        onEntryErrorChange={(entry) => setIsRejected(entry !== null)}
        status={missingStatus("returnedOn")}
      />
    </FormDialog>
  );
}
