import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { memberKeys } from "../members/queries";
import { myWorkKeys } from "../my-work/queries";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { peopleKeys } from "./queries";
import { undoPersonDeparture } from "./transport";

/** Puts back a person who was marked as left by mistake, with the app membership that was closed with it. */
export default function UndoDepartureDialog({ access, person, onClose, onUndone, onScopeError }: {
  access: WorkspaceAccess;
  person: { id: string; displayName: string; opensMembership: boolean };
  onClose: () => void;
  onUndone?: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const client = useQueryClient();
  const toast = useActionToast();
  const name = person.displayName;
  const undo = useMutation({
    mutationFn: () => undoPersonDeparture(access, person.id, withRequestTimeout(new AbortController().signal)),
    onSuccess: (undone) => {
      void client.invalidateQueries({ queryKey: peopleKeys.all(access) });
      void client.invalidateQueries({ queryKey: memberKeys.all(access) });
      void client.invalidateQueries({ queryKey: myWorkKeys.all(access) });
      toast.done(t(undone.membershipLost ? "undoDeparture.membershipLost"
        : undone.membershipOpened ? "undoDeparture.membershipOpened" : "undoDeparture.done", { name }));
      onUndone?.();
      onClose();
    },
    onError: (failure) => { if (isAuthError(failure)) onScopeError(failure); },
  });
  const code = undo.error ? apiErrorCode(undo.error) : undefined;
  return (
    <ConfirmDialog
      title={t("undoDeparture.question", { name })}
      description={t(person.opensMembership ? "undoDeparture.consequenceWithMembership" : "undoDeparture.consequence", { name })}
      actionLabel={t("undoDeparture.undoDeparture")}
      actionVariant="primary"
      isBusy={undo.isPending}
      error={!undo.error ? undefined
        : code === "person_email_taken" ? t("undoDeparture.emailTaken")
          : code === "custom_role_beyond_member" ? t("undoDeparture.roleBeyondYours")
            : code === "role_not_allowed" ? t("undoDeparture.administratorOnly") : t("undoDeparture.failed")}
      onClose={onClose}
      onConfirm={() => undo.mutate()}
    />
  );
}
