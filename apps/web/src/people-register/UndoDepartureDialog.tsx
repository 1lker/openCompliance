import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { memberKeys } from "../members/queries";
import { memberRoleLabel } from "../members/transport";
import { myWorkKeys } from "../my-work/queries";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { peopleKeys } from "./queries";
import { undoPersonDeparture } from "./transport";

type Schemas = components["schemas"];

/** Puts back a person who was marked as left by mistake, with the app membership that was closed with it. */
export default function UndoDepartureDialog({ access, person, membership, closedRole, onClose, onUndone, onScopeError }: {
  access: WorkspaceAccess;
  person: { id: string; displayName: string };
  membership: Schemas["AppMembership"] | null;
  /** The role the membership opens again with. */
  closedRole: Schemas["ClosedRole"] | null;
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
      description={closedRole
        ? t("undoDeparture.consequenceWithMembership", {
            name, role: memberRoleLabel({ ...closedRole, customRoleName: closedRole.customRoleName ?? undefined }),
          })
        : t(membership === "closed_since" ? "undoDeparture.consequenceMembershipStays" : "undoDeparture.consequence", { name })}
      actionLabel={t("undoDeparture.undoDeparture")}
      actionVariant="primary"
      isBusy={undo.isPending}
      error={!undo.error ? undefined
        : code === "person_email_taken" ? t("undoDeparture.emailTaken")
          : code === "member_exists" ? t("undoDeparture.memberExists")
          : code === "permissions_not_held" ? t("undoDeparture.permissionsBeyondYours")
          : code === "custom_role_beyond_member" ? t("undoDeparture.roleBeyondYours")
            : code === "role_not_allowed" ? t("undoDeparture.administratorOnly") : t("undoDeparture.failed")}
      onClose={onClose}
      onConfirm={() => undo.mutate()}
    />
  );
}
