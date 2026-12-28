import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { inlineCount } from "../i18n/people";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Timeline, InlineFacts, Region } from "../ui/layout";
import { ConfirmDialog, ReasonDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { ConfirmationEntry } from "./ConfirmationEntry";
import { confirmPeopleList, withdrawPeopleList, type PeopleSource } from "./sourceTransport";

/**
 * The people list a workspace without a source of people keeps by hand. Tests about people judge by it only while
 * someone's confirmation that it is complete holds; every confirmation stays listed with who gave it and why.
 */
export function ListByHand({ access, list, onChanged, onScopeError }: {
  access: WorkspaceAccess;
  list: PeopleSource["byHand"];
  onChanged: (next: PeopleSource) => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const toast = useActionToast();
  const [open, setOpen] = useState<"confirm" | "withdraw" | null>(null);
  const [reason, setReason] = useState("");
  const [isMissing, setMissing] = useState(false);
  const { confirmation, earlier } = list;
  const saving = useMutation({
    mutationFn: (action: "confirm" | "withdraw") => {
      const signal = withRequestTimeout(undefined);
      return action === "confirm" ? confirmPeopleList(access, reason.trim(), signal) : withdrawPeopleList(access, signal);
    },
    onSuccess: (next, action) => {
      onChanged(next);
      setOpen(null);
      toast.done(t(action === "confirm" ? "handList.saved" : "handList.withdrawn"));
    },
    onError: (failure) => {
      if (failure instanceof ControlScopeError || isAuthError(failure)) onScopeError(failure);
    },
  });
  const error = saving.isError
    ? t(apiErrorCode(saving.error) === "people_source_in_use" ? "handList.inUse" : "handList.couldNotSave") : undefined;
  const show = (next: "confirm" | "withdraw") => {
    saving.reset();
    setReason("");
    setMissing(false);
    setOpen(next);
  };

  return (
    <Region
      title={t("handList.title")}
      actions={(
        <>
          {confirmation && <Button label={t("handList.withdraw")} variant="secondary" onClick={() => show("withdraw")} />}
          <Button label={t(confirmation ? "handList.confirmAgain" : "handList.confirm")} variant="secondary" onClick={() => show("confirm")} />
        </>
      )}
    >
      <ContentStack>
        <InlineFacts items={[
          t("handList.worksHere", { value: inlineCount(list.people) }),
          list.left > 0 && t("handList.left", { value: inlineCount(list.left) }),
        ]} />
        {confirmation ? (
          <Timeline><ConfirmationEntry confirmation={confirmation} title={t("handList.confirmed")} /></Timeline>
        ) : <Text as="p" color="secondary">{t("handList.hint")}</Text>}
        {earlier.length > 0 && (
          <Region title={t("handList.earlier")} level={3}>
            <Timeline>
              {earlier.map((item) => <ConfirmationEntry key={item.id} confirmation={item} title={t("handList.confirmed")} />)}
            </Timeline>
          </Region>
        )}
      </ContentStack>
      <OverlayPresence value={open}>
        {(shown) => shown === "confirm" ? (
          <ReasonDialog
            title={t(confirmation ? "handList.confirmAgain" : "handList.confirm")}
            consequence={t("handList.consequence", { days: inlineCount(list.confirmedDays) })}
            reasonLabel={t("handList.reason")}
            reasonPlaceholder={t("handList.placeholder")}
            reasonValue={reason}
            onReasonChange={setReason}
            reasonError={isMissing && !reason.trim() ? t("handList.reasonMissing") : undefined}
            onMissing={reason.trim() ? undefined : () => setMissing(true)}
            actionLabel={t("handList.confirm")}
            actionVariant="primary"
            isSubmitting={saving.isPending}
            error={error}
            onClose={() => setOpen(null)}
            onSubmit={() => saving.mutate("confirm")}
          />
        ) : (
          <ConfirmDialog
            title={t("handList.withdrawTitle")}
            description={t("handList.withdrawBody")}
            actionLabel={t("handList.withdraw")}
            isBusy={saving.isPending}
            error={error}
            onClose={() => setOpen(null)}
            onConfirm={() => saving.mutate("withdraw")}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
