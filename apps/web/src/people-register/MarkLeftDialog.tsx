import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { memberKeys } from "../members/queries";
import { myWorkKeys } from "../my-work/queries";
import { markAudiencePersonLeft, type PolicyDirectoryPerson } from "../policy-acknowledgements/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { FormDialog } from "../ui/overlay/Dialogs";
import { canChangeMembers } from "../workspace-session/capabilities";
import { peopleKeys } from "./queries";
import { todayUtc } from "./today";

const ERROR_KEYS: Record<string, string> = {
  last_operator: "ack.membershipStays",
  member_has_more_rights: "ack.accountHasMoreRights",
  person_account_changed: "ack.accountChanged",
  example_roster_member: "ack.exampleAccountStays",
  request_id_reused: "ack.submissionConflict",
};

/** The account a person signs in with, by name and email. */
function accountName(person: PolicyDirectoryPerson) {
  const name = person.appAccount?.displayName ?? person.displayName;
  return person.appAccountEmail ? `${name} (${person.appAccountEmail})` : name;
}

/**
 * Records that somebody left, and whether their app membership ends too. A day before the first day on record is
 * pointed out but not refused: somebody may withdraw before they start.
 */
export default function MarkLeftDialog({ access, person, onClose, onMarked, onStale, onScopeError }: {
  access: WorkspaceAccess;
  person: PolicyDirectoryPerson;
  onClose: () => void;
  onMarked?: () => void;
  /** The person's app membership is not what the form shows. */
  onStale?: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const client = useQueryClient();
  const toast = useActionToast();
  const [leftOn, setLeftOn] = useState<ISODateString | undefined>(todayUtc());
  const [isRejected, setIsRejected] = useState(false);
  const [reason, setReason] = useState("");
  const [closesMembership, setClosesMembership] = useState(true);
  const request = useRef<{ key: string; id: string } | undefined>(undefined);
  const name = person.displayName;
  /** Whether this form can close their app membership here and now. */
  const canCloseMembership = canChangeMembers(access) && person.appMembership === "open"
    && person.appAccount?.id !== access.memberId;
  const isFuture = leftOn !== undefined && leftOn > todayUtc();
  const isBeforeStart = leftOn !== undefined && person.firstDay !== null && leftOn < person.firstDay;
  const { showMissing, missingStatus } = useMissingInput(
    isRejected ? ["leftOn", t("ack.invalidLeave")] : isFuture ? ["leftOn", t("ack.futureLeave")] : null,
  );

  const save = useMutation({
    mutationFn: () => {
      const input = {
        leftOn: leftOn ?? null,
        reason: reason.trim() || null,
        ...(canCloseMembership && { closeMembership: closesMembership, accountMemberId: person.appAccount?.id }),
      };
      // The same form sent again after a lost answer is the same request.
      const key = JSON.stringify([person.id, input]);
      if (request.current?.key !== key) request.current = { key, id: createRequestId() };
      return markAudiencePersonLeft(access, person.id, input, request.current.id, withRequestTimeout());
    },
    onSuccess: ({ membershipClosed, closedRecipientsCount: count }) => {
      void client.invalidateQueries({ queryKey: peopleKeys.all(access) });
      void client.invalidateQueries({ queryKey: memberKeys.all(access) });
      void client.invalidateQueries({ queryKey: myWorkKeys.all(access) });
      const value = formatInlineCount(count);
      toast.done(membershipClosed
        ? [t("ack.leftMembershipClosed", { name }), count > 0 && t("ack.entriesClosed", { count, value })].filter(Boolean).join(" ")
        : count > 0 ? t("ack.leftAndClosed", { count, value, name }) : t("ack.personLeft", { name }));
      onMarked?.();
      onClose();
    },
    onError: (failure) => {
      if (isScopeFailure(failure)) {
        onScopeError(failure);
        return;
      }
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") request.current = undefined;
      if (code === "last_operator" || code === "person_account_changed") onStale?.();
    },
  });
  const code = save.error ? apiErrorCode(save.error) : undefined;

  return (
    <FormDialog
      title={t("ack.markPersonLeft", { name })}
      isOpen
      onClose={onClose}
      onSubmit={() => save.mutate()}
      submitLabel={t("ack.markAsLeft")}
      submitVariant="destructive"
      isSubmitting={save.isPending}
      onMissing={showMissing}
      error={save.error ? t((code && ERROR_KEYS[code]) ?? "ack.saveDirectoryFailed") : undefined}
    >
      <Text color="secondary">{t("ack.markLeftHint")}</Text>
      <DateField
        label={t("ack.leftOn")}
        isOptional
        value={leftOn}
        isDisabled={save.isPending}
        onChange={setLeftOn}
        onEntryErrorChange={(entry) => setIsRejected(entry !== null)}
        status={missingStatus("leftOn") ?? (isBeforeStart && person.firstDay
          ? { type: "warning", message: t("ack.leaveBeforeStart", { date: formatDate(person.firstDay) }) }
          : undefined)}
      />
      <TextInput
        label={t("ack.reason")}
        isOptional
        placeholder={t("ack.leftWorkspace")}
        value={reason}
        isDisabled={save.isPending}
        onChange={setReason}
      />
      {canCloseMembership ? (
        <CheckboxInput
          label={t("ack.closeMembership")}
          description={closesMembership
            ? t("ack.closeMembershipHint", { account: accountName(person) })
            : t("ack.keepMembershipHint")}
          value={closesMembership}
          isDisabled={save.isPending}
          onChange={setClosesMembership}
        />
      ) : person.appMembership && (
        <Text color="secondary">
          {t(person.appMembership === "last_administrator" ? "ack.membershipLastAdministrator"
            : person.appMembership === "recovery_account" ? "ack.membershipRecoveryAccount"
              : person.appMembership === "several_accounts" ? "ack.membershipSeveralAccounts"
                : person.appAccount?.id === access.memberId ? "ack.membershipOwn" : "ack.membershipForAdministrator")}
        </Text>
      )}
    </FormDialog>
  );
}
