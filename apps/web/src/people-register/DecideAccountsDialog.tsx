import { useTranslation } from "react-i18next";
import { inlineCount } from "../i18n/people";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField, toDateValue } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { accountName } from "./SourceTab";
import {
  decideSourceAccounts,
  type PeopleSource,
  type SourceAccount,
  type SourceDecision,
  type SourceProvider,
  type SourceView,
} from "./sourceTransport";

/** The length of the calendar date an ISO timestamp starts with. */
const ISO_DATE_LENGTH = 10;

/** The answer that would only repeat where the account already stands. */
const REPEATS: Partial<Record<SourceView, SourceDecision>> = { left_out: "left_out", people: "here" };

/**
 * Says what one account, or several at once, stand for: the person left, still works here, or the account is no person.
 * A leaving day is prefilled from the day the account was suspended or deleted; several accounts each keep their own.
 */
export default function DecideAccountsDialog({
  access,
  provider,
  accounts,
  view,
  onClose,
  onDecided,
  onScopeError,
}: {
  access: WorkspaceAccess;
  provider: SourceProvider;
  accounts: SourceAccount[];
  view: SourceView;
  onClose: () => void;
  onDecided: (next: PeopleSource) => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const toast = useActionToast();
  const only = accounts.length === 1 ? accounts[0] : undefined;
  const knownDay = (account: SourceAccount) => account.leftOn
    ?? (account.state === "suspended" || account.state === "deleted" ? account.stateSince : null);
  const [decision, setDecision] = useState<SourceDecision | null>(null);
  const [leftOn, setLeftOn] = useState(() => (only ? knownDay(only) ?? "" : ""));
  const saving = useMutation({
    mutationFn: (chosen: SourceDecision) => decideSourceAccounts(access, provider, chosen, accounts.map((account) => ({
      id: account.id,
      state: account.state,
      leftOn: chosen === "left" ? (only ? leftOn || null : knownDay(account)) : null,
    })), withRequestTimeout()),
    onSuccess: (next) => {
      toast.done(t("source.saved"));
      onDecided(next);
    },
    onError: (failure) => {
      if (failure instanceof ControlScopeError || isAuthError(failure)) onScopeError(failure);
    },
  });
  // The address moved on to an account in use: the same person's newer one, or someone else's.
  const isReplaced = only?.addressInUse === true;
  const isRecordedLeaver = only != null && view === "to_confirm" && only.leftOn != null;
  const options = (["left", "here", "left_out"] as const).filter((option) => option !== REPEATS[view]);

  return (
    <FormDialog
      title={only ? t("source.whoIsThis", { name: accountName(only) }) : t("source.whoAreThese", { value: inlineCount(accounts.length) })}
      onClose={onClose}
      onSubmit={() => { if (decision) saving.mutate(decision); }}
      submitLabel={t("source.save")}
      isSubmitting={saving.isPending}
      isSubmitDisabled={!decision}
      error={saving.isError
        ? apiErrorCode(saving.error) === "people_source_changed" ? t("source.accountChanged") : t("source.couldNotSave")
        : undefined}
    >
      {isReplaced && <Text>{t("source.addressInUse", { email: only.email })}</Text>}
      {!only && accounts.some((account) => account.addressInUse) && <Text>{t("source.addressesInUse")}</Text>}
      {isRecordedLeaver && <Text>{t("source.recordedAsLeft")}</Text>}
      <RadioList label={t("source.answer")} isLabelHidden value={decision ?? ""} isDisabled={saving.isPending}
        onChange={(value) => setDecision(options.find((option) => option === value) ?? null)}>
        {options.map((option) => (
          <RadioListItem key={option} value={option} align="first-line"
            label={option === "left" ? t("source.hasLeft") : option === "here" ? t("source.worksHere") : t("source.notAPerson")}
            description={option === "left" ? t(isReplaced ? "source.hasLeftReplacedHint" : "source.hasLeftHint")
              : option === "here" ? (isRecordedLeaver ? undefined : t(isReplaced ? "source.worksHereReplacedHint" : "source.worksHereHint")) : t("source.notAPersonHint")} />
        ))}
      </RadioList>
      {decision === "left" && (only ? (
        <DateField label={t("source.lastDay")} isOptional value={toDateValue(leftOn)} max={toDateValue(new Date().toISOString().slice(0, ISO_DATE_LENGTH))}
          isDisabled={saving.isPending} onChange={(value) => setLeftOn(value ?? "")} />
      ) : <Text color="secondary">{t("source.lastDayEach")}</Text>)}
    </FormDialog>
  );
}
