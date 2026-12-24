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
import { useMissingInput } from "../ui/forms/useMissingInput";

/** Whether an answer says that the person works here. */
function isHere(answer: Answer): answer is "here" | "same_person" | "someone_new" {
  return answer === "here" || answer === "same_person" || answer === "someone_new";
}

/** The length of the calendar date an ISO timestamp starts with. */
const ISO_DATE_LENGTH = 10;

/** An answer: a decision, where "works here" is split for an account whose address someone who left had. */
type Answer = SourceDecision | "same_person" | "someone_new";

/** The answer that would only repeat where the account already stands. */
const REPEATS: Partial<Record<SourceView, Answer>> = { left_out: "left_out", people: "here" };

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
  const [decision, setDecision] = useState<Answer | null>(null);
  const [leftOn, setLeftOn] = useState(() => (only ? knownDay(only) ?? "" : ""));
  const saving = useMutation({
    mutationFn: (chosen: Answer) => decideSourceAccounts(access, provider, isHere(chosen) ? "here" : chosen, accounts.map((account) => ({
      id: account.id,
      state: account.state,
      leftOn: chosen === "left" ? (only ? leftOn || null : knownDay(account)) : null,
      ...(chosen === "same_person" || chosen === "someone_new" ? { samePerson: chosen === "same_person" } : {}),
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
  // Someone who left had this address, so "works here" has to say whose the account is.
  const leaver = only?.addressLeaver;
  const hasLeaverAddress = accounts.some((account) => account.addressLeaver);
  const answers: readonly Answer[] = leaver
    ? isRecordedLeaver ? ["left", "same_person", "someone_new", "left_out"] : ["same_person", "someone_new", "left", "left_out"]
    : hasLeaverAddress ? ["left", "left_out"] : ["left", "here", "left_out"];
  const options = answers.filter((option) => option !== REPEATS[view]);
  const labels: Record<Answer, string> = {
    left: t("source.hasLeft"),
    here: t("source.worksHere"),
    same_person: t("source.samePerson"),
    someone_new: t("source.someoneNew"),
    left_out: t("source.notAPerson"),
  };
  const hints: Record<Answer, string | undefined> = {
    left: leaver && !isRecordedLeaver ? t("source.hasLeftHolderHint", { name: leaver.name })
      : t(isReplaced ? "source.hasLeftReplacedHint" : "source.hasLeftHint"),
    here: isRecordedLeaver ? undefined : t(isReplaced ? "source.worksHereReplacedHint" : "source.worksHereHint"),
    same_person: leaver ? t("source.samePersonHint", { name: leaver.name }) : undefined,
    someone_new: leaver ? t("source.someoneNewHint", { name: leaver.name }) : undefined,
    left_out: t("source.notAPersonHint"),
  };

  const { showMissing, missingStatus } = useMissingInput(decision ? null : ["answer", t("source.chooseAnswer")]);
  return (
    <FormDialog
      title={only ? t(leaver && !isRecordedLeaver ? "source.whoUsesThis" : "source.whoIsThis", { name: accountName(only) }) : t("source.whoAreThese", { value: inlineCount(accounts.length) })}
      onClose={onClose}
      onSubmit={() => { if (decision) saving.mutate(decision); }}
      submitLabel={t("source.save")}
      isSubmitting={saving.isPending}
      onMissing={showMissing}
      error={saving.isError
        ? apiErrorCode(saving.error) === "people_source_changed" ? t("source.accountChanged") : t("source.couldNotSave")
        : undefined}
    >
      {isReplaced && <Text>{t("source.addressInUse", { email: only.email })}</Text>}
      {!only && accounts.some((account) => account.addressInUse) && <Text>{t("source.addressesInUse")}</Text>}
      {leaver && !isRecordedLeaver && <Text>{t("source.addressLeaver", { name: leaver.name, email: only?.email })}</Text>}
      {!only && hasLeaverAddress && <Text>{t("source.addressesOfLeavers")}</Text>}
      {isRecordedLeaver && <Text>{t("source.recordedAsLeft")}</Text>}
      <RadioList label={t("source.answer")} status={missingStatus("answer")} isLabelHidden value={decision ?? ""} isDisabled={saving.isPending}
        onChange={(value) => setDecision(options.find((option) => option === value) ?? null)}>
        {options.map((option) => (
          <RadioListItem key={option} value={option} align="first-line"
            label={labels[option]} description={hints[option]} />
        ))}
      </RadioList>
      {decision === "left" && (only ? (
        <DateField label={t("source.lastDay")} isOptional value={toDateValue(leftOn)} max={toDateValue(new Date().toISOString().slice(0, ISO_DATE_LENGTH))}
          isDisabled={saving.isPending} onChange={(value) => setLeftOn(value ?? "")} />
      ) : <Text color="secondary">{t("source.lastDayEach")}</Text>)}
    </FormDialog>
  );
}
