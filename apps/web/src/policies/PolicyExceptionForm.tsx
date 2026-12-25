import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { formatNumber } from "../i18n";
import { formatInlineCount, formatInlineDate } from "../i18n/policiesRisksChecks";
import { useAudiencePeoplePicker } from "../policy-acknowledgements/useAudiencePeoplePicker";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { focusFirstInvalid } from "../shared/formFocus";
import { POLICY_EXCEPTION_SUBJECT_MAX, TEXT_MAX } from "../shared/limits";
import { DateField, toDateValue } from "../ui/DateField";
import { clearFieldProblem, fieldStatus, hasFieldProblems, useServerError, type FieldProblems } from "../ui/feedback";
import { FormSection } from "../ui/forms/FormSection";
import { Actions, PageFailure, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { utcTodayIso } from "./dates";
import type { PolicyException, PolicyExceptionPage, PolicyExceptionProposal } from "./exceptionsTransport";
import { normalizePolicyReason } from "./transport";

type Field = "person" | "subject" | "reason" | "expiresOn";

/** Proposes an exception to the policy, or the renewal of an earlier one for the same person or subject. */
export default function PolicyExceptionForm({ access, policyTitle, renews, limits, busy, error, dateError, onScopeError, onSave, onClose }: {
  access: WorkspaceAccess;
  policyTitle: string;
  /** Set when the form renews this exception: who or what is exempt then stays as it is. */
  renews?: PolicyException;
  limits: Pick<PolicyExceptionPage, "latestExpiresOn" | "maximumMonths">;
  busy: boolean;
  error: string;
  /** The server's refusal of the last day, shown under its field. */
  dateError: string;
  onScopeError: (failure: unknown) => void;
  onSave: (proposal: PolicyExceptionProposal) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const [exempts, setExempts] = useState<"person" | "other">("person");
  const [personId, setPersonId] = useState<string | null>(null);
  const [subject, setSubject] = useState("");
  const [reason, setReason] = useState(renews?.reason ?? "");
  const [expiresOn, setExpiresOn] = useState<ISODateString>();
  const [dateRejected, setDateRejected] = useState(false);
  const [problems, setProblems] = useState<FieldProblems<Field>>({});
  const [focusInvalid, setFocusInvalid] = useState(0);
  const serverError = useServerError(error, problems);
  const form = useRef<HTMLFormElement>(null);
  const people = useAudiencePeoplePicker({ access, enabled: !renews, activeOnly: true, onScopeError });

  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(form.current);
  }, [focusInvalid]);
  useEffect(() => {
    if (!dateError) return;
    setProblems((current) => ({ ...current, expiresOn: dateError }));
    setFocusInvalid((count) => count + 1);
  }, [dateError]);

  const chosen = personId === null ? undefined : people.knownById.get(personId);
  const options = [
    ...people.people,
    ...(chosen && !people.people.some(({ id }) => id === chosen.id) ? [chosen] : []),
  ].map((person) => ({
    value: person.id,
    label: person.displayName,
    description: [person.email, person.department].filter(Boolean).join(" · ") || undefined,
  }));
  const isDirty = personId !== null || subject !== "" || reason !== (renews?.reason ?? "") || expiresOn !== undefined;
  const verb = renews ? t("exceptions.renew") : t("exceptions.propose");

  function clear(field: Field) {
    setProblems((current) => clearFieldProblem(current, field));
  }

  function submit() {
    if (busy) return;
    const why = normalizePolicyReason(reason);
    const name = trimProgramText(subject);
    const next: FieldProblems<Field> = {};
    if (!renews && exempts === "person" && personId === null) next.person = t("policyExceptions.choosePerson");
    if (!renews && exempts === "other" && (!name || codePointLength(name) > POLICY_EXCEPTION_SUBJECT_MAX)) {
      next.subject = t("policyExceptions.enterSubject", { limit: formatNumber(POLICY_EXCEPTION_SUBJECT_MAX) });
    }
    if (!why) next.reason = t("policyExceptions.enterReason", { limit: formatNumber(TEXT_MAX) });
    if (dateRejected || !expiresOn) next.expiresOn = t("exceptions.missingDate");
    else if (expiresOn <= utcTodayIso()) next.expiresOn = t("policies.chooseADateAfterTodayUTC");
    else if (renews && expiresOn <= renews.expiresOn) {
      next.expiresOn = t("policyExceptions.afterEarlier", { date: formatInlineDate(renews.expiresOn) });
    } else if (expiresOn > limits.latestExpiresOn) {
      next.expiresOn = t("exceptions.chooseExpiry", { count: limits.maximumMonths, value: formatInlineCount(limits.maximumMonths) });
    }
    setProblems(next);
    if (hasFieldProblems(next) || !why || !expiresOn) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    const exempt = renews
      ? renews.subject.personId === null ? { subject: renews.subject.name } : { personId: renews.subject.personId }
      : exempts === "person" && personId !== null ? { personId } : { subject: name };
    serverError.submitted();
    onSave({ ...exempt, reason: why, expiresOn, ...(renews && { renewsExceptionId: renews.id }) });
  }

  return (
    <FormDrawer
      title={verb}
      subtitle={renews ? `${renews.subject.name} · ${policyTitle}` : policyTitle}
      submitLabel={verb}
      isSubmitting={busy}
      isDirty={isDirty}
      error={serverError.shown}
      onFormChange={serverError.edited}
      formRef={form}
      onSubmit={submit}
      onClose={onClose}
    >
      {!renews && (
        <FormSection title={t("policyExceptions.exempt")}>
          <RadioList label={t("policyExceptions.exempt")} isLabelHidden value={exempts} isDisabled={busy}
            onChange={(value) => {
              setExempts(value === "other" ? "other" : "person");
              setProblems((current) => clearFieldProblem(current, "person", "subject"));
            }}>
            <RadioListItem value="person" label={t("policyExceptions.aPerson")} />
            <RadioListItem value="other" label={t("policyExceptions.somethingElse")} />
          </RadioList>
          {exempts === "other" ? (
            <TextInput label={t("policyExceptions.subject")} value={subject} isDisabled={busy}
              status={fieldStatus(problems, "subject")} onChange={(value) => { setSubject(value); clear("subject"); }} />
          ) : (
            <TightStack>
              {(people.hasMultiplePages || people.searchQuery !== "") && (
                <TextInput label={t("ack.searchDirectoryPeople")} isOptional type="search" startIcon="search" hasClear
                  placeholder={t("ack.searchDirectoryHint")} value={people.searchQuery} isDisabled={busy}
                  onChange={people.setSearchQuery} />
              )}
              <Selector label={t("policyExceptions.person")} options={options} value={personId} hasClear hasSearch
                placeholder={!people.hasLoaded && people.loading ? t("ack.loadingActive") : t("policyExceptions.choosePersonHint")}
                searchPlaceholder={t("ack.searchActivePeople")}
                emptyText={people.hasMore ? t("ack.noOtherMatches") : t("ack.noOtherPeople")}
                isLoading={people.loading} isDisabled={busy} status={fieldStatus(problems, "person")}
                onChange={(value) => { setPersonId(value); clear("person"); }} />
              {people.error && <PageFailure kind="load" title={people.error} onRetry={people.retry} />}
              {people.hasMore && (
                <Actions>
                  <Button type="button" label={t("ack.loadMorePeople")} variant="ghost" isLoading={people.loadingMore}
                    isDisabled={busy} onClick={people.loadMore} />
                </Actions>
              )}
            </TightStack>
          )}
        </FormSection>
      )}
      <FormSection title={t("exceptions.justification")} description={t("policyExceptions.effect")}>
        <TextArea label={t("exceptions.reason")} value={reason} rows={3} isDisabled={busy} status={fieldStatus(problems, "reason")}
          onChange={(value) => { setReason(value); clear("reason"); }} />
        <DateField label={t("policyExceptions.lastDay")} value={expiresOn} isDisabled={busy}
          max={toDateValue(limits.latestExpiresOn)} status={fieldStatus(problems, "expiresOn")}
          description={t("exceptions.expiryLimit", {
            count: limits.maximumMonths, value: formatInlineCount(limits.maximumMonths), date: formatInlineDate(limits.latestExpiresOn),
          })}
          onChange={(value) => { setExpiresOn(value); clear("expiresOn"); }}
          onEntryErrorChange={(entry) => setDateRejected(entry !== null)} />
      </FormSection>
    </FormDrawer>
  );
}
