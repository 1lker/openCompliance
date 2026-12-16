import { formatCount, translate } from "../../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { DateField } from "../../ui/DateField";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { ContentStack, Facts, InlineRow } from "../../ui/layout";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { PersonPicker } from "../../ui/pickers/PersonPicker";
import { BreachClockText, NotificationDecisionText } from "../display";
import { useIncidentCacheSync } from "../queries";
import { incidentDetailHref } from "../route";
import { closeIncident } from "../transport";
import { exerciseCloseBlocker, missedTarget } from "../exercise";
import { isBreachKind, type IncidentDetail } from "../types";
import {
  focusFirstInvalid,
  isValidOptionalText,
  isValidIncidentText,
  MAX_LINKED_SELECTIONS,
  MAX_TEXT_CHARS,
  MAX_TITLE_CHARS,
  trimText,
  useIncidentWrite,
} from "./formHelpers";
import {
  isoToDraft,
  isValidUtcDate,
  nowUtcDraft,
  parseUtcDateTime,
  sameDateTimeDraft,
  DateTimeField,
  type UtcDateTimeDraft,
} from "../../ui/DateTimeField";

export interface CloseIncidentDrawerProps {
  access: WorkspaceAccess;
  isOpen: boolean;
  incident: IncidentDetail;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
  onOpenBreachAssessment?: () => void;
  /** Opens the exercise record form, for an exercise that cannot close until its results are recorded. */
  onOpenExerciseRecord?: () => void;
}

type CloseField =
  | "rootCause"
  | "correctiveActions"
  | "lessonsLearned"
  | `followUp:${string}:title`
  | `followUp:${string}:owner`
  | `followUp:${string}:dueOn`;

type FollowUpDraft = {
  key: string;
  title: string;
  ownerMemberId: string;
  dueOn: string;
};

function missingBreachPrerequisites(incident: IncidentDetail): string[] {
  if (!isBreachKind(incident.kind)) return [];
  const assessment = incident.breachAssessment;
  const missing: string[] = [];
  if (!assessment || assessment.authorityNotificationDecision === "pending") {
    missing.push(translate("supervisoryAuthorityNotificationDecisionIsPending"));
  } else if (!trimText(assessment.authorityDecisionReasoning ?? "")) {
    missing.push(translate("supervisoryAuthorityDecisionReasoningIsMissing"));
  }
  if (!assessment || assessment.dataSubjectsNotificationDecision === "pending") {
    missing.push(translate("dataSubjectNotificationDecisionIsPending"));
  } else if (!trimText(assessment.dataSubjectsDecisionReasoning ?? "")) {
    missing.push(translate("dataSubjectDecisionReasoningIsMissing"));
  }
  if (
    assessment
    && assessment.clockState === "notified_late"
    && !trimText(assessment.delayReason ?? "")
  ) {
    missing.push(translate("writtenReasonForDelayedNotificationIsMissing"));
  }
  return missing;
}

/**
 * Closing review FormDrawer (DESIGN.md 1.6, IAN-98 Acceptance 2 & 5 Dec additions):
 * collects root cause, corrective actions, lessons learned, and owned follow-up items.
 * Security-only incidents require zero breach fields; personal-data breaches require
 * completed authority and data-subject notification decisions and written reasoning.
 */
export function CloseIncidentDrawer({
  access,
  isOpen,
  incident,
  onClose,
  onSaved,
  onAccessChange,
  onOpenBreachAssessment,
  onOpenExerciseRecord,
}: CloseIncidentDrawerProps) {
  const { t } = useTranslation("incidents-actions-registers");
  const [rootCause, setRootCause] = useState(incident.rootCause ?? "");
  const [correctiveActions, setCorrectiveActions] = useState(incident.correctiveActions ?? "");
  const [lessonsLearned, setLessonsLearned] = useState(incident.lessonsLearned ?? "");
  const [resolvedAt, setResolvedAt] = useState<UtcDateTimeDraft>(() =>
    incident.resolvedAt ? isoToDraft(incident.resolvedAt) : nowUtcDraft(),
  );
  const [openedResolvedAt, setOpenedResolvedAt] = useState<UtcDateTimeDraft>(resolvedAt);
  const [followUps, setFollowUps] = useState<FollowUpDraft[]>([]);
  const [problem, setProblem] = useState<FieldProblem<CloseField> | null>(null);
  const [dateProblem, setDateProblem] = useState<{ part: "date" | "time"; message: string } | null>(null);
  const [focusCount, setFocusCount] = useState(0);
  const nextKey = useRef(1);
  const formRef = useRef<HTMLFormElement>(null);
  const followUpsHeadingId = useId();
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);

  useEffect(() => {
    if (!isOpen) return;
    const initialResolved = incident.resolvedAt ? isoToDraft(incident.resolvedAt) : nowUtcDraft();
    setRootCause(incident.rootCause ?? "");
    setCorrectiveActions(incident.correctiveActions ?? "");
    setLessonsLearned(incident.lessonsLearned ?? "");
    setResolvedAt(initialResolved);
    setOpenedResolvedAt(initialResolved);
    setFollowUps([]);
    setProblem(null);
    setDateProblem(null);
    write.clearError();
  }, [incident.id, incident.rootCause, incident.correctiveActions, incident.lessonsLearned, incident.resolvedAt, isOpen]);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  const isBreach = isBreachKind(incident.kind);
  const missingBreach = useMemo(() => missingBreachPrerequisites(incident), [incident]);
  const blockedByBreach = missingBreach.length > 0;
  // An exercise closes only with its record and an answer for each target: a measured result or why there is none.
  const exerciseBlocker = incident.isExercise && !blockedByBreach ? exerciseCloseBlocker(incident.exercise ?? null) : null;
  const blocked = blockedByBreach || exerciseBlocker !== null;
  const needsCorrectiveAction = incident.isExercise
    && missedTarget(incident.exercise ?? null)
    && incident.followUpItems.length === 0;
  const closeLabel = incident.isExercise ? t("closeExercise") : t("closeIncident");

  const isDirty = !blocked && (
    rootCause !== (incident.rootCause ?? "")
    || correctiveActions !== (incident.correctiveActions ?? "")
    || lessonsLearned !== (incident.lessonsLearned ?? "")
    || !sameDateTimeDraft(resolvedAt, openedResolvedAt)
    || followUps.length > 0
  );

  function clearField(field: CloseField) {
    if (problem?.field === field) setProblem(null);
  }

  function addFollowUp() {
    if (followUps.length >= MAX_LINKED_SELECTIONS) return;
    const key = String(nextKey.current++);
    setFollowUps((current) => [
      ...current,
      { key, title: "", ownerMemberId: access.memberId, dueOn: "" },
    ]);
  }

  function updateFollowUp(key: string, patch: Partial<Omit<FollowUpDraft, "key">>) {
    setFollowUps((current) => current.map((item) => (item.key === key ? { ...item, ...patch } : item)));
  }

  function removeFollowUp(key: string) {
    setFollowUps((current) => current.filter((item) => item.key !== key));
    if (problem?.field.startsWith(`followUp:${key}:`)) setProblem(null);
  }

  function validateRootCause(): FieldProblem<CloseField> | null {
    return isValidIncidentText(rootCause, MAX_TEXT_CHARS)
      ? null
      : { field: "rootCause", message: t("enterTheRootCauseInUpTo", { limit: formatCount(MAX_TEXT_CHARS) }) };
  }

  function validateCorrectiveActions(): FieldProblem<CloseField> | null {
    return isValidIncidentText(correctiveActions, MAX_TEXT_CHARS)
      ? null
      : {
        field: "correctiveActions",
        message: t("enterCorrectiveActionsInUpToCharacters", { limit: formatCount(MAX_TEXT_CHARS) }),
      };
  }

  function validateLessonsLearned(): FieldProblem<CloseField> | null {
    return isValidOptionalText(lessonsLearned, MAX_TEXT_CHARS)
      ? null
      : {
        field: "lessonsLearned",
        message: t("useUpToCharacters", { limit: formatCount(MAX_TEXT_CHARS) }),
      };
  }

  function validateFollowUp(item: FollowUpDraft): FieldProblem<CloseField> | null {
    if (!isValidIncidentText(item.title, MAX_TITLE_CHARS)) {
      return {
        field: `followUp:${item.key}:title`,
        message: t("enterAFollowUpActionTitleOf", { limit: formatCount(MAX_TITLE_CHARS) }),
      };
    }
    if (!item.ownerMemberId.trim()) {
      return {
        field: `followUp:${item.key}:owner`,
        message: t("chooseAnOwnerForThisFollowUp"),
      };
    }
    if (item.dueOn.trim() && !isValidUtcDate(item.dueOn.trim())) {
      return {
        field: `followUp:${item.key}:dueOn`,
        message: t("enterAValidUTCDueDate"),
      };
    }
    return null;
  }

  function submit() {
    if (write.busy) return;
    if (missingBreach.length > 0) {
      write.setError(
        t("cannotClosePersonalDataBreachUntilNotification", { value: missingBreach.join(" ") }),
      );
      return;
    }
    if (needsCorrectiveAction && followUps.length === 0) {
      write.setError(t("aMissedTargetNeedsAtLeastOneFollowUpItem"));
      return;
    }
    if (followUps.length > MAX_LINKED_SELECTIONS) {
      write.setError(t("addAtMostFollowUpItemsWhen", { limit: formatCount(MAX_LINKED_SELECTIONS) }));
      return;
    }

    const parsedResolved = parseUtcDateTime(resolvedAt, t("resolvedTime"), false);
    const nextDateProblem = parsedResolved.kind === "invalid"
      ? { part: parsedResolved.part, message: parsedResolved.message }
      : null;

    let firstProblem: FieldProblem<CloseField> | null =
      validateRootCause() ?? validateCorrectiveActions() ?? validateLessonsLearned();
    if (!firstProblem) {
      for (const item of followUps) {
        firstProblem = validateFollowUp(item);
        if (firstProblem) break;
      }
    }

    setProblem(firstProblem);
    setDateProblem(nextDateProblem);
    if (firstProblem || nextDateProblem) {
      setFocusCount((count) => count + 1);
      return;
    }

    void write.run(
      (requestId, signal) => closeIncident(
        access,
        incident.id,
        requestId,
        {
          rootCause: trimText(rootCause),
          correctiveActions: trimText(correctiveActions),
          lessonsLearned: trimText(lessonsLearned) || null,
          resolvedAt: parsedResolved.kind === "valid" ? parsedResolved.iso : null,
          followUpItems: followUps.map((item) => ({
            title: trimText(item.title),
            ownerMemberId: item.ownerMemberId,
            dueOn: item.dueOn.trim() || null,
          })),
        },
        signal,
      ),
      (response) => {
        syncSavedIncident(response.incident);
        onSaved(response.incident, t("incidentClosed", { reference: response.incident.reference }));
      },
    );
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={closeLabel}
      subtitle={
        blocked
          ? `${incident.reference} · ${incident.title}`
          : t("recordRootCauseCorrectiveActionsAndFollow", { reference: incident.reference })
      }
      size="wide"
      onClose={onClose}
      onSubmit={blockedByBreach ? onOpenBreachAssessment : exerciseBlocker ? onOpenExerciseRecord : submit}
      submitLabel={
        blockedByBreach
          ? (onOpenBreachAssessment ? t("openBreachAssessment") : undefined)
          : exerciseBlocker
            ? (onOpenExerciseRecord ? (exerciseBlocker === "record" ? t("addExerciseRecord") : t("enterResults")) : undefined)
            : closeLabel
      }
      cancelLabel={blocked ? t("close") : t("cancel")}
      isSubmitting={write.busy}
      isDirty={isDirty}
      error={blocked ? undefined : (write.error || undefined)}
      onFormChange={write.clearError}
      formRef={formRef}
    >
      {exerciseBlocker && (
        <Banner
          status="warning"
          title={exerciseBlocker === "record" ? t("addTheExerciseRecordBeforeClosing") : t("aTargetHasNoMeasuredResult")}
          description={exerciseBlocker === "record"
            ? t("theExerciseCannotCloseWithoutItsRecord")
            : t("enterTheResultOrWhyItWasNotMeasuredBeforeClosing")}
        />
      )}

      {!blocked && needsCorrectiveAction && (
        <Banner
          status="info"
          title={t("aTargetWasMissed")}
          description={t("aMissedTargetNeedsAtLeastOneFollowUpItem")}
        />
      )}

      {isBreach && (
        blockedByBreach ? (
          <Banner
            status="warning"
            title={t("completeBreachNotificationDecisionsBeforeClosing")}
            description={missingBreach.join(" ")}
            endContent={!onOpenBreachAssessment ? (
              <Link href={incidentDetailHref(incident.id, { tab: "breach" })} color="inherit">
                {t("openBreachAssessment")}</Link>
            ) : undefined}
          />
        ) : (
          <ContentStack>
            <Facts
              placement="page"
              items={[
                {
                  label: t("authorityNotification"),
                  value: (
                    <NotificationDecisionText
                      decision={incident.breachAssessment?.authorityNotificationDecision ?? "pending"}
                    />
                  ),
                },
                {
                  label: t("dataSubjectNotification"),
                  value: (
                    <NotificationDecisionText
                      decision={incident.breachAssessment?.dataSubjectsNotificationDecision ?? "pending"}
                    />
                  ),
                },
                {
                  label: t("label72HourClock"),
                  value: <BreachClockText breach={incident.breachAssessment} />,
                },
              ]}
            />
            <Divider />
          </ContentStack>
        )
      )}

      {!blocked && (
        <>
          <TextArea
            label={t("rootCause")}
            value={rootCause}
            onChange={(value) => { setRootCause(value); clearField("rootCause"); }}
            onBlur={() => { if (rootCause.trim()) setProblem((current) => current ?? validateRootCause()); }}
            rows={3}
            maxLength={MAX_TEXT_CHARS}
            hasAutoFocus
            isDisabled={write.busy}
            status={fieldStatus(problem, "rootCause")}
          />

          <TextArea
            label={t("correctiveActions")}
            value={correctiveActions}
            onChange={(value) => { setCorrectiveActions(value); clearField("correctiveActions"); }}
            onBlur={() => { if (correctiveActions.trim()) setProblem((current) => current ?? validateCorrectiveActions()); }}
            rows={3}
            maxLength={MAX_TEXT_CHARS}
            isDisabled={write.busy}
            status={fieldStatus(problem, "correctiveActions")}
          />

          <TextArea
            label={t("lessonsLearned")}
            value={lessonsLearned}
            onChange={(value) => { setLessonsLearned(value); clearField("lessonsLearned"); }}
            onBlur={() => { if (lessonsLearned.trim()) setProblem((current) => current ?? validateLessonsLearned()); }}
            rows={3}
            maxLength={MAX_TEXT_CHARS}
            isOptional
            isDisabled={write.busy}
            status={fieldStatus(problem, "lessonsLearned")}
          />

          <DateTimeField
            label={t("resolved")}
            description={t("whenServiceImpactEndedUTC")}
            value={resolvedAt}
            onChange={(value) => { setResolvedAt(value); setDateProblem(null); }}
            onBlur={() => {
              if (!resolvedAt.date.trim() && !resolvedAt.time.trim()) return;
              const parsed = parseUtcDateTime(resolvedAt, t("resolvedTime"), false);
              setDateProblem(parsed.kind === "invalid" ? { part: parsed.part, message: parsed.message } : null);
            }}
            isOptional
            isDisabled={write.busy}
            error={dateProblem}
          />

          <Divider />
          <ContentStack>
            <InlineRow justify="between">
              <Heading id={followUpsHeadingId} level={3} accessibilityLevel={2}>
                {t("followUpItems")}</Heading>
              <Button
                type="button"
                label={t("addFollowUpItem")}
                variant="secondary"
                isDisabled={write.busy || followUps.length >= MAX_LINKED_SELECTIONS}
                onClick={addFollowUp}
              />
            </InlineRow>
            <Text color="secondary">
              {t("trackCorrectiveActionsAssignedAfterClosure")}</Text>

            {followUps.map((item, index) => {
              const number = index + 1;
              const titleField: CloseField = `followUp:${item.key}:title`;
              const ownerField: CloseField = `followUp:${item.key}:owner`;
              const dueField: CloseField = `followUp:${item.key}:dueOn`;
              const itemHeadingId = `${followUpsHeadingId}-${item.key}`;
              return (
                <ContentStack key={item.key} role="group" aria-labelledby={itemHeadingId}>
                  {index > 0 && <Divider />}
                  <InlineRow justify="between">
                    <Text id={itemHeadingId} type="label">{t("followUpItem", { number: formatCount(number) })}</Text>
                    <Button
                      type="button"
                      label={t("remove")}
                      aria-label={t("removeFollowUpItem", { number: formatCount(number) })}
                      variant="ghost"
                      isDisabled={write.busy}
                      onClick={() => removeFollowUp(item.key)}
                    />
                  </InlineRow>
                  <TextInput
                    label={t("title")}
                    value={item.title}
                    onChange={(value) => { updateFollowUp(item.key, { title: value }); clearField(titleField); }}
                    onBlur={() => {
                      if (item.title.trim()) {
                        const next = validateFollowUp(item);
                        if (next?.field === titleField) setProblem((current) => current ?? next);
                      }
                    }}
                    isDisabled={write.busy}
                    status={fieldStatus(problem, titleField)}
                  />
                  <PersonPicker
                    access={access}
                    role="operator"
                    label={t("owner")}
                    value={item.ownerMemberId}
                    onChange={(value) => { updateFollowUp(item.key, { ownerMemberId: value }); clearField(ownerField); }}
                    onAuthFailure={onAccessChange}
                    isRequired
                    isDisabled={write.busy}
                    status={fieldStatus(problem, ownerField)}
                  />
                  <DateField
                    label={t("dueDateUTC")}
                    value={isValidUtcDate(item.dueOn) ? (item.dueOn as DateInputProps["value"]) : undefined}
                    onChange={(value) => { updateFollowUp(item.key, { dueOn: value ?? "" }); clearField(dueField); }}
                    isOptional
                    isDisabled={write.busy}
                    status={fieldStatus(problem, dueField)}
                  />
                </ContentStack>
              );
            })}
          </ContentStack>
        </>
      )}
    </FormDrawer>
  );
}
