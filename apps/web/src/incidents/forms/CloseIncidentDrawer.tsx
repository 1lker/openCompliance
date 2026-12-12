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
  UtcDateTimeField,
  type UtcDateTimeDraft,
} from "./UtcDateTimeField";

export interface CloseIncidentDrawerProps {
  access: WorkspaceAccess;
  isOpen: boolean;
  incident: IncidentDetail;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
  onOpenBreachAssessment?: () => void;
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
    missing.push("Supervisory authority notification decision is pending.");
  } else if (!trimText(assessment.authorityDecisionReasoning ?? "")) {
    missing.push("Supervisory authority decision reasoning is missing.");
  }
  if (!assessment || assessment.dataSubjectsNotificationDecision === "pending") {
    missing.push("Data subject notification decision is pending.");
  } else if (!trimText(assessment.dataSubjectsDecisionReasoning ?? "")) {
    missing.push("Data subject decision reasoning is missing.");
  }
  if (
    assessment
    && assessment.clockState === "notified_late"
    && !trimText(assessment.delayReason ?? "")
  ) {
    missing.push("Written reason for delayed notification is missing.");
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
}: CloseIncidentDrawerProps) {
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

  const isDirty = !blockedByBreach && (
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
      : { field: "rootCause", message: `Enter the root cause in up to ${MAX_TEXT_CHARS.toLocaleString("en")} characters.` };
  }

  function validateCorrectiveActions(): FieldProblem<CloseField> | null {
    return isValidIncidentText(correctiveActions, MAX_TEXT_CHARS)
      ? null
      : {
        field: "correctiveActions",
        message: `Enter corrective actions in up to ${MAX_TEXT_CHARS.toLocaleString("en")} characters.`,
      };
  }

  function validateLessonsLearned(): FieldProblem<CloseField> | null {
    return isValidOptionalText(lessonsLearned, MAX_TEXT_CHARS)
      ? null
      : {
        field: "lessonsLearned",
        message: `Use up to ${MAX_TEXT_CHARS.toLocaleString("en")} characters.`,
      };
  }

  function validateFollowUp(item: FollowUpDraft): FieldProblem<CloseField> | null {
    if (!isValidIncidentText(item.title, MAX_TITLE_CHARS)) {
      return {
        field: `followUp:${item.key}:title`,
        message: `Enter a follow-up action title of up to ${MAX_TITLE_CHARS} characters.`,
      };
    }
    if (!item.ownerMemberId.trim()) {
      return {
        field: `followUp:${item.key}:owner`,
        message: "Choose an owner for this follow-up item.",
      };
    }
    if (item.dueOn.trim() && !isValidUtcDate(item.dueOn.trim())) {
      return {
        field: `followUp:${item.key}:dueOn`,
        message: "Enter a valid UTC due date.",
      };
    }
    return null;
  }

  function submit() {
    if (write.busy) return;
    if (missingBreach.length > 0) {
      write.setError(
        `Cannot close personal data breach until notification documentation is complete: ${missingBreach.join(" ")}`,
      );
      return;
    }
    if (followUps.length > MAX_LINKED_SELECTIONS) {
      write.setError(`Add at most ${MAX_LINKED_SELECTIONS} follow-up items when closing an incident.`);
      return;
    }

    const parsedResolved = parseUtcDateTime(resolvedAt, "Resolved time", false);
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
        onSaved(response.incident, `${response.incident.reference} closed.`);
      },
    );
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Close incident"
      subtitle={
        blockedByBreach
          ? `${incident.reference} · ${incident.title}`
          : `${incident.reference} · Record root cause, corrective actions, and follow-up items.`
      }
      size="wide"
      onClose={onClose}
      onSubmit={blockedByBreach ? onOpenBreachAssessment : submit}
      submitLabel={
        blockedByBreach
          ? (onOpenBreachAssessment ? "Open breach assessment" : undefined)
          : "Close incident"
      }
      cancelLabel={blockedByBreach ? "Close" : "Cancel"}
      isSubmitting={write.busy}
      isDirty={isDirty}
      error={blockedByBreach ? undefined : (write.error || undefined)}
      onFormChange={write.clearError}
      formRef={formRef}
    >
      {isBreach && (
        blockedByBreach ? (
          <Banner
            status="warning"
            title="Complete breach notification decisions before closing"
            description={missingBreach.join(" ")}
            endContent={!onOpenBreachAssessment ? (
              <Link href={incidentDetailHref(incident.id, { tab: "breach" })} hasUnderline>
                Open breach assessment
              </Link>
            ) : undefined}
          />
        ) : (
          <ContentStack>
            <Facts
              placement="page"
              items={[
                {
                  label: "Authority notification",
                  value: (
                    <NotificationDecisionText
                      decision={incident.breachAssessment?.authorityNotificationDecision ?? "pending"}
                    />
                  ),
                },
                {
                  label: "Data subject notification",
                  value: (
                    <NotificationDecisionText
                      decision={incident.breachAssessment?.dataSubjectsNotificationDecision ?? "pending"}
                    />
                  ),
                },
                {
                  label: "72-hour clock",
                  value: <BreachClockText breach={incident.breachAssessment} />,
                },
              ]}
            />
            <Divider />
          </ContentStack>
        )
      )}

      {!blockedByBreach && (
        <>
          <TextArea
            label="Root cause"
            description="Underlying technical, process, or control cause identified during review."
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
            label="Corrective actions"
            description="Summary of remediation completed or committed to prevent recurrence."
            value={correctiveActions}
            onChange={(value) => { setCorrectiveActions(value); clearField("correctiveActions"); }}
            onBlur={() => { if (correctiveActions.trim()) setProblem((current) => current ?? validateCorrectiveActions()); }}
            rows={3}
            maxLength={MAX_TEXT_CHARS}
            isDisabled={write.busy}
            status={fieldStatus(problem, "correctiveActions")}
          />

          <TextArea
            label="Lessons learned"
            description="What worked well, detection or response gaps, and playbook improvements."
            value={lessonsLearned}
            onChange={(value) => { setLessonsLearned(value); clearField("lessonsLearned"); }}
            onBlur={() => { if (lessonsLearned.trim()) setProblem((current) => current ?? validateLessonsLearned()); }}
            rows={3}
            maxLength={MAX_TEXT_CHARS}
            isOptional
            isDisabled={write.busy}
            status={fieldStatus(problem, "lessonsLearned")}
          />

          <UtcDateTimeField
            label="Resolved"
            description="When service impact ended (UTC)."
            value={resolvedAt}
            onChange={(value) => { setResolvedAt(value); setDateProblem(null); }}
            onBlur={() => {
              if (!resolvedAt.date.trim() && !resolvedAt.time.trim()) return;
              const parsed = parseUtcDateTime(resolvedAt, "Resolved time", false);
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
                Follow-up items
              </Heading>
              <Button
                type="button"
                label="Add follow-up item"
                variant="secondary"
                isDisabled={write.busy || followUps.length >= MAX_LINKED_SELECTIONS}
                onClick={addFollowUp}
              />
            </InlineRow>
            <Text color="secondary">
              Track corrective actions assigned after closure.
            </Text>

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
                    <Text id={itemHeadingId} type="label">Follow-up item {number}</Text>
                    <Button
                      type="button"
                      label="Remove"
                      aria-label={`Remove follow-up item ${number}`}
                      variant="ghost"
                      isDisabled={write.busy}
                      onClick={() => removeFollowUp(item.key)}
                    />
                  </InlineRow>
                  <TextInput
                    label="Title"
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
                    label="Owner"
                    value={item.ownerMemberId}
                    onChange={(value) => { updateFollowUp(item.key, { ownerMemberId: value }); clearField(ownerField); }}
                    onAuthFailure={onAccessChange}
                    isRequired
                    isDisabled={write.busy}
                    status={fieldStatus(problem, ownerField)}
                  />
                  <DateField
                    label="Due date (UTC)"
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
