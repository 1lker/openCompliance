import { formatCount, translate } from "../../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Fragment, useEffect, useId, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { ContentStack, FormRow, PageFailure } from "../../ui/layout";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../../ui/states/PageSkeleton";
import { DEFAULT_SEVERITY_TIERS } from "../display";
import { EXERCISE_TYPE_LABELS } from "../exercise";
import { useIncidentCacheSync, useIncidentSettings } from "../queries";
import { updateIncidentSettings } from "../transport";
import {
  EXERCISE_TYPES,
  INCIDENT_SEVERITIES,
  type ExerciseType,
  type IncidentSettings,
  type IncidentSeverity,
  type SeverityTierSetting,
} from "../types";
import {
  focusFirstInvalid,
  isValidIncidentText,
  MAX_INT32,
  MAX_TEXT_CHARS,
  MAX_TITLE_CHARS,
  trimText,
  useIncidentWrite,
} from "./formHelpers";

export interface IncidentSettingsDrawerProps {
  access: WorkspaceAccess;
  isOpen: boolean;
  initialSettings?: IncidentSettings;
  onClose: () => void;
  onSaved: (settings: IncidentSettings, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}

type SettingsField =
  | "breachDueSoonHours"
  | `tier:${IncidentSeverity}:label`
  | `tier:${IncidentSeverity}:criteria`
  | `tier:${IncidentSeverity}:sla`;

type TierDraft = {
  severity: IncidentSeverity;
  code: string;
  label: string;
  criteria: string;
  initialResponseSlaMinutes: number | undefined;
};

type SettingsDraft = {
  /** Months between exercises of each type; a type with no number has no schedule. */
  exerciseMonths: Record<ExerciseType, number | undefined>;
  breachDueSoonHours: number | undefined;
  tiers: TierDraft[];
};

const MIN_DUE_SOON_HOURS = 1;
const MAX_DUE_SOON_HOURS = 71;
const MAX_EXERCISE_MONTHS = 60;

function canonicalTier(severity: IncidentSeverity, configured: readonly SeverityTierSetting[]): TierDraft {
  const fallback = DEFAULT_SEVERITY_TIERS.find((tier) => tier.severity === severity)!;
  const found = configured.find((tier) => tier.severity === severity) ?? fallback;
  return {
    severity,
    code: found.code || fallback.code,
    label: found.label,
    criteria: found.criteria,
    initialResponseSlaMinutes: found.initialResponseSlaMinutes ?? undefined,
  };
}

function buildSettingsDraft(settings: IncidentSettings | undefined): SettingsDraft {
  const configured = settings?.severityTiers ?? [];
  const months = (exerciseType: ExerciseType) =>
    settings?.exerciseSchedule.find((item) => item.exerciseType === exerciseType)?.intervalMonths ?? undefined;
  return {
    exerciseMonths: { tabletop: months("tabletop"), technical_restore: months("technical_restore"), failover: months("failover") },
    breachDueSoonHours: settings?.breachDueSoonHours ?? undefined,
    tiers: INCIDENT_SEVERITIES.map((severity) => canonicalTier(severity, configured)),
  };
}

function sameDraft(left: SettingsDraft, right: SettingsDraft): boolean {
  if (left.breachDueSoonHours !== right.breachDueSoonHours) return false;
  if (EXERCISE_TYPES.some((exerciseType) => left.exerciseMonths[exerciseType] !== right.exerciseMonths[exerciseType])) return false;
  if (left.tiers.length !== right.tiers.length) return false;
  return left.tiers.every((tier, index) => {
    const other = right.tiers[index];
    return other !== undefined
      && tier.severity === other.severity
      && tier.label === other.label
      && tier.criteria === other.criteria
      && tier.initialResponseSlaMinutes === other.initialResponseSlaMinutes;
  });
}

function dueSoonProblem(value: number | undefined, rejected: boolean): FieldProblem<SettingsField> | null {
  if (rejected) {
    return {
      field: "breachDueSoonHours",
      message: translate("enterAWholeNumberFromToOr", { limit: formatCount(MIN_DUE_SOON_HOURS), limit2: formatCount(MAX_DUE_SOON_HOURS) }),
    };
  }
  if (value === undefined) return null;
  if (!Number.isSafeInteger(value) || value < MIN_DUE_SOON_HOURS || value > MAX_DUE_SOON_HOURS) {
    return {
      field: "breachDueSoonHours",
      message: translate("enterAWholeNumberFromToOr", { limit: formatCount(MIN_DUE_SOON_HOURS), limit2: formatCount(MAX_DUE_SOON_HOURS) }),
    };
  }
  return null;
}

function slaProblem(severity: IncidentSeverity, value: number | undefined, rejected: boolean): FieldProblem<SettingsField> | null {
  const field: SettingsField = `tier:${severity}:sla`;
  if (rejected) {
    return { field, message: translate("enterAWholeNumberOfMinutesOf") };
  }
  if (value === undefined) return null;
  if (!Number.isSafeInteger(value) || value < 1 || value > MAX_INT32) {
    return { field, message: translate("enterAWholeNumberOfMinutesOf") };
  }
  return null;
}

/**
 * Wide FormDrawer for workspace incident settings: optional breach due-soon reminder window
 * (1..=71 hours or not set) and editable severity tiers (IAN-98).
 */
export function IncidentSettingsDrawer({
  access,
  isOpen,
  initialSettings,
  onClose,
  onSaved,
  onAccessChange,
}: IncidentSettingsDrawerProps) {
  const { t } = useTranslation("incidents-actions-registers");
  const settingsQuery = useIncidentSettings(access, isOpen, onAccessChange);
  const sourceSettings = settingsQuery.data?.settings ?? initialSettings;
  const [opened, setOpened] = useState<SettingsDraft>(() => buildSettingsDraft(sourceSettings));
  const [draft, setDraft] = useState<SettingsDraft>(opened);
  const [dueSoonRejected, setDueSoonRejected] = useState(false);
  const [slaRejected, setSlaRejected] = useState<Partial<Record<IncidentSeverity, boolean>>>({});
  const committedDueSoon = useRef<{ value: number | undefined; rejected: boolean }>({ value: undefined, rejected: false });
  const committedSla = useRef<Partial<Record<IncidentSeverity, { value: number | undefined; rejected: boolean }>>>({});
  const [problem, setProblem] = useState<FieldProblem<SettingsField> | null>(null);
  const [focusCount, setFocusCount] = useState(0);
  const hydratedForOpen = useRef(false);
  const formRef = useRef<HTMLFormElement>(null);
  const reminderHeadingId = useId();
  const tiersHeadingId = useId();
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedSettings } = useIncidentCacheSync(access);

  const anySlaRejected = Object.values(slaRejected).some(Boolean);
  const isDirty = !sameDraft(draft, opened) || dueSoonRejected || anySlaRejected;

  useEffect(() => {
    if (!isOpen) {
      hydratedForOpen.current = false;
      return;
    }
    if (!sourceSettings) return;
    if (hydratedForOpen.current && isDirty) return;
    const next = buildSettingsDraft(sourceSettings);
    setOpened(next);
    setDraft(next);
    setDueSoonRejected(false);
    setSlaRejected({});
    committedDueSoon.current = { value: next.breachDueSoonHours, rejected: false };
    committedSla.current = Object.fromEntries(
      next.tiers.map((tier) => [tier.severity, { value: tier.initialResponseSlaMinutes, rejected: false }]),
    ) as Partial<Record<IncidentSeverity, { value: number | undefined; rejected: boolean }>>;
    setProblem(null);
    write.clearError();
    hydratedForOpen.current = true;
  }, [isOpen, sourceSettings]);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  function clearField(field: SettingsField) {
    if (problem?.field === field) setProblem(null);
  }

  function updateTier(severity: IncidentSeverity, patch: Partial<Omit<TierDraft, "severity" | "code">>) {
    setDraft((current) => ({
      ...current,
      tiers: current.tiers.map((tier) => (tier.severity === severity ? { ...tier, ...patch } : tier)),
    }));
  }

  function validateTierLabel(tier: TierDraft): FieldProblem<SettingsField> | null {
    return isValidIncidentText(tier.label, MAX_TITLE_CHARS)
      ? null
      : { field: `tier:${tier.severity}:label`, message: t("enterALabelOfUpToCharacters", { limit: formatCount(MAX_TITLE_CHARS) }) };
  }

  function validateTierCriteria(tier: TierDraft): FieldProblem<SettingsField> | null {
    return isValidIncidentText(tier.criteria, MAX_TEXT_CHARS)
      ? null
      : { field: `tier:${tier.severity}:criteria`, message: t("enterCriteriaOfUpToCharacters", { limit: formatCount(MAX_TEXT_CHARS) }) };
  }

  function submit() {
    if (write.busy || !sourceSettings) return;
    let firstProblem: FieldProblem<SettingsField> | null = dueSoonProblem(
      committedDueSoon.current.value,
      committedDueSoon.current.rejected || dueSoonRejected,
    );
    if (!firstProblem) {
      for (const tier of draft.tiers) {
        const committed = committedSla.current[tier.severity];
        firstProblem =
          validateTierLabel(tier)
          ?? validateTierCriteria(tier)
          ?? slaProblem(
            tier.severity,
            committed ? committed.value : tier.initialResponseSlaMinutes,
            Boolean(committed?.rejected || slaRejected[tier.severity]),
          );
        if (firstProblem) break;
      }
    }
    setProblem(firstProblem);
    if (firstProblem) {
      setFocusCount((count) => count + 1);
      return;
    }

    const badInterval = EXERCISE_TYPES.some((exerciseType) => {
      const value = draft.exerciseMonths[exerciseType];
      return value !== undefined && (!Number.isSafeInteger(value) || value < 1 || value > MAX_EXERCISE_MONTHS);
    });
    if (badInterval) {
      write.setError(t("enterMonthsBetweenExercisesFrom1To60"));
      return;
    }

    const breachDueSoonHours = draft.breachDueSoonHours ?? null;
    void write.run(
      (requestId, signal) => updateIncidentSettings(
        access,
        requestId,
        {
          breachDueSoonHours,
          exerciseSchedule: EXERCISE_TYPES.map((exerciseType) => ({
            exerciseType,
            intervalMonths: draft.exerciseMonths[exerciseType] ?? null,
          })),
          severityTiers: draft.tiers.map((tier) => ({
            severity: tier.severity,
            label: trimText(tier.label),
            criteria: trimText(tier.criteria),
            initialResponseSlaMinutes: tier.initialResponseSlaMinutes ?? null,
          })),
        },
        signal,
      ),
      (response) => {
        syncSavedSettings(response.settings);
        onSaved(response.settings, t("incidentSettingsSaved"));
      },
    );
  }

  const waitingForInitialLoad = !sourceSettings && settingsQuery.isLoading;

  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      isOpen={isOpen}
      title={t("incidentSettings")}
      subtitle={t("configureBreachDueSoonRemindersAndWorkspace")}
      size="wide"
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("saveSettings")}
      isSubmitting={write.busy}
      isSubmitDisabled={waitingForInitialLoad || !sourceSettings}
      isDirty={isDirty}
      error={write.error || undefined}
      onFormChange={write.clearError}
      formRef={formRef}
    >
      {settingsQuery.isError && (
        <PageFailure
          kind={sourceSettings ? "refresh" : "load"}
          announcement="alert"
          title={sourceSettings ? t("incidentSettingsCouldNotBeRefreshed") : t("incidentSettingsCouldNotBeLoaded")}
          action={(
            <Button
              type="button"
              label={t("retry")}
              variant="secondary"
              isDisabled={write.busy}
              onClick={settingsQuery.retry}
            />
          )}
        />
      )}

      {waitingForInitialLoad ? (
        <RegionSkeleton label={t("loadingIncidentSettings")} rows={3} />
      ) : sourceSettings ? (
        <>
          <Heading id={reminderHeadingId} level={3} accessibilityLevel={2}>
            {t("personalDataBreachReminderWindow")}</Heading>

          <NumberInput
            label={t("dueSoonReminderWindow")}
            units={t("hours")}
            description={t("wholeNumberFrom1To71Leave")}
            value={draft.breachDueSoonHours}
            hasClear
            isIntegerOnly
            isOptional
            isDisabled={write.busy}
            onChange={(value) => {
              committedDueSoon.current.value = value ?? undefined;
              setDraft((current) => ({ ...current, breachDueSoonHours: value ?? undefined }));
              clearField("breachDueSoonHours");
            }}
            onEntryErrorChange={(entry) => {
              committedDueSoon.current.rejected = entry !== null;
              setDueSoonRejected(entry !== null);
              if (entry === null) clearField("breachDueSoonHours");
            }}
            onBlur={() => {
              const { value, rejected } = committedDueSoon.current;
              if (value !== undefined || rejected) {
                const next = dueSoonProblem(value, rejected);
                if (next) setProblem((current) => current ?? next);
              }
            }}
            status={fieldStatus(problem, "breachDueSoonHours")}
          />

          <Divider />
          <Heading level={3} accessibilityLevel={2}>{t("exerciseSchedule")}</Heading>
          <Text color="secondary">{t("howOftenEachExerciseTypeIsHeld")}</Text>
          {EXERCISE_TYPES.map((exerciseType) => (
            <NumberInput
              key={exerciseType}
              label={EXERCISE_TYPE_LABELS[exerciseType]}
              units={t("months")}
              value={draft.exerciseMonths[exerciseType]}
              hasClear
              isIntegerOnly
              isOptional
              isDisabled={write.busy}
              onChange={(value) => {
                setDraft((current) => ({
                  ...current,
                  exerciseMonths: { ...current.exerciseMonths, [exerciseType]: value ?? undefined },
                }));
                write.clearError();
              }}
            />
          ))}

          <Divider />
          <Heading id={tiersHeadingId} level={3} accessibilityLevel={2}>
            {t("severityTiers")}</Heading>

          {draft.tiers.map((tier, index) => {
            const labelField: SettingsField = `tier:${tier.severity}:label`;
            const criteriaField: SettingsField = `tier:${tier.severity}:criteria`;
            const slaField: SettingsField = `tier:${tier.severity}:sla`;
            const tierHeadingId = `${tiersHeadingId}-${tier.severity}`;
            const tierHeading = t("tierHeading", { code: tier.code.toUpperCase(), label: tier.label || t(tier.severity) });
            return (
              <Fragment key={tier.severity}>
                {index > 0 && <Divider />}
                <ContentStack role="group" aria-labelledby={tierHeadingId}>
                  <Text id={tierHeadingId} type="label">{tierHeading}</Text>
                  <FormRow>
                    <TextInput
                      label={t("label")}
                      value={tier.label}
                      onChange={(value) => { updateTier(tier.severity, { label: value }); clearField(labelField); }}
                      onBlur={() => {
                        if (tier.label.trim()) {
                          const next = validateTierLabel(tier);
                          if (next) setProblem((current) => current ?? next);
                        }
                      }}
                      isDisabled={write.busy}
                      status={fieldStatus(problem, labelField)}
                    />
                    <NumberInput
                      label={t("initialResponseTime")}
                      units={t("minutes")}
                      value={tier.initialResponseSlaMinutes}
                      hasClear
                      isIntegerOnly
                      isOptional
                      isDisabled={write.busy}
                      onChange={(value) => {
                        committedSla.current[tier.severity] = {
                          value: value ?? undefined,
                          rejected: committedSla.current[tier.severity]?.rejected ?? false,
                        };
                        updateTier(tier.severity, { initialResponseSlaMinutes: value ?? undefined });
                        clearField(slaField);
                      }}
                      onEntryErrorChange={(entry) => {
                        committedSla.current[tier.severity] = {
                          value: committedSla.current[tier.severity]?.value ?? tier.initialResponseSlaMinutes,
                          rejected: entry !== null,
                        };
                        setSlaRejected((current) => ({ ...current, [tier.severity]: entry !== null }));
                        if (entry === null) clearField(slaField);
                      }}
                      onBlur={() => {
                        const committed = committedSla.current[tier.severity];
                        const value = committed ? committed.value : tier.initialResponseSlaMinutes;
                        const rejected = Boolean(committed?.rejected);
                        if (value !== undefined || rejected) {
                          const next = slaProblem(tier.severity, value, rejected);
                          if (next) setProblem((current) => current ?? next);
                        }
                      }}
                      status={fieldStatus(problem, slaField)}
                    />
                  </FormRow>
                  <TextArea
                    label={t("criteria")}
                    value={tier.criteria}
                    onChange={(value) => { updateTier(tier.severity, { criteria: value }); clearField(criteriaField); }}
                    onBlur={() => {
                      if (tier.criteria.trim()) {
                        const next = validateTierCriteria(tier);
                        if (next) setProblem((current) => current ?? next);
                      }
                    }}
                    rows={4}
                    maxLength={MAX_TEXT_CHARS}
                    isDisabled={write.busy}
                    status={fieldStatus(problem, criteriaField)}
                  />
                </ContentStack>
              </Fragment>
            );
          })}
        </>
      ) : null}
    </FormDrawer>
  );
}
