import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment, useEffect, useId, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { DEFAULT_SEVERITY_TIERS } from "../display";
import { useIncidentCacheSync, useIncidentSettings } from "../queries";
import { updateIncidentSettings } from "../transport";
import {
  INCIDENT_SEVERITIES,
  type IncidentSettings,
  type IncidentSeverity,
  type SeverityTierSetting,
} from "../types";
import {
  focusFirstInvalid,
  isValidText,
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
  breachDueSoonHours: number | undefined;
  tiers: TierDraft[];
};

const MIN_DUE_SOON_HOURS = 1;
const MAX_DUE_SOON_HOURS = 71;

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
  return {
    breachDueSoonHours: settings?.breachDueSoonHours ?? undefined,
    tiers: INCIDENT_SEVERITIES.map((severity) => canonicalTier(severity, configured)),
  };
}

function sameDraft(left: SettingsDraft, right: SettingsDraft): boolean {
  if (left.breachDueSoonHours !== right.breachDueSoonHours) return false;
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
      message: `Enter a whole number from ${MIN_DUE_SOON_HOURS} to ${MAX_DUE_SOON_HOURS}, or leave blank for not set.`,
    };
  }
  if (value === undefined) return null;
  if (!Number.isSafeInteger(value) || value < MIN_DUE_SOON_HOURS || value > MAX_DUE_SOON_HOURS) {
    return {
      field: "breachDueSoonHours",
      message: `Enter a whole number from ${MIN_DUE_SOON_HOURS} to ${MAX_DUE_SOON_HOURS}, or leave blank for not set.`,
    };
  }
  return null;
}

function slaProblem(severity: IncidentSeverity, value: number | undefined, rejected: boolean): FieldProblem<SettingsField> | null {
  const field: SettingsField = `tier:${severity}:sla`;
  if (rejected) {
    return { field, message: "Enter a whole number of minutes of at least 1, or leave blank." };
  }
  if (value === undefined) return null;
  if (!Number.isSafeInteger(value) || value < 1 || value > MAX_INT32) {
    return { field, message: "Enter a whole number of minutes of at least 1, or leave blank." };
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
    return isValidText(tier.label, MAX_TITLE_CHARS)
      ? null
      : { field: `tier:${tier.severity}:label`, message: `Enter a label of up to ${MAX_TITLE_CHARS} characters.` };
  }

  function validateTierCriteria(tier: TierDraft): FieldProblem<SettingsField> | null {
    return isValidText(tier.criteria, MAX_TEXT_CHARS)
      ? null
      : { field: `tier:${tier.severity}:criteria`, message: `Enter criteria of up to ${MAX_TEXT_CHARS.toLocaleString("en")} characters.` };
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

    const breachDueSoonHours = draft.breachDueSoonHours ?? null;
    void write.run(
      (requestId, signal) => updateIncidentSettings(
        access,
        requestId,
        {
          breachDueSoonHours,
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
        onSaved(response.settings, "Incident settings saved.");
      },
    );
  }

  const waitingForInitialLoad = !sourceSettings && settingsQuery.isLoading;

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Incident settings"
      subtitle="Configure breach due-soon reminders and workspace severity tiers."
      size="wide"
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Save settings"
      isSubmitting={write.busy}
      isSubmitDisabled={waitingForInitialLoad || !sourceSettings}
      isDirty={isDirty}
      error={write.error || undefined}
      onFormChange={write.clearError}
      formRef={formRef}
    >
      {settingsQuery.isError && (
        <Banner
          status={sourceSettings ? "warning" : "error"}
          role="alert"
          title={sourceSettings ? "Incident settings could not be refreshed." : "Incident settings could not be loaded."}
          endContent={(
            <Button
              type="button"
              label="Retry"
              variant="secondary"
              isDisabled={write.busy}
              onClick={settingsQuery.retry}
            />
          )}
        />
      )}

      {waitingForInitialLoad ? (
        <VStack gap={3} aria-busy="true" aria-label="Loading incident settings">
          <Skeleton width="60%" height="var(--spacing-5)" />
          <Skeleton width="100%" height="var(--spacing-10)" />
          <Skeleton width="100%" height="var(--spacing-12)" />
        </VStack>
      ) : sourceSettings ? (
        <>
          <Heading id={reminderHeadingId} level={3} accessibilityLevel={2}>
            Personal data breach reminder window
          </Heading>

          <MetadataList label={{ position: "top" }}>
            <MetadataListItem label="Current status">
              {draft.breachDueSoonHours === undefined ? (
                <Text color="secondary">
                  Not set — breaches show their 72-hour deadline and past-deadline state only.
                </Text>
              ) : (
                <Text>
                  Due soon starts {draft.breachDueSoonHours} {draft.breachDueSoonHours === 1 ? "hour" : "hours"} before the 72-hour deadline.
                </Text>
              )}
            </MetadataListItem>
          </MetadataList>

          <NumberInput
            label="Due-soon reminder window (hours before 72-hour deadline)"
            units="hours"
            description="Optional whole number from 1 to 71 hours. Leave empty to show only the 72-hour deadline and past-deadline state."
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
          <Heading id={tiersHeadingId} level={3} accessibilityLevel={2}>
            Severity tiers
          </Heading>
          <Text color="secondary">
            Edit tier labels, triage criteria, and optional internal initial response times for this workspace.
          </Text>

          {draft.tiers.map((tier, index) => {
            const labelField: SettingsField = `tier:${tier.severity}:label`;
            const criteriaField: SettingsField = `tier:${tier.severity}:criteria`;
            const slaField: SettingsField = `tier:${tier.severity}:sla`;
            const tierHeading = `${tier.code.toUpperCase()} · ${tier.label || tier.severity}`;
            return (
              <Fragment key={tier.severity}>
                {index > 0 && <Divider />}
                <VStack gap={3}>
                  <Heading level={4} accessibilityLevel={3}>{tierHeading}</Heading>
                  <TextInput
                    label={`${tier.code.toUpperCase()} label`}
                    value={tier.label}
                    onChange={(value) => { updateTier(tier.severity, { label: value }); clearField(labelField); }}
                    onBlur={() => {
                      if (tier.label.trim()) {
                        const next = validateTierLabel(tier);
                        if (next) setProblem((current) => current ?? next);
                      }
                    }}
                    isDisabled={write.busy}
                    width="100%"
                    status={fieldStatus(problem, labelField)}
                  />
                  <TextArea
                    label={`${tier.code.toUpperCase()} criteria`}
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
                  <NumberInput
                    label={`${tier.code.toUpperCase()} initial response time (minutes)`}
                    units="minutes"
                    description="Optional internal response SLA target in minutes. Leave empty for none."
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
                </VStack>
              </Fragment>
            );
          })}
        </>
      ) : null}
    </FormDrawer>
  );
}
