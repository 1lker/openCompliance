import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { testTitle } from "../i18n/testTitles";
import { formatCount } from "../ui/format";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { ApiError } from "../shared/apiError";
import { isValidText } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { versionLabel } from "../test-catalog/display";
import { readCatalog, testForRule } from "../test-catalog/transport";
import { DateField } from "../ui/DateField";
import { clearFieldProblem, fieldStatus, hasFieldProblems, type FieldProblems } from "../ui/feedback";
import { PageFailure } from "../ui/layout";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import type { EvidenceInterval } from "./evidencePeriodsTransport";
import { EVIDENCE_TYPES, INTERVAL_LABELS, isEvidenceType, NOT_SET, NOT_SET_OPTION, type EvidenceType } from "./evidenceType";
import { isControlDate, type Control, type ControlDefinition, type ControlWriteResult } from "./transport";
import { Notice } from "../ui/states";
import { CONTROL_OWNER, TASK_OWNER } from "../shared/ownerEligibility";

/** The API refuses a grace window as long as the shortest period of the chosen interval. */
const GRACE_TOO_LONG = "evidence_grace_too_long";
const REVIEW_INTERVAL_TOO_LONG = "review_interval_too_long";

type ControlField =
  | "title"
  | "objective"
  | "scope"
  | "owner"
  | "assignee"
  | "rationale"
  | "reviewDate"
  | "reviewInterval"
  | "interval"
  | "graceDays";

const EVIDENCE_TYPE_OPTIONS = [NOT_SET_OPTION, ...EVIDENCE_TYPES];

const INTERVAL_OPTIONS = (Object.keys(INTERVAL_LABELS) as EvidenceInterval[])
  .map((value) => ({ value, get label() { return INTERVAL_LABELS[value]; } }));

function isInterval(value: string): value is EvidenceInterval {
  return value in INTERVAL_LABELS;
}

/** Evidence fields of a definition: the type and the follow-up fields it owns, none when not set. */
function evidenceFields(
  cadence: EvidenceType | null,
  rule: string | null,
  interval: EvidenceInterval | null,
  graceDays: number | null,
  assigneeMemberId: string,
): Partial<Pick<ControlDefinition,
  "evidenceCadence" | "automatedRule" | "evidenceInterval" | "evidenceGraceDays" | "evidenceAssigneeMemberId">> {
  if (!cadence) return {};
  if (cadence === "continuous_automated") return { evidenceCadence: cadence, ...(rule ? { automatedRule: rule } : {}) };
  if (cadence !== "periodic_manual") return { evidenceCadence: cadence };
  return {
    evidenceCadence: cadence,
    evidenceInterval: interval,
    ...(graceDays === null ? {} : { evidenceGraceDays: graceDays }),
    ...(assigneeMemberId ? { evidenceAssigneeMemberId: assigneeMemberId } : {}),
  };
}

function createFailure(failure: unknown, rule: string | null) {
  if (failure instanceof ApiError) {
    if (failure.code === "automated_rule_unknown") return translate("thisReleaseDoesNotRun1ChooseOne", { value: rule ?? translate("thatTest") });
    if (failure.code === "request_id_reused") return translate("thisRequestConflictsWithAnExistingControlEdit");
    if (failure.code === "control_unchanged") return translate("theDefinitionIsTheSameAsTheCurrent");
    if (failure.code === REVIEW_INTERVAL_TOO_LONG) return translate("chooseAShorterReviewInterval");
    if (failure.status === 404) return translate("theControlOwnerOrTheEvidenceAssigneeIs");
    if (failure.status === 400) return translate("reviewTheControlDefinitionAndTryAgain");
  }
  return translate("couldNotSaveThisControlTryAgain");
}

/**
 * The tests this release runs, for an automated control to name. A control that already names an
 * earlier version of a test keeps it as its own option until another is chosen.
 */
function AutomatedRuleField({ access, value, onChange, onAccessChange, isDisabled }: {
  access: WorkspaceAccess;
  value: string | null;
  onChange: (rule: string | null) => void;
  onAccessChange: (error?: ApiError) => void;
  isDisabled: boolean;
}) {
  const { t } = useTranslation("controls-frameworks");
  const read = useCallback((signal: AbortSignal) => readCatalog(access, signal), [access]);
  const catalog = useFrameworkResource(read, onAccessChange);
  const entries = catalog.data?.value.entries ?? [];
  const named = value === null ? undefined : testForRule(entries, value);
  const options = entries.map((entry) => ({
    value: entry.version,
    label: `${testTitle(entry.title)} · ${versionLabel(entry.version)}`,
  }));
  if (named && value !== null && named.version !== value) {
    options.push({ value, label: `${testTitle(named.title)} · ${versionLabel(value)}` });
  }
  if (catalog.status === "error" && !catalog.data) {
    return (
      <PageFailure
        kind="load"
        title={t("couldNotLoadTheTestsThisReleaseRuns")}
        onRetry={() => void catalog.load()}
      />
    );
  }
  return (
    <Selector
      label={t("automatedTest")}
      labelTooltip={t("theTestThatChecksThisControl")}
      options={options}
      value={options.some((option) => option.value === value) ? value : null}
      placeholder={catalog.data ? t("chooseATest") : t("loadingTests")}
      hasClear
      isOptional
      isDisabled={isDisabled || !catalog.data}
      onChange={onChange}
    />
  );
}

export default function ControlDefinitionForm({
  access,
  initial,
  initialApplicability,
  onAccessChange,
  save,
  onLoadLatest,
  onSaved,
  onCancel,
  returnFocusFallbackRef,
}: {
  access: WorkspaceAccess;
  initial?: Control;
  initialApplicability?: Control["applicability"];
  onAccessChange: (error?: ApiError) => void;
  save: (
    definition: ControlDefinition,
    requestId: string,
    signal: AbortSignal,
    reviewIntervalMonths?: number | null,
  ) => Promise<ControlWriteResult | undefined>;
  onLoadLatest?: (signal: AbortSignal) => Promise<void>;
  onSaved: (result: ControlWriteResult) => void;
  onCancel: () => void;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
}) {
  const { t } = useTranslation("controls-frameworks");
  const defaultOwnerId = initial ? (initial.ownerActive ? initial.ownerMemberId : "") : access.memberId;
  const [title, setTitle] = useState(initial?.title ?? "");
  const [objective, setObjective] = useState(initial?.objective ?? "");
  const [scope, setScope] = useState(initial?.scope ?? "");
  const [ownerMemberId, setOwnerMemberId] = useState(defaultOwnerId);
  const [applicability, setApplicability] = useState<ControlDefinition["applicability"]>(initialApplicability ?? initial?.applicability ?? "applicable");
  const [rationale, setRationale] = useState(initial?.applicabilityRationale ?? "");
  const [reviewDate, setReviewDate] = useState(initial?.nextReviewOn as ISODateString | undefined);
  // Once a review has set the date, the stored one no longer counts: the form shows the date in force and sends the stored one back unchanged.
  const reviewDateFixed = initial?.reviewDueOn !== undefined && initial.reviewDueOn !== initial.nextReviewOn;
  const [reviewDateRejected, setReviewDateRejected] = useState(false);
  const [reviewIntervalMonths, setReviewIntervalMonths] = useState<number | null>(null);
  const [cadence, setCadence] = useState<EvidenceType | null>(initial?.evidenceCadence ?? null);
  const [rule, setRule] = useState<string | null>(initial?.automatedRule ?? null);
  const [interval, setEvidenceInterval] = useState<EvidenceInterval | null>(initial?.evidenceInterval ?? null);
  const [graceDays, setGraceDays] = useState<number | null>(initial?.evidenceGraceDays ?? null);
  const [graceTooLong, setGraceTooLong] = useState(false);
  const [assigneeMemberId, setAssigneeMemberId] = useState(initial?.evidenceAssigneeMemberId ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problems, setProblems] = useState<FieldProblems<ControlField>>({});
  const [conflict, setConflict] = useState(false);
  const pending = useRef(false);
  const lifetime = useRef<AbortController | null>(null);
  const prior = useRef<{ key: string; id: string } | undefined>(undefined);
  const locked = busy || conflict;

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  // Fields the person has changed. Leaving a field they never touched (the drawer moving focus as it
  // opens, or tabbing past) shows no error; Save still checks every field.
  const edited = useRef(new Set<ControlField>());

  function clearProblem(field: ControlField) {
    edited.current.add(field);
    setProblems((current) => clearFieldProblem(current, field));
  }

  function setFieldProblem(field: ControlField, message: string | undefined) {
    if (message && !edited.current.has(field)) return;
    setProblems((current) => (message ? { ...current, [field]: message } : clearFieldProblem(current, field)));
  }

  function validateTextField(raw: string, max: number, emptyMessage: string, tooLongMessage: string): string | undefined {
    const trimmed = raw.trim();
    if (!trimmed) return emptyMessage;
    if (!isValidText(trimmed, max)) return tooLongMessage;
    return undefined;
  }

  function validateReviewDateValue(value: ISODateString | undefined, rejected: boolean): string | undefined {
    if (rejected) return t("enterAValidNextReviewDate");
    if (!value) return t("chooseANextReviewDate");
    if (!isControlDate(value)) return t("enterAValidNextReviewDate");
    return undefined;
  }

  function validateReviewIntervalValue(value: number | null): string | undefined {
    if (value != null && (!Number.isInteger(value) || value < 1)) {
      return t("enterTheReviewIntervalAsAWholeNumber");
    }
    return undefined;
  }

  function validateGraceDaysValue(value: number | null): string | undefined {
    if (value != null && (!Number.isInteger(value) || value < 0)) {
      return t("enterTheGraceWindowAsAWholeNumber");
    }
    return undefined;
  }

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || pending.current || conflict) return;
    const definition = {
      title: title.trim(),
      objective: objective.trim(),
      scope: scope.trim(),
      ownerMemberId,
      applicability,
      applicabilityRationale: applicability === "excluded" ? (rationale.trim() || null) : null,
      nextReviewOn: reviewDate ?? "",
      ...evidenceFields(cadence, rule, interval, graceDays, assigneeMemberId),
    } satisfies ControlDefinition;
    const next: FieldProblems<ControlField> = {};
    const titleError = validateTextField(title, TITLE_MAX, t("enterATitle"), t("useUpTo1CharactersForTheTitle", { value: formatCount(TITLE_MAX) }));
    if (titleError) next.title = titleError;
    const objectiveError = validateTextField(objective, TEXT_MAX, t("enterAnObjective"), t("useUpTo1CharactersForTheObjective", { value: formatCount(TEXT_MAX) }));
    if (objectiveError) next.objective = objectiveError;
    const scopeError = validateTextField(scope, TEXT_MAX, t("enterAScope"), t("useUpTo1CharactersForTheScope", { value: formatCount(TEXT_MAX) }));
    if (scopeError) next.scope = scopeError;
    if (!isValidMemberId(ownerMemberId)) {
      next.owner = t("selectAnActiveOperatorAsTheControlOwner");
    }
    if (applicability === "excluded") {
      const rationaleError = validateTextField(
        rationale,
        TEXT_MAX,
        t("enterARationaleForExcludingThisControl"),
        t("useUpTo1CharactersForTheRationale", { value: formatCount(TEXT_MAX) }),
      );
      if (rationaleError) next.rationale = rationaleError;
    }
    const reviewDateError = validateReviewDateValue(reviewDate, reviewDateRejected);
    if (reviewDateError) next.reviewDate = reviewDateError;
    if (!initial) {
      const reviewIntervalError = validateReviewIntervalValue(reviewIntervalMonths);
      if (reviewIntervalError) next.reviewInterval = reviewIntervalError;
    }
    if (cadence === "periodic_manual" && !interval) {
      next.interval = t("chooseHowOftenEvidenceIsCollected");
    }
    const graceError = validateGraceDaysValue(definition.evidenceGraceDays ?? null);
    if (graceError) next.graceDays = graceError;
    if (hasFieldProblems(next)) {
      setProblems(next);
      return;
    }

    setProblems({});
    // The API refuses an unavailable owner and an unavailable assignee alike, so only what this save changed can be blamed.
    const ownerChanged = ownerMemberId !== defaultOwnerId;
    const assigneeChanged = definition.evidenceAssigneeMemberId !== undefined
      && definition.evidenceAssigneeMemberId !== (initial?.evidenceAssigneeMemberId ?? "");
    const intervalForCreate = initial ? undefined : reviewIntervalMonths;
    const key = JSON.stringify({ definition, reviewIntervalMonths: intervalForCreate ?? null });
    if (prior.current?.key !== key) {
      prior.current = { key, id: createRequestId() };
    }
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      const result = await save(definition, prior.current.id, signal, intervalForCreate);
      if (!signal.aborted && result) onSaved(result);
    } catch (failure) {
      if (signal.aborted) return;
      if (initial && failure instanceof ApiError && failure.status === 409 && failure.code === "revision_changed") {
        setConflict(true);
      } else if (failure instanceof ApiError && failure.code === GRACE_TOO_LONG) {
        setGraceTooLong(true);
      } else if (failure instanceof ApiError && failure.code === REVIEW_INTERVAL_TOO_LONG) {
        setFieldProblem("reviewInterval", t("chooseAShorterReviewInterval"));
      } else if (failure instanceof ApiError && failure.code === "exclusion_rationale_required") {
        setFieldProblem("rationale", t("enterARationaleForExcludingThisControl"));
      } else if (failure instanceof ApiError && failure.status === 404 && ownerChanged !== assigneeChanged) {
        setFieldProblem(ownerChanged ? "owner" : "assignee", ownerChanged ? translate("theSelectedOwnerIsUnavailableChooseAnActive") : translate("theSelectedEvidenceAssigneeIsUnavailableChooseAn"));
      } else {
        setError(createFailure(failure, rule));
      }
    } finally {
      pending.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  /** A new type keeps only its own follow-up values. */
  function chooseType(next: EvidenceType | null) {
    setCadence(next);
    if (next !== "continuous_automated") setRule(null);
    if (next !== "periodic_manual") {
      setEvidenceInterval(null);
      setGraceDays(null);
      setGraceTooLong(false);
      setAssigneeMemberId("");
      setProblems((current) => clearFieldProblem(current, "interval", "graceDays", "assignee"));
    }
  }

  async function loadLatest() {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || !onLoadLatest || pending.current) return;
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      await onLoadLatest(signal);
    } catch {
      if (!signal.aborted) setError(t("couldNotLoadTheLatestRevisionTryAgain"));
    } finally {
      pending.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  const initialRationale = initial?.applicability === "excluded" ? (initial.applicabilityRationale ?? "") : "";
  const currentRationale = applicability === "excluded" ? rationale : "";
  const isDirty = title.trim() !== (initial?.title ?? "")
    || objective.trim() !== (initial?.objective ?? "")
    || scope.trim() !== (initial?.scope ?? "")
    || ownerMemberId !== defaultOwnerId
    || applicability !== (initial?.applicability ?? initialApplicability ?? "applicable")
    || currentRationale.trim() !== initialRationale
    || reviewDateRejected
    || reviewDate !== initial?.nextReviewOn
    || (!initial && reviewIntervalMonths !== null)
    || cadence !== (initial?.evidenceCadence ?? null)
    || rule !== (initial?.automatedRule ?? null)
    || interval !== (initial?.evidenceInterval ?? null)
    || graceDays !== (initial?.evidenceGraceDays ?? null)
    || assigneeMemberId !== (initial?.evidenceAssigneeMemberId ?? "");
  const heading = initial ? t("editControl") : t("newControl");
  const subtitle = initial ? initial.title : undefined;
  const unchangedEdit = Boolean(initial) && !conflict && !isDirty;
  return (
    <FormDrawer title={heading} subtitle={subtitle} size="wide"
      returnFocusFallbackRef={returnFocusFallbackRef} onClose={onCancel}
      onSubmit={() => void (conflict ? loadLatest() : submit())}
      submitLabel={conflict ? t("loadLatestRevision") : initial ? t("saveChanges") : t("saveControl")} isSubmitting={busy} isDirty={isDirty}
      isSubmitDisabled={unchangedEdit}
      disabledReason={unchangedEdit ? t("noChangesToSave") : undefined}
      error={error && !hasFieldProblems(problems) ? error : undefined} onFormChange={() => setError("")}>
      <FormSection title={t("basics")}>
        <TextInput
          label={t("title")}
          value={title}
          onChange={(value) => { setTitle(value); clearProblem("title"); }}
          onBlur={() => setFieldProblem("title", validateTextField(title, TITLE_MAX, t("enterATitle"), t("useUpTo1CharactersForTheTitle", { value: formatCount(TITLE_MAX) })))}
          hasAutoFocus
          isRequired
          isDisabled={locked}
          status={fieldStatus(problems, "title")}
        />
        <TextArea
          label={t("objective")}
          value={objective}
          onChange={(value) => { setObjective(value); clearProblem("objective"); }}
          onBlur={() => setFieldProblem("objective", validateTextField(objective, TEXT_MAX, t("enterAnObjective"), t("useUpTo1CharactersForTheObjective", { value: formatCount(TEXT_MAX) })))}
          rows={3}
          isRequired
          isDisabled={locked}
          status={fieldStatus(problems, "objective")}
        />
        <TextArea
          label={t("scope")}
          value={scope}
          onChange={(value) => { setScope(value); clearProblem("scope"); }}
          onBlur={() => setFieldProblem("scope", validateTextField(scope, TEXT_MAX, t("enterAScope"), t("useUpTo1CharactersForTheScope", { value: formatCount(TEXT_MAX) })))}
          rows={3}
          isRequired
          isDisabled={locked}
          status={fieldStatus(problems, "scope")}
        />
      </FormSection>
      <FormSection title={t("ownership")}>
        <PersonPicker
          access={access}
          role="operator" {...CONTROL_OWNER}
          label={t("controlOwner")}
          value={ownerMemberId}
          onChange={(value) => { setOwnerMemberId(value); clearProblem("owner"); }}
          onAuthFailure={(failure) => onAccessChange(failure?.status === 404 ? undefined : failure)}
          status={fieldStatus(problems, "owner")}
          isRequired
          isDisabled={locked}
          knownPeople={initial?.owner ? [initial.owner] : undefined}
        />
        <RadioList
          label={t("applicability")}
          value={applicability}
          onChange={(value) => {
            if (value === "applicable" || value === "excluded") {
              setApplicability(value);
              if (value === "applicable") clearProblem("rationale");
            }
          }}
          isDisabled={locked}
        >
          <RadioListItem value="applicable" label={t("applicable")} />
          <RadioListItem value="excluded" label={t("excluded")} />
        </RadioList>
        {applicability === "excluded" && (
          <TextArea
            label={t("applicabilityRationale")}
            value={rationale}
            onChange={(value) => { setRationale(value); clearProblem("rationale"); }}
            onBlur={() => setFieldProblem(
              "rationale",
              validateTextField(rationale, TEXT_MAX, t("enterARationaleForExcludingThisControl"), t("useUpTo1CharactersForTheRationale", { value: formatCount(TEXT_MAX) })),
            )}
            rows={3}
            isRequired
            status={fieldStatus(problems, "rationale")}
            isDisabled={locked}
          />
        )}
      </FormSection>
      <FormSection title={t("reviewSchedule")}>
        <FieldPair>
          {reviewDateFixed ? (
            <DateField
              label={t("nextReviewDate")}
              value={(initial?.reviewDueOn ?? undefined) as ISODateString | undefined}
              onChange={() => undefined}
              description={t("nextReviewSetByLastReview")}
              isDisabled
            />
          ) : <DateField
            label={t("nextReviewDate")}
            value={reviewDate}
            onChange={(value) => { setReviewDate(value ?? undefined); clearProblem("reviewDate"); }}
            onBlur={() => setFieldProblem("reviewDate", validateReviewDateValue(reviewDate, reviewDateRejected))}
            onEntryErrorChange={(entry) => {
              setReviewDateRejected(entry !== null);
              edited.current.add("reviewDate");
              if (entry === null) clearProblem("reviewDate");
            }}
            isRequired
            isDisabled={locked}
            status={fieldStatus(problems, "reviewDate")}
          />}
          {!initial && (
            <NumberInput
              label={t("reviewInterval")}
              labelTooltip={t("leaveEmptyToReviewOnTheDateAbove")}
              units="months"
              value={reviewIntervalMonths ?? undefined}
              onChange={(months) => {
                setReviewIntervalMonths(months);
                clearProblem("reviewInterval");
              }}
              onBlur={() => setFieldProblem("reviewInterval", validateReviewIntervalValue(reviewIntervalMonths))}
              status={fieldStatus(problems, "reviewInterval")}
              hasClear
              min={1}
              isIntegerOnly
              isOptional
              isDisabled={locked}
            />
          )}
        </FieldPair>
      </FormSection>
      <FormSection title={t("evidence")}>
        <Selector
          label={t("evidenceType")}
          value={cadence ?? NOT_SET}
          onChange={(value) => chooseType(isEvidenceType(value) ? value : null)}
          options={EVIDENCE_TYPE_OPTIONS}
          isOptional
          isDisabled={locked}
        />
        {cadence === "continuous_automated" && (
          <AutomatedRuleField access={access} value={rule} onChange={setRule} onAccessChange={onAccessChange} isDisabled={locked} />
        )}
        {cadence === "periodic_manual" && (
          <>
            <Selector
              label={t("collectionInterval")}
              value={interval ?? undefined}
              onChange={(value) => { setEvidenceInterval(value && isInterval(value) ? value : null); clearProblem("interval"); }}
              options={INTERVAL_OPTIONS}
              status={fieldStatus(problems, "interval")}
              isRequired
              isDisabled={locked}
            />
            <NumberInput
              label={t("graceWindow")}
              labelTooltip={t("daysAfterAPeriodStartsWhileThePrevious")}
              units="days"
              value={graceDays ?? undefined}
              onChange={(days) => {
                setGraceDays(days);
                setGraceTooLong(false);
                clearProblem("graceDays");
              }}
              onBlur={() => setFieldProblem("graceDays", validateGraceDaysValue(graceDays))}
              status={graceTooLong ? { type: "error", message: t("useFewerDaysThanOneCollectionPeriod") } : fieldStatus(problems, "graceDays")}
              hasClear
              min={0}
              isIntegerOnly
              isOptional
              isDisabled={locked}
            />
            <PersonPicker
              access={access}
              role="operator" {...TASK_OWNER}
              label={t("evidenceAssignee")}
              labelTooltip={t("defaultsToTheControlOwnerWhenEmpty")}
              knownPeople={initial?.evidenceAssignee ? [initial.evidenceAssignee] : undefined}
              value={assigneeMemberId}
              onChange={(value) => { setAssigneeMemberId(value); clearProblem("assignee"); }}
              onAuthFailure={(failure) => onAccessChange(failure?.status === 404 ? undefined : failure)}
              status={fieldStatus(problems, "assignee")}
              isOptional
              isDisabled={locked}
            />
          </>
        )}
      </FormSection>
      {conflict && (
        <Notice status="error" title={t("thisControlHasANewerRevisionLoadThe")} />
      )}
    </FormDrawer>
  );
}
