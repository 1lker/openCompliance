import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { ScenarioEditor } from "./Scenarios";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FieldStatus } from "@astryxdesign/core/FieldStatus";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { aYearFromToday } from "../shared/reviewDates";
import { DateField, toDateValue } from "../ui/DateField";
import { clearFieldProblem, fieldStatus, useServerError, type FieldProblems } from "../ui/feedback";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import RiskScopePicker from "./RiskScopePicker";
import { useIso27001Active } from "./useIso27001Active";
import {
  ANNEX_A_CODES, impactScores, isFutureReviewDate, likelihoodScores, normalizeRisk, RISK_SCORES, riskScoresOf, treatmentStrategies,
  type Risk, type RiskLevel, type RiskDefinition, type RiskField, type RiskScopeSelection,
} from "./transport";

function scoreText(score: number | null): string | null {
  return score === null ? null : String(score);
}
const annexAOptions = ANNEX_A_CODES.map((code) => ({ value: code, label: code }));

function sameScopeIds(left: readonly RiskScopeSelection[], right: readonly RiskScopeSelection[]): boolean {
  if (left.length !== right.length) return false;
  const rightIds = new Set(right.map(({ id }) => id));
  return left.every(({ id }) => rightIds.has(id));
}

function sameCodeSet(left: readonly string[], right: readonly string[]): boolean {
  if (left.length !== right.length) return false;
  const rightSet = new Set(right);
  return left.every((code) => rightSet.has(code));
}

/** Saving is a review, so a risk with no later review planned is offered one in a year. */
function offeredReviewDate(initial?: Risk): string {
  const planned = initial?.review?.nextReviewOn;
  return isFutureReviewDate(planned) ? planned : aYearFromToday();
}

export default function RiskForm({
  access, initial, initialRating, busy, conflict, error, onOwnerAccessError, onScopeAccessError, save, reload, cancel,
}: {
  access: WorkspaceAccess;
  initial?: Risk;
  initialRating?: RiskLevel;
  busy: boolean;
  conflict: boolean;
  error: string;
  onOwnerAccessError: (failure?: ApiError) => void;
  onScopeAccessError: (failure: unknown) => void;
  save: (definition: RiskDefinition) => void;
  reload: () => void;
  cancel: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const scoreOptions = (labels: typeof likelihoodScores) => RISK_SCORES.map((score) => ({
    value: String(score),
    label: t("risks.scoreLabel", { score: formatInlineCount(score), label: labels[score] }),
  }));
  const likelihoodOptions = scoreOptions(likelihoodScores);
  const impactOptions = scoreOptions(impactScores);
  const strategies = Object.entries(treatmentStrategies).map(([value, label]) => ({ value, label }));
  const defaultOwnerId = initial ? (initial.ownerActive ? initial.ownerMemberId : "") : access.memberId;
  const [scenarios, setScenarios] = useState(initial?.scenarios ?? []);
  const [title, setTitle] = useState(initial?.title ?? "");
  const [riskStatement, setRiskStatement] = useState(initial?.riskStatement ?? "");
  const [ownerMemberId, setOwnerMemberId] = useState(defaultOwnerId);
  const [owners, setOwners] = useState<ReadonlySet<string>>(() => new Set());
  const [scopeEntries, setScopeEntries] = useState<RiskScopeSelection[]>(initial?.scopeEntries ?? []);
  const initialScores = riskScoresOf(initial ?? { likelihood: initialRating, impact: initialRating });
  const [likelihood, setLikelihood] = useState<string | null>(scoreText(initialScores.likelihood));
  const [impact, setImpact] = useState<string | null>(scoreText(initialScores.impact));
  const [residualLikelihood, setResidualLikelihood] = useState<string | null>(scoreText(initialScores.residualLikelihood));
  const [residualImpact, setResidualImpact] = useState<string | null>(scoreText(initialScores.residualImpact));
  const [annexACodes, setAnnexACodes] = useState<string[]>(initial?.annexACodes ?? []);
  // Annex A codes are asked for only where ISO 27001 is active, or when this risk already carries some.
  const asksAnnexA = useIso27001Active(access) || (initial?.annexACodes?.length ?? 0) > 0;
  const [strategy, setStrategy] = useState<string | null>(initial?.treatment?.strategy ?? null);
  const [rationale, setRationale] = useState(initial?.treatment?.rationale ?? "");
  const [initialReviewOn] = useState(() => offeredReviewDate(initial));
  const [nextReviewOn, setNextReviewOn] = useState(() => toDateValue(initialReviewOn));
  const [problems, setProblems] = useState<FieldProblems<RiskField>>({});
  const formRef = useRef<HTMLFormElement>(null);
  const previousStrategy = useRef(strategy);
  const serverError = useServerError(error, problems);
  const locked = busy || conflict;

  useEffect(() => {
    const wasUnset = previousStrategy.current === null;
    previousStrategy.current = strategy;
    if (!wasUnset || strategy === null) return;
    const frame = window.requestAnimationFrame(() => {
      const rationaleField = formRef.current?.querySelector<HTMLElement>(
        '[aria-labelledby="risk-treatment-heading"] textarea',
      );
      rationaleField?.scrollIntoView({ block: "center", behavior: "smooth" });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [strategy]);

  function clearProblem(field: RiskField) {
    setProblems((current) => clearFieldProblem(current, field));
  }

  function submit() {
    if (locked) return;
    const keptDefaultOwner = initial
      ? initial.ownerActive && initial.ownerMemberId === ownerMemberId
      : ownerMemberId === access.memberId;
    const input = normalizeRisk({
      title,
      riskStatement,
      scenarios,
      ownerMemberId: keptDefaultOwner || owners.has(ownerMemberId) ? ownerMemberId : "",
      scopeEntryIds: scopeEntries.map(({ id }) => id),
      likelihood,
      impact,
      residualLikelihood,
      residualImpact,
      strategy,
      rationale,
      annexACodes,
      nextReviewOn: nextReviewOn ?? null,
    });
    if ("errors" in input) {
      setProblems(input.errors);
      return;
    }
    setProblems({});
    serverError.submitted();
    save(input.value);
  }

  const isDirty = JSON.stringify(scenarios) !== JSON.stringify(initial?.scenarios ?? [])
    || title !== (initial?.title ?? "")
    || riskStatement !== (initial?.riskStatement ?? "")
    || ownerMemberId !== defaultOwnerId
    || !sameScopeIds(scopeEntries, initial?.scopeEntries ?? [])
    || likelihood !== scoreText(initialScores.likelihood)
    || impact !== scoreText(initialScores.impact)
    || residualLikelihood !== scoreText(initialScores.residualLikelihood)
    || residualImpact !== scoreText(initialScores.residualImpact)
    || !sameCodeSet(annexACodes, initial?.annexACodes ?? [])
    || strategy !== (initial?.treatment?.strategy ?? null)
    || rationale !== (initial?.treatment?.rationale ?? "")
    || nextReviewOn !== initialReviewOn;

  return (
    <FormDrawer
      title={initial ? t("risks.reassess") : t("risks.add")}
      subtitle={initial ? t("risks.savesRevision", { revision: formatInlineCount(initial.revision + 1) }) : undefined}
      size="wide"
      submitLabel={t("risks.save")}
      isSubmitting={busy && !conflict}
      disabledReason={conflict ? t("risks.reloadBeforeSave") : undefined}
      isDirty={isDirty}
      error={conflict ? "" : serverError.shown}
      onFormChange={serverError.edited}
      formRef={formRef}
      onSubmit={submit}
      onClose={cancel}
    >
      {conflict && (
        <Banner status="warning" role="alert" title={t("risks.riskChanged")}
          description={error || t("risks.reloadBeforeReassessment")}
          endContent={<Button type="button" label={t("risks.loadLatest")} variant="secondary" isLoading={busy} onClick={reload} />} />
      )}
      <FormSection title={t("risks.basics")}>
      <TextInput
        label={t("risks.title")}
        value={title}
        onChange={(value) => { setTitle(value); clearProblem("title"); }}
        onBlur={() => {
          if (title !== "" && title.trim() === "") {
            setProblems((current) => current.title ? current : { ...current, title: t("risks.invalidTitle", { limit: formatInlineCount(TITLE_MAX) }) });
          }
        }}
        isDisabled={locked}
        status={fieldStatus(problems, "title")}
      />
      <TextArea
        label={t("risks.statement")}
        value={riskStatement}
        onChange={(value) => { setRiskStatement(value); clearProblem("riskStatement"); }}
        onBlur={() => {
          if (riskStatement !== "" && riskStatement.trim() === "") {
            setProblems((current) => current.riskStatement ? current : {
              ...current,
              riskStatement: t("risks.invalidStatement", { limit: formatNumber(TEXT_MAX) }),
            });
          }
        }}
        rows={3}
        isDisabled={locked}
        status={fieldStatus(problems, "riskStatement")}
      />
      <ScenarioEditor scenarios={scenarios} locked={locked} error={problems.scenarios}
        onChange={(next) => { setScenarios(next); clearProblem("scenarios"); }} />
      </FormSection>
      <FormSection title={t("risks.ownershipAndScope")}>
      <PersonPicker
        access={access}
        role="operator"
        label={t("risks.riskOwner")}
        value={ownerMemberId}
        onChange={(value) => { setOwnerMemberId(value); clearProblem("owner"); }}
        onReturnedIdsChange={setOwners}
        onAuthFailure={onOwnerAccessError}
        isDisabled={locked}
        knownPeople={initial?.owner ? [initial.owner] : undefined}
        status={fieldStatus(problems, "owner")}
      />
      <RiskScopePicker
        access={access}
        selected={scopeEntries}
        onChange={(entries) => { setScopeEntries(entries); clearProblem("scope"); }}
        onAccessError={onScopeAccessError}
        disabled={locked}
      />
      {problems.scope && <FieldStatus type="error" variant="detached" message={problems.scope} />}
      </FormSection>
      <FormSection title={t("risks.assessment")}>
        <FieldPair>
        <Selector
          label={t("risks.likelihood")}
          placeholder={t("risks.notSet")}
          options={likelihoodOptions}
          value={likelihood}
          onChange={(value) => { setLikelihood(value); clearProblem("likelihood"); }}
          hasClear
          isOptional
          isDisabled={locked}
          status={fieldStatus(problems, "likelihood")}
        />
        <Selector
          label={t("risks.impact")}
          placeholder={t("risks.notSet")}
          options={impactOptions}
          value={impact}
          onChange={(value) => { setImpact(value); clearProblem("impact"); }}
          hasClear
          isOptional
          isDisabled={locked}
          status={fieldStatus(problems, "impact")}
        />
        </FieldPair>
        <FieldPair>
        <Selector
          label={t("risks.residualLikelihood")}
          labelTooltip={t("risks.residualLikelihoodHint")}
          placeholder={t("risks.notSet")}
          options={likelihoodOptions}
          value={residualLikelihood}
          onChange={(value) => { setResidualLikelihood(value); clearProblem("residualLikelihood"); }}
          hasClear
          isOptional
          isDisabled={locked}
          status={fieldStatus(problems, "residualLikelihood")}
        />
        <Selector
          label={t("risks.residualImpact")}
          labelTooltip={t("risks.residualImpactHint")}
          placeholder={t("risks.notSet")}
          options={impactOptions}
          value={residualImpact}
          onChange={(value) => { setResidualImpact(value); clearProblem("residualImpact"); }}
          hasClear
          isOptional
          isDisabled={locked}
          status={fieldStatus(problems, "residualImpact")}
        />
        </FieldPair>
        {asksAnnexA && <MultiSelector
          triggerDisplay="labels"
          label={t("risks.annexCodes")}
          labelTooltip={t("risks.annexHint")}
          placeholder={t("risks.chooseAnnex")}
          options={annexAOptions}
          value={annexACodes}
          onChange={(codes) => { setAnnexACodes(codes); clearProblem("annexACodes"); }}
          isOptional
          isDisabled={locked}
          status={fieldStatus(problems, "annexACodes")}
        />}
        <DateField
          label={t("risks.nextReview")}
          value={nextReviewOn}
          onChange={(value) => { setNextReviewOn(value); clearProblem("nextReviewOn"); }}
          hasClear
          isOptional
          isDisabled={locked}
          status={fieldStatus(problems, "nextReviewOn")}
        />
      </FormSection>
      <FormSection title={t("risks.treatmentPlan")}>
        <Selector
          label={t("risks.strategy")}
          placeholder={t("risks.notSet")}
          options={strategies}
          value={strategy}
          onChange={(value) => {
            setStrategy(value);
            if (value === null) setRationale("");
            clearProblem("rationale");
          }}
          hasClear
          isOptional
          isDisabled={locked}
        />
        {strategy !== null && (
          <TextArea
            label={t("risks.treatmentRationale")}
            value={rationale}
            onChange={(value) => { setRationale(value); clearProblem("rationale"); }}
            onBlur={() => {
              if (rationale !== "" && rationale.trim() === "") {
                setProblems((current) => current.rationale ? current : {
                  ...current,
                  rationale: t("risks.invalidTreatment", { limit: formatNumber(TEXT_MAX) }),
                });
              }
            }}
            rows={3}
            isDisabled={locked}
            status={fieldStatus(problems, "rationale")}
          />
        )}
      </FormSection>
    </FormDrawer>
  );
}
