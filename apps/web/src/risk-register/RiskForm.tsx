import { useTranslation } from "react-i18next";
import { formatNumber, i18n } from "../i18n";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { ScenarioEditor } from "./Scenarios";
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
import { DateText } from "../ui/DateText";
import { clearFieldProblem, fieldStatus, useServerError, type FieldProblems } from "../ui/feedback";
import type { SavedField } from "../shared/savedChanges";
import { Person, personName } from "../ui/Person";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { useNewerRecord } from "../ui/forms/useNewerRecord";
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

/**
 * The form's fields as the risk has them, or as a new risk starts. `knownReviewOn` is the review date the form knew:
 * when someone cleared it since, the form shows no date instead of offering one.
 */
function riskValues(
  risk: Risk | undefined, rating: RiskLevel | undefined, access: WorkspaceAccess, knownReviewOn: string | null = null,
) {
  const scores = riskScoresOf(risk ?? { likelihood: rating, impact: rating });
  return {
    title: risk?.title ?? "",
    riskStatement: risk?.riskStatement ?? "",
    scenarios: risk?.scenarios ?? [],
    ownerMemberId: risk ? (risk.ownerActive ? risk.ownerMemberId : "") : access.memberId,
    scopeEntries: (risk?.scopeEntries ?? []) as RiskScopeSelection[],
    likelihood: scoreText(scores.likelihood),
    impact: scoreText(scores.impact),
    residualLikelihood: scoreText(scores.residualLikelihood),
    residualImpact: scoreText(scores.residualImpact),
    annexACodes: risk?.annexACodes ?? [],
    strategy: (risk?.treatment?.strategy ?? null) as string | null,
    rationale: risk?.treatment?.rationale ?? "",
    nextReviewOn: knownReviewOn !== null && !risk?.review?.nextReviewOn ? undefined : toDateValue(offeredReviewDate(risk)),
  };
}
type RiskValues = ReturnType<typeof riskValues>;

export default function RiskForm({
  access, initial, initialRating, busy, error, onOwnerAccessError, onScopeAccessError, save, cancel,
}: {
  access: WorkspaceAccess;
  initial?: Risk;
  initialRating?: RiskLevel;
  busy: boolean;
  error: string;
  onOwnerAccessError: (failure?: ApiError) => void;
  onScopeAccessError: (failure: unknown) => void;
  save: (definition: RiskDefinition) => void;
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
  const start = riskValues(initial, initialRating, access);
  const [scenarios, setScenarios] = useState(start.scenarios);
  const [title, setTitle] = useState(start.title);
  const [riskStatement, setRiskStatement] = useState(start.riskStatement);
  const [ownerMemberId, setOwnerMemberId] = useState(start.ownerMemberId);
  const [owners, setOwners] = useState<ReadonlySet<string>>(() => new Set());
  const [scopeEntries, setScopeEntries] = useState(start.scopeEntries);
  const [likelihood, setLikelihood] = useState(start.likelihood);
  const [impact, setImpact] = useState(start.impact);
  const [residualLikelihood, setResidualLikelihood] = useState(start.residualLikelihood);
  const [residualImpact, setResidualImpact] = useState(start.residualImpact);
  const [annexACodes, setAnnexACodes] = useState(start.annexACodes);
  // Annex A codes are asked for only where ISO 27001 is active, or when this risk already carries some.
  const asksAnnexA = useIso27001Active(access) || (initial?.annexACodes?.length ?? 0) > 0;
  const [strategy, setStrategy] = useState(start.strategy);
  const [rationale, setRationale] = useState(start.rationale);
  const [nextReviewOn, setNextReviewOn] = useState(start.nextReviewOn);
  const reviewOn = initial?.review?.nextReviewOn ?? null;
  const [knownReviewOn, setKnownReviewOn] = useState(reviewOn);
  const [problems, setProblems] = useState<FieldProblems<RiskField>>({});
  const formRef = useRef<HTMLFormElement>(null);
  const previousStrategy = useRef(strategy);
  const serverError = useServerError(error, problems);
  const locked = busy;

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
    newer.onSave();
    save(input.value);
  }

  const list = (items: readonly string[]) => (items.length > 0 ? new Intl.ListFormat(i18n.language).format(items) : t("risks.notSet"));
  const option = (options: readonly { value: string; label: string }[], value: string | null) =>
    options.find((entry) => entry.value === value)?.label ?? t("risks.notSet");
  const changedFields: SavedField<RiskValues>[] = [
    { key: "title", label: t("risks.title"), show: (shown) => shown.title },
    { key: "riskStatement", label: t("risks.statement"), show: (shown) => shown.riskStatement },
    {
      key: "scenarios", label: t("translation:riskHistory.scenarios"),
      show: (shown) => list(shown.scenarios.map(({ asset, threat, vulnerability }) => [asset, threat, vulnerability].filter(Boolean).join(" · "))),
    },
    {
      key: "ownerMemberId", label: t("risks.riskOwner"),
      show: (shown) => (initial?.owner?.id === shown.ownerMemberId ? <Person person={initial.owner} inline /> : null),
    },
    { key: "scopeEntries", label: t("risks.scopeEntries"), show: (shown) => list(shown.scopeEntries.map(({ name }) => name)) },
    { key: "likelihood", label: t("risks.likelihood"), show: (shown) => option(likelihoodOptions, shown.likelihood) },
    { key: "impact", label: t("risks.impact"), show: (shown) => option(impactOptions, shown.impact) },
    { key: "residualLikelihood", label: t("risks.residualLikelihood"), show: (shown) => option(likelihoodOptions, shown.residualLikelihood) },
    { key: "residualImpact", label: t("risks.residualImpact"), show: (shown) => option(impactOptions, shown.residualImpact) },
    { key: "annexACodes", label: t("risks.annexCodes"), show: (shown) => list(shown.annexACodes) },
    { key: "strategy", label: t("risks.strategy"), show: (shown) => option(strategies, shown.strategy) },
    { key: "rationale", label: t("risks.treatmentRationale"), show: (shown) => shown.rationale || t("risks.notSet") },
    { key: "nextReviewOn", label: t("risks.nextReview"), show: (shown) => (shown.nextReviewOn ? <DateText value={shown.nextReviewOn} /> : t("risks.notSet")) },
  ];
  const newer = useNewerRecord<RiskValues>({
    // A review moves the date without a new revision.
    record: initial && { revision: `${initial.revision}/${reviewOn ?? ""}` },
    valuesOf: () => riskValues(initial, initialRating, access, knownReviewOn),
    draft: {
      title, riskStatement, scenarios, ownerMemberId, scopeEntries, likelihood, impact, residualLikelihood, residualImpact,
      annexACodes, strategy, rationale, nextReviewOn,
    },
    fields: changedFields,
    apply: (merged) => {
      setTitle(merged.title);
      setRiskStatement(merged.riskStatement);
      setScenarios(merged.scenarios);
      setOwnerMemberId(merged.ownerMemberId);
      setScopeEntries(merged.scopeEntries);
      setLikelihood(merged.likelihood);
      setImpact(merged.impact);
      setResidualLikelihood(merged.residualLikelihood);
      setResidualImpact(merged.residualImpact);
      setAnnexACodes(merged.annexACodes);
      setStrategy(merged.strategy);
      setRationale(merged.rationale);
      setNextReviewOn(merged.nextReviewOn);
      setKnownReviewOn(reviewOn);
    },
    isBusy: busy,
    hasError: error !== "",
    resend: submit,
  });

  // The field starts empty then, so it names who it was until someone else is chosen.
  const formerOwnerStatus = initial?.owner && !initial.ownerActive && ownerMemberId === ""
    ? { type: "warning" as const, message: t("risks.formerRiskOwner", { name: personName(initial.owner) }) }
    : undefined;

  const isDirty = JSON.stringify(scenarios) !== JSON.stringify(start.scenarios)
    || title !== start.title
    || riskStatement !== start.riskStatement
    || ownerMemberId !== start.ownerMemberId
    || !sameScopeIds(scopeEntries, start.scopeEntries)
    || likelihood !== start.likelihood
    || impact !== start.impact
    || residualLikelihood !== start.residualLikelihood
    || residualImpact !== start.residualImpact
    || !sameCodeSet(annexACodes, start.annexACodes)
    || strategy !== start.strategy
    || rationale !== start.rationale
    || nextReviewOn !== start.nextReviewOn;

  return (
    <FormDrawer
      title={initial ? t("risks.reassess") : t("risks.add")}
      subtitle={initial ? t("risks.savesRevision", { revision: formatInlineCount(initial.revision + 1) }) : undefined}
      size="wide"
      submitLabel={t("risks.save")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={serverError.shown}
      onFormChange={serverError.edited}
      formRef={formRef}
      onSubmit={submit}
      onClose={cancel}
    >
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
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
        status={fieldStatus(problems, "owner") ?? formerOwnerStatus}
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
