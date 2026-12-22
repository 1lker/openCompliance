import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { workspaceHref } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { isAuthError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { LINKED_ITEMS_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useServerError } from "../ui/feedback";
import { ConditionRow } from "../ui/forms/ConditionRow";
import { FormSection } from "../ui/forms/FormSection";
import { ActionLink, EmptyState, Notice, PageFailure, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ControlPicker, type NamedControl } from "../ui/pickers/ControlPicker";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import {
  sourceLabel, valueLabel, type CustomTestCondition, type CustomTestConditions, type CustomTestField,
  type CustomTestFieldChoice, type CustomTestSource,
} from "./conditions";
import { EvaluationSummary } from "./EvaluationSummary";
import {
  previewCustomTest, readCustomTestSources, type CustomRuleDefinition, type CustomTestSourceChoice, type NewCustomTest,
} from "./transport";

/** A condition as the form holds it: `value` is empty until one is entered, and a list key keeps its fields apart. */
type Draft = { id: number; field: CustomTestField; key: string; operator: CustomTestCondition["operator"]; value: string };

const UNSET_OPERATORS: ReadonlySet<string> = new Set(["is_set", "is_not_set"]);
/** Numbers joined by dots, as the API reads a version. */
const VERSION = /^\d+(\.\d+)*$/;
/** The largest number of days the API reads: an unsigned 32-bit integer. */
const DAYS_MAX = 4294967295;

let lastDraftId = 0;

function draftOf(condition: CustomTestCondition): Draft {
  lastDraftId += 1;
  return { id: lastDraftId, field: condition.field, key: condition.key ?? "", operator: condition.operator, value: condition.value ?? "" };
}

/** A new condition on `choice`, with the value a yes-or-no fact usually needs already chosen. */
function newDraft(choice: CustomTestFieldChoice): Draft {
  const [option = ""] = choice.options;
  return draftOf({
    field: choice.field,
    operator: choice.operators[0] ?? "is",
    value: choice.valueType === "yes_no" ? "true" : choice.valueType === "choice" ? option : "",
  });
}

function conditionOf(draft: Draft): CustomTestCondition {
  return {
    field: draft.field,
    operator: draft.operator,
    ...(draft.field === "tag" ? { key: draft.key.trim() } : {}),
    ...(UNSET_OPERATORS.has(draft.operator) ? {} : { value: draft.value.trim() }),
  };
}

function textFits(value: string) {
  const trimmed = value.trim();
  return trimmed !== "" && codePointLength(trimmed) <= TITLE_MAX;
}

function valueFits(draft: Draft, choice: CustomTestFieldChoice | undefined): boolean {
  if (UNSET_OPERATORS.has(draft.operator)) return true;
  if (choice?.valueType === "version") return VERSION.test(draft.value.trim()) && textFits(draft.value);
  return textFits(draft.value);
}

function draftFits(draft: Draft, choice: CustomTestFieldChoice | undefined): boolean {
  return (draft.field !== "tag" || textFits(draft.key)) && valueFits(draft, choice);
}

/** One condition's fields: the fact, a tag's key, the comparison and the value it takes. */
function ConditionFields({ draft, number, choices, isDisabled, showProblems, onChange, onRemove }: {
  draft: Draft;
  number: number;
  choices: readonly CustomTestFieldChoice[];
  isDisabled: boolean;
  showProblems: boolean;
  onChange: (draft: Draft) => void;
  onRemove: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const choice = choices.find(({ field }) => field === draft.field);
  const at = { number: formatInlineCount(number) };
  const problem = (fits: boolean) => (showProblems && !fits
    ? { type: "error" as const, message: t("customTests.incompleteCondition") }
    : undefined);
  const value = { label: t("customTests.value", at), isLabelHidden: true, isDisabled };
  const setValue = (next: string) => onChange({ ...draft, value: next });
  return (
    <ConditionRow removeLabel={t("customTests.removeCondition", at)} isDisabled={isDisabled} onRemove={onRemove}>
      <Selector label={t("customTests.fact", at)} isLabelHidden isDisabled={isDisabled} value={draft.field}
        options={choices.map(({ field }) => ({ value: field, label: t(`customTests.fields.${field}`) }))}
        onChange={(field) => {
          const next = choices.find((item) => item.field === field);
          if (next && field !== draft.field) onChange({ ...newDraft(next), id: draft.id });
        }} />
      {draft.field === "tag" && (
        <TextInput label={t("customTests.tagKey", at)} isLabelHidden isDisabled={isDisabled} value={draft.key}
          placeholder={t("customTests.tagKeyHint")} onChange={(key) => onChange({ ...draft, key })}
          status={problem(textFits(draft.key))} />
      )}
      {choice?.valueType !== "yes_no" && (
        <Selector label={t("customTests.comparison", at)} isLabelHidden isDisabled={isDisabled} value={draft.operator}
          options={(choice?.operators ?? []).map((operator) => ({ value: operator, label: t(`customTests.operators.${operator}`) }))}
          onChange={(next) => {
            const operator = choice?.operators.find((item) => item === next);
            if (operator) onChange({ ...draft, operator });
          }} />
      )}
      {UNSET_OPERATORS.has(draft.operator) ? null
        : choice?.valueType === "yes_no" || choice?.valueType === "choice" ? (
          <Selector {...value} value={draft.value} onChange={setValue}
            options={(choice.valueType === "yes_no" ? ["true", "false"] : choice.options)
              .map((option) => ({ value: option, label: valueLabel(draft.field, option) }))} />
        ) : choice?.valueType === "days" ? (
          <NumberInput {...value} min={0} max={DAYS_MAX} isIntegerOnly units={t("customTests.days")}
            value={draft.value === "" ? undefined : Number(draft.value)}
            onChange={(days) => setValue(days === undefined || days === null ? "" : String(days))}
            status={problem(valueFits(draft, choice))} />
        ) : (
          <TextInput {...value} value={draft.value} onChange={setValue}
            placeholder={choice?.valueType === "version" ? t("customTests.versionHint") : t("customTests.valueHint")}
            status={problem(valueFits(draft, choice))} />
        )}
    </ConditionRow>
  );
}

function sourceStatus(choice: CustomTestSourceChoice) {
  return (
    <Text type="supporting" color="secondary" display="block">
      <Trans ns="policies-risks-checks" i18nKey="customTests.listed" count={choice.resources}
        values={{ value: formatInlineCount(choice.resources) }}
        components={{ date: <DateText value={choice.collectedAt} withTime /> }} />
    </Text>
  );
}

/**
 * DESIGN.md pattern 2: the form that builds a test on connected data without code. It names a connected source, the
 * resources the test applies to and what each needs to pass, and previews the result on the data collected last before
 * the test is turned on. Given `rule`, it edits that test as a new version; its source never changes.
 */
export default function CustomTestDrawer({ access, rule, controls: linked = [], busy, error, onClose, onSubmit, onAccessChange }: {
  access: WorkspaceAccess;
  rule?: CustomRuleDefinition & { conditions: CustomTestConditions };
  /** The controls the edited test checks. */
  controls?: readonly NamedControl[];
  busy: boolean;
  error: string | undefined;
  onClose: () => void;
  onSubmit: (input: NewCustomTest) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const sources = useQuery({
    queryKey: ["custom-test-sources", ...sessionScopeKey(access)],
    queryFn: ({ signal }) => readCustomTestSources(access, withRequestTimeout(signal)),
  });
  const [title, setTitle] = useState(rule?.title ?? "");
  const [source, setSource] = useState<CustomTestSource | null>(rule?.conditions.source ?? null);
  const [appliesTo, setAppliesTo] = useState<Draft[]>(() => (rule?.conditions.appliesTo ?? []).map(draftOf));
  const [passesWhen, setPassesWhen] = useState<Draft[]>(() => (rule?.conditions.passesWhen ?? []).map(draftOf));
  const [match, setMatch] = useState<CustomTestConditions["match"]>(rule?.conditions.match ?? "all");
  // A test whose description repeats its conditions was saved without one: the server wrote it.
  const savedDescription = rule && rule.description !== rule.passesWhen ? rule.description : "";
  const [description, setDescription] = useState(savedDescription);
  const [owner, setOwner] = useState("");
  const [controls, setControls] = useState<readonly NamedControl[]>(linked);
  const [submitted, setSubmitted] = useState(false);
  // A preview checks the conditions alone, not the fields only the saved test needs.
  const [previewed, setPreviewed] = useState(false);
  const [isDirty, setDirty] = useState(false);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);
  const serverError = useServerError(error ?? "", null);

  const chosen = sources.data?.find((item) => item.source === source);
  const choices = chosen?.fields ?? [];
  const conditions = source
    ? { source, appliesTo: appliesTo.map(conditionOf), match, passesWhen: passesWhen.map(conditionOf) }
    : null;
  const conditionsFit = passesWhen.length > 0
    && [...appliesTo, ...passesWhen].every((draft) => draftFits(draft, choices.find(({ field }) => field === draft.field)));

  const preview = useMutation({
    mutationFn: (input: CustomTestConditions) => previewCustomTest(access, input, withRequestTimeout(new AbortController().signal)),
    onError: (failure) => { if (isAuthError(failure)) onAccessChange(failure); },
  });
  const changed = () => {
    setDirty(true);
    serverError.edited();
  };
  // A result describes the conditions it was previewed with, so changing them takes it away.
  const changedConditions = () => {
    changed();
    preview.reset();
  };

  const titleProblem = !title.trim() || codePointLength(title.trim()) > TITLE_MAX;
  const descriptionProblem = codePointLength(description.trim()) > TEXT_MAX;
  const refuse = (attempt: "preview" | "submit") => {
    if (attempt === "submit") setSubmitted(true);
    else setPreviewed(true);
    setFocusInvalid((count) => count + 1);
  };

  function submit() {
    if (busy) return;
    if (!conditions || !conditionsFit || titleProblem || descriptionProblem || controls.length > LINKED_ITEMS_MAX) {
      refuse("submit");
      return;
    }
    serverError.submitted();
    onSubmit({
      title: title.trim(),
      ...(description.trim() ? { description: description.trim() } : {}),
      conditions,
      ...(owner ? { ownerMemberId: owner } : {}),
      controlIds: controls.map(({ id }) => id),
    });
  }

  const list = (drafts: Draft[], set: (drafts: Draft[]) => void) => drafts.map((draft, index) => (
    <ConditionFields key={draft.id} draft={draft} number={index + 1} choices={choices} isDisabled={busy}
      showProblems={submitted || previewed}
      onChange={(next) => { set(drafts.map((item) => (item.id === draft.id ? next : item))); changedConditions(); }}
      onRemove={() => { set(drafts.filter((item) => item.id !== draft.id)); changedConditions(); }} />
  ));
  const add = (drafts: Draft[], set: (drafts: Draft[]) => void, label: string) => choices.length > 0 && (
    <Button label={label} variant="secondary" isDisabled={busy}
      onClick={() => {
        // A fact the group does not read yet is the likelier next one.
        const next = choices.find(({ field }) => !drafts.some((draft) => draft.field === field)) ?? choices[0];
        if (!next) return;
        set([...drafts, newDraft(next)]);
        changedConditions();
      }} />
  );

  // An edit is judged at once, so it needs its source as much as a new test does.
  const ready = sources.data !== undefined && (rule ? chosen !== undefined : sources.data.length > 0);
  const hasForm = ready || !sources.data;
  return (
    <FormDrawer
      title={rule ? t("customTests.edit") : t("customTests.create")}
      subtitle={rule?.title}
      size="wide"
      onClose={onClose} cancelLabel={hasForm ? undefined : t("risks.close")}
      onSubmit={hasForm ? submit : undefined} submitLabel={rule ? t("rules.save") : t("customTests.turnOn")} isSubmitting={busy}
      isDirty={isDirty}
      isSubmitDisabled={!ready || (Boolean(rule) && !isDirty)}
      disabledReason={rule && ready && !isDirty ? t("rules.noChanges") : undefined}
      error={serverError.shown || undefined} formRef={form}>
      {!sources.data ? (
        <FormSection>
          {sources.isError && !sources.isFetching
            ? <PageFailure kind="load" title={t("customTests.sourcesFailed")} onRetry={() => void sources.refetch()} />
            : <RegionSkeleton label={t("customTests.loadingSources")} rows={3} />}
        </FormSection>
      ) : !ready ? (
        <FormSection>
          <EmptyState variant="first-use" hint={rule ? t("customTests.sourceDisconnectedHint") : t("customTests.noSourcesHint")}
            action={<ActionLink isFlush href={workspaceHref("connectors")} label={t("customTests.openConnectors")} />}>
            {rule ? t("customTests.sourceDisconnected") : t("customTests.noSources")}
          </EmptyState>
        </FormSection>
      ) : (
        <>
          <FormSection title={t("risks.basics")}>
            <TextInput label={t("customTests.name")} value={title} isDisabled={busy} hasAutoFocus
              onChange={(value) => { setTitle(value); changed(); }}
              status={submitted && titleProblem
                ? { type: "error", message: t("rules.invalidTitle", { limit: formatInlineCount(TITLE_MAX) }) } : undefined} />
            {rule ? (
              <TextInput label={t("customTests.source")} value={sourceLabel(rule.conditions.source)} isReadOnly />
            ) : (
              <TightStack>
                <Selector label={t("customTests.source")} placeholder={t("customTests.chooseSource")} isDisabled={busy}
                  value={source ?? ""}
                  options={sources.data.map((item) => ({ value: item.source, label: sourceLabel(item.source) }))}
                  onChange={(value) => {
                    const next = sources.data.find((item) => item.source === value);
                    if (!next || next.source === source) return;
                    setSource(next.source);
                    setAppliesTo([]);
                    setPassesWhen(next.fields.slice(0, 1).map(newDraft));
                    changedConditions();
                  }}
                  status={submitted && !source ? { type: "error", message: t("customTests.sourceRequired") } : undefined} />
                {chosen && sourceStatus(chosen)}
              </TightStack>
            )}
            <TextArea label={t("rules.whatItChecks")} value={description} isOptional isDisabled={busy}
              onChange={(value) => { setDescription(value); changed(); }}
              status={descriptionProblem
                ? { type: "error", message: t("rules.invalidDescription", { limit: formatInlineCount(TEXT_MAX) }) } : undefined} />
          </FormSection>
          {source && (
            <>
              <FormSection title={t("customTests.appliesTo")} actions={add(appliesTo, setAppliesTo, t("customTests.addFilter"))}>
                {appliesTo.length > 0 ? list(appliesTo, setAppliesTo) : <Text color="secondary">{t("customTests.everyResource")}</Text>}
              </FormSection>
              <FormSection title={t("rules.passesWhen")} actions={add(passesWhen, setPassesWhen, t("customTests.addCondition"))}>
                {passesWhen.length > 1 && (
                  <RadioList label={t("customTests.match")} value={match} isDisabled={busy}
                    onChange={(value) => { setMatch(value === "any" ? "any" : "all"); changedConditions(); }}>
                    <RadioListItem value="all" label={t("customTests.matchAll")} />
                    <RadioListItem value="any" label={t("customTests.matchAny")} />
                  </RadioList>
                )}
                {list(passesWhen, setPassesWhen)}
                {passesWhen.length === 0 && (submitted || previewed) && <Notice status="error" title={t("customTests.addCondition")} />}
              </FormSection>
              <FormSection title={t("customTests.preview")}
                actions={(
                  <Button label={t("customTests.runPreview")} variant="secondary" isLoading={preview.isPending} isDisabled={busy || preview.isPending}
                    onClick={() => { if (conditions && conditionsFit) preview.mutate(conditions); else refuse("preview"); }} />
                )}>
                {preview.isError && !preview.isPending && <Notice status="error" title={t("customTests.previewFailed")} />}
                {preview.isIdle && <Text color="secondary">{t("customTests.previewHint")}</Text>}
                {preview.data && <EvaluationSummary result={preview.data.result} evaluation={preview.data.evaluation} />}
              </FormSection>
            </>
          )}
          <FormSection title={t("customTests.responsibility")}>
            {!rule && (
              <PersonPicker access={access} role="operator" capability="contribution" reach="assigned_work"
                label={t("customTests.owner")} labelTooltip={t("customTests.ownerHint")} isOptional isDisabled={busy}
                value={owner} onChange={(value) => { setOwner(value); changed(); }} onAuthFailure={onAccessChange} />
            )}
            <ControlPicker access={access} label={t("customTests.controls")} isMultiple isOptional isDisabled={busy}
              value={controls} onChange={(value) => { setControls(value); changed(); }}
              status={controls.length > LINKED_ITEMS_MAX
                ? { type: "error", message: t("customTests.tooManyControls", { limit: formatInlineCount(LINKED_ITEMS_MAX) }) } : undefined}
              onAccessError={(failure) => { if (isAuthError(failure)) onAccessChange(failure); }} />
          </FormSection>
        </>
      )}
    </FormDrawer>
  );
}
