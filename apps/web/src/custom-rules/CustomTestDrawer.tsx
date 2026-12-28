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
import { asSentence } from "../connectors/connectorText";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { workspaceHref } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { LINKED_ITEMS_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useServerError } from "../ui/feedback";
import { ConditionRow } from "../ui/forms/ConditionRow";
import { FormSection } from "../ui/forms/FormSection";
import { ActionLink, Actions, EmptyState, Notice, PageFailure, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ControlPicker, type NamedControl } from "../ui/pickers/ControlPicker";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import {
  changedColumnText, fieldLabel, matchKeyLabel, placeKey, sourceLabel, valueLabel, type CustomTestComparison, type CustomTestCondition, type CustomTestConditions,
  type CustomTestField, type CustomTestFieldChoice, type CustomTestMatchKey, type CustomTestPlace,
} from "./conditions";
import { EvaluationSummary } from "./EvaluationSummary";
import {
  previewCustomTest, readCustomTestSources, type CustomRuleDefinition, type CustomTestSourceChoice, type NewCustomTest,
} from "./transport";

/** A condition as the form holds it: `value` is empty until one is entered, and a list key keeps its fields apart. */
type Draft = {
  id: number; field: CustomTestField; key: string; columnType: CustomTestCondition["columnType"];
  operator: CustomTestCondition["operator"]; value: string;
};

/** The comparison with another source as the form holds it. */
type ComparisonDraft = Omit<CustomTestComparison, "having"> & { having: Draft[] };

const UNSET_OPERATORS: ReadonlySet<string> = new Set(["is_set", "is_not_set"]);
/** Numbers joined by dots, as the API reads a version. */
const VERSION = /^\d+(\.\d+)*$/;
/** The largest number of days the API reads: an unsigned 32-bit integer. */
const DAYS_MAX = 4294967295;

/** A number as the API reads one: digits with an optional decimal part. */
const NUMBER = /^-?\d+(\.\d+)?$/;

let lastDraftId = 0;

/** The type of a list's column, once it held a value; other facts have none of their own. */
const columnTypeOf = ({ field, valueType }: CustomTestFieldChoice): Draft["columnType"] =>
  field === "column" && (valueType === "yes_no" || valueType === "number" || valueType === "text") ? valueType : undefined;
/**
 * Whether the choice is the fact a draft reads. A list's columns share one field and differ by name, and one whose
 * values changed their type since is another fact, to be chosen again. Whether it is set can be asked of any type.
 */
const isChoiceOf = (choice: CustomTestFieldChoice, { field, key, columnType, operator }: Draft) =>
  choice.field === field && (choice.key == null || (choice.key === key
    && (UNSET_OPERATORS.has(operator) || choice.valueType === "none" || columnTypeOf(choice) === (columnType ?? undefined))));
/** The fact a draft reads. A column that holds no value yet keeps what the draft compares it with. */
function choiceOf(choices: readonly CustomTestFieldChoice[], draft: Draft): CustomTestFieldChoice | undefined {
  const choice = choices.find((item) => isChoiceOf(item, draft));
  return choice?.valueType === "none" && draft.columnType && !UNSET_OPERATORS.has(draft.operator)
    ? { ...choice, valueType: draft.columnType, operators: [draft.operator, ...choice.operators] } : choice;
}
/** One value for the fact's option in the form. */
const choiceKey = ({ field, key }: Pick<CustomTestFieldChoice, "field" | "key">) => (key == null ? field : `${field}:${key}`);

function draftOf(condition: CustomTestCondition): Draft {
  lastDraftId += 1;
  return {
    id: lastDraftId, field: condition.field, key: condition.key ?? "", columnType: condition.columnType,
    operator: condition.operator, value: condition.value ?? "",
  };
}

/** A new condition on `choice`, with the value a yes-or-no fact usually needs already chosen. */
function newDraft(choice: CustomTestFieldChoice): Draft {
  const [option = ""] = choice.options;
  return draftOf({
    field: choice.field,
    ...(choice.key == null ? {} : { key: choice.key, columnType: columnTypeOf(choice) }),
    operator: choice.operators[0] ?? "is",
    value: choice.valueType === "yes_no" ? "true" : choice.valueType === "choice" ? option : "",
  });
}

function conditionOf(draft: Draft): CustomTestCondition {
  return {
    field: draft.field,
    operator: draft.operator,
    ...(draft.field === "tag" ? { key: draft.key.trim() } : draft.field === "column" ? { key: draft.key, columnType: draft.columnType } : {}),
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
  if (choice?.valueType === "number") return NUMBER.test(draft.value.trim());
  return textFits(draft.value);
}

function draftFits(draft: Draft, choice: CustomTestFieldChoice | undefined): boolean {
  // A list's latest send may have left out the column a saved condition reads, or changed its type.
  if (draft.field === "column" && !choice) return false;
  return (draft.field !== "tag" || textFits(draft.key)) && valueFits(draft, choice);
}

/** The source alone, without what the form knows about it. */
const placeOf = ({ source, sourceList }: CustomTestPlace): CustomTestPlace => ({ source, ...(sourceList ? { sourceList } : {}) });

/**
 * A source as the form offers it. A list without records names no fact and no key, so it keeps those the saved
 * conditions read: the test can still be renamed or edited. A list with records keeps the other facts alone, since a
 * column that none of them holds is no longer sent.
 */
function withSaved(item: CustomTestSourceChoice, saved: readonly CustomTestCondition[], matchBy?: CustomTestMatchKey): CustomTestSourceChoice {
  if (item.source !== "custom_list") return item;
  const fields = new Map<string, CustomTestFieldChoice>();
  for (const { field, key, columnType, operator } of saved) {
    const id = choiceKey({ field, key });
    const known = fields.get(id);
    const operators = known?.operators ?? [];
    fields.set(id, {
      field, ...(key == null ? {} : { key }), valueType: columnType ?? known?.valueType ?? (UNSET_OPERATORS.has(operator) ? "none" : "text"),
      operators: operators.includes(operator) ? operators : [...operators, operator], options: [],
    });
  }
  const isEmpty = item.resources === 0 && item.fields.length === 0;
  const kept = [...fields.values()].filter(({ field }) => isEmpty
    || (field !== "column" && !item.fields.some((offered) => offered.field === field)));
  return {
    ...item,
    fields: [...item.fields, ...kept],
    matchKeys: !matchBy || item.matchKeys.includes(matchBy) ? item.matchKeys : [...item.matchKeys, matchBy],
  };
}

/** What both sources can be matched by, in the order the first one lists it. */
function sharedKeys(judged: CustomTestSourceChoice, other: CustomTestSourceChoice): CustomTestMatchKey[] {
  return placeKey(judged) === placeKey(other) ? [] : judged.matchKeys.filter((key) => other.matchKeys.includes(key));
}

/** One condition's fields: the fact, a tag's key, the comparison and the value it takes. */
function ConditionFields({ draft, number, from, isDisabled, showProblems, onChange, onRemove }: {
  draft: Draft;
  number: number;
  /** The source whose facts the condition reads; none while the form knows no such source. */
  from: CustomTestSourceChoice | undefined;
  isDisabled: boolean;
  showProblems: boolean;
  onChange: (draft: Draft) => void;
  onRemove: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const choices = from?.fields ?? [];
  const choice = choiceOf(choices, draft);
  // The column is no longer sent, or its values have another type than the condition was written for.
  const isChanged = draft.field === "column" && !choice && from !== undefined;
  const now = isChanged ? choices.find((item) => item.field === "column" && item.key === draft.key) : undefined;
  const at = { number: formatInlineCount(number) };
  const problem = (fits: boolean) => (showProblems && !fits
    ? { type: "error" as const, message: t("customTests.incompleteCondition") }
    : undefined);
  const value = { label: t("customTests.value", at), isLabelHidden: true, isDisabled };
  const setValue = (next: string) => onChange({ ...draft, value: next });
  return (
    <ConditionRow removeLabel={t("customTests.removeCondition", at)} isDisabled={isDisabled} onRemove={onRemove}>
      <Selector label={t("customTests.fact", at)} isLabelHidden isDisabled={isDisabled} value={choice ? choiceKey(choice) : ""}
        placeholder={fieldLabel(draft.field, draft.key)}
        status={isChanged
          ? { type: "error", message: changedColumnText({ name: draft.key, type: (now && columnTypeOf(now)) ?? null }) }
          : problem(choice !== undefined)}
        options={choices.map((item) => ({ value: choiceKey(item), label: fieldLabel(item.field, item.key) }))}
        onChange={(key) => {
          const next = choices.find((item) => choiceKey(item) === key);
          if (next && next !== choice) onChange({ ...newDraft(next), id: draft.id });
        }} />
      {draft.field === "tag" && (
        <TextInput label={t("customTests.tagKey", at)} isLabelHidden isDisabled={isDisabled} value={draft.key}
          placeholder={t("customTests.tagKeyHint")} onChange={(key) => onChange({ ...draft, key })}
          status={problem(textFits(draft.key))} />
      )}
      {!isChanged && (choice?.valueType !== "yes_no" || UNSET_OPERATORS.has(draft.operator)) && (
        <Selector label={t("customTests.comparison", at)} isLabelHidden isDisabled={isDisabled} value={draft.operator}
          options={(choice?.operators ?? []).map((operator) => ({ value: operator, label: t(`customTests.operators.${operator}`) }))}
          onChange={(next) => {
            const operator = choice?.operators.find((item) => item === next);
            if (!choice || !operator) return;
            const isAnswered = choice.valueType !== "yes_no" || draft.value !== "";
            onChange({ ...draft, operator, columnType: columnTypeOf(choice), value: isAnswered ? draft.value : "true" });
          }} />
      )}
      {isChanged || UNSET_OPERATORS.has(draft.operator) ? null
        : choice?.valueType === "yes_no" || choice?.valueType === "choice" ? (
          <Selector {...value} value={draft.value} onChange={setValue}
            options={(choice.valueType === "yes_no" ? ["true", "false"] : choice.options)
              .map((option) => ({ value: option, label: valueLabel(draft.field, option, choice.valueType === "yes_no") }))} />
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

/** Why there is no preview: a source is not connected, or not read since it was, or the request failed. */
function PreviewProblem({ code }: { code: string | undefined }) {
  const { t } = useTranslation("policies-risks-checks");
  if (code === "source_not_read_yet") {
    return <Notice status="warning" title={asSentence(t("customTests.sourceWaits"))} description={t("customTests.sourceWaitsHint")} />;
  }
  if (code === "not_found") return <Notice status="warning" title={asSentence(t("customTests.sourceDisconnected"))} />;
  return <Notice status="error" title={t("customTests.previewFailed")} />;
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
  const connected = sources.data?.sources;
  const waiting = sources.data?.waiting ?? [];
  const [title, setTitle] = useState(rule?.title ?? "");
  const [source, setSource] = useState<CustomTestPlace | null>(rule?.conditions ?? null);
  const [appliesTo, setAppliesTo] = useState<Draft[]>(() => (rule?.conditions.appliesTo ?? []).map(draftOf));
  const [passesWhen, setPassesWhen] = useState<Draft[]>(() => (rule?.conditions.passesWhen ?? []).map(draftOf));
  const [match, setMatch] = useState<CustomTestConditions["match"]>(rule?.conditions.match ?? "all");
  const [comparison, setComparison] = useState<ComparisonDraft | null>(() => {
    const saved = rule?.conditions.comparedWith;
    return saved ? { ...saved, having: saved.having.map(draftOf) } : null;
  });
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

  const saved = rule?.conditions;
  const offered = connected?.map((item) => {
    const matchBy = saved?.comparedWith?.matchBy;
    if (saved && placeKey(item) === placeKey(saved)) return withSaved(item, [...saved.appliesTo, ...saved.passesWhen], matchBy);
    return saved?.comparedWith && placeKey(item) === placeKey(saved.comparedWith)
      ? withSaved(item, saved.comparedWith.having, matchBy) : item;
  });
  const chosen = source ? offered?.find((item) => placeKey(item) === placeKey(source)) : undefined;
  const choices = chosen?.fields ?? [];
  // The sources whose records can be told to be the same as this one's.
  const comparable = chosen ? offered?.filter((item) => sharedKeys(chosen, item).length > 0) ?? [] : [];
  const compared = comparison ? comparable.find((item) => placeKey(item) === placeKey(comparison)) : undefined;
  const comparedChoices = compared?.fields ?? [];
  const conditions: CustomTestConditions | null = source
    ? {
      ...placeOf(source), appliesTo: appliesTo.map(conditionOf), match, passesWhen: passesWhen.map(conditionOf),
      ...(comparison ? { comparedWith: { ...comparison, having: comparison.having.map(conditionOf) } } : {}),
    }
    : null;
  const fits = (drafts: readonly Draft[], facts: readonly CustomTestFieldChoice[]) =>
    drafts.every((draft) => draftFits(draft, choiceOf(facts, draft)));
  const conditionsFit = (passesWhen.length > 0 || comparison !== null) && fits([...appliesTo, ...passesWhen], choices)
    && (!comparison || (compared !== undefined && fits(comparison.having, comparedChoices)));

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

  const list = (drafts: Draft[], set: (drafts: Draft[]) => void, from: CustomTestSourceChoice | undefined) => drafts.map((draft, index) => (
    <ConditionFields key={draft.id} draft={draft} number={index + 1} from={from} isDisabled={busy}
      showProblems={submitted || previewed}
      onChange={(next) => { set(drafts.map((item) => (item.id === draft.id ? next : item))); changedConditions(); }}
      onRemove={() => { set(drafts.filter((item) => item.id !== draft.id)); changedConditions(); }} />
  ));
  const add = (drafts: Draft[], set: (drafts: Draft[]) => void, label: string, facts = choices) => facts.length > 0 && (
    <Button label={label} variant="secondary" isDisabled={busy}
      onClick={() => {
        // A fact the group does not read yet is the likelier next one.
        const next = facts.find((item) => !drafts.some((draft) => isChoiceOf(item, draft))) ?? facts[0];
        if (!next) return;
        set([...drafts, newDraft(next)]);
        changedConditions();
      }} />
  );

  const compare = (next: ComparisonDraft | null) => {
    setComparison(next);
    changedConditions();
  };
  const compareWith = (other: CustomTestSourceChoice) => {
    const [matchBy] = chosen ? sharedKeys(chosen, other) : [];
    if (matchBy) compare({ ...placeOf(other), matchBy, expected: comparison?.expected ?? "present", having: [] });
  };
  const setHaving = (having: Draft[]) => { if (comparison) compare({ ...comparison, having }); };
  const matchKeys = chosen && compared ? sharedKeys(chosen, compared) : [];

  // An edit is judged at once, so it needs its source as much as a new test does.
  const ready = connected !== undefined && (rule ? chosen !== undefined : connected.length > 0);
  const waits = rule !== undefined && waiting.includes(rule.conditions.source);
  const hasForm = ready || !connected;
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
      {!connected ? (
        <FormSection>
          {sources.isError && !sources.isFetching
            ? <PageFailure kind="load" title={t("customTests.sourcesFailed")} onRetry={() => void sources.refetch()} />
            : <RegionSkeleton label={t("customTests.loadingSources")} rows={3} />}
        </FormSection>
      ) : !ready ? (
        <FormSection>
          <EmptyState variant="first-use" hint={!rule ? t("customTests.noSourcesHint") : waits ? t("customTests.sourceWaitsHint") : t("customTests.sourceDisconnectedHint")}
            action={<ActionLink isFlush href={workspaceHref("connectors")} label={t("customTests.openConnectors")} />}>
            {!rule ? t("customTests.noSources") : waits ? t("customTests.sourceWaits") : t("customTests.sourceDisconnected")}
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
              <TextInput label={t("customTests.compare.source")} value={sourceLabel(rule.conditions)} isReadOnly />
            ) : (
              <TightStack>
                <Selector label={t("customTests.compare.source")} placeholder={t("customTests.chooseSource")} isDisabled={busy}
                  value={source ? placeKey(source) : ""}
                  options={connected.map((item) => ({ value: placeKey(item), label: sourceLabel(item) }))}
                  onChange={(value) => {
                    const next = connected.find((item) => placeKey(item) === value);
                    if (!next || next === chosen) return;
                    setSource(placeOf(next));
                    setAppliesTo([]);
                    setPassesWhen(next.fields.slice(0, 1).map(newDraft));
                    setComparison(null);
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
                {appliesTo.length > 0 ? list(appliesTo, setAppliesTo, chosen) : <Text color="secondary">{t("customTests.everyResource")}</Text>}
              </FormSection>
              <FormSection title={t("rules.passesWhen")} actions={add(passesWhen, setPassesWhen, t("customTests.addCondition"))}>
                {passesWhen.length > 1 && (
                  <RadioList label={t("customTests.match")} value={match} isDisabled={busy}
                    onChange={(value) => { setMatch(value === "any" ? "any" : "all"); changedConditions(); }}>
                    <RadioListItem value="all" label={t("customTests.matchAll")} />
                    <RadioListItem value="any" label={t("customTests.matchAny")} />
                  </RadioList>
                )}
                {list(passesWhen, setPassesWhen, chosen)}
                {passesWhen.length === 0 && comparison && <Text color="secondary">{t("customTests.compare.only")}</Text>}
                {passesWhen.length === 0 && !comparison && (submitted || previewed) && <Notice status="error" title={t("customTests.addCondition")} />}
              </FormSection>
              {(comparison || comparable.length > 0) && (
                <FormSection title={t("customTests.compare.title")}
                  actions={comparison
                    ? <Button label={t("customTests.compare.remove")} variant="secondary" isDisabled={busy} onClick={() => compare(null)} />
                    : (
                      <Button label={t("customTests.compare.add")} variant="secondary" isDisabled={busy}
                        onClick={() => { const [first] = comparable; if (first) compareWith(first); }} />
                    )}>
                  {!comparison ? <Text color="secondary">{t("customTests.compare.none")}</Text> : (
                    <>
                      <TightStack>
                        <Selector label={t("customTests.compare.source")} isDisabled={busy} value={compared ? placeKey(compared) : ""}
                          placeholder={t("customTests.chooseSource")}
                          options={comparable.map((item) => ({ value: placeKey(item), label: sourceLabel(item) }))}
                          onChange={(value) => {
                            const next = comparable.find((item) => placeKey(item) === value);
                            if (next && next !== compared) compareWith(next);
                          }}
                          status={compared ? undefined : {
                            type: "error",
                            message: waiting.includes(comparison.source) ? asSentence(t("customTests.sourceWaits")) : t("customTests.sourceRequired"),
                          }} />
                        {compared && sourceStatus(compared)}
                        {[conditions, comparison].some((place) => place?.source === "custom_list") && (
                          <Text type="supporting" color="secondary">{t("customTests.compare.sameOrigin")}</Text>
                        )}
                      </TightStack>
                      {matchKeys.length === 1 && (
                        <TightStack>
                          <Text type="supporting" color="secondary">{t("customTests.compare.matchBy")}</Text>
                          <Text>{matchKeyLabel(comparison.matchBy)}</Text>
                        </TightStack>
                      )}
                      {matchKeys.length > 1 && (
                        <Selector label={t("customTests.compare.matchBy")} isDisabled={busy} value={comparison.matchBy}
                          options={matchKeys.map((key) => ({ value: key, label: matchKeyLabel(key) }))}
                          onChange={(value) => {
                            const matchBy = matchKeys.find((key) => key === value);
                            if (matchBy) compare({ ...comparison, matchBy });
                          }} />
                      )}
                      <RadioList label={t("customTests.compare.expected")} value={comparison.expected} isDisabled={busy}
                        onChange={(value) => compare({ ...comparison, expected: value === "absent" ? "absent" : "present" })}>
                        <RadioListItem value="present" label={t("customTests.compare.present")} />
                        <RadioListItem value="absent" label={t("customTests.compare.absent")} />
                      </RadioList>
                      {comparison.having.length > 0 && (
                        <Text type="label" display="block">{t("customTests.compare.having")}</Text>
                      )}
                      {list(comparison.having, setHaving, compared)}
                      <Actions>{add(comparison.having, setHaving, t("customTests.addCondition"), comparedChoices)}</Actions>
                    </>
                  )}
                </FormSection>
              )}
              <FormSection title={t("customTests.preview")}
                actions={(
                  <Button label={t("customTests.runPreview")} variant="secondary" isLoading={preview.isPending} isDisabled={busy || preview.isPending}
                    onClick={() => { if (conditions && conditionsFit) preview.mutate(conditions); else refuse("preview"); }} />
                )}>
                {preview.isError && !preview.isPending && <PreviewProblem code={apiErrorCode(preview.error)} />}
                {preview.isIdle && <Text color="secondary">{t("customTests.previewHint")}</Text>}
                {preview.data && <EvaluationSummary {...preview.data} conditions={preview.variables} />}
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
