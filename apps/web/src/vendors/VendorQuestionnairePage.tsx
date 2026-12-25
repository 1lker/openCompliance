import { BackLink } from "../ui/layout/BackLink";
import { WebsiteSuggestions } from "./WebsiteSuggestions";
import { reachesSection } from "../workspace-session/capabilities";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { formatCount } from "../ui/format";
import { formatInlineCount, translate } from "./labels";
import { Field } from "@astryxdesign/core/Field";
import { ChoiceGrid, CurrentSelector, DocumentSelection, QuestionGroup } from "../ui/forms/ReviewFields";
import { applicableTierQuestions } from "./tierQuestions";
import { tierTaskLabel, VendorNavigation, type VendorRecordProps } from "./VendorRecord";
import { VendorStatusText } from "./VendorFacts";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { DropdownMenu } from "@astryxdesign/core/DropdownMenu";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { useQuery } from "@tanstack/react-query";
import type { ApiError, WorkspaceAccess } from "../api";
import { logoSource, workspaceBrandQuery, workspaceLogoDataQuery } from "../settings/workspaceBrand";
import { saveCsv } from "../shared/download";
import { TEXT_MAX } from "../shared/limits";
import { useIsNarrow } from "../ui/breakpoints";
import { DateField, toDateValue } from "../ui/DateField";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import {
  Actions,
  ContentStack,
  Facts,
  InlineFacts,
  InlineRow,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  DividerRow,
  DividerRows,
  TightStack,
  type FactItem,
} from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { useUnsavedText } from "../ui/overlay/useUnsavedText";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { characterCount, vendorMark } from "./catalog";
import {
  DocumentVersionText,
  reviewDocumentPickerSubtitle,
  reviewDocumentPickerTitles,
  reviewDocumentUploadSubtitle,
  reviewDocumentUploadTitles,
} from "./DocumentField";
import {
  buildQuestionnaireCsv,
  buildQuestionnaireJson,
  downloadTextFile,
  printQuestionnaireDocument,
  questionnaireFileSlug,
} from "./questionnaireExport";
import {
  dateAnswerIsComparedToToday,
  type QuestionnaireAnswerValue,
  type ReviewFindingDraft,
  type TriggeredFindingRule,
  withExclusiveNone,
} from "./questionnaireRules";
import { vendorListHref, type VendorRoute } from "./route";
import {
  dataSharedLabels,
  lacksDetails,
  tierLabels,
  type ReviewQuestion,
  type Vendor,
  type VendorDetail,
} from "./transport";
import { useVendorQuestionnaire, type DraftSaveState } from "./useVendorQuestionnaire";
import type { Loaded } from "./useVendors";
import {
  canUploadDocuments,
  DocumentVersionPickerFields,
  useDocumentVersionPicker,
  type DocumentPickerMode,
  type DocumentVersionChoice,
} from "../controls/DocumentVersionPicker";
import { ReviewDrawer, TierDrawer } from "./VendorDrawers";
import { Notice, RecordNotFound } from "../ui/states";

const QUESTIONNAIRE_DOCUMENT_FIELD_ID = "vendor-questionnaire-document";

export interface QuestionnaireReviewHandoff {
  questionnaire: DocumentVersionChoice | null;
  findings: ReviewFindingDraft[];
  draftAnswerCount: number;
}

type QuestionnairePageOverlay =
  | { kind: "document"; mode: DocumentPickerMode }
  | { kind: "review"; handoff: QuestionnaireReviewHandoff }
  | { kind: "tier" };

const draftStateLabels: Record<DraftSaveState, string> = {
  get empty() { return translate("notStarted"); },
  get saving() { return translate("saving"); },
  get saved() { return translate("saved"); },
  get failed() { return translate("saveFailed"); },
};

function todayUtc() {
  return new Date().toISOString().slice(0, 10);
}

function formatFailureTitle(clauses: readonly string[]): string {
  if (clauses.length === 0) return "";
  const joined = new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(clauses);
  return `${joined.charAt(0).toLocaleUpperCase(i18n.language)}${joined.slice(1)}.`;
}

function QuestionField({
  question,
  value,
  triggeredRule,
  comparedToToday,
  reportHint,
  narrow,
  isReadOnly = false,
  onChange,
  onClear,
}: {
  question: ReviewQuestion;
  value: QuestionnaireAnswerValue | undefined;
  triggeredRule: TriggeredFindingRule | undefined;
  /** The question's date answer is compared with today in UTC by its finding rule. */
  comparedToToday: boolean;
  reportHint?: string;
  narrow: boolean;
  isReadOnly?: boolean;
  onChange: (value: QuestionnaireAnswerValue) => void;
  onClear: () => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const choiceId = useId();
  const label = question.text;
  const conditionNote = question.conditionalOn?.note.trim() || undefined;
  const evidenceExpected = question.evidenceExpected.trim() || undefined;
  const findingTrigger = question.findingTrigger.trim() || undefined;
  const guidance = [
    conditionNote && `${tVendor("appliesWhen")}: ${conditionNote}`,
    evidenceExpected && `${tVendor("evidenceExpected")}: ${evidenceExpected}`,
    findingTrigger && `${tVendor("findingRule")}: ${findingTrigger}`,
  ].filter(Boolean).join(" ") || undefined;
  const scalarValue = typeof value === "string" ? value : "";
  const listValue = Array.isArray(value) ? value : [];
  const tooLong = (question.answerType === "short_text" || question.answerType === "document_or_url")
    && characterCount(scalarValue.trim()) > TEXT_MAX;
  const lengthStatus = tooLong
    ? { type: "error" as const, message: tVendor("characterLimit", { number: formatCount(TEXT_MAX) }) }
    : undefined;

  const field = (() => {
    switch (question.answerType) {
      case "yes_no":
        return (
          <TightStack>
            <RadioList
              label={label} labelTooltip={guidance}
              value={scalarValue}
              isDisabled={isReadOnly}
              orientation={narrow ? "vertical" : "horizontal"}
              onChange={(next) => onChange(next)}
            >
              <RadioListItem value="yes" label={tVendor("yes")} />
              <RadioListItem value="no" label={tVendor("no")} />
            </RadioList>
            {scalarValue && !isReadOnly && (
              <Actions align="end">
                <Button label={tVendor("clear")} aria-label={tVendor("clearAnswer", { question: question.text })} variant="ghost" onClick={onClear} />
              </Actions>
            )}
          </TightStack>
        );
      case "yes_no_na":
        return (
          <TightStack>
            <RadioList
              label={label} labelTooltip={guidance}
              value={scalarValue}
              isDisabled={isReadOnly}
              orientation={narrow ? "vertical" : "horizontal"}
              onChange={(next) => onChange(next)}
            >
              <RadioListItem value="yes" label={tVendor("yes")} />
              <RadioListItem value="no" label={tVendor("no")} />
              <RadioListItem value="na" label={tVendor("notApplicable")} />
            </RadioList>
            {scalarValue && !isReadOnly && (
              <Actions align="end">
                <Button label={tVendor("clear")} aria-label={tVendor("clearAnswer", { question: question.text })} variant="ghost" onClick={onClear} />
              </Actions>
            )}
          </TightStack>
        );
      case "single_choice": {
        const choiceOptions = (question.options ?? []).map((option) => ({ value: option.id, label: option.label }));
        if (isReadOnly) {
          return (
            <Selector
              label={label} labelTooltip={guidance}
              placeholder={tVendor("chooseAnAnswer")}
              value={scalarValue}
              isDisabled
              options={choiceOptions}
            />
          );
        }
        return (
          <Selector
            label={label} labelTooltip={guidance}
            placeholder={tVendor("chooseAnAnswer")}
            value={scalarValue || null}
            hasClear
            options={choiceOptions}
            onChange={(next) => {
              if (next) onChange(next);
              else onClear();
            }}
          />
        );
      }
      case "multi_choice":
        return (
          <Field label={label} labelTooltip={guidance} isGroupLabel inputID={choiceId} isDisabled={isReadOnly}>
            <ChoiceGrid>
              <CheckboxList
                id={choiceId}
                label={label}
                isLabelHidden
                value={listValue}
                isDisabled={isReadOnly}
                onChange={(next) => onChange(withExclusiveNone(listValue, next))}
              >
                {(question.options ?? []).map((option) => (
                  <CheckboxListItem key={option.id} value={option.id} label={<Text>{option.label}</Text>} />
                ))}
              </CheckboxList>
            </ChoiceGrid>
          </Field>
        );
      case "date":
        return (
          <DateField
            label={label} labelTooltip={guidance}
            utcSuffix={false}
            description={comparedToToday ? tVendor("pastDateHint") : undefined}
            value={scalarValue ? toDateValue(scalarValue) : undefined}
            isDisabled={isReadOnly}
            onChange={(next) => {
              if (next) onChange(next);
              else onClear();
            }}
          />
        );
      case "document_or_url":
        return (
          <TextInput
            label={label} labelTooltip={guidance}
            description={reportHint}
            placeholder={tVendor("documentTitleOrHttps")}
            value={scalarValue}
            isDisabled={isReadOnly}
            status={lengthStatus}
            onChange={(next) => onChange(next)}
            onKeyDown={(event) => { if (event.key === "Enter") event.preventDefault(); }}
          />
        );
      case "short_text":
        return (
          <TextInput
            label={label} labelTooltip={guidance}
            value={scalarValue}
            isDisabled={isReadOnly}
            status={lengthStatus}
            onChange={(next) => onChange(next)}
            onKeyDown={(event) => { if (event.key === "Enter") event.preventDefault(); }}
          />
        );
    }
  })();

  return (
    <TightStack>
      {field}
      {triggeredRule && (
        <StatusMark
          form="attention"
          label={tVendor("findingRuleTriggered")}
          detail={[triggeredRule.suggestedTitle, triggeredRule.findingTrigger]}
        />
      )}
    </TightStack>
  );
}

/**
 * Full-page vendor review questionnaire on the vendor record (`Page type="record"`):
 * loads tier- and condition-matched questions, persists draft answers on the server so work
 * survives leaving, continuing to review, Back, and reload, supports Print/CSV/JSON exports,
 * inline completed-questionnaire upload, and hands selected findings into Record review.
 */
export function VendorQuestionnairePage({
  route,
  state,
  access,
  onRetryVendor,
  onBackToList,
  onTab,
  onTierSaved,
  onReviewSaved,
  onAccessChange,
}: {
  route: VendorRoute;
  state: Loaded<VendorDetail>;
  access: WorkspaceAccess;
  onRetryVendor: () => void;
  onBackToList: () => void;
  onTab: VendorRecordProps["onTab"];
  onTierSaved: (message: string) => void;
  onReviewSaved: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const headingRef = useRef<HTMLHeadingElement>(null);
  const host = usePageHostContext();
  const detail = state.data;
  const vendorId = detail?.vendor.id;
  useRecordTitle(detail ? tVendor("questionnaireTitle", { name: detail.vendor.name }) : tVendor("reviewQuestionnaire"));
  useEffect(() => {
    if (vendorId) headingRef.current?.focus();
  }, [vendorId]);

  const listHref = vendorListHref(route);
  const crumbs = (
    <Breadcrumbs label={tVendor("vendorNavigation")}>
      <BreadcrumbItem href={listHref} onClick={(event) => { event.preventDefault(); onBackToList(); }}>
        {tVendor("vendors")}
      </BreadcrumbItem>
      <BreadcrumbItem isCurrent>{detail?.vendor.name ?? tVendor("vendor")}</BreadcrumbItem>
    </Breadcrumbs>
  );
  const resolvedCrumbs = (
    <WayfindingBreadcrumbs
      areaBreadcrumbs={host?.areaBreadcrumbs}
      screenBreadcrumbs={crumbs}
    />
  );

  if (state.status === "missing") {
    return (
      <Page type="record" title={tVendor("vendor")} breadcrumbs={resolvedCrumbs}>
        <RecordNotFound title={tVendor("vendorNotFound")} back={{ href: listHref, label: tVendor("backToVendors") }} />
      </Page>
    );
  }

  if (!detail) {
    if (state.status === "loading") {
      return (
        <PageSkeleton kind="record" label={tVendor("loadingReviewQuestionnaire")} breadcrumbs={crumbs} />
      );
    }
    return (
      <Page type="record" title={tVendor("reviewQuestionnaire")} breadcrumbs={crumbs}>
        <PageFailure kind="load" title={tVendor("vendorLoadFailed")} onRetry={onRetryVendor} />
      </Page>
    );
  }

  return (
    <LoadedQuestionnairePage
      key={detail.vendor.id}
      detail={detail}
      vendor={detail.vendor}
      access={access}
      headingRef={headingRef}
      listHref={listHref}
      route={route}
      crumbs={crumbs}
      onTab={onTab}
      onTierSaved={onTierSaved}
      onReviewSaved={onReviewSaved}
      onAccessChange={onAccessChange}
    />
  );
}

function LoadedQuestionnairePage({
  detail,
  vendor,
  access,
  headingRef,
  listHref,
  route,
  crumbs,
  onTab,
  onTierSaved,
  onReviewSaved,
  onAccessChange,
}: {
  detail: VendorDetail;
  vendor: Vendor;
  access: WorkspaceAccess;
  headingRef: RefObject<HTMLHeadingElement | null>;
  listHref: string;
  route: VendorRoute;
  crumbs: ReactNode;
  onTab: VendorRecordProps["onTab"];
  onTierSaved: (message: string) => void;
  onReviewSaved: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const documentHeadingId = useId();
  const rulesHeadingId = useId();
  const questionsHeadingId = useId();
  const continueButtonRef = useRef<HTMLButtonElement>(null);
  const documentTriggerRef = useRef<HTMLElement | null>(null);
  const pickerRef = useRef<HTMLDivElement>(null);
  const [overlay, setOverlay] = useState<QuestionnairePageOverlay | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const [continuing, setContinuing] = useState(false);
  const [liveAnnouncement, setLiveAnnouncement] = useState("");
  const settledScopeRef = useRef<string | null>(null);
  const prevQuestionIdsRef = useRef<Set<string> | null>(null);
  const prevTriggeredIdsRef = useRef<Set<string> | null>(null);

  const today = todayUtc();
  const isVendorEnded = vendor.status === "ended";
  const canUpload = canUploadDocuments(access);
  // The print file can leave the app, so the workspace's logo is read ahead of the click.
  const brand = useQuery(workspaceBrandQuery(access));
  const logoData = useQuery(workspaceLogoDataQuery(access, brand.data));

  const vm = useVendorQuestionnaire({
    access,
    vendorId: vendor.id,
    vendorRevision: vendor.revision,
    enabled: vendor.tier !== null,
    isVendorEnded,
    todayUtc: today,
    onAccessChange,
  });

  // Answers save as they are typed; what could not be saved is only on this page.
  const unsaved = useUnsavedText(
    !vm.effectivelyEnded && (vm.draftSaveFailed || vm.hasInvalidAnswer),
    tVendor("reviewQuestionnaire"),
    { isSaving: vm.isSavingDraft },
  );

  const documentOverlayMode = overlay?.kind === "document" ? overlay.mode : "existing";
  const documentPicker = useDocumentVersionPicker(
    overlay?.kind === "document",
    access,
    onAccessChange,
    { initialMode: documentOverlayMode, choosesOwner: true },
  );

  useLayoutEffect(() => {
    if (overlay?.kind === "document") {
      pickerRef.current?.focus();
    }
  }, [overlay]);

  const scopeKey = `${vendor.id}:${vendor.revision}`;
  const readOnly = vm.effectivelyEnded;
  const actionsBlocked = vm.isUpdating || vm.refreshFailed || vm.isPlaceholderData;
  const staleReason = vm.refreshFailed
    ? readOnly
      ? tVendor("retryBeforeExport")
      : tVendor("retryBeforeContinuing")
    : (vm.isUpdating || vm.isPlaceholderData)
      ? tVendor("updatingConditionalQuestions")
      : undefined;

  useEffect(() => {
    if (settledScopeRef.current !== scopeKey) {
      settledScopeRef.current = scopeKey;
      prevQuestionIdsRef.current = null;
      prevTriggeredIdsRef.current = null;
      setLiveAnnouncement("");
    }
    if (vm.phase !== "ready" || !vm.data || vm.isUpdating || vm.isPlaceholderData || vm.refreshFailed) return;

    const currentQuestions = new Set(vm.data.questions.map((question) => question.id));
    const currentTriggered = new Set(vm.triggeredRules.map((rule) => rule.questionId));

    if (prevQuestionIdsRef.current === null || prevTriggeredIdsRef.current === null) {
      prevQuestionIdsRef.current = currentQuestions;
      prevTriggeredIdsRef.current = currentTriggered;
      settledScopeRef.current = scopeKey;
      return;
    }

    const prevQuestions = prevQuestionIdsRef.current;
    const prevTriggered = prevTriggeredIdsRef.current;
    const messages: string[] = [];

    let addedQuestions = 0;
    for (const id of currentQuestions) {
      if (!prevQuestions.has(id)) addedQuestions += 1;
    }
    let removedQuestions = 0;
    for (const id of prevQuestions) {
      if (!currentQuestions.has(id)) removedQuestions += 1;
    }
    if (addedQuestions > 0 && removedQuestions === 0) {
      messages.push(
        tVendor("shown", { count: addedQuestions, number: formatInlineCount(addedQuestions), total: formatInlineCount(currentQuestions.size) }),
      );
    } else if (removedQuestions > 0 && addedQuestions === 0) {
      messages.push(
        tVendor("hidden", { count: removedQuestions, number: formatInlineCount(removedQuestions), total: formatInlineCount(currentQuestions.size) }),
      );
    } else if (addedQuestions > 0 || removedQuestions > 0) {
      messages.push(tVendor("updated", { total: formatInlineCount(currentQuestions.size) }));
    }

    const addedRules = [...currentTriggered].filter((id) => !prevTriggered.has(id));
    const removedRules = [...prevTriggered].filter((id) => !currentTriggered.has(id));
    if (addedRules.length === 1 && removedRules.length === 0) {
      const addedRule = vm.triggeredById.get(addedRules[0]!);
      messages.push(
        addedRule
          ? tVendor("ruleTitle", { title: addedRule.suggestedTitle, count: currentTriggered.size, number: formatInlineCount(currentTriggered.size) })
          : tVendor("newRules", { count: 1, number: formatInlineCount(1), total: formatInlineCount(currentTriggered.size) }),
      );
    } else if (addedRules.length > 0) {
      messages.push(
        tVendor("newRules", { count: addedRules.length, number: formatInlineCount(addedRules.length), total: formatInlineCount(currentTriggered.size) }),
      );
    } else if (removedRules.length > 0) {
      messages.push(tVendor("activeRules", { total: formatInlineCount(currentTriggered.size) }));
    }

    if (messages.length > 0) {
      setLiveAnnouncement(messages.join(" "));
    }
    prevQuestionIdsRef.current = currentQuestions;
    prevTriggeredIdsRef.current = currentTriggered;
  }, [tVendor, scopeKey, vm.phase, vm.data, vm.triggeredRules, vm.triggeredById, vm.isUpdating, vm.isPlaceholderData, vm.refreshFailed]);

  async function confirmDocument() {
    if (documentPicker.mode === "upload") {
      const uploaded = await documentPicker.uploadAndSelect();
      if (!uploaded) return;
      vm.setAttachedDocument(uploaded);
      toast.done(tVendor("fileUploaded", { title: uploaded.title }));
      setOverlay(null);
      return;
    }
    const choice = documentPicker.selectedChoice;
    if (!choice) return;
    vm.setAttachedDocument(choice);
    setOverlay(null);
  }

  function handleExportCsv() {
    if (!vm.data || actionsBlocked) return;
    const csv = buildQuestionnaireCsv(vm.data, vm.answers);
    saveCsv(csv, `${questionnaireFileSlug(vendor.name, vm.data.tier)}.csv`);
    toast.done(tVendor("questionnaireCSVDownloaded"));
  }

  function handleExportJson() {
    if (!vm.data || actionsBlocked) return;
    const json = buildQuestionnaireJson(vendor, vm.data, vm.answers, today);
    downloadTextFile(json, `${questionnaireFileSlug(vendor.name, vm.data.tier)}.json`, "application/json;charset=utf-8");
    toast.done(tVendor("questionnaireJSONDownloaded"));
  }

  function handlePrint() {
    if (!vm.data || actionsBlocked) return;
    const outcome = printQuestionnaireDocument(
      vendor,
      vm.data,
      vm.answers,
      today,
      `${questionnaireFileSlug(vendor.name, vm.data.tier)}.html`,
      { path: brand.data ? logoSource(brand.data) : undefined, data: logoData.data },
    );
    toast.done(outcome === "printed" ? tVendor("printableQuestionnaireOpened") : tVendor("printableQuestionnaireDownloaded"));
  }

  async function handleContinueToReview() {
    if (readOnly || actionsBlocked || continuing || vm.draftSaveFailed || vm.clearFailed || vm.isClearingDraft || vm.hasInvalidAnswer) {
      return;
    }
    setContinuing(true);
    try {
      const saved = await vm.flushDraftSave();
      if (!saved) return;
      setOverlay({
        kind: "review",
        handoff: {
          questionnaire: vm.attachedDocument,
          findings: vm.selectedFindings,
          draftAnswerCount: vm.answeredCount,
        },
      });
    } finally {
      setContinuing(false);
    }
  }

  async function handleClearDraft() {
    const ok = await vm.clearDraft();
    setConfirmClear(false);
    if (ok) toast.done(tVendor("questionnaireDraftCleared"));
  }

  const effectivePhase = vendor.tier === null ? "tier_required" : vm.phase;
  const tier = vm.data?.tier ?? vendor.tier;
  const showHighTierNote = Boolean(
    effectivePhase === "ready"
    && vm.data
    && vm.data.reviewMustExamineOneOf.length > 0
    && !vm.data.reviewMustExamineOneOf.includes("questionnaire"),
  );

  const navigation = (
    <VendorNavigation route={route} detail={detail} access={access} current="questionnaire"
      onTab={onTab} onAccessChange={onAccessChange} />
  );

  const domainOptions = vm.data
    ? [
      ...vm.data.domains.map((domain) => ({ value: domain.id, label: domain.title })),
      { value: "all", label: tVendor("allDomains") },
    ]
    : [];

  const summaryFacts = effectivePhase === "ready" && vm.data ? (() => {
    const items: FactItem[] = [
      { label: tVendor("tier"), value: <Text>{tier ? tierLabels[tier] : tVendor("noTier")}</Text> },
      { label: tVendor("dataShared"), value: <Text>{dataSharedLabels[vm.data.dataShared]}</Text> },
      {
        label: tVendor("answered"),
        value: <Text hasTabularNumbers>{tVendor("answeredCount", { done: formatInlineCount(vm.answeredCount), total: formatInlineCount(vm.data.questions.length) })}</Text>,
      },
      {
        label: tVendor("triggeredFindings"),
        value: <Text hasTabularNumbers>{formatInlineCount(vm.triggeredRules.length)}</Text>,
      },
      ...(!readOnly ? [{
        label: tVendor("draft"),
        value: vm.hasInvalidAnswer
          ? <StatusMark form="attention" label={tVendor("notSaved")} />
          : vm.isClearingDraft
            ? <Text>{tVendor("clearing")}</Text>
            : vm.clearFailed
              ? <StatusMark form="attention" label={tVendor("clearFailed")} />
              : vm.draftSaveFailed
                ? <StatusMark form="attention" label={draftStateLabels[vm.draftSaveState]} />
                : vm.draftSaveState === "saved"
                  ? <StatusMark form="done" label={draftStateLabels.saved} />
                  : <Text>{draftStateLabels[vm.draftSaveState]}</Text>,
      }] : []),
    ];
    return (
      <ContentStack as="section" aria-label={tVendor("questionnaireSummary")}>
        <Facts placement="page" items={items} />
      </ContentStack>
    );
  })() : undefined;

  const readyFailureClauses: string[] = [];
  if (effectivePhase === "ready" && vm.refreshFailed) {
    readyFailureClauses.push(tVendor("updateQuestionsFailed"));
  }
  if (effectivePhase === "ready" && !readOnly && vm.clearFailed) {
    readyFailureClauses.push(tVendor("clearDraftFailed"));
  } else if (effectivePhase === "ready" && !readOnly && vm.draftSaveFailed) {
    readyFailureClauses.push(tVendor("saveAnswersFailed"));
  }
  const notices: ReactNode[] = [];
  if (effectivePhase === "ready" && readOnly) {
    notices.push(
      <Notice
        key="ended"
        status="info"
        title={tVendor("thisVendorHasEnded")}
        description={tVendor("readOnlyHint")}
      />,
    );
  }
  if (readyFailureClauses.length > 0) {
    const isRetryingReadyFailure = (vm.refreshFailed && vm.isFetching)
      || (vm.draftSaveFailed && vm.isSavingDraft)
      || (vm.clearFailed && vm.isClearingDraft);
    notices.push(
      <PageFailure
        key="failure"
        kind="refresh"
        announcement="alert"
        title={formatFailureTitle(readyFailureClauses)}
        description={!vm.clearFailed && vm.draftSaveFailed ? tVendor("yourEntriesRemainOnThisPage") : undefined}
        isRetrying={isRetryingReadyFailure}
        onRetry={() => {
          if (vm.refreshFailed) vm.retry();
          if (vm.clearFailed) void handleClearDraft();
          else if (vm.draftSaveFailed) vm.retryDraftSave();
        }}
      />,
    );
  }
  if (effectivePhase === "ready" && staleReason) {
    notices.push(
      <Text key="stale" type="supporting" color="secondary" role="status">
        {staleReason}
      </Text>,
    );
  }
  const notice = notices.length > 0 ? <ContentStack>{notices}</ContentStack> : undefined;

  const primaryAction = effectivePhase === "ready" && !readOnly ? (
    <Button
      ref={continueButtonRef}
      label={tVendor("continueToReview")}
      variant="primary"
      isDisabled={actionsBlocked || vm.draftSaveFailed || vm.clearFailed || vm.isClearingDraft || vm.hasInvalidAnswer}
      isLoading={continuing}
      onClick={() => void handleContinueToReview()}
    />
  ) : undefined;

  // The header menu holds only Clear draft, so it shows only while there is a draft to clear.
  const secondaryActions = effectivePhase === "ready" && !readOnly && vm.hasDraftContent ? (
    <PageHeaderMenu
      label={tVendor("questionnaireMenu", { name: vendor.name })}
      items={[
        {
          label: tVendor("clearDraft"),
          variant: "destructive",
          isDisabled: vm.isClearingDraft,
          onClick: () => setConfirmClear(true),
        },
      ]}
    />
  ) : undefined;

  const overlays = (
    <>
      <OverlayPresence value={overlay?.kind === "document" ? overlay : null}>
        {() => (
          <FormDrawer
            title={documentPicker.mode === "upload"
              ? reviewDocumentUploadTitles.questionnaire
              : reviewDocumentPickerTitles.questionnaire}
            subtitle={vendor.name}
            size="wide"
            returnFocusFallbackRef={documentTriggerRef}
            onClose={() => setOverlay(null)}
            onSubmit={documentPicker.uploadUnavailable ? undefined : () => void confirmDocument()}
            submitLabel={documentPicker.uploadUnavailable ? undefined : (documentPicker.mode === "upload" ? tVendor("uploadAndUse") : tVendor("useThisVersion"))}
            cancelLabel={documentPicker.uploadUnavailable ? tVendor("close") : tVendor("cancel")}
            isSubmitting={documentPicker.uploading}
            isSubmitDisabled={documentPicker.isSubmitDisabled}
            isDirty={documentPicker.isDirty}
            disabledReason={documentPicker.disabledReason}
            onMissing={documentPicker.showMissing}
            error={documentPicker.mode === "upload" ? (documentPicker.uploadError ?? undefined) : undefined}
          >
            <DocumentVersionPickerFields picker={documentPicker} containerRef={pickerRef}>
              <Text type="supporting" color="secondary">
                {documentPicker.mode === "upload" ? reviewDocumentUploadSubtitle : reviewDocumentPickerSubtitle}
              </Text>
            </DocumentVersionPickerFields>
          </FormDrawer>
        )}
      </OverlayPresence>
      <OverlayPresence value={overlay?.kind === "review" ? overlay.handoff : null}>
        {(handoff) => (
          <ReviewDrawer
            access={access}
            vendor={vendor}
            rule={detail.tiering.tiers.find((rule) => rule.id === vendor.tier)}
            today={today}
            initialQuestionnaire={handoff.questionnaire}
            initialFindings={handoff.findings}
            draftAnswerCount={handoff.draftAnswerCount}
            returnFocusFallbackRef={continueButtonRef}
            onClose={() => setOverlay(null)}
            onSaved={(message) => {
              setOverlay(null);
              vm.markReviewRecorded();
              onReviewSaved(message);
            }}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={overlay?.kind === "tier"}>
        <TierDrawer
          access={access}
          vendor={vendor}
          tiering={detail.tiering}
          returnFocusFallbackRef={headingRef}
          onClose={() => setOverlay(null)}
          onSaved={(message) => {
            setOverlay(null);
            onTierSaved(message);
          }}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>
      <ConfirmDialog
        isOpen={confirmClear}
        onClose={() => setConfirmClear(false)}
        title={tVendor("confirmClearDraft")}
        description={tVendor("clearDraftHint")}
        actionLabel={tVendor("clearDraft")}
        cancelLabel={tVendor("keepDraft")}
        isBusy={vm.isClearingDraft}
        onConfirm={() => void handleClearDraft()}
        returnFocusFallbackRef={headingRef}
      />
    </>
  );

  return (
    <Page
      type="record"
      breadcrumbs={crumbs}
      title={vendor.name}
      mark={vendorMark(vendor.catalogVendorId) ?? undefined}
      status={<VendorStatusText status={vendor.status} />}
      tabs={navigation}
      headingRef={headingRef}
      primaryAction={primaryAction}
      secondaryActions={secondaryActions}
      facts={summaryFacts}
      plainFacts
      leadFacts={[tVendor("answered"), tVendor("draft")]}
      keepsLeadFacts
      notice={notice}
      overlays={overlays}
    >
      {unsaved.dialog}
      <VisuallyHidden as="div" role="status" aria-live="polite" aria-atomic="true" aria-label={tVendor("questionnaireUpdates")}>
        {liveAnnouncement}
      </VisuallyHidden>
      {effectivePhase === "loading" ? (
        <PageSkeleton kind="record" label={tVendor("loadingReviewQuestionnaire")} />
      ) : effectivePhase === "tier_required" ? (
        <EmptyState
          headingLevel={2}
          title={tVendor("tierRequired")}
          description={tVendor(lacksDetails(vendor) ? "opening.detailsWhy" : applicableTierQuestions(vendor, detail.tiering).length > 0 ? "tierFirst" : "tierScopeHint")}
          actions={!isVendorEnded && !lacksDetails(vendor)
            ? <Button label={tierTaskLabel(vendor, detail.tiering)} variant="secondary" onClick={() => setOverlay({ kind: "tier" })} />
            : undefined}
        />
      ) : effectivePhase === "missing" ? (
        <EmptyState
          headingLevel={2}
          title={tVendor("vendorNotFound")}
          description={tVendor("missingHint")}
          actions={<BackLink href={listHref} label={tVendor("backToVendors")} />}
        />
      ) : effectivePhase === "failed" || !vm.data ? (
        <PageFailure
          kind="load"
          title={vm.questionsLoadFailed && vm.draftLoadFailed
            ? tVendor("questionnaireAndDraftFailed")
            : vm.draftLoadFailed
              ? tVendor("draftLoadFailed")
              : tVendor("questionnaireLoadFailed")}
          isRetrying={(vm.questionsLoadFailed && vm.isFetching) || (vm.draftLoadFailed && vm.isDraftFetching)}
          onRetry={() => {
            if (vm.questionsLoadFailed) vm.retry();
            if (vm.draftLoadFailed) vm.retryDraftLoad();
          }}
        />
      ) : (
        <>
          {!readOnly && vm.data && reachesSection(access, "manageVendors") && (
            <WebsiteSuggestions
              key={vendor.id}
              access={access}
              vendor={vendor}
              questions={vm.data.questions}
              answers={vm.answers}
              onConfirm={vm.setAnswer}
              disabled={actionsBlocked || vm.isClearingDraft || continuing}
              onAccessChange={onAccessChange}
            />
          )}
          {!readOnly && (
            <Region
              title={tVendor("completedQuestionnaire")}
              headingId={documentHeadingId}
            >
              <DocumentSelection
                empty={!vm.attachedDocument}
                summary={<InlineFacts items={[
                  <DocumentVersionText key="document" value={vm.attachedDocument} />,
                  tVendor("optional"),
                ]} />}
                action={(
                  <>
                    <DropdownMenu
                      button={{
                        id: QUESTIONNAIRE_DOCUMENT_FIELD_ID,
                        label: vm.attachedDocument ? tVendor("changeDocument") : tVendor("addDocument"),
                        "aria-label": tVendor(vm.attachedDocument ? "changeCompleted" : "addCompleted"),
                        variant: "secondary",
                      }}
                      alignment="end"
                      items={[
                        {
                          label: tVendor("chooseDocument"),
                          onClick: () => {
                            documentTriggerRef.current = document.getElementById(QUESTIONNAIRE_DOCUMENT_FIELD_ID);
                            setOverlay({ kind: "document", mode: "existing" });
                          },
                        },
                        ...(canUpload
                          ? [{
                            label: tVendor("uploadFile"),
                            onClick: () => {
                              documentTriggerRef.current = document.getElementById(QUESTIONNAIRE_DOCUMENT_FIELD_ID);
                              setOverlay({ kind: "document", mode: "upload" });
                            },
                          }]
                          : []),
                      ]}
                    />
                    {vm.attachedDocument && (
                      <Button
                        label={tVendor("clear")}
                        aria-label={tVendor("clearCompletedQuestionnaire")}
                        variant="ghost"
                        onClick={() => vm.setAttachedDocument(null)}
                      />
                    )}
                  </>
                )}
              />
            </Region>
          )}
          {vm.triggeredRules.length > 0 && (
            <Region
              title={tVendor("triggeredFindingRules")}
              headingId={rulesHeadingId}
              meta={!readOnly ? tVendor("selectedCount", { selected: formatInlineCount(vm.selectedFindings.length), total: formatInlineCount(vm.triggeredRules.length) }) : undefined}
            >
              <DividerRows aria-label={tVendor("triggeredFindingRules")}>
                {vm.triggeredRules.map((rule) => (
                  <DividerRow key={rule.questionId}>
                    <TightStack>
                      <StatusMark
                        form="attention"
                        label={tVendor("findingRuleTriggered")}
                        detail={[rule.suggestedTitle, rule.answerDisplay]}
                      />
                      <Text color="secondary">{rule.findingTrigger}</Text>
                      {!readOnly && (
                        <CheckboxInput
                          label={tVendor("includeAsReviewFinding")}
                          value={vm.isRuleIncluded(rule.questionId)}
                          onChange={() => vm.toggleRuleIncluded(rule.questionId)}
                        />
                      )}
                    </TightStack>
                  </DividerRow>
                ))}
              </DividerRows>
            </Region>
          )}
          <Region title={tVendor("questions")} headingId={questionsHeadingId}>
            <ContentStack aria-busy={vm.isUpdating}>
              <InlineRow justify="between">
                {domainOptions.length > 2 && (
                  <CurrentSelector>
                    <Selector
                      variant="ghost"
                      label={tVendor("questionDomain")}
                      value={vm.activeDomain}
                      options={domainOptions}
                      onChange={(next) => vm.setSelectedDomain(next || null)}
                    />
                  </CurrentSelector>
                )}
                <DropdownMenu
                  button={{ label: tVendor("export"), variant: "secondary", isDisabled: actionsBlocked }}
                  alignment="end"
                  items={[
                    { label: tVendor("print"), onClick: handlePrint },
                    { label: tVendor("exportCSV"), onClick: handleExportCsv },
                    { label: tVendor("exportJSON"), onClick: handleExportJson },
                  ]}
                />
              </InlineRow>
              {vm.visibleDomains.map((domain) => {
                const questions = vm.questionsByDomain.get(domain.id) ?? [];
                if (questions.length === 0) return null;
                const doneInDomain = vm.answeredByDomain.get(domain.id) ?? 0;
                return (
                  <ContentStack key={domain.id} as="section" aria-label={domain.title}>
                    <InlineRow justify="between">
                      {(vm.activeDomain === "all" || domainOptions.length <= 2) && <Heading level={3}>{domain.title}</Heading>}
                      <Text type="supporting" color="secondary" hasTabularNumbers>
                        {tVendor("domainAnswered", { done: formatInlineCount(doneInDomain), total: formatInlineCount(questions.length) })}
                      </Text>
                    </InlineRow>
                    <QuestionGroup>
                      {questions.map((question) => (
                        <QuestionField
                          key={question.id}
                          question={question}
                          value={vm.answers[question.id]}
                          triggeredRule={vm.triggeredById.get(question.id)}
                          comparedToToday={dateAnswerIsComparedToToday(question, tier)}
                          reportHint={showHighTierNote && question.id === "VRQ-GOV-03" ? tVendor("highTierHint") : undefined}
                          narrow={narrow}
                          isReadOnly={readOnly}
                          onChange={(next) => vm.setAnswer(question.id, next)}
                          onClear={() => vm.clearAnswer(question.id)}
                        />
                      ))}
                    </QuestionGroup>
                  </ContentStack>
                );
              })}
              {vm.activeDomain !== "all" && vm.data.domains.length > 1 && (
                <InlineRow justify="between">
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    {tVendor("domainIndex", { index: formatInlineCount(vm.activeDomainIndex + 1), total: formatInlineCount(vm.data.domains.length) })}
                  </Text>
                  <Actions>
                    {vm.previousDomainId && (
                      <Button
                        label={tVendor("previousDomain")}
                        variant="secondary"
                        onClick={() => vm.setSelectedDomain(vm.previousDomainId)}
                      />
                    )}
                    {vm.nextDomainId && (
                      <Button
                        label={tVendor("nextDomain")}
                        variant="secondary"
                        onClick={() => vm.setSelectedDomain(vm.nextDomainId)}
                      />
                    )}
                  </Actions>
                </InlineRow>
              )}
              <Collapsible
                defaultIsOpen={false}
                chevronPosition="start"
                trigger={<Text as="span" type="supporting" color="secondary">{tVendor("sourcesAndLicense")}</Text>}
              >
                <ContentStack>
                  <TightStack>
                    <Text type="supporting" color="secondary">{vm.data.sourceNote}</Text>
                    <Text type="supporting" color="secondary">{vm.data.licenceNote}</Text>
                  </TightStack>
                </ContentStack>
              </Collapsible>
            </ContentStack>
          </Region>
        </>
      )}
    </Page>
  );
}
