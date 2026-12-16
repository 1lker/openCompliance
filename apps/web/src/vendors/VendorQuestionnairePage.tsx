import { WebsiteSuggestions } from "./WebsiteSuggestions";
import { reachesSection } from "../workspace-session/capabilities";
import { Banner } from "@astryxdesign/core/Banner";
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
import type { ApiError, WorkspaceAccess } from "../api";
import { TEXT_MAX } from "../shared/limits";
import { useIsNarrow } from "../ui/breakpoints";
import { DateField, toDateValue } from "../ui/DateField";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import {
  Actions,
  ContentStack,
  DividerRow,
  DividerRows,
  Facts,
  InlineRow,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  TightStack,
  type FactItem,
} from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { characterCount } from "./catalog";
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
} from "./questionnaireRules";
import { vendorListHref, vendorRecordHref, type VendorRoute } from "./route";
import {
  dataSharedLabels,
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
import { ActionLink } from "../ui/layout/ActionLink";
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
  empty: "Not started",
  saving: "Saving",
  saved: "Saved",
  failed: "Save failed",
};

function todayUtc() {
  return new Date().toISOString().slice(0, 10);
}

function formatFailureTitle(clauses: readonly string[]): string {
  if (clauses.length === 0) return "";
  const joined = clauses.length === 1
    ? clauses[0]!
    : clauses.length === 2
      ? `${clauses[0]} and ${clauses[1]}`
      : `${clauses.slice(0, -1).join(", ")}, and ${clauses.at(-1)}`;
  return `${joined.charAt(0).toUpperCase()}${joined.slice(1)}.`;
}

function QuestionField({
  question,
  value,
  triggeredRule,
  comparedToToday,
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
  narrow: boolean;
  isReadOnly?: boolean;
  onChange: (value: QuestionnaireAnswerValue) => void;
  onClear: () => void;
}) {
  const [guidanceOpen, setGuidanceOpen] = useState(false);
  const label = question.text;
  const conditionNote = question.conditionalOn?.note.trim() || undefined;
  const evidenceExpected = question.evidenceExpected.trim() || undefined;
  const findingTrigger = question.findingTrigger.trim() || undefined;
  const hasGuidance = Boolean(conditionNote || evidenceExpected || findingTrigger);
  const scalarValue = typeof value === "string" ? value : "";
  const listValue = Array.isArray(value) ? value : [];
  const tooLong = (question.answerType === "short_text" || question.answerType === "document_or_url")
    && characterCount(scalarValue.trim()) > TEXT_MAX;
  const lengthStatus = tooLong
    ? { type: "error" as const, message: `Use ${TEXT_MAX.toLocaleString("en")} characters or fewer.` }
    : undefined;

  const field = (() => {
    switch (question.answerType) {
      case "yes_no":
        return (
          <TightStack>
            <RadioList
              label={label}
              value={scalarValue}
              isDisabled={isReadOnly}
              orientation={narrow ? "vertical" : "horizontal"}
              onChange={(next) => onChange(next)}
            >
              <RadioListItem value="yes" label="Yes" />
              <RadioListItem value="no" label="No" />
            </RadioList>
            {scalarValue && !isReadOnly && (
              <Actions align="end">
                <Button label="Clear" aria-label={`Clear answer for ${question.text}`} variant="ghost" onClick={onClear} />
              </Actions>
            )}
          </TightStack>
        );
      case "yes_no_na":
        return (
          <TightStack>
            <RadioList
              label={label}
              value={scalarValue}
              isDisabled={isReadOnly}
              orientation={narrow ? "vertical" : "horizontal"}
              onChange={(next) => onChange(next)}
            >
              <RadioListItem value="yes" label="Yes" />
              <RadioListItem value="no" label="No" />
              <RadioListItem value="na" label="Not applicable" />
            </RadioList>
            {scalarValue && !isReadOnly && (
              <Actions align="end">
                <Button label="Clear" aria-label={`Clear answer for ${question.text}`} variant="ghost" onClick={onClear} />
              </Actions>
            )}
          </TightStack>
        );
      case "single_choice": {
        const choiceOptions = (question.options ?? []).map((option) => ({ value: option.id, label: option.label }));
        if (isReadOnly) {
          return (
            <Selector
              label={label}
              placeholder="Choose an answer"
              value={scalarValue}
              isDisabled
              options={choiceOptions}
            />
          );
        }
        return (
          <Selector
            label={label}
            placeholder="Choose an answer"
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
          <CheckboxList
            label={label}
            value={listValue}
            isDisabled={isReadOnly}
            onChange={(next) => onChange(next)}
          >
            {(question.options ?? []).map((option) => (
              <CheckboxListItem key={option.id} value={option.id} label={option.label} />
            ))}
          </CheckboxList>
        );
      case "date":
        return (
          <DateField
            label={label}
            utcSuffix={false}
            description={comparedToToday ? "A date before today (UTC) raises a finding." : undefined}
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
            label={label}
            placeholder="Document title or https://..."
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
            label={label}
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
          label="Finding rule triggered"
          detail={[triggeredRule.suggestedTitle, triggeredRule.findingTrigger]}
        />
      )}
      {hasGuidance && (
        <Collapsible
          isOpen={guidanceOpen}
          onOpenChange={setGuidanceOpen}
          chevronPosition="start"
          trigger={(
            <Text as="span" type="supporting" color="secondary">
              {guidanceOpen ? "Hide guidance" : "Guidance"}<VisuallyHidden> for {question.text}</VisuallyHidden>
            </Text>
          )}
        >
          <ContentStack>
            <Facts
              placement="stack"
              items={[
                ...(conditionNote ? [{ label: "Applies when", value: <Text>{conditionNote}</Text> }] : []),
                ...(evidenceExpected ? [{ label: "Evidence expected", value: <Text>{evidenceExpected}</Text> }] : []),
                ...(findingTrigger ? [{ label: "Finding rule", value: <Text>{findingTrigger}</Text> }] : []),
              ]}
            />
          </ContentStack>
        </Collapsible>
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
  onBackToVendor,
  onTierSaved,
  onReviewSaved,
  onAccessChange,
}: {
  route: VendorRoute;
  state: Loaded<VendorDetail>;
  access: WorkspaceAccess;
  onRetryVendor: () => void;
  onBackToList: () => void;
  onBackToVendor: () => void;
  onTierSaved: (message: string) => void;
  onReviewSaved: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  const host = usePageHostContext();
  const detail = state.data;
  const vendorId = detail?.vendor.id;
  useRecordTitle(detail ? `Review questionnaire · ${detail.vendor.name}` : "Review questionnaire");
  useEffect(() => {
    if (vendorId) headingRef.current?.focus();
  }, [vendorId]);

  const listHref = vendorListHref(route);
  const recordHref = route.vendorId ? vendorRecordHref(route, route.vendorId) : listHref;
  const crumbs = (
    <Breadcrumbs label="Vendor navigation">
      <BreadcrumbItem href={listHref} onClick={(event) => { event.preventDefault(); onBackToList(); }}>
        Vendors
      </BreadcrumbItem>
      {detail && (
        <BreadcrumbItem href={recordHref} onClick={(event) => { event.preventDefault(); onBackToVendor(); }}>
          {detail.vendor.name}
        </BreadcrumbItem>
      )}
      <BreadcrumbItem isCurrent>Review questionnaire</BreadcrumbItem>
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
      <Page type="record" title="Vendor" breadcrumbs={resolvedCrumbs}>
        <RecordNotFound title="Vendor not found" back={{ href: listHref, label: "Back to vendors" }} />
      </Page>
    );
  }

  if (!detail) {
    if (state.status === "loading") {
      return (
        <PageSkeleton kind="record" label="Loading review questionnaire" breadcrumbs={crumbs} />
      );
    }
    return (
      <Page type="record" title="Review questionnaire" breadcrumbs={crumbs}>
        <PageFailure kind="load" title="The vendor could not be loaded." onRetry={onRetryVendor} />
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
      recordHref={recordHref}
      onBackToList={onBackToList}
      onBackToVendor={onBackToVendor}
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
  recordHref,
  onBackToList,
  onBackToVendor,
  onTierSaved,
  onReviewSaved,
  onAccessChange,
}: {
  detail: VendorDetail;
  vendor: Vendor;
  access: WorkspaceAccess;
  headingRef: RefObject<HTMLHeadingElement | null>;
  listHref: string;
  recordHref: string;
  onBackToList: () => void;
  onBackToVendor: () => void;
  onTierSaved: (message: string) => void;
  onReviewSaved: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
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

  const vm = useVendorQuestionnaire({
    access,
    vendorId: vendor.id,
    vendorRevision: vendor.revision,
    enabled: vendor.tier !== null,
    isVendorEnded,
    todayUtc: today,
    onAccessChange,
  });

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
      ? "Retry updating conditional questions before exporting."
      : "Retry updating conditional questions before exporting or continuing."
    : (vm.isUpdating || vm.isPlaceholderData)
      ? "Updating conditional questions."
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
        `${addedQuestions} conditional follow-up ${addedQuestions === 1 ? "question" : "questions"} shown. ${currentQuestions.size} questions in total.`,
      );
    } else if (removedQuestions > 0 && addedQuestions === 0) {
      messages.push(
        `${removedQuestions} conditional follow-up ${removedQuestions === 1 ? "question" : "questions"} hidden. ${currentQuestions.size} questions in total.`,
      );
    } else if (addedQuestions > 0 || removedQuestions > 0) {
      messages.push(`Questionnaire updated: ${currentQuestions.size} questions shown.`);
    }

    const addedRules = [...currentTriggered].filter((id) => !prevTriggered.has(id));
    const removedRules = [...prevTriggered].filter((id) => !currentTriggered.has(id));
    if (addedRules.length === 1 && removedRules.length === 0) {
      const addedRule = vm.triggeredById.get(addedRules[0]!);
      messages.push(
        addedRule
          ? `Finding rule triggered: ${addedRule.suggestedTitle}. ${currentTriggered.size} triggered finding ${currentTriggered.size === 1 ? "rule" : "rules"} in total.`
          : `1 finding rule triggered. ${currentTriggered.size} in total.`,
      );
    } else if (addedRules.length > 0) {
      messages.push(
        `${addedRules.length} finding ${addedRules.length === 1 ? "rule" : "rules"} triggered. ${currentTriggered.size} in total.`,
      );
    } else if (removedRules.length > 0) {
      messages.push(`Triggered finding rules updated: ${currentTriggered.size} active.`);
    }

    if (messages.length > 0) {
      setLiveAnnouncement(messages.join(" "));
    }
    prevQuestionIdsRef.current = currentQuestions;
    prevTriggeredIdsRef.current = currentTriggered;
  }, [scopeKey, vm.phase, vm.data, vm.triggeredRules, vm.triggeredById, vm.isUpdating, vm.isPlaceholderData, vm.refreshFailed]);

  async function confirmDocument() {
    if (documentPicker.mode === "upload") {
      const uploaded = await documentPicker.uploadAndSelect();
      if (!uploaded) return;
      vm.setAttachedDocument(uploaded);
      toast.done(`${uploaded.title} uploaded.`);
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
    downloadTextFile(csv, `${questionnaireFileSlug(vendor.name, vm.data.tier)}.csv`, "text/csv;charset=utf-8");
    toast.done("Questionnaire CSV downloaded.");
  }

  function handleExportJson() {
    if (!vm.data || actionsBlocked) return;
    const json = buildQuestionnaireJson(vendor, vm.data, vm.answers, today);
    downloadTextFile(json, `${questionnaireFileSlug(vendor.name, vm.data.tier)}.json`, "application/json;charset=utf-8");
    toast.done("Questionnaire JSON downloaded.");
  }

  function handlePrint() {
    if (!vm.data || actionsBlocked) return;
    const outcome = printQuestionnaireDocument(
      vendor,
      vm.data,
      vm.answers,
      today,
      `${questionnaireFileSlug(vendor.name, vm.data.tier)}.html`,
    );
    toast.done(outcome === "printed" ? "Printable questionnaire opened." : "Printable questionnaire downloaded.");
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
    if (ok) toast.done("Questionnaire draft cleared.");
  }

  const effectivePhase = vendor.tier === null ? "tier_required" : vm.phase;
  const tier = vm.data?.tier ?? vendor.tier;
  const dataShared = vm.data?.dataShared ?? vendor.dataShared;
  const showHighTierNote = Boolean(
    effectivePhase === "ready"
    && vm.data
    && vm.data.reviewMustExamineOneOf.length > 0
    && !vm.data.reviewMustExamineOneOf.includes("questionnaire"),
  );

  const crumbs = (
    <Breadcrumbs label="Vendor navigation">
      <BreadcrumbItem href={listHref} onClick={(event) => { event.preventDefault(); onBackToList(); }}>
        Vendors
      </BreadcrumbItem>
      <BreadcrumbItem href={recordHref} onClick={(event) => { event.preventDefault(); onBackToVendor(); }}>
        {vendor.name}
      </BreadcrumbItem>
      <BreadcrumbItem isCurrent>Review questionnaire</BreadcrumbItem>
    </Breadcrumbs>
  );

  const domainOptions = vm.data
    ? [
      ...vm.data.domains.map((domain) => ({ value: domain.id, label: domain.title })),
      { value: "all", label: "All domains" },
    ]
    : [];

  const summaryFacts = effectivePhase === "ready" && vm.data ? (() => {
    const items: FactItem[] = [
      { label: "Tier", value: <Text>{tier ? tierLabels[tier] : "No tier"}</Text> },
      { label: "Data shared", value: <Text>{dataSharedLabels[dataShared]}</Text> },
      {
        label: "Answered",
        value: <Text hasTabularNumbers>{vm.answeredCount} of {vm.data.questions.length}</Text>,
      },
      {
        label: "Triggered findings",
        value: <Text hasTabularNumbers>{vm.triggeredRules.length}</Text>,
      },
      ...(!readOnly ? [{
        label: "Draft",
        value: vm.hasInvalidAnswer
          ? <StatusMark form="attention" label="Not saved" />
          : vm.isClearingDraft
            ? <Text>Clearing</Text>
            : vm.clearFailed
              ? <StatusMark form="attention" label="Clear failed" />
              : vm.draftSaveFailed
                ? <StatusMark form="attention" label={draftStateLabels[vm.draftSaveState]} />
                : <Text>{draftStateLabels[vm.draftSaveState]}</Text>,
      }] : []),
    ];
    return (
      <ContentStack as="section" aria-label="Questionnaire summary">
        <Facts placement="page" items={items} />
      </ContentStack>
    );
  })() : undefined;

  const readyFailureClauses: string[] = [];
  if (effectivePhase === "ready" && vm.refreshFailed) {
    readyFailureClauses.push("conditional questions could not be updated");
  }
  if (effectivePhase === "ready" && !readOnly && vm.clearFailed) {
    readyFailureClauses.push("the questionnaire draft could not be cleared");
  } else if (effectivePhase === "ready" && !readOnly && vm.draftSaveFailed) {
    readyFailureClauses.push("draft answers could not be saved");
  }
  const notices: ReactNode[] = [];
  if (effectivePhase === "ready" && readOnly) {
    notices.push(
      <Banner
        key="ended"
        status="info"
        title="This vendor has ended"
        description="This review questionnaire is read-only. Reopen the vendor from its record to edit answers."
      />,
    );
  }
  if (showHighTierNote) {
    notices.push(
      <Notice key="high-tier" status="info" title="High-tier reviews still require a report or certificate." />,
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
        description={!vm.clearFailed && vm.draftSaveFailed ? "Your entries remain on this page." : undefined}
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

  const readyToContinue = vm.answeredCount > 0 || vm.attachedDocument !== null;
  const primaryAction = effectivePhase === "ready" && !readOnly ? (
    <Button
      ref={continueButtonRef}
      label="Continue to review"
      variant={readyToContinue ? "primary" : "secondary"}
      isDisabled={actionsBlocked || vm.draftSaveFailed || vm.clearFailed || vm.isClearingDraft || vm.hasInvalidAnswer}
      isLoading={continuing}
      onClick={() => void handleContinueToReview()}
    />
  ) : undefined;

  // The header menu holds only Clear draft, so it shows only while there is a draft to clear.
  const secondaryActions = effectivePhase === "ready" && !readOnly && vm.hasDraftContent ? (
    <PageHeaderMenu
      label={`More actions for ${vendor.name} review questionnaire`}
      items={[
        {
          label: "Clear draft",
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
            subtitle={documentPicker.mode === "upload"
              ? reviewDocumentUploadSubtitle
              : reviewDocumentPickerSubtitle}
            size="wide"
            returnFocusFallbackRef={documentTriggerRef}
            onClose={() => setOverlay(null)}
            onSubmit={documentPicker.uploadUnavailable ? undefined : () => void confirmDocument()}
            submitLabel={documentPicker.uploadUnavailable ? undefined : (documentPicker.mode === "upload" ? "Upload and use" : "Use this version")}
            cancelLabel={documentPicker.uploadUnavailable ? "Close" : "Cancel"}
            isSubmitting={documentPicker.uploading}
            isSubmitDisabled={documentPicker.isSubmitDisabled}
            isDirty={documentPicker.isDirty}
            disabledReason={documentPicker.disabledReason}
            error={documentPicker.mode === "upload" ? (documentPicker.uploadError ?? undefined) : undefined}
          >
            <DocumentVersionPickerFields picker={documentPicker} containerRef={pickerRef} />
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
        title="Clear questionnaire draft?"
        description="Saved answers and the attached questionnaire selection for this vendor will be removed."
        actionLabel="Clear draft"
        cancelLabel="Keep draft"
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
      title="Review questionnaire"
      headingRef={headingRef}
      primaryAction={primaryAction}
      secondaryActions={secondaryActions}
      facts={summaryFacts}
      notice={notice}
      overlays={overlays}
    >
      <VisuallyHidden as="div" role="status" aria-live="polite" aria-atomic="true" aria-label="Questionnaire updates">
        {liveAnnouncement}
      </VisuallyHidden>
      {effectivePhase === "loading" ? (
        <PageSkeleton kind="record" label="Loading review questionnaire" />
      ) : effectivePhase === "tier_required" ? (
        <EmptyState
          headingLevel={2}
          title="Tier required"
          description="Answer the vendor's tier questions first."
          actions={!isVendorEnded
            ? <Button label="Answer tier questions" variant="secondary" onClick={() => setOverlay({ kind: "tier" })} />
            : undefined}
        />
      ) : effectivePhase === "missing" ? (
        <EmptyState
          headingLevel={2}
          title="Vendor not found"
          description="It may not exist, or it may not be shared with you."
          actions={<ActionLink href={listHref} label="Back to vendors" />}
        />
      ) : effectivePhase === "failed" || !vm.data ? (
        <PageFailure
          kind="load"
          title={vm.questionsLoadFailed && vm.draftLoadFailed
            ? "The review questionnaire and saved draft could not be loaded."
            : vm.draftLoadFailed
              ? "Saved draft answers could not be loaded."
              : "The review questionnaire could not be loaded."}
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
              title="Completed questionnaire"
              headingId={documentHeadingId}
              meta="Optional"
              actions={(
                <>
                  <DropdownMenu
                    button={{
                      id: QUESTIONNAIRE_DOCUMENT_FIELD_ID,
                      label: vm.attachedDocument ? "Change document" : "Add document",
                      "aria-label": `${vm.attachedDocument ? "Change" : "Add"} document for completed questionnaire`,
                      variant: "secondary",
                    }}
                    alignment="end"
                    items={[
                      {
                        label: "Choose document",
                        onClick: () => {
                          documentTriggerRef.current = document.getElementById(QUESTIONNAIRE_DOCUMENT_FIELD_ID);
                          setOverlay({ kind: "document", mode: "existing" });
                        },
                      },
                      ...(canUpload
                        ? [{
                          label: "Upload file",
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
                      label="Clear"
                      aria-label="Clear completed questionnaire"
                      variant="ghost"
                      onClick={() => vm.setAttachedDocument(null)}
                    />
                  )}
                </>
              )}
            >
              <DocumentVersionText value={vm.attachedDocument} />
            </Region>
          )}
          {vm.triggeredRules.length > 0 && (
            <Region
              title="Triggered finding rules"
              headingId={rulesHeadingId}
              meta={!readOnly ? `${vm.selectedFindings.length} of ${vm.triggeredRules.length} selected` : undefined}
            >
              <DividerRows aria-label="Triggered finding rules">
                {vm.triggeredRules.map((rule) => (
                  <DividerRow key={rule.questionId}>
                    <TightStack>
                      <StatusMark
                        form="attention"
                        label="Finding rule triggered"
                        detail={[rule.suggestedTitle, rule.answerDisplay]}
                      />
                      <Text color="secondary">{rule.findingTrigger}</Text>
                      {!readOnly && (
                        <CheckboxInput
                          label="Include as review finding"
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
          <Region
            title="Questions"
            headingId={questionsHeadingId}
            actions={(
              <DropdownMenu
                button={{ label: "Export", variant: "secondary", isDisabled: actionsBlocked }}
                alignment="end"
                items={[
                  { label: "Print", onClick: handlePrint },
                  { label: "Export CSV", onClick: handleExportCsv },
                  { label: "Export JSON", onClick: handleExportJson },
                ]}
              />
            )}
          >
            <ContentStack aria-busy={vm.isUpdating}>
              {domainOptions.length > 2 && (
                <Selector
                  label="Domain"
                  value={vm.activeDomain}
                  options={domainOptions}
                  onChange={(next) => vm.setSelectedDomain(next || null)}
                />
              )}
              {vm.visibleDomains.map((domain) => {
                const questions = vm.questionsByDomain.get(domain.id) ?? [];
                if (questions.length === 0) return null;
                const doneInDomain = vm.answeredByDomain.get(domain.id) ?? 0;
                return (
                  <ContentStack key={domain.id} as="section" aria-label={domain.title}>
                    <InlineRow justify="between">
                      <Heading level={3}>{domain.title}</Heading>
                      <Text type="supporting" color="secondary" hasTabularNumbers>
                        {doneInDomain} of {questions.length} answered
                      </Text>
                    </InlineRow>
                    {questions.map((question) => (
                      <QuestionField
                        key={question.id}
                        question={question}
                        value={vm.answers[question.id]}
                        triggeredRule={vm.triggeredById.get(question.id)}
                        comparedToToday={dateAnswerIsComparedToToday(question, tier)}
                        narrow={narrow}
                        isReadOnly={readOnly}
                        onChange={(next) => vm.setAnswer(question.id, next)}
                        onClear={() => vm.clearAnswer(question.id)}
                      />
                    ))}
                  </ContentStack>
                );
              })}
              {vm.activeDomain !== "all" && vm.data.domains.length > 1 && (
                <InlineRow justify="between">
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    Domain {vm.activeDomainIndex + 1} of {vm.data.domains.length}
                  </Text>
                  <Actions>
                    {vm.previousDomainId && (
                      <Button
                        label="Previous domain"
                        variant="secondary"
                        onClick={() => vm.setSelectedDomain(vm.previousDomainId)}
                      />
                    )}
                    {vm.nextDomainId && (
                      <Button
                        label="Next domain"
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
                trigger={<Text as="span" type="supporting" color="secondary">Sources and license</Text>}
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
