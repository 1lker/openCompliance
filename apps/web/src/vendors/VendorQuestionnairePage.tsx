import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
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
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { reachesSection } from "../workspace-session/capabilities";
import { characterCount } from "./catalog";
import {
  DocumentVersionText,
  reviewDocumentPickerSubtitle,
  reviewDocumentPickerTitles,
  reviewDocumentUploadSubtitle,
  reviewDocumentUploadTitles,
} from "./DocumentField";
import {
  buildPrintableQuestionnaireHtml,
  buildQuestionnaireCsv,
  buildQuestionnaireJson,
  downloadTextFile,
  printQuestionnaireDocument,
  questionnaireFileSlug,
} from "./questionnaireExport";
import type {
  QuestionnaireAnswerValue,
  ReviewFindingDraft,
  TriggeredFindingRule,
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
  DocumentVersionPickerFields,
  useDocumentVersionPicker,
  type DocumentPickerMode,
  type DocumentVersionChoice,
} from "../controls/DocumentVersionPicker";
import { ReviewDrawer, TierDrawer } from "./VendorDrawers";

const QUESTIONNAIRE_DOCUMENT_FIELD_ID = "vendor-questionnaire-document";

export interface QuestionnaireReviewHandoff {
  questionnaire: DocumentVersionChoice | null;
  findings: ReviewFindingDraft[];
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
  narrow,
  onChange,
  onClear,
}: {
  question: ReviewQuestion;
  value: QuestionnaireAnswerValue | undefined;
  triggeredRule: TriggeredFindingRule | undefined;
  narrow: boolean;
  onChange: (value: QuestionnaireAnswerValue) => void;
  onClear: () => void;
}) {
  const label = question.text;
  const conditionNote = question.conditionalOn?.note.trim() || undefined;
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
              orientation={narrow ? "vertical" : "horizontal"}
              onChange={(next) => onChange(next)}
            >
              <RadioListItem value="yes" label="Yes" />
              <RadioListItem value="no" label="No" />
            </RadioList>
            {scalarValue && (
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
              orientation={narrow ? "vertical" : "horizontal"}
              onChange={(next) => onChange(next)}
            >
              <RadioListItem value="yes" label="Yes" />
              <RadioListItem value="no" label="No" />
              <RadioListItem value="na" label="Not applicable" />
            </RadioList>
            {scalarValue && (
              <Actions align="end">
                <Button label="Clear" aria-label={`Clear answer for ${question.text}`} variant="ghost" onClick={onClear} />
              </Actions>
            )}
          </TightStack>
        );
      case "single_choice":
        return (
          <Selector
            label={label}
            placeholder="Choose an answer"
            value={scalarValue || null}
            hasClear
            options={(question.options ?? []).map((option) => ({ value: option.id, label: option.label }))}
            onChange={(next) => {
              if (next) onChange(next);
              else onClear();
            }}
          />
        );
      case "multi_choice":
        return (
          <CheckboxList
            label={label}
            value={listValue}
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
            value={scalarValue ? toDateValue(scalarValue) : undefined}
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
          detail={triggeredRule.findingTrigger}
        />
      )}
      <Collapsible
        defaultIsOpen={false}
        trigger={(
          <Text as="span" type="supporting" color="secondary">
            Evidence and rule<VisuallyHidden> for {question.text}</VisuallyHidden>
          </Text>
        )}
      >
        <Facts
          placement="stack"
          items={[
            ...(conditionNote ? [{ label: "Applies when", value: <Text>{conditionNote}</Text> }] : []),
            { label: "Evidence expected", value: <Text>{question.evidenceExpected}</Text> },
            { label: "Finding rule", value: <Text>{question.findingTrigger}</Text> },
          ]}
        />
      </Collapsible>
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

  if (state.status === "missing") {
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          {crumbs}
          <EmptyState
            headingLevel={1}
            title="Vendor not found"
            description="It may not exist, or it may not be shared with you."
            actions={<Link href={listHref} hasUnderline>Back to vendors</Link>}
          />
        </ContentStack>
      </Page>
    );
  }

  if (!detail) {
    if (state.status === "loading") {
      return (
        <Page type="record" hideHeader>
          <ContentStack>
            {crumbs}
            <PageSkeleton kind="record" label="Loading review questionnaire" />
          </ContentStack>
        </Page>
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
  const canUploadDocuments = access.workspaceId !== "demo" && reachesSection(access, "evidenceDocuments");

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
  const actionsBlocked = vm.isUpdating || vm.refreshFailed || vm.isPlaceholderData;
  const staleReason = vm.refreshFailed
    ? isVendorEnded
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
          ? `Finding rule triggered: ${addedRule.questionText} ${currentTriggered.size} triggered finding ${currentTriggered.size === 1 ? "rule" : "rules"} in total.`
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
    const html = buildPrintableQuestionnaireHtml(vendor, vm.data, vm.answers, today);
    const outcome = printQuestionnaireDocument(html, `${questionnaireFileSlug(vendor.name, vm.data.tier)}.html`);
    toast.done(outcome === "printed" ? "Printable questionnaire opened." : "Printable questionnaire downloaded.");
  }

  async function handleContinueToReview() {
    if (isVendorEnded || actionsBlocked || continuing || vm.draftSaveFailed || vm.clearFailed || vm.isClearingDraft || vm.hasInvalidAnswer) {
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
      { value: "all", label: `All domains (${vm.data.questions.length} questions)` },
      ...vm.data.domains.map((domain) => ({
        value: domain.id,
        label: `${domain.title} (${(vm.questionsByDomain.get(domain.id) ?? []).length})`,
      })),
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
      ...(!isVendorEnded ? [{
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
  if (effectivePhase === "ready" && vm.clearFailed) {
    readyFailureClauses.push("the questionnaire draft could not be cleared");
  } else if (effectivePhase === "ready" && vm.draftSaveFailed) {
    readyFailureClauses.push("draft answers could not be saved");
  }
  const notices: ReactNode[] = [];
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

  const primaryAction = effectivePhase === "ready" && !isVendorEnded ? (
    <Button
      ref={continueButtonRef}
      label="Continue to review"
      variant="primary"
      isDisabled={actionsBlocked || vm.draftSaveFailed || vm.clearFailed || vm.isClearingDraft || vm.hasInvalidAnswer}
      isLoading={continuing}
      onClick={() => void handleContinueToReview()}
    />
  ) : undefined;

  const secondaryActions = effectivePhase === "ready" && !isVendorEnded && vm.hasDraftContent ? (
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
            controlSize="lg"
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
      />
    </>
  );

  return (
    <Page
      type="record"
      breadcrumbs={crumbs}
      title="Review questionnaire"
      description={showHighTierNote ? "High-tier reviews still require a report or certificate." : undefined}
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
          actions={<Link href={listHref} hasUnderline>Back to vendors</Link>}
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
          {!isVendorEnded && (
            <Region
              title="Completed questionnaire"
              headingId={documentHeadingId}
              meta="Optional"
              actions={(
                <>
                  <Button
                    id={QUESTIONNAIRE_DOCUMENT_FIELD_ID}
                    label={vm.attachedDocument ? "Change" : "Choose document"}
                    aria-label={`${vm.attachedDocument ? "Change" : "Choose"} completed questionnaire`}
                    variant="secondary"
                    onClick={() => {
                      documentTriggerRef.current = document.getElementById(QUESTIONNAIRE_DOCUMENT_FIELD_ID);
                      setOverlay({ kind: "document", mode: "existing" });
                    }}
                  />
                  {canUploadDocuments && (
                    <Button
                      label="Upload file"
                      aria-label="Upload completed questionnaire"
                      variant="secondary"
                      onClick={() => {
                        documentTriggerRef.current = document.getElementById(QUESTIONNAIRE_DOCUMENT_FIELD_ID);
                        setOverlay({ kind: "document", mode: "upload" });
                      }}
                    />
                  )}
                  {vm.attachedDocument && (
                    <Button
                      label="Clear"
                      aria-label="Clear completed questionnaire"
                      variant="secondary"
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
              meta={!isVendorEnded ? `${vm.selectedFindings.length} of ${vm.triggeredRules.length} selected` : undefined}
            >
              <DividerRows aria-label="Triggered finding rules">
                {vm.triggeredRules.map((rule) => (
                  <DividerRow key={rule.questionId}>
                    <TightStack>
                      <StatusMark form="attention" label={rule.questionText} detail={rule.answerDisplay} />
                      <Text color="secondary">{rule.findingTrigger}</Text>
                      {!isVendorEnded && (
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
              <>
                <Button label="Print" variant="secondary" isDisabled={actionsBlocked} onClick={handlePrint} />
                <Button label="Export CSV" variant="secondary" isDisabled={actionsBlocked} onClick={handleExportCsv} />
                <Button label="Export JSON" variant="secondary" isDisabled={actionsBlocked} onClick={handleExportJson} />
              </>
            )}
          >
            <ContentStack aria-busy={vm.isUpdating}>
              {domainOptions.length > 2 && (
                <Selector
                  label="Domain"
                  value={vm.activeDomain}
                  options={domainOptions}
                  onChange={(next) => vm.setSelectedDomain(next || "all")}
                />
              )}
              {vm.visibleDomains.map((domain) => {
                const questions = vm.questionsByDomain.get(domain.id) ?? [];
                if (questions.length === 0) return null;
                return (
                  <ContentStack key={domain.id} as="section" aria-label={domain.title}>
                    <Divider />
                    <InlineRow justify="between">
                      <Heading level={3}>{domain.title}</Heading>
                      <Text type="supporting" color="secondary" hasTabularNumbers>
                        {questions.length} {questions.length === 1 ? "question" : "questions"}
                      </Text>
                    </InlineRow>
                    {questions.map((question) => (
                      <QuestionField
                        key={question.id}
                        question={question}
                        value={vm.answers[question.id]}
                        triggeredRule={vm.triggeredById.get(question.id)}
                        narrow={narrow}
                        onChange={(next) => vm.setAnswer(question.id, next)}
                        onClear={() => vm.clearAnswer(question.id)}
                      />
                    ))}
                  </ContentStack>
                );
              })}
              <Divider />
              <Collapsible
                defaultIsOpen={false}
                trigger={<Text as="span" type="supporting" color="secondary">Sources and licence</Text>}
              >
                <TightStack>
                  <Text type="supporting" color="secondary">{vm.data.sourceNote}</Text>
                  <Text type="supporting" color="secondary">{vm.data.licenceNote}</Text>
                </TightStack>
              </Collapsible>
            </ContentStack>
          </Region>
        </>
      )}
    </Page>
  );
}
