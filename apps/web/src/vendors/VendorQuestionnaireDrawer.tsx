import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsNarrow } from "../ui/breakpoints";
import { DateField, toDateValue } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { Actions, ContentStack, DividerRow, DividerRows, Facts, InlineRow, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { DocumentField } from "./DocumentField";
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
import {
  dataSharedLabels,
  tierLabels,
  type ReviewQuestion,
  type Vendor,
} from "./transport";
import { useVendorQuestionnaire } from "./useVendorQuestionnaire";
import {
  reviewDocumentPickerSubtitle,
  reviewDocumentPickerTitles,
  useVendorDocumentPicker,
  VendorDocumentPickerFields,
  type DocumentVersionChoice,
} from "./VendorDocumentPicker";

const QUESTIONNAIRE_DOCUMENT_FIELD_ID = "vendor-questionnaire-document";

export interface QuestionnaireReviewHandoff {
  questionnaire: DocumentVersionChoice | null;
  findings: ReviewFindingDraft[];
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
  const label = `${question.id}: ${question.text}`;
  const conditionNote = question.conditionalOn?.note.trim() || undefined;
  const scalarValue = typeof value === "string" ? value : "";
  const listValue = Array.isArray(value) ? value : [];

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
                <Button label="Clear" aria-label={`Clear ${question.id}`} variant="ghost" onClick={onClear} />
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
                <Button label="Clear" aria-label={`Clear ${question.id}`} variant="ghost" onClick={onClear} />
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
            onChange={(next) => onChange(next)}
            onKeyDown={(event) => { if (event.key === "Enter") event.preventDefault(); }}
          />
        );
      case "short_text":
        return (
          <TextInput
            label={label}
            value={scalarValue}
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
            Evidence and rule<VisuallyHidden> for {question.id}</VisuallyHidden>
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
 * Wide drawer for a vendor's tier- and data-shared-matched review questionnaire:
 * exports printable/CSV/JSON copies, accepts returned answers with `?answers=` conditional
 * re-evaluation, surfaces triggered finding rules, and hands attached document + chosen findings
 * into the vendor review flow.
 */
export function VendorQuestionnaireDrawer({
  access,
  vendor,
  todayUtc,
  onClose,
  onContinueToReview,
  onAnswerTier,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  vendor: Vendor;
  todayUtc: string;
  onClose: () => void;
  onContinueToReview: (handoff: QuestionnaireReviewHandoff) => void;
  onAnswerTier: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const [pickerOpen, setPickerOpen] = useState(false);
  const [liveAnnouncement, setLiveAnnouncement] = useState("");
  const wasPickerOpen = useRef(false);
  const formRef = useRef<HTMLFormElement | null>(null);
  const pickerRef = useRef<HTMLDivElement>(null);
  const settledScopeRef = useRef<string | null>(null);
  const prevQuestionIdsRef = useRef<Set<string> | null>(null);
  const prevTriggeredIdsRef = useRef<Set<string> | null>(null);

  const vm = useVendorQuestionnaire({
    access,
    vendorId: vendor.id,
    vendorRevision: vendor.revision,
    todayUtc,
  });
  const documentPicker = useVendorDocumentPicker(pickerOpen, onAccessChange);

  const scopeKey = `${vendor.id}:${vendor.revision}`;
  const isVendorEnded = vendor.status === "ended";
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
    if (!vm.data || vm.isUpdating || vm.isPlaceholderData || vm.refreshFailed) return;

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
      messages.push(
        `Finding rule triggered for ${addedRules[0]}. ${currentTriggered.size} triggered finding ${currentTriggered.size === 1 ? "rule" : "rules"} in total.`,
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
  }, [scopeKey, vm.data, vm.triggeredRules, vm.isUpdating, vm.isPlaceholderData, vm.refreshFailed]);

  useLayoutEffect(() => {
    if (pickerOpen) {
      wasPickerOpen.current = true;
      pickerRef.current?.focus();
    }
  }, [pickerOpen]);

  useEffect(() => {
    if (pickerOpen || !wasPickerOpen.current) return;
    wasPickerOpen.current = false;
    formRef.current?.querySelector<HTMLElement>(`#${CSS.escape(QUESTIONNAIRE_DOCUMENT_FIELD_ID)}`)?.focus();
  }, [pickerOpen]);

  const tier = vm.data?.tier ?? vendor.tier;
  const dataShared = vm.data?.dataShared ?? vendor.dataShared;
  const subtitle = pickerOpen
    ? reviewDocumentPickerSubtitle
    : [
      vendor.name,
      tier ? `${tierLabels[tier]} tier` : null,
      dataSharedLabels[dataShared],
    ].filter(Boolean).join(" · ");

  function confirmDocument() {
    const choice = documentPicker.selectedChoice;
    if (!choice) return;
    vm.setAttachedDocument(choice);
    setPickerOpen(false);
  }

  function handleExportCsv() {
    if (!vm.data || actionsBlocked) return;
    const csv = buildQuestionnaireCsv(vm.data, vm.answers);
    downloadTextFile(csv, `${questionnaireFileSlug(vendor.name, vm.data.tier)}.csv`, "text/csv;charset=utf-8");
    toast.done("Questionnaire CSV downloaded.");
  }

  function handleExportJson() {
    if (!vm.data || actionsBlocked) return;
    const json = buildQuestionnaireJson(vendor, vm.data, vm.answers, todayUtc);
    downloadTextFile(json, `${questionnaireFileSlug(vendor.name, vm.data.tier)}.json`, "application/json;charset=utf-8");
    toast.done("Questionnaire JSON downloaded.");
  }

  function handlePrint() {
    if (!vm.data || actionsBlocked) return;
    const html = buildPrintableQuestionnaireHtml(vendor, vm.data, vm.answers, todayUtc);
    const outcome = printQuestionnaireDocument(html, `${questionnaireFileSlug(vendor.name, vm.data.tier)}.html`);
    toast.done(outcome === "printed" ? "Printable questionnaire opened." : "Printable questionnaire downloaded.");
  }

  function handleContinueToReview() {
    if (isVendorEnded || actionsBlocked) return;
    onContinueToReview({
      questionnaire: vm.attachedDocument,
      findings: vm.selectedFindings,
    });
  }

  const showHighTierNote = Boolean(
    vm.data
    && vm.data.reviewMustExamineOneOf.length > 0
    && !vm.data.reviewMustExamineOneOf.includes("questionnaire"),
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

  return (
    <FormDrawer
      title={pickerOpen ? reviewDocumentPickerTitles.questionnaire : "Review questionnaire"}
      subtitle={subtitle}
      size="wide"
      controlSize="lg"
      formRef={formRef}
      onClose={pickerOpen ? () => setPickerOpen(false) : onClose}
      onSubmit={pickerOpen ? confirmDocument : (vm.phase === "ready" && !isVendorEnded ? handleContinueToReview : undefined)}
      submitLabel={pickerOpen ? "Use this version" : "Continue to review"}
      cancelLabel={pickerOpen || (vm.phase === "ready" && !isVendorEnded) ? "Cancel" : "Close"}
      isSubmitting={false}
      isSubmitDisabled={pickerOpen ? !documentPicker.selectedChoice : (vm.phase !== "ready" || actionsBlocked)}
      isDirty={pickerOpen ? documentPicker.isDirty : vm.isDirty}
      disabledReason={pickerOpen ? documentPicker.disabledReason : (vm.phase === "ready" ? staleReason : undefined)}
    >
      <VisuallyHidden as="div" role="status" aria-live="polite" aria-atomic="true" aria-label="Questionnaire updates">
        {liveAnnouncement}
      </VisuallyHidden>
      {pickerOpen ? (
        <VendorDocumentPickerFields picker={documentPicker} containerRef={pickerRef} />
      ) : vm.phase === "loading" ? (
        <RegionSkeleton label="Loading review questionnaire" rows={5} />
      ) : vm.phase === "tier_required" ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title="Tier required"
          description="Answer the vendor's tier questions first."
          actions={!isVendorEnded ? <Button label="Answer tier questions" variant="secondary" onClick={onAnswerTier} /> : undefined}
        />
      ) : vm.phase === "missing" ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title="Vendor not found"
          description="It may not exist, or it may not be shared with you."
        />
      ) : vm.phase === "failed" || !vm.data ? (
        <Banner
          status="error"
          role="alert"
          title="The review questionnaire could not be loaded."
          endContent={<Button label="Retry" variant="secondary" isLoading={vm.isFetching} onClick={vm.retry} />}
        />
      ) : (
        <ContentStack aria-busy={vm.isUpdating}>
          {vm.refreshFailed && (
            <Banner
              status="error"
              role="alert"
              title="Conditional questions could not be updated."
              endContent={<Button label="Retry" variant="secondary" isLoading={vm.isFetching} onClick={vm.retry} />}
            />
          )}
          {showHighTierNote && (
            <Text color="secondary">
              High-tier reviews still require a report or certificate.
            </Text>
          )}
          <Actions aria-label="Export questionnaire" stretchBelow="narrow">
            <Button label="Print" variant="secondary" isDisabled={actionsBlocked} onClick={handlePrint} />
            <Button label="Export CSV" variant="secondary" isDisabled={actionsBlocked} onClick={handleExportCsv} />
            <Button label="Export JSON" variant="secondary" isDisabled={actionsBlocked} onClick={handleExportJson} />
          </Actions>
          {!isVendorEnded && (
            <DocumentField
              id={QUESTIONNAIRE_DOCUMENT_FIELD_ID}
              label="Completed questionnaire"
              value={vm.attachedDocument}
              isDisabled={false}
              onChoose={() => setPickerOpen(true)}
              onClear={() => vm.setAttachedDocument(null)}
            />
          )}
          {domainOptions.length > 2 && (
            <Selector
              label="Domain"
              value={vm.activeDomain}
              options={domainOptions}
              onChange={(next) => vm.setSelectedDomain(next || "all")}
            />
          )}
          {vm.triggeredRules.length > 0 && (
            <>
              <Divider />
              <ContentStack as="section" aria-label="Triggered finding rules">
                <InlineRow justify="between">
                  <Heading level={3} accessibilityLevel={2}>Triggered finding rules</Heading>
                  {!isVendorEnded && (
                    <Text type="supporting" color="secondary" hasTabularNumbers>
                      {vm.selectedFindings.length} of {vm.triggeredRules.length} selected
                    </Text>
                  )}
                </InlineRow>
                <DividerRows aria-label="Triggered finding rules">
                  {vm.triggeredRules.map((rule) => (
                    <DividerRow key={rule.questionId}>
                      <TightStack>
                        <StatusMark form="attention" label={`${rule.questionId}: ${rule.questionText}`} detail={rule.answerDisplay} />
                        <Text color="secondary">{rule.findingTrigger}</Text>
                        {!isVendorEnded && (
                          <CheckboxInput
                            label={`Include ${rule.questionId} as review finding`}
                            value={vm.isRuleIncluded(rule.questionId)}
                            onChange={() => vm.toggleRuleIncluded(rule.questionId)}
                          />
                        )}
                      </TightStack>
                    </DividerRow>
                  ))}
                </DividerRows>
              </ContentStack>
            </>
          )}
          {vm.visibleDomains.map((domain) => {
            const questions = vm.questionsByDomain.get(domain.id) ?? [];
            if (questions.length === 0) return null;
            return (
              <ContentStack key={domain.id} as="section" aria-label={domain.title}>
                <Divider />
                <InlineRow justify="between">
                  <Heading level={3} accessibilityLevel={2}>{domain.title}</Heading>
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
      )}
    </FormDrawer>
  );
}
