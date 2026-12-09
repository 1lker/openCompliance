import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { vendorReviewQuestionsQuery } from "./queries";
import {
  evaluateTriggeredFindingRules,
  extractGateAnswerParams,
  extractGateQuestionIds,
  hasAnyAnswer,
  type QuestionnaireAnswers,
  type QuestionnaireAnswerValue,
  type ReviewFindingDraft,
  type TriggeredFindingRule,
} from "./questionnaireRules";
import type { QuestionDomain, ReviewQuestion, VendorReviewQuestionsResponse } from "./transport";
import type { DocumentVersionChoice } from "./VendorDocumentPicker";

export type QuestionnairePhase = "loading" | "tier_required" | "missing" | "failed" | "ready";

/**
 * Manages loading, conditional `?answers=` re-evaluation, triggered finding rules,
 * domain filtering, and completed-document attachment for one vendor's review questionnaire.
 */
export function useVendorQuestionnaire({
  access,
  vendorId,
  todayUtc,
}: {
  access: WorkspaceAccess;
  vendorId: string;
  todayUtc: string;
}) {
  const [answers, setAnswers] = useState<QuestionnaireAnswers>({});
  const [knownGateIds, setKnownGateIds] = useState<Set<string>>(() => new Set());
  const [knownQuestions, setKnownQuestions] = useState<ReviewQuestion[]>([]);
  const [selectedDomain, setSelectedDomain] = useState<string>("all");
  const [excludedRuleIds, setExcludedRuleIds] = useState<Set<string>>(() => new Set());
  const [attachedDocument, setAttachedDocument] = useState<DocumentVersionChoice | null>(null);

  const gateAnswerParams = useMemo(
    () => extractGateAnswerParams(knownQuestions, knownGateIds, answers),
    [knownQuestions, knownGateIds, answers],
  );

  const query = useQuery({
    ...vendorReviewQuestionsQuery(access, vendorId, gateAnswerParams),
    placeholderData: (previous) => (previous?.vendorId === vendorId ? previous : undefined),
  });

  const data: VendorReviewQuestionsResponse | undefined = query.data;

  useEffect(() => {
    if (!data) return;
    setKnownQuestions((previous) => {
      if (previous.length === 0) return data.questions;
      const byId = new Map(previous.map((item) => [item.id, item]));
      let changed = false;
      for (const item of data.questions) {
        if (!byId.has(item.id)) {
          byId.set(item.id, item);
          changed = true;
        }
      }
      return changed ? [...byId.values()] : previous;
    });
    const discovered = extractGateQuestionIds(data.questions);
    if (discovered.length === 0) return;
    setKnownGateIds((previous) => {
      let changed = false;
      for (const id of discovered) {
        if (!previous.has(id)) {
          changed = true;
          break;
        }
      }
      if (!changed) return previous;
      const next = new Set(previous);
      for (const id of discovered) next.add(id);
      return next;
    });
  }, [data]);

  const setAnswer = useCallback((questionId: string, value: QuestionnaireAnswerValue) => {
    setAnswers((previous) => ({ ...previous, [questionId]: value }));
  }, []);

  const clearAnswer = useCallback((questionId: string) => {
    setAnswers((previous) => {
      if (!(questionId in previous)) return previous;
      const next = { ...previous };
      delete next[questionId];
      return next;
    });
  }, []);

  const toggleRuleIncluded = useCallback((questionId: string) => {
    setExcludedRuleIds((previous) => {
      const next = new Set(previous);
      if (next.has(questionId)) next.delete(questionId);
      else next.add(questionId);
      return next;
    });
  }, []);

  const isRuleIncluded = useCallback(
    (questionId: string) => !excludedRuleIds.has(questionId),
    [excludedRuleIds],
  );

  const retry = useCallback(() => {
    void query.refetch();
  }, [query]);

  const phase: QuestionnairePhase = useMemo(() => {
    if (query.error && isAuthError(query.error)) return "loading";
    if (query.error instanceof ApiError && query.error.status === 409 && query.error.reason === "tier_required") {
      return "tier_required";
    }
    if (query.error && isNotFoundError(query.error)) return "missing";
    if (data) return "ready";
    if (query.isError) return "failed";
    return "loading";
  }, [data, query.error, query.isError]);

  const refreshFailed = phase === "ready" && query.isError && !isAuthError(query.error);

  const triggeredRules: TriggeredFindingRule[] = useMemo(
    () => (data ? evaluateTriggeredFindingRules(data, answers, todayUtc, knownGateIds) : []),
    [data, answers, todayUtc, knownGateIds],
  );

  const triggeredById = useMemo(
    () => new Map(triggeredRules.map((rule) => [rule.questionId, rule])),
    [triggeredRules],
  );

  const selectedFindings: ReviewFindingDraft[] = useMemo(
    () => triggeredRules
      .filter((rule) => !excludedRuleIds.has(rule.questionId))
      .map((rule) => ({
        title: rule.suggestedTitle,
        description: rule.suggestedDescription,
        riskId: null,
      })),
    [triggeredRules, excludedRuleIds],
  );

  const activeDomain = useMemo(() => {
    if (!data || selectedDomain === "all") return "all";
    return data.domains.some((domain) => domain.id === selectedDomain) ? selectedDomain : "all";
  }, [data, selectedDomain]);

  const visibleDomains: QuestionDomain[] = useMemo(() => {
    if (!data) return [];
    if (activeDomain === "all") return data.domains;
    return data.domains.filter((domain) => domain.id === activeDomain);
  }, [data, activeDomain]);

  const questionsByDomain = useMemo(() => {
    const grouped = new Map<string, ReviewQuestion[]>();
    if (!data) return grouped;
    for (const question of data.questions) {
      const list = grouped.get(question.domain) ?? [];
      list.push(question);
      grouped.set(question.domain, list);
    }
    return grouped;
  }, [data]);

  const isDirty = useMemo(
    () => hasAnyAnswer(answers) || attachedDocument !== null,
    [answers, attachedDocument],
  );

  return {
    phase,
    data,
    isUpdating: query.isFetching && Boolean(data),
    refreshFailed,
    answers,
    setAnswer,
    clearAnswer,
    activeDomain,
    setSelectedDomain,
    visibleDomains,
    questionsByDomain,
    triggeredRules,
    triggeredById,
    isRuleIncluded,
    toggleRuleIncluded,
    selectedFindings,
    attachedDocument,
    setAttachedDocument,
    isDirty,
    retry,
  };
}
