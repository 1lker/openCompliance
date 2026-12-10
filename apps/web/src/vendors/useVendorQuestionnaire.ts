import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { vendorKeys, vendorReviewQuestionsQuery } from "./queries";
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

const EMPTY_GATE_IDS: ReadonlySet<string> = new Set();
const EMPTY_QUESTIONS: readonly ReviewQuestion[] = [];

/**
 * Manages loading, conditional `?answers=` re-evaluation, triggered finding rules,
 * domain filtering, and completed-document attachment for one vendor's review questionnaire.
 */
export function useVendorQuestionnaire({
  access,
  vendorId,
  vendorRevision,
  todayUtc,
}: {
  access: WorkspaceAccess;
  vendorId: string;
  vendorRevision: number;
  todayUtc: string;
}) {
  const revisionScope = useMemo(
    () => JSON.stringify(vendorKeys.reviewQuestionsForRevision(access, vendorId, vendorRevision)),
    [access, vendorId, vendorRevision],
  );

  const [answers, setAnswers] = useState<QuestionnaireAnswers>({});
  const [knownMetadata, setKnownMetadata] = useState<{
    scope: string;
    questions: ReviewQuestion[];
    gateIds: Set<string>;
  }>(() => ({
    scope: revisionScope,
    questions: [],
    gateIds: new Set(),
  }));
  const [selectedDomain, setSelectedDomain] = useState<string>("all");
  const [excludedRuleIds, setExcludedRuleIds] = useState<Set<string>>(() => new Set());
  const [attachedDocument, setAttachedDocument] = useState<DocumentVersionChoice | null>(null);

  const prevScopeRef = useRef(revisionScope);
  useEffect(() => {
    if (prevScopeRef.current === revisionScope) return;
    prevScopeRef.current = revisionScope;
    setAnswers({});
    setSelectedDomain("all");
    setExcludedRuleIds(new Set());
    setAttachedDocument(null);
  }, [revisionScope]);

  const knownQuestions = knownMetadata.scope === revisionScope ? knownMetadata.questions : EMPTY_QUESTIONS;
  const knownGateIds = knownMetadata.scope === revisionScope ? knownMetadata.gateIds : EMPTY_GATE_IDS;

  const gateAnswerParams = useMemo(
    () => extractGateAnswerParams(knownQuestions, knownGateIds, answers),
    [knownQuestions, knownGateIds, answers],
  );

  const queryOptions = vendorReviewQuestionsQuery(access, vendorId, vendorRevision, gateAnswerParams);
  const queryKeyString = JSON.stringify(queryOptions.queryKey);
  const query = useQuery(queryOptions);

  const hasTerminalError = Boolean(
    query.error
    && (
      isAuthError(query.error)
      || isNotFoundError(query.error)
      || (query.error instanceof ApiError && query.error.status === 409 && query.error.reason === "tier_required")
    ),
  );

  const settledData = !hasTerminalError && query.data !== undefined && !query.isPlaceholderData && !query.isError
    ? query.data
    : undefined;

  const retriableErrorKeyRef = useRef<string | null>(null);
  if (hasTerminalError || settledData !== undefined) {
    retriableErrorKeyRef.current = null;
  } else if (query.isError) {
    retriableErrorKeyRef.current = queryKeyString;
  }

  // TanStack Query v5 resets status to "pending" (isError=false) while refetching an error with no settled data.
  // Keep the error state active during Retry so the error Banner and Retry button stay mounted, busy, and focused.
  const isRetryingFailure = !hasTerminalError
    && settledData === undefined
    && query.isFetching
    && retriableErrorKeyRef.current === queryKeyString;
  const hasRetriableFailure = (query.isError && !hasTerminalError) || isRetryingFailure;

  const keptRef = useRef<{ scope: string; data: VendorReviewQuestionsResponse } | undefined>(undefined);
  if (hasTerminalError) {
    keptRef.current = undefined;
  } else if (settledData !== undefined) {
    keptRef.current = { scope: revisionScope, data: settledData };
  }

  const keptForScope = keptRef.current?.scope === revisionScope ? keptRef.current.data : undefined;
  const data: VendorReviewQuestionsResponse | undefined = hasTerminalError
    ? undefined
    : (query.data ?? keptForScope);
  const isPlaceholderData = !hasTerminalError
    && (query.isPlaceholderData || (query.data === undefined && keptForScope !== undefined));

  useEffect(() => {
    setKnownMetadata((previous) => {
      const sameScope = previous.scope === revisionScope;
      const baseQuestions = sameScope ? previous.questions : [];
      const baseGateIds = sameScope ? previous.gateIds : new Set<string>();

      if (!settledData) {
        return sameScope ? previous : { scope: revisionScope, questions: [], gateIds: new Set() };
      }

      let nextQuestions = baseQuestions;
      if (baseQuestions.length === 0) {
        nextQuestions = settledData.questions;
      } else {
        const byId = new Map(baseQuestions.map((item) => [item.id, item]));
        let questionsChanged = false;
        for (const item of settledData.questions) {
          if (!byId.has(item.id)) {
            byId.set(item.id, item);
            questionsChanged = true;
          }
        }
        if (questionsChanged) nextQuestions = [...byId.values()];
      }

      const discovered = extractGateQuestionIds(settledData.questions);
      let nextGateIds = baseGateIds;
      if (discovered.length > 0) {
        let gatesChanged = false;
        for (const id of discovered) {
          if (!baseGateIds.has(id)) {
            gatesChanged = true;
            break;
          }
        }
        if (gatesChanged) {
          nextGateIds = new Set(baseGateIds);
          for (const id of discovered) nextGateIds.add(id);
        }
      }

      if (sameScope && nextQuestions === previous.questions && nextGateIds === previous.gateIds) {
        return previous;
      }
      return { scope: revisionScope, questions: nextQuestions, gateIds: nextGateIds };
    });
  }, [revisionScope, settledData]);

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

  const { isFetching, refetch } = query;
  const retry = useCallback(() => {
    if (!isFetching) void refetch();
  }, [isFetching, refetch]);

  const phase: QuestionnairePhase = useMemo(() => {
    if (query.error && isAuthError(query.error)) return "loading";
    if (query.error instanceof ApiError && query.error.status === 409 && query.error.reason === "tier_required") {
      return "tier_required";
    }
    if (query.error && isNotFoundError(query.error)) return "missing";
    if (data) return "ready";
    if (hasRetriableFailure) return "failed";
    return "loading";
  }, [data, hasRetriableFailure, query.error]);

  const refreshFailed = phase === "ready" && hasRetriableFailure;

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
    isFetching,
    isPlaceholderData,
    isUpdating: isFetching && Boolean(data),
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
