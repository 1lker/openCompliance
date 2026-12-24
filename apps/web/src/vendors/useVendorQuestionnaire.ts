import { useTranslation } from "react-i18next";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { documentName } from "../shared/documentName";
import { TEXT_MAX } from "../shared/limits";
import { characterCount } from "./catalog";
import { vendorKeys, vendorQuestionnaireDraftQuery, vendorReviewQuestionsQuery } from "./queries";
import {
  evaluateTriggeredFindingRules,
  extractGateAnswerParams,
  extractGateQuestionIds,
  hasAnyAnswer,
  pruneDraftForQuestions,
  type QuestionnaireAnswers,
  type QuestionnaireAnswerValue,
  type ReviewFindingDraft,
  type TriggeredFindingRule,
} from "./questionnaireRules";
import {
  clearVendorQuestionnaireDraft,
  saveVendorQuestionnaireDraft,
  type QuestionDomain,
  type ReviewQuestion,
  type SaveVendorQuestionnaireDraftInput,
  type VendorQuestionnaireDraft,
  type VendorReviewQuestionsResponse,
} from "./transport";
import type { DocumentVersionChoice } from "../controls/DocumentVersionPicker";

export type QuestionnairePhase = "loading" | "tier_required" | "missing" | "failed" | "ready";
export type DraftSaveState = "empty" | "saving" | "saved" | "failed";

const EMPTY_GATE_IDS: ReadonlySet<string> = new Set();
const EMPTY_QUESTIONS: readonly ReviewQuestion[] = [];

interface DraftSnapshot {
  answers: QuestionnaireAnswers;
  excludedRuleIds: Set<string>;
  attachedDocument: DocumentVersionChoice | null;
}

function toDocumentChoice(draft: VendorQuestionnaireDraft | null): DocumentVersionChoice | null {
  const doc = draft?.questionnaire;
  if (!doc) return null;
  return {
    documentId: doc.documentId,
    version: doc.version,
    title: documentName(doc.title),
    ...(doc.uploadedThrough ? { uploadedThrough: doc.uploadedThrough } : {}),
  };
}

function hasSnapshotContent(snapshot: DraftSnapshot): boolean {
  return hasAnyAnswer(snapshot.answers)
    || snapshot.excludedRuleIds.size > 0
    || snapshot.attachedDocument !== null;
}

function hasTooLongAnswer(answers: Readonly<QuestionnaireAnswers>): boolean {
  return Object.values(answers).some(
    (value) => typeof value === "string" && characterCount(value.trim()) > TEXT_MAX,
  );
}

interface NormalizedDraftSaveInput extends SaveVendorQuestionnaireDraftInput {
  answers: QuestionnaireAnswers;
  excludedRuleIds: string[];
  questionnaire: { documentId: string; version: number } | null;
}

function hasSaveInputContent(input: NormalizedDraftSaveInput): boolean {
  return Object.keys(input.answers).length > 0
    || input.excludedRuleIds.length > 0
    || input.questionnaire !== null;
}

function toSaveInput(
  snapshot: DraftSnapshot,
  knownQuestions: readonly ReviewQuestion[],
): NormalizedDraftSaveInput {
  const pruned = pruneDraftForQuestions(knownQuestions, snapshot.answers, snapshot.excludedRuleIds);
  const cleanedAnswers: QuestionnaireAnswers = {};
  for (const [id, value] of Object.entries(pruned.answers)) {
    if (Array.isArray(value)) {
      if (value.length > 0) cleanedAnswers[id] = value;
    } else if (value.trim().length > 0) {
      cleanedAnswers[id] = value;
    }
  }
  return {
    answers: cleanedAnswers,
    excludedRuleIds: [...pruned.excludedRuleIds].sort(),
    questionnaire: snapshot.attachedDocument
      ? { documentId: snapshot.attachedDocument.documentId, version: snapshot.attachedDocument.version }
      : null,
  };
}

/**
 * Manages loading, server-persisted draft hydration and coalescing saves, conditional `?answers=`
 * re-evaluation, triggered finding rules, domain filtering, and completed-document attachment
 * for one vendor's review questionnaire page.
 */
export function useVendorQuestionnaire({
  access,
  vendorId,
  vendorRevision,
  enabled = true,
  isVendorEnded,
  todayUtc,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  vendorId: string;
  vendorRevision: number;
  enabled?: boolean;
  isVendorEnded: boolean;
  todayUtc: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("vendors");
  const queryClient = useQueryClient();
  const draftScope = useMemo(
    () => JSON.stringify(vendorKeys.reviewQuestionnaireDraft(access, vendorId)),
    [access, vendorId],
  );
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
  const [selectedDomain, setSelectedDomain] = useState<string | null>(null);
  const [excludedRuleIds, setExcludedRuleIds] = useState<Set<string>>(() => new Set());
  const [attachedDocument, setAttachedDocumentState] = useState<DocumentVersionChoice | null>(null);
  const [hydratedScope, setHydratedScope] = useState<string | null>(null);
  const [saveState, setSaveState] = useState<DraftSaveState>("empty");
  const [isClearingDraft, setIsClearingDraft] = useState(false);
  const [clearFailed, setClearFailed] = useState(false);
  const [endedDuringSession, setEndedDuringSession] = useState(false);
  const effectivelyEnded = isVendorEnded || endedDuringSession;

  const saveStateRef = useRef<DraftSaveState>(saveState);
  saveStateRef.current = saveState;
  const updateSaveState = useCallback((next: DraftSaveState) => {
    saveStateRef.current = next;
    setSaveState(next);
  }, []);

  const clearFailedRef = useRef(clearFailed);
  clearFailedRef.current = clearFailed;
  const updateClearFailed = useCallback((next: boolean) => {
    clearFailedRef.current = next;
    setClearFailed(next);
  }, []);

  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const accessRef = useRef(access);
  accessRef.current = access;
  const vendorIdRef = useRef(vendorId);
  vendorIdRef.current = vendorId;
  const draftScopeRef = useRef(draftScope);
  draftScopeRef.current = draftScope;
  const isVendorEndedRef = useRef(effectivelyEnded);
  isVendorEndedRef.current = effectivelyEnded;
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  const snapshotRef = useRef<DraftSnapshot>({
    answers,
    excludedRuleIds,
    attachedDocument,
  });
  snapshotRef.current = { answers, excludedRuleIds, attachedDocument };
  const knownQuestionsRef = useRef<readonly ReviewQuestion[]>(EMPTY_QUESTIONS);
  const hasKnownQuestionsRef = useRef(false);

  // Coalescing single-flight save queue: at most one PUT in flight per vendor, with no artificial delay.
  const desiredSeqRef = useRef(0);
  const savedSeqRef = useRef(0);
  const inFlightPromiseRef = useRef<Promise<boolean> | null>(null);
  const clearInFlightRef = useRef<Promise<boolean> | null>(null);
  const draftLoadBlockedRef = useRef(false);

  const prevDraftScopeRef = useRef(draftScope);
  useEffect(() => {
    if (prevDraftScopeRef.current === draftScope) return;
    prevDraftScopeRef.current = draftScope;
    setAnswers({});
    setSelectedDomain(null);
    setExcludedRuleIds(new Set());
    setAttachedDocumentState(null);
    setHydratedScope(null);
    updateSaveState("empty");
    setIsClearingDraft(false);
    updateClearFailed(false);
    setEndedDuringSession(false);
    desiredSeqRef.current = 0;
    savedSeqRef.current = 0;
    inFlightPromiseRef.current = null;
    clearInFlightRef.current = null;
  }, [draftScope, updateClearFailed, updateSaveState]);

  const draftQuery = useQuery({
    ...vendorQuestionnaireDraftQuery(access, vendorId),
    enabled,
  });

  const draftTerminalAuthOrMissing = Boolean(
    draftQuery.error && (isAuthError(draftQuery.error) || isNotFoundError(draftQuery.error)),
  );
  const draftFreshlySettled = Boolean(
    draftQuery.isSuccess
    && draftQuery.data
    && !draftQuery.isFetching
    && draftQuery.isFetchedAfterMount,
  );

  const draftRetriableErrorScopeRef = useRef<string | null>(null);
  if (draftTerminalAuthOrMissing || draftFreshlySettled) {
    draftRetriableErrorScopeRef.current = null;
  } else if (draftQuery.isError) {
    draftRetriableErrorScopeRef.current = draftScope;
  }
  const isRetryingDraftFailure = !draftTerminalAuthOrMissing
    && hydratedScope !== draftScope
    && draftQuery.isFetching
    && draftRetriableErrorScopeRef.current === draftScope;
  const draftLoadFailed = Boolean(
    hydratedScope !== draftScope
    && ((draftQuery.isError && !draftTerminalAuthOrMissing) || isRetryingDraftFailure),
  );
  draftLoadBlockedRef.current = !enabled || effectivelyEnded || hydratedScope !== draftScope;

  useEffect(() => {
    if (draftQuery.error && isAuthError(draftQuery.error)) {
      onAccessChangeRef.current(draftQuery.error);
    }
  }, [draftQuery.error]);

  // Hydrate local form state once per vendor/session scope from a settled, fresh server read
  // (including read-only hydration for ended vendors so any previously saved answers remain visible).
  useEffect(() => {
    if (!enabled || hydratedScope === draftScope) return;
    if (!draftFreshlySettled || !draftQuery.data) return;
    const saved = draftQuery.data.draft;
    const nextAnswers: QuestionnaireAnswers = saved ? { ...saved.answers } : {};
    const nextExcluded = new Set(saved?.excludedRuleIds ?? []);
    const nextDoc = toDocumentChoice(saved);
    const nextSnapshot: DraftSnapshot = {
      answers: nextAnswers,
      excludedRuleIds: nextExcluded,
      attachedDocument: nextDoc,
    };
    snapshotRef.current = nextSnapshot;
    setAnswers(nextAnswers);
    setExcludedRuleIds(nextExcluded);
    setAttachedDocumentState(nextDoc);
    updateSaveState(hasSnapshotContent(nextSnapshot) ? "saved" : "empty");
    setHydratedScope(draftScope);
  }, [enabled, draftScope, hydratedScope, draftFreshlySettled, draftQuery.data, updateSaveState]);

  const pumpSaveQueue = useCallback((): Promise<boolean> => {
    if (inFlightPromiseRef.current) {
      return inFlightPromiseRef.current;
    }
    if (isVendorEndedRef.current) {
      return Promise.resolve(true);
    }
    if (draftLoadBlockedRef.current || !hasKnownQuestionsRef.current) {
      return Promise.resolve(false);
    }
    if (hasTooLongAnswer(toSaveInput(snapshotRef.current, knownQuestionsRef.current).answers)) {
      return Promise.resolve(false);
    }
    if (savedSeqRef.current >= desiredSeqRef.current) {
      return Promise.resolve(true);
    }

    const scopeAtStart = draftScopeRef.current;
    const currentAccess = accessRef.current;
    const currentVendorId = vendorIdRef.current;

    let run: Promise<boolean> | null = null;
    run = (async (): Promise<boolean> => {
      try {
        const clearing = clearInFlightRef.current;
        if (clearing) {
          await clearing.catch(() => undefined);
        }
        while (savedSeqRef.current < desiredSeqRef.current) {
          if (draftScopeRef.current !== scopeAtStart || isVendorEndedRef.current) {
            return true;
          }
          if (!hasKnownQuestionsRef.current) {
            return false;
          }
          const targetSeq = desiredSeqRef.current;
          const payload = toSaveInput(snapshotRef.current, knownQuestionsRef.current);
          if (hasTooLongAnswer(payload.answers)) {
            return false;
          }
          const hasContent = hasSaveInputContent(payload);
          if (mountedRef.current && draftScopeRef.current === scopeAtStart) {
            updateSaveState("saving");
            updateClearFailed(false);
          }
          const saved = await saveVendorQuestionnaireDraft(currentAccess, currentVendorId, payload);
          if (mountedRef.current && draftScopeRef.current === scopeAtStart) {
            queryClient.setQueryData(vendorKeys.reviewQuestionnaireDraft(currentAccess, currentVendorId), saved);
          }
          if (draftScopeRef.current !== scopeAtStart) {
            return true;
          }
          savedSeqRef.current = targetSeq;
          if (mountedRef.current && savedSeqRef.current >= desiredSeqRef.current) {
            updateSaveState(hasContent ? "saved" : "empty");
          }
        }
        return true;
      } catch (failure) {
        if (failure instanceof ApiError && isAuthError(failure)) {
          onAccessChangeRef.current(failure);
          // The page may hold the refusal and stay (`useUnsavedText`): the answers are not saved, and can be sent again.
          if (mountedRef.current && draftScopeRef.current === scopeAtStart) updateSaveState("failed");
          return false;
        }
        if (failure instanceof ApiError && failure.status === 409 && failure.reason === "vendor_ended") {
          if (mountedRef.current && draftScopeRef.current === scopeAtStart) {
            setEndedDuringSession(true);
            updateSaveState("failed");
          }
          return false;
        }
        if (mountedRef.current && draftScopeRef.current === scopeAtStart) {
          updateSaveState("failed");
        }
        return false;
      } finally {
        if (inFlightPromiseRef.current === run) {
          inFlightPromiseRef.current = null;
        }
      }
    })();

    inFlightPromiseRef.current = run;
    return run;
  }, [queryClient, updateClearFailed, updateSaveState]);

  const enqueueSnapshot = useCallback((next: DraftSnapshot) => {
    snapshotRef.current = next;
    if (isVendorEndedRef.current || draftLoadBlockedRef.current || !hasKnownQuestionsRef.current) return;
    if (hasTooLongAnswer(toSaveInput(next, knownQuestionsRef.current).answers)) return;
    desiredSeqRef.current += 1;
    void pumpSaveQueue();
  }, [pumpSaveQueue]);

  const metaQuestions = knownMetadata.scope === revisionScope ? knownMetadata.questions : EMPTY_QUESTIONS;
  const knownGateIds = knownMetadata.scope === revisionScope ? knownMetadata.gateIds : EMPTY_GATE_IDS;

  const gateAnswerParams = useMemo(
    () => extractGateAnswerParams(metaQuestions, knownGateIds, answers),
    [metaQuestions, knownGateIds, answers],
  );

  const queryOptions = vendorReviewQuestionsQuery(access, vendorId, vendorRevision, gateAnswerParams);
  const queryKeyString = JSON.stringify(queryOptions.queryKey);
  const query = useQuery({ ...queryOptions, enabled });

  useEffect(() => {
    if (query.error && isAuthError(query.error)) {
      onAccessChangeRef.current(query.error);
    }
  }, [query.error]);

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

  const knownQuestions = useMemo(() => {
    if (!data || data.questions.length === 0) return metaQuestions;
    if (metaQuestions.length === 0) return data.questions;
    const byId = new Map(metaQuestions.map((item) => [item.id, item]));
    let changed = false;
    for (const item of data.questions) {
      if (!byId.has(item.id)) {
        byId.set(item.id, item);
        changed = true;
      }
    }
    return changed ? [...byId.values()] : metaQuestions;
  }, [metaQuestions, data]);
  const hasKnownQuestions = Boolean(data) || metaQuestions.length > 0;
  knownQuestionsRef.current = knownQuestions;
  hasKnownQuestionsRef.current = hasKnownQuestions;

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
    if (isVendorEndedRef.current) return;
    const pruned = pruneDraftForQuestions(
      knownQuestionsRef.current,
      { ...snapshotRef.current.answers, [questionId]: value },
      snapshotRef.current.excludedRuleIds,
    );
    setAnswers(pruned.answers);
    setExcludedRuleIds(pruned.excludedRuleIds);
    enqueueSnapshot({
      ...snapshotRef.current,
      answers: pruned.answers,
      excludedRuleIds: pruned.excludedRuleIds,
    });
  }, [enqueueSnapshot]);

  const clearAnswer = useCallback((questionId: string) => {
    if (isVendorEndedRef.current) return;
    if (!(questionId in snapshotRef.current.answers)) return;
    const rawNext = { ...snapshotRef.current.answers };
    delete rawNext[questionId];
    const pruned = pruneDraftForQuestions(
      knownQuestionsRef.current,
      rawNext,
      snapshotRef.current.excludedRuleIds,
    );
    setAnswers(pruned.answers);
    setExcludedRuleIds(pruned.excludedRuleIds);
    enqueueSnapshot({
      ...snapshotRef.current,
      answers: pruned.answers,
      excludedRuleIds: pruned.excludedRuleIds,
    });
  }, [enqueueSnapshot]);

  const toggleRuleIncluded = useCallback((questionId: string) => {
    if (isVendorEndedRef.current) return;
    const nextExcluded = new Set(snapshotRef.current.excludedRuleIds);
    if (nextExcluded.has(questionId)) nextExcluded.delete(questionId);
    else nextExcluded.add(questionId);
    const pruned = pruneDraftForQuestions(
      knownQuestionsRef.current,
      snapshotRef.current.answers,
      nextExcluded,
    );
    setAnswers(pruned.answers);
    setExcludedRuleIds(pruned.excludedRuleIds);
    enqueueSnapshot({
      ...snapshotRef.current,
      answers: pruned.answers,
      excludedRuleIds: pruned.excludedRuleIds,
    });
  }, [enqueueSnapshot]);

  const setAttachedDocument = useCallback((next: DocumentVersionChoice | null) => {
    if (isVendorEndedRef.current) return;
    const pruned = pruneDraftForQuestions(
      knownQuestionsRef.current,
      snapshotRef.current.answers,
      snapshotRef.current.excludedRuleIds,
    );
    setAnswers(pruned.answers);
    setExcludedRuleIds(pruned.excludedRuleIds);
    setAttachedDocumentState(next);
    enqueueSnapshot({
      ...snapshotRef.current,
      answers: pruned.answers,
      excludedRuleIds: pruned.excludedRuleIds,
      attachedDocument: next,
    });
  }, [enqueueSnapshot]);

  const isRuleIncluded = useCallback(
    (questionId: string) => !excludedRuleIds.has(questionId),
    [excludedRuleIds],
  );

  const flushDraftSave = useCallback(async (): Promise<boolean> => {
    if (isVendorEndedRef.current) return true;
    if (draftLoadBlockedRef.current || !hasKnownQuestionsRef.current) return false;
    if (hasTooLongAnswer(toSaveInput(snapshotRef.current, knownQuestionsRef.current).answers)) return false;
    if (saveStateRef.current === "failed" || clearFailedRef.current || clearInFlightRef.current) return false;
    while (inFlightPromiseRef.current || savedSeqRef.current < desiredSeqRef.current) {
      const ok = await pumpSaveQueue();
      if (!ok) return false;
    }
    return true;
  }, [pumpSaveQueue]);

  const retryDraftSave = useCallback(() => {
    if (saveStateRef.current === "saving" || clearFailedRef.current || clearInFlightRef.current) return;
    if (!hasKnownQuestionsRef.current || hasTooLongAnswer(toSaveInput(snapshotRef.current, knownQuestionsRef.current).answers)) return;
    if (savedSeqRef.current >= desiredSeqRef.current) {
      desiredSeqRef.current += 1;
    }
    void pumpSaveQueue();
  }, [pumpSaveQueue]);

  const clearDraft = useCallback((): Promise<boolean> => {
    if (clearInFlightRef.current) {
      return clearInFlightRef.current;
    }
    if (isVendorEndedRef.current) {
      return Promise.resolve(false);
    }

    const scopeAtStart = draftScopeRef.current;
    const currentAccess = accessRef.current;
    const currentVendorId = vendorIdRef.current;

    let run: Promise<boolean> | null = null;
    run = (async (): Promise<boolean> => {
      if (mountedRef.current && draftScopeRef.current === scopeAtStart) {
        setIsClearingDraft(true);
      }
      let seqAtClearStart = desiredSeqRef.current;
      try {
        // Stop any queued follow-up PUT and let a currently running PUT settle before DELETE runs.
        savedSeqRef.current = desiredSeqRef.current;
        const inFlight = inFlightPromiseRef.current;
        if (inFlight) {
          await inFlight.catch(() => undefined);
        }
        if (!mountedRef.current || draftScopeRef.current !== scopeAtStart || isVendorEndedRef.current) {
          return false;
        }
        seqAtClearStart = desiredSeqRef.current;
        savedSeqRef.current = seqAtClearStart;
        const cleared = await clearVendorQuestionnaireDraft(currentVendorId);
        if (!mountedRef.current || draftScopeRef.current !== scopeAtStart) {
          return false;
        }
        if (desiredSeqRef.current !== seqAtClearStart) {
          updateClearFailed(false);
          return false;
        }
        queryClient.setQueryData(vendorKeys.reviewQuestionnaireDraft(currentAccess, currentVendorId), cleared);
        const emptySnapshot: DraftSnapshot = {
          answers: {},
          excludedRuleIds: new Set(),
          attachedDocument: null,
        };
        snapshotRef.current = emptySnapshot;
        desiredSeqRef.current += 1;
        savedSeqRef.current = desiredSeqRef.current;
        setAnswers({});
        setExcludedRuleIds(new Set());
        setAttachedDocumentState(null);
        updateClearFailed(false);
        updateSaveState("empty");
        return true;
      } catch (failure) {
        if (failure instanceof ApiError && isAuthError(failure)) {
          onAccessChangeRef.current(failure);
          return false;
        }
        if (failure instanceof ApiError && failure.status === 409 && failure.reason === "vendor_ended") {
          if (mountedRef.current && draftScopeRef.current === scopeAtStart) {
            setEndedDuringSession(true);
          }
          return false;
        }
        if (mountedRef.current && draftScopeRef.current === scopeAtStart && desiredSeqRef.current === seqAtClearStart) {
          updateClearFailed(true);
        }
        return false;
      } finally {
        if (clearInFlightRef.current === run) {
          clearInFlightRef.current = null;
        }
        if (mountedRef.current && draftScopeRef.current === scopeAtStart) {
          setIsClearingDraft(false);
        }
      }
    })();

    clearInFlightRef.current = run;
    return run;
  }, [queryClient, updateClearFailed, updateSaveState]);

  const markReviewRecorded = useCallback(() => {
    const emptySnapshot: DraftSnapshot = {
      answers: {},
      excludedRuleIds: new Set(),
      attachedDocument: null,
    };
    snapshotRef.current = emptySnapshot;
    desiredSeqRef.current += 1;
    savedSeqRef.current = desiredSeqRef.current;
    setAnswers({});
    setExcludedRuleIds(new Set());
    setAttachedDocumentState(null);
    updateClearFailed(false);
    updateSaveState("empty");
    queryClient.removeQueries({
      queryKey: vendorKeys.reviewQuestionnaireDraft(accessRef.current, vendorIdRef.current),
      exact: true,
    });
  }, [queryClient, updateClearFailed, updateSaveState]);

  const { isFetching, refetch } = query;
  const retry = useCallback(() => {
    if (!isFetching) void refetch();
  }, [isFetching, refetch]);

  const { isFetching: isDraftFetching, refetch: refetchDraft } = draftQuery;
  const retryDraftLoad = useCallback(() => {
    if (!isDraftFetching) void refetchDraft();
  }, [isDraftFetching, refetchDraft]);

  const needsInitialDraft = enabled && hydratedScope !== draftScope;

  const phase: QuestionnairePhase = useMemo(() => {
    if ((query.error && isAuthError(query.error)) || (draftQuery.error && isAuthError(draftQuery.error))) {
      return "loading";
    }
    if (query.error instanceof ApiError && query.error.status === 409 && query.error.reason === "tier_required") {
      return "tier_required";
    }
    if ((query.error && isNotFoundError(query.error)) || (draftQuery.error && isNotFoundError(draftQuery.error))) {
      return "missing";
    }
    if (needsInitialDraft) {
      if (draftLoadFailed || hasRetriableFailure) return "failed";
      return "loading";
    }
    if (data) return "ready";
    if (hasRetriableFailure) return "failed";
    return "loading";
  }, [data, draftLoadFailed, draftQuery.error, hasRetriableFailure, needsInitialDraft, query.error]);

  const questionsLoadFailed = !data && hasRetriableFailure;
  const refreshFailed = phase === "ready" && hasRetriableFailure;

  const triggeredRules: TriggeredFindingRule[] = useMemo(
    () => (data ? evaluateTriggeredFindingRules(data, answers, todayUtc, knownGateIds, t) : []),
    [data, answers, todayUtc, knownGateIds, t],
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
    if (!data) return "all";
    if (selectedDomain === "all") return "all";
    if (selectedDomain && data.domains.some((domain) => domain.id === selectedDomain)) return selectedDomain;
    return data.domains[0]?.id ?? "all";
  }, [data, selectedDomain]);

  const visibleDomains: QuestionDomain[] = useMemo(() => {
    if (!data) return [];
    if (activeDomain === "all") return data.domains;
    return data.domains.filter((domain) => domain.id === activeDomain);
  }, [data, activeDomain]);

  const activeDomainIndex = useMemo(() => {
    if (!data || activeDomain === "all") return -1;
    return data.domains.findIndex((domain) => domain.id === activeDomain);
  }, [data, activeDomain]);

  const previousDomainId = activeDomainIndex > 0 ? data?.domains[activeDomainIndex - 1]?.id ?? null : null;
  const nextDomainId = data && activeDomainIndex >= 0 && activeDomainIndex + 1 < data.domains.length
    ? data.domains[activeDomainIndex + 1]?.id ?? null
    : null;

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

  const answeredByDomain = useMemo(() => {
    const counts = new Map<string, number>();
    if (!data) return counts;
    for (const question of data.questions) {
      const value = answers[question.id];
      if (value === undefined) continue;
      if (Array.isArray(value) ? value.length > 0 : value.trim().length > 0) {
        counts.set(question.domain, (counts.get(question.domain) ?? 0) + 1);
      }
    }
    return counts;
  }, [data, answers]);

  const answeredCount = useMemo(() => {
    if (!data) return 0;
    let count = 0;
    for (const question of data.questions) {
      const value = answers[question.id];
      if (value === undefined) continue;
      if (Array.isArray(value) ? value.length > 0 : value.trim().length > 0) count += 1;
    }
    return count;
  }, [data, answers]);

  const scopedDraft = useMemo(
    () => (hasKnownQuestions
      ? pruneDraftForQuestions(knownQuestions, answers, excludedRuleIds)
      : { answers, excludedRuleIds }),
    [hasKnownQuestions, knownQuestions, answers, excludedRuleIds],
  );

  const hasDraftContent = useMemo(
    () => hasAnyAnswer(scopedDraft.answers) || scopedDraft.excludedRuleIds.size > 0 || attachedDocument !== null,
    [scopedDraft, attachedDocument],
  );

  const hasInvalidAnswer = useMemo(
    () => hasTooLongAnswer(scopedDraft.answers),
    [scopedDraft],
  );

  const effectiveSaveState: DraftSaveState = saveState === "saved" && hasKnownQuestions && !hasDraftContent
    ? "empty"
    : saveState;

  return {
    phase,
    data,
    isFetching,
    isPlaceholderData,
    isUpdating: isFetching && Boolean(data),
    questionsLoadFailed,
    refreshFailed,
    draftLoadFailed,
    isDraftFetching,
    retryDraftLoad,
    draftSaveState: effectiveSaveState,
    draftSaveFailed: effectiveSaveState === "failed" && !clearFailed && !isClearingDraft,
    isSavingDraft: effectiveSaveState === "saving",
    hasInvalidAnswer,
    retryDraftSave,
    flushDraftSave,
    clearDraft,
    isClearingDraft,
    clearFailed,
    markReviewRecorded,
    answers,
    answeredCount,
    hasDraftContent,
    setAnswer,
    clearAnswer,
    activeDomain,
    activeDomainIndex,
    previousDomainId,
    nextDomainId,
    setSelectedDomain,
    visibleDomains,
    questionsByDomain,
    answeredByDomain,
    effectivelyEnded,
    endedDuringSession,
    triggeredRules,
    triggeredById,
    isRuleIncluded,
    toggleRuleIncluded,
    selectedFindings,
    attachedDocument,
    setAttachedDocument,
    retry,
  };
}
