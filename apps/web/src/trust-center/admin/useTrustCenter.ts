import { useTranslation } from "react-i18next";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../../api";
import { i18n } from "../../i18n";
import { missingCharactersRefusal } from "../../pdf-characters/missingCharacters";
import { policyKeys } from "../../policies/queries";
import { ApiError, isAuthError } from "../../shared/apiError";
import { createRequestId } from "../../shared/requestId";
import { stopUnlessDeferred } from "../../ui/overlay/formAuthGuard";
import { publicTrustCenterKeys } from "../public/queries";
import { trustCenterKeys } from "../queries";
import {
  checkTrustCenterCustomDomain,
  loadTrustCenter,
  publishTrustCenterDocument,
  TrustCenterScopeError,
  updateTrustCenterDocument,
  updateTrustCenterSettings,
  withdrawTrustCenterDocument,
} from "../transport";
import type {
  PublishDocumentInput,
  TrustCenterDocument,
  TrustCenterOverview,
  TrustCenterSettings,
  UnprovenStatus,
  UpdatePublishedDocumentInput,
  UpdateSettingsInput,
} from "../types";
import { REVALIDATE_INTERVAL_MS } from "../../shared/queryTiming";
import { fileScanRefusal } from "../../shared/fileScan";

const translate = i18n.getFixedT(null, "trust-center");

export type TrustCenterStatus = "loading" | "ready" | "error" | "unavailable";

export interface TrustCenterFailure {
  message: string;
  changed?: true;
  /** The PDF is encrypted, so it is shared on request only as uploaded, once the operator accepts that. */
  encrypted?: true;
  /** The publication as it is saved now, when it changed since the operator read it and is still published. */
  saved?: TrustCenterDocument;
  /** The Trust Center as it is saved now, when its settings changed since the operator read them. */
  overview?: TrustCenterOverview;
}

/** A save refused because what it changes was saved meanwhile, with the answer for the dialog after it was read again. */
class ChangedMeanwhileError extends Error {
  constructor(readonly failure: TrustCenterFailure) {
    super("The Trust Center changed since the dialog opened");
    this.name = "ChangedMeanwhileError";
  }
}

/** What a change that needs no form saves, worked out from the settings as saved now; undefined when it no longer applies. */
export type SettingsChange = (settings: TrustCenterSettings) => UpdateSettingsInput | undefined;

/** How often a change that needs no form goes out again on newer settings. */
const CHANGE_ATTEMPTS = 3;

function isScopeError(error: unknown): boolean {
  return error instanceof TrustCenterScopeError || isAuthError(error);
}

function mergeDocument(existing: readonly TrustCenterDocument[], incoming: TrustCenterDocument): TrustCenterDocument[] {
  const next = existing.filter((item) => item.id !== incoming.id);
  next.push(incoming);
  next.sort((left, right) => {
    const timeDiff = Date.parse(right.publishedAt) - Date.parse(left.publishedAt);
    if (timeDiff !== 0) return timeDiff;
    return right.id.localeCompare(left.id);
  });
  return next;
}

function withDocuments(current: TrustCenterOverview, documents: TrustCenterDocument[]): TrustCenterOverview {
  let publishedCount = 0;
  let withdrawnCount = 0;
  for (const item of documents) {
    if (item.status === "published") publishedCount += 1;
    else withdrawnCount += 1;
  }
  return { ...current, documents, publishedCount, withdrawnCount };
}

/**
 * Why a PDF cannot be shared on request: each download carries a line naming its requester, and
 * the server refuses a PDF that line cannot be added to. An encrypted one may still go out as uploaded.
 */
function unstampableFailure(code: string | undefined): TrustCenterFailure | undefined {
  switch (code) {
    case "pdf_encrypted":
      return { message: translate("failure.encrypted"), encrypted: true };
    case "pdf_unreadable":
      return { message: translate("failure.unreadable") };
    case "pdf_too_large":
      return { message: translate("failure.large") };
    default:
      return undefined;
  }
}

function publishFailureMessage(error: unknown): TrustCenterFailure {
  if (error instanceof ApiError) {
    if (error.code === "document_changed") {
      return { message: i18n.t("trustCenter.publishChanged"), changed: true };
    }
    if (error.code === "pdf_insufficient_memory") {
      return { message: i18n.t("trustCenter.publishMemory") };
    }
    const unstampable = unstampableFailure(error.code);
    if (unstampable) return unstampable;
    if (error.code === "disclosure_confirmation_required") {
      return { message: translate("failure.disclosure") };
    }
    if (error.code === "document_already_published") {
      return { message: translate("failure.duplicate") };
    }
    if (error.code === "request_id_reused") {
      return { message: translate("failure.conflict") };
    }
    if (error.status === 404) {
      return { message: translate("failure.missing") };
    }
    if (error.code === "invalid_request") {
      return { message: translate("failure.details") };
    }
  }
  return { message: translate("failure.publish") };
}

function withdrawFailureMessage(error: unknown): TrustCenterFailure {
  if (error instanceof ApiError && error.status === 404) {
    return { message: translate("failure.removed"), changed: true };
  }
  // A colleague named the document as a framework's proof meanwhile: opened again, the dialog asks about it.
  if (error instanceof ApiError && error.code === "framework_status_undecided") {
    return { message: translate("failure.proofNamed"), changed: true };
  }
  return { message: translate("failure.withdraw") };
}

function updateDocumentFailureMessage(error: unknown): TrustCenterFailure {
  if (error instanceof ApiError) {
    const unstampable = unstampableFailure(error.code);
    if (unstampable) return unstampable;
    if (error.code === "disclosure_confirmation_required") {
      return { message: translate("failure.newDisclosure") };
    }
    if (error.code === "document_already_published") {
      return { message: translate("failure.duplicateVersion") };
    }
    if (error.code === "evidence_tombstoned") {
      return { message: translate("failure.retention") };
    }
    if (error.code === "document_changed") {
      return { message: translate("failure.pdf"), changed: true };
    }
    if (error.code === "revision_changed") {
      return { message: translate("failure.changedSince"), changed: true };
    }
    if (error.code === "conflict") {
      return { message: translate("failure.withdrawn"), changed: true };
    }
    if (error.status === 404) {
      return { message: translate("failure.version"), changed: true };
    }
    if (error.code === "invalid_request") {
      return { message: translate("failure.review") };
    }
  }
  return { message: translate("failure.update") };
}

function settingsFailureMessage(error: unknown): TrustCenterFailure {
  const characters = missingCharactersRefusal(error);
  if (characters) return { message: characters };
  const refused = fileScanRefusal(error);
  if (refused) return { message: refused };
  if (error instanceof ApiError && error.code === "payload_too_large") {
    return { message: translate("failure.size") };
  }
  if (error instanceof ApiError && error.code === "invalid_request") {
    return { message: translate("failure.validate") };
  }
  if (error instanceof ApiError && error.code === "framework_status_undecided") {
    return { message: translate("framework.proofNeeded") };
  }
  return { message: translate("failure.settings") };
}

/** Whether a verified address still waits for the server: for its certificate, or to be served once it has one. */
function certificateUnsettled(customDomain: TrustCenterSettings["customDomain"] | undefined): boolean {
  if (!customDomain?.verifiedAt) return false;
  return customDomain.certificate === "waiting"
    || customDomain.certificate === "wrong_address"
    || customDomain.certificate === "refused"
    || (customDomain.certificate === "ready" && !customDomain.serving);
}

/**
 * Loads the operator Trust Center overview and executes publish, withdraw, and settings mutations.
 * Keeps the last good data under a refresh failure banner, withdraws data on a scope failure, and
 * updates the exact overview query key on each mutation.
 */
export function useTrustCenter(access: WorkspaceAccess) {
  const { t } = useTranslation("trust-center");
  const queryClient = useQueryClient();
  const [unavailable, setUnavailable] = useState(false);
  const scopeSignature = JSON.stringify(trustCenterKeys.overview(access));
  const overviewKey = useMemo(() => trustCenterKeys.overview(access), [scopeSignature]);
  const pendingPublish = useRef<{ key: string; id: string; allowUnstamped?: true } | undefined>(undefined);

  const withdrawOverview = useCallback(() => {
    setUnavailable(true);
    void queryClient.cancelQueries({ queryKey: overviewKey, exact: true });
    queryClient.removeQueries({ queryKey: overviewKey, exact: true });
  }, [overviewKey, queryClient]);

  /** A refused read withdraws the Trust Center, also behind an open drawer: only a refused save is held. */
  const rejectRead = useCallback((error: unknown): boolean => {
    if (!isScopeError(error)) return false;
    withdrawOverview();
    return true;
  }, [withdrawOverview]);

  const rejectScope = useCallback((error: unknown): boolean => {
    if (!isScopeError(error)) return false;
    // The query cache already told the session of a 401 or 403. A refused save in an open drawer, such as Publish
    // document, holds the refusal with what was chosen, and the Trust Center stays.
    if (isAuthError(error)) stopUnlessDeferred(withdrawOverview);
    else withdrawOverview();
    return true;
  }, [withdrawOverview]);

  const query = useQuery({
    queryKey: overviewKey,
    queryFn: ({ signal }) => loadTrustCenter(access, signal),
    enabled: !unavailable,
    // The server gets the address's certificate on its own; read again until it says how that went.
    refetchInterval: (current) => (certificateUnsettled(current.state.data?.settings.customDomain) ? REVALIDATE_INTERVAL_MS : false),
  });

  const queryError = query.error;
  useLayoutEffect(() => {
    if (queryError) rejectRead(queryError);
  }, [queryError, rejectRead]);

  const publishMutation = useMutation({
    mutationFn: async (input: PublishDocumentInput) => {
      const key = JSON.stringify({ ...input, allowUnstamped: undefined });
      const pending = pendingPublish.current?.key === key ? pendingPublish.current : undefined;
      // A repeat after a lost answer keeps the yes already given for this file, so the server finds the same publication.
      const allowUnstamped = input.allowUnstamped ?? pending?.allowUnstamped;
      const request = { key, id: pending?.id ?? createRequestId(), allowUnstamped };
      pendingPublish.current = request;
      const controller = new AbortController();
      const document = await publishTrustCenterDocument(access, { ...input, allowUnstamped }, request.id, controller.signal);
      pendingPublish.current = undefined;
      return document;
    },
    onSuccess: (document) => {
      queryClient.setQueryData<TrustCenterOverview>(overviewKey, (current) =>
        current ? withDocuments(current, mergeDocument(current.documents, document)) : current,
      );
      void queryClient.invalidateQueries({ queryKey: overviewKey, exact: true });
    },
  });

  /**
   * Reads the Trust Center after a refused save; undefined when the read failed. It is part of the save, so the dialog
   * stays busy, and nothing is typed or closed, until the newer state is read.
   */
  const readAgain = useCallback(async (): Promise<TrustCenterOverview | undefined> => {
    const readBefore = queryClient.getQueryState(overviewKey)?.dataUpdateCount;
    await queryClient.invalidateQueries({ queryKey: overviewKey, exact: true });
    const reading = queryClient.getQueryState<TrustCenterOverview>(overviewKey);
    return reading?.dataUpdateCount === readBefore ? undefined : reading?.data;
  }, [overviewKey, queryClient]);

  const updateDocumentMutation = useMutation({
    mutationFn: async (input: UpdatePublishedDocumentInput) => {
      const controller = new AbortController();
      try {
        return await updateTrustCenterDocument(access, input, controller.signal);
      } catch (error) {
        const failure = updateDocumentFailureMessage(error);
        if (!failure.changed) throw error;
        const overview = await readAgain();
        // Without the newer state there is nothing to go on with, so the dialog keeps the text and can save again.
        if (!overview) throw new ChangedMeanwhileError({ message: translate("failure.changedSince") });
        const saved = overview.documents.find((candidate) => candidate.id === input.id);
        throw new ChangedMeanwhileError(saved?.status === "published" ? { ...failure, saved } : failure);
      }
    },
    onSuccess: (document) => {
      let slug: string | undefined;
      queryClient.setQueryData<TrustCenterOverview>(overviewKey, (current) => {
        slug = current?.settings.slug;
        return current ? withDocuments(current, mergeDocument(current.documents, document)) : current;
      });
      void queryClient.invalidateQueries({ queryKey: overviewKey, exact: true });
      if (slug) {
        void queryClient.invalidateQueries({ queryKey: publicTrustCenterKeys.bySlug(slug), exact: true });
      }
    },
  });

  const withdrawMutation = useMutation({
    mutationFn: ({ id, frameworkStatus }: { id: string; frameworkStatus?: UnprovenStatus }) => {
      const controller = new AbortController();
      return withdrawTrustCenterDocument(access, id, frameworkStatus, controller.signal);
    },
    onSuccess: (document) => {
      queryClient.setQueryData<TrustCenterOverview>(overviewKey, (current) =>
        current ? withDocuments(current, mergeDocument(current.documents, document)) : current,
      );
      void queryClient.invalidateQueries({ queryKey: overviewKey, exact: true });
    },
  });

  const settingsMutation = useMutation({
    mutationFn: async ({ read, input }: { read: TrustCenterSettings; input: UpdateSettingsInput }) => {
      const controller = new AbortController();
      try {
        return await updateTrustCenterSettings(access, read, input, controller.signal);
      } catch (error) {
        // A proof ended while the form was open: read again, so the form marks the framework.
        if (error instanceof ApiError && error.code === "framework_status_undecided") await readAgain();
        if (!(error instanceof ApiError && error.code === "revision_changed")) throw error;
        throw new ChangedMeanwhileError({ ...settingsFailureMessage(error), overview: await readAgain() });
      }
    },
    onSuccess: (settings) => {
      queryClient.setQueryData<TrustCenterOverview>(overviewKey, (current) =>
        current ? { ...current, settings } : current,
      );
      void queryClient.invalidateQueries({ queryKey: overviewKey, exact: true });
      void queryClient.invalidateQueries({ queryKey: publicTrustCenterKeys.bySlug(settings.slug), exact: true });
      // The policy register says whether visitors see each published policy.
      void queryClient.invalidateQueries({ queryKey: policyKeys.lists(access) });
    },
  });

  const domainCheckMutation = useMutation({
    mutationFn: () => {
      const controller = new AbortController();
      return checkTrustCenterCustomDomain(access, controller.signal);
    },
    onSuccess: (settings) => {
      queryClient.setQueryData<TrustCenterOverview>(overviewKey, (current) =>
        current ? { ...current, settings } : current,
      );
    },
  });

  const publish = useCallback(async (input: PublishDocumentInput): Promise<TrustCenterDocument | TrustCenterFailure> => {
    try {
      return await publishMutation.mutateAsync(input);
    } catch (error) {
      if (error instanceof ApiError && error.code === "request_id_reused") {
        pendingPublish.current = undefined;
      }
      if (rejectScope(error)) return { message: "" };
      const failure = publishFailureMessage(error);
      if (failure.changed) void queryClient.invalidateQueries({ queryKey: overviewKey, exact: true });
      return failure;
    }
  }, [overviewKey, publishMutation, queryClient, rejectScope]);

  const updateDocument = useCallback(
    async (input: UpdatePublishedDocumentInput): Promise<TrustCenterDocument | TrustCenterFailure> => {
      try {
        return await updateDocumentMutation.mutateAsync(input);
      } catch (error) {
        if (error instanceof ChangedMeanwhileError) return error.failure;
        if (rejectScope(error)) return { message: "" };
        return updateDocumentFailureMessage(error);
      }
    },
    [rejectScope, updateDocumentMutation],
  );

  const withdraw = useCallback(async (
    id: string,
    frameworkStatus?: UnprovenStatus,
  ): Promise<TrustCenterDocument | TrustCenterFailure> => {
    try {
      return await withdrawMutation.mutateAsync({ id, frameworkStatus });
    } catch (error) {
      if (rejectScope(error)) return { message: "" };
      const failure = withdrawFailureMessage(error);
      if (failure.changed) void queryClient.invalidateQueries({ queryKey: overviewKey, exact: true });
      return failure;
    }
  }, [overviewKey, queryClient, rejectScope, withdrawMutation]);

  /** Saves a form over the settings it was opened with; a refusal carries the Trust Center as it is saved now. */
  const updateSettings = useCallback(async (
    read: TrustCenterSettings,
    input: UpdateSettingsInput,
  ): Promise<TrustCenterSettings | TrustCenterFailure> => {
    try {
      return await settingsMutation.mutateAsync({ read, input });
    } catch (error) {
      if (error instanceof ChangedMeanwhileError) return error.failure;
      if (rejectScope(error)) return { message: "" };
      return settingsFailureMessage(error);
    }
  }, [rejectScope, settingsMutation]);

  /**
   * Saves a change that needs no form, such as a switch or a place in a list. When the settings changed meanwhile it is
   * worked out again on the newer ones, so it never undoes a colleague's change to another part.
   */
  const changeSettings = useCallback(async (change: SettingsChange): Promise<TrustCenterSettings | TrustCenterFailure> => {
    let settings = queryClient.getQueryData<TrustCenterOverview>(overviewKey)?.settings;
    let failure: TrustCenterFailure = { message: translate("failure.settings") };
    for (let attempt = 1; settings && attempt <= CHANGE_ATTEMPTS; attempt += 1) {
      const input = change(settings);
      if (!input) return { message: translate("failure.itemChanged"), changed: true };
      const result = await updateSettings(settings, input);
      if (!isTrustCenterFailure(result) || !result.overview) return result;
      failure = { message: result.message };
      settings = result.overview.settings;
    }
    return failure;
  }, [overviewKey, queryClient, updateSettings]);

  const checkCustomDomain = useCallback(async (): Promise<TrustCenterSettings | TrustCenterFailure> => {
    try {
      return await domainCheckMutation.mutateAsync();
    } catch (error) {
      if (rejectScope(error)) return { message: "" };
      if (error instanceof ApiError && error.code === "resolver_unavailable") {
        return { message: t("failure.dns") };
      }
      if (error instanceof ApiError && error.code === "not_found") {
        void queryClient.invalidateQueries({ queryKey: overviewKey, exact: true });
        return { message: t("failure.domain") };
      }
      if (error instanceof ApiError && error.code === "conflict") {
        return { message: t("failure.verified") };
      }
      return { message: t("failure.check") };
    }
  }, [domainCheckMutation, overviewKey, queryClient, rejectScope, t]);

  const overview = unavailable ? undefined : query.data;
  const loadedAt = query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : undefined;
  const status: TrustCenterStatus = unavailable
    ? "unavailable"
    : query.isError
      ? "error"
      : overview
        ? "ready"
        : "loading";

  return {
    overview,
    loadedAt,
    status,
    isRefreshing: query.isFetching && Boolean(overview),
    isPublishing: publishMutation.isPending,
    isUpdatingDocument: updateDocumentMutation.isPending,
    isWithdrawing: withdrawMutation.isPending,
    isUpdatingSettings: settingsMutation.isPending,
    isCheckingDomain: domainCheckMutation.isPending,
    retry: () => {
      if (!unavailable) void query.refetch();
    },
    publish,
    updateDocument,
    withdraw,
    updateSettings,
    changeSettings,
    checkCustomDomain,
  };
}

export function isTrustCenterFailure<T extends object>(result: T | TrustCenterFailure): result is TrustCenterFailure {
  return "message" in result;
}
