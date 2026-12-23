import { translate } from "../i18n/securityOperations";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { saveOverRead } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { vulnerabilityErrorMessage } from "./labels";
import { vulnerabilityKeys } from "./queries";
import { getVulnerability } from "./transport";
import type {
  UpdateVulnerabilityInput,
  Vulnerability,
  VulnerabilityDetail,
  VulnerabilityEditableStatus,
  VulnerabilityListPage,
} from "./types";
import { useVulnerabilityMutations, vulnerabilityFailureCode } from "./useVulnerabilityMutations";

/** The editable fields of a vulnerability as it was loaded, for a write that changes one of them. */
export function editablePayloadFrom(vulnerability: Vulnerability): UpdateVulnerabilityInput {
  return {
    title: vulnerability.title,
    description: vulnerability.description ?? "",
    affectedScopeId: vulnerability.affectedScopeId,
    ownerMemberId: vulnerability.ownerMemberId,
    severityScale: vulnerability.severityScale,
    cvssScore: vulnerability.cvssScore,
    cvssVector: vulnerability.cvssVector,
    references: vulnerability.references,
    status: vulnerability.status === "in_progress" ? "in_progress" : "open",
  };
}

interface FreshnessCandidate {
  vulnerability: Vulnerability;
  updatedAtMs: number;
  dataUpdatedAt: number;
  invalidated: boolean;
}

function parseUpdatedAt(value: string): number {
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : Number.NEGATIVE_INFINITY;
}

function isFresherCandidate(candidate: FreshnessCandidate, current: FreshnessCandidate): boolean {
  if (candidate.updatedAtMs !== current.updatedAtMs) {
    return candidate.updatedAtMs > current.updatedAtMs;
  }
  if (candidate.dataUpdatedAt !== current.dataUpdatedAt) {
    return candidate.dataUpdatedAt > current.dataUpdatedAt;
  }
  return !candidate.invalidated && current.invalidated;
}

function freshestVulnerability(
  queryClient: QueryClient,
  access: WorkspaceAccess,
  fallback: Vulnerability,
): Vulnerability {
  let best: FreshnessCandidate = {
    vulnerability: fallback,
    updatedAtMs: parseUpdatedAt(fallback.updatedAt),
    dataUpdatedAt: -1,
    invalidated: true,
  };

  const consider = (vulnerability: Vulnerability, dataUpdatedAt: number, invalidated: boolean) => {
    const candidate: FreshnessCandidate = {
      vulnerability,
      updatedAtMs: parseUpdatedAt(vulnerability.updatedAt),
      dataUpdatedAt,
      invalidated,
    };
    if (isFresherCandidate(candidate, best)) {
      best = candidate;
    }
  };

  const detailState = queryClient.getQueryState<VulnerabilityDetail>(vulnerabilityKeys.detail(access, fallback.id));
  if (detailState?.data?.vulnerability) {
    consider(detailState.data.vulnerability, detailState.dataUpdatedAt, detailState.isInvalidated);
  }

  for (const entry of queryClient.getQueryCache().findAll({ queryKey: vulnerabilityKeys.lists(access) })) {
    const page = entry.state.data as VulnerabilityListPage | undefined;
    const match = page?.vulnerabilities.find((item) => item.id === fallback.id);
    if (match) {
      consider(match, entry.state.dataUpdatedAt, entry.state.isInvalidated);
    }
  }

  return best.vulnerability;
}

function statusToastMessage(status: VulnerabilityEditableStatus): string {
  return status === "in_progress" ? translate("vulnerabilities.toastInProgress") : translate("vulnerabilities.toastOpen");
}

/**
 * Immediate work-status toggle (`open` <-> `in_progress`) with an Undo toast (DESIGN.md §1.8).
 * Reads the freshest cached record before writing so concurrent edits (such as owner saves) survive Undo,
 * guards against overlapping writes per vulnerability ID, hands 401/403 errors to `useQuerySessionScope`,
 * and re-checks access via `onAccessChange` on `ControlScopeError`.
 */
export function useVulnerabilityStatusToggle(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  onUpdated?: (vulnerability: Vulnerability) => void,
) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const { mutateAsync } = useVulnerabilityMutations(access).update;
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;
  const onUpdatedRef = useRef(onUpdated);
  onUpdatedRef.current = onUpdated;

  const mountedRef = useRef(true);
  const inFlightRef = useRef<Set<string>>(new Set());
  const [togglingIds, setTogglingIds] = useState<ReadonlySet<string>>(() => new Set());

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const reload = useCallback((vulnerabilityId: string) => {
    void queryClient.invalidateQueries({ queryKey: vulnerabilityKeys.detail(access, vulnerabilityId), exact: true });
    void queryClient.invalidateQueries({ queryKey: vulnerabilityKeys.lists(access) });
  }, [access, queryClient]);

  const runToggle = useCallback(async (
    target: Vulnerability,
    nextStatus: VulnerabilityEditableStatus,
    options: { offerUndo: boolean; previousStatus?: VulnerabilityEditableStatus },
    retryRequestId?: string,
  ) => {
    if (!mountedRef.current || inFlightRef.current.has(target.id)) return;

    const latest = freshestVulnerability(queryClient, access, target);
    if (latest.status !== "open" && latest.status !== "in_progress") {
      reload(latest.id);
      toast.failed(
        vulnerabilityErrorMessage("vulnerability_not_open", translate("vulnerabilities.reopenForStatus")),
        { reload: () => reload(latest.id) },
      );
      return;
    }

    inFlightRef.current.add(latest.id);
    setTogglingIds(new Set(inFlightRef.current));

    const requestId = retryRequestId ?? createRequestId();

    try {
      // Only the status is this person's choice: on a newer version it goes out again with that version's other fields.
      const result = await saveOverRead({
        opened: latest,
        save: (read) => mutateAsync({
          read,
          input: { ...editablePayloadFrom(read), status: nextStatus },
          requestId,
          suppressToast: true,
        }),
        reload: async () => (
          await getVulnerability(access, latest.id, withRequestTimeout(new AbortController().signal))
        ).vulnerability,
        changesForm: () => false,
      });
      if (!mountedRef.current) return;
      onUpdatedRef.current?.(result.vulnerability);
      const message = statusToastMessage(nextStatus);
      if (options.offerUndo && options.previousStatus) {
        const revertTo = options.previousStatus;
        toast.done(message, {
          undo: () => {
            void runToggle(result.vulnerability, revertTo, { offerUndo: false });
          },
        });
      } else {
        toast.done(message);
      }
    } catch (failure) {
      if (!mountedRef.current) return;
      if (isAuthError(failure)) return;
      if (failure instanceof ControlScopeError) {
        toast.failed(
          vulnerabilityErrorMessage("session_binding_mismatch", translate("vulnerabilities.sessionChanged")),
        );
        onAccessChangeRef.current();
        return;
      }
      const code = vulnerabilityFailureCode(failure);
      if (code === "vulnerability_not_open" || code === "not_found" || isNotFoundError(failure)) {
        reload(latest.id);
        toast.failed(
          vulnerabilityErrorMessage(code, translate("vulnerabilities.statusFailed")),
          { reload: () => reload(latest.id) },
        );
        return;
      }
      const nextRetryId = code === "request_id_reused" ? createRequestId() : requestId;
      toast.failed(
        vulnerabilityErrorMessage(code, translate("vulnerabilities.retryStatus")),
        {
          retry: () => {
            void runToggle(latest, nextStatus, options, nextRetryId);
          },
        },
      );
    } finally {
      inFlightRef.current.delete(latest.id);
      if (mountedRef.current) {
        setTogglingIds(new Set(inFlightRef.current));
      }
    }
  }, [access, mutateAsync, queryClient, reload, toast]);

  const toggle = useCallback((vulnerability: Vulnerability, nextStatus: VulnerabilityEditableStatus) => {
    const previousStatus: VulnerabilityEditableStatus = nextStatus === "in_progress" ? "open" : "in_progress";
    void runToggle(vulnerability, nextStatus, { offerUndo: true, previousStatus });
  }, [runToggle]);

  const isToggling = useCallback((vulnerabilityId: string) => togglingIds.has(vulnerabilityId), [togglingIds]);

  return { toggle, isToggling };
}
