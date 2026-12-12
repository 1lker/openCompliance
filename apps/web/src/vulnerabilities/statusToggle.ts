import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { useActionToast } from "../ui/feedback";
import { vulnerabilityErrorMessage } from "./labels";
import { vulnerabilityKeys } from "./queries";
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

function freshestVulnerability(
  queryClient: QueryClient,
  access: WorkspaceAccess,
  fallback: Vulnerability,
): Vulnerability {
  const detail = queryClient.getQueryData<VulnerabilityDetail>(vulnerabilityKeys.detail(access, fallback.id));
  if (detail?.vulnerability) return detail.vulnerability;
  const lists = queryClient.getQueriesData<VulnerabilityListPage>({ queryKey: vulnerabilityKeys.lists(access) });
  for (const [, page] of lists) {
    const match = page?.vulnerabilities.find((item) => item.id === fallback.id);
    if (match) return match;
  }
  return fallback;
}

function statusToastMessage(status: VulnerabilityEditableStatus): string {
  return status === "in_progress" ? "Vulnerability marked in progress." : "Vulnerability returned to open.";
}

/**
 * Immediate work-status toggle (`open` <-> `in_progress`) with an Undo toast (DESIGN.md §1.8).
 * Reads the freshest cached record before writing so concurrent edits (such as owner saves) survive Undo,
 * guards against overlapping writes per vulnerability ID, and hands auth/scope failures to the shared boundary.
 */
export function useVulnerabilityStatusToggle(
  access: WorkspaceAccess,
  onUpdated?: (vulnerability: Vulnerability) => void,
) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const { mutateAsync } = useVulnerabilityMutations(access).update;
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
        vulnerabilityErrorMessage("vulnerability_not_open", "Reopen this vulnerability before changing its status."),
        { reload: () => reload(latest.id) },
      );
      return;
    }

    inFlightRef.current.add(latest.id);
    setTogglingIds(new Set(inFlightRef.current));

    const requestId = retryRequestId ?? createRequestId();
    const input: UpdateVulnerabilityInput = {
      ...editablePayloadFrom(latest),
      status: nextStatus,
    };

    try {
      const result = await mutateAsync({
        id: latest.id,
        input,
        requestId,
        suppressToast: true,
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
      if (isAuthError(failure) || failure instanceof ControlScopeError) return;
      const code = vulnerabilityFailureCode(failure);
      if (code === "vulnerability_not_open" || code === "not_found" || isNotFoundError(failure)) {
        reload(latest.id);
        toast.failed(
          vulnerabilityErrorMessage(code, "Could not update the work status."),
          { reload: () => reload(latest.id) },
        );
        return;
      }
      const nextRetryId = code === "request_id_reused" ? createRequestId() : requestId;
      toast.failed(
        vulnerabilityErrorMessage(code, "Could not update the work status. Try again."),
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
