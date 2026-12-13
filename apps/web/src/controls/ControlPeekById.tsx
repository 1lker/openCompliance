import { useQuery } from "@tanstack/react-query";
import { useLayoutEffect, useRef } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isProgramRecordId } from "../program-scope/transport";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import ControlPeek from "./ControlPeek";
import type { ControlTab } from "./links";
import { ControlScopeError, listControlRevisions } from "./transport";
import { controlRegisterKeys, type PeekedControlState } from "./useControlRegister";

/**
 * Loads one control by ID through `controlRegisterKeys.peek` and renders the shared `ControlPeek`
 * for cross-area callers such as My work and applicability statements (DESIGN.md 1.2 & 1.3).
 */
export default function ControlPeekById({
  access,
  controlId,
  tab,
  revision,
  originLabel,
  focusKey,
  onPrevious,
  onNext,
  hasNavigation,
  onAccessChange,
  onClose,
}: {
  access: WorkspaceAccess;
  controlId: string;
  tab?: ControlTab;
  revision?: number;
  originLabel?: string;
  focusKey?: string | null;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onAccessChange?: (error?: ApiError) => void;
  onClose: () => void;
}) {
  const validId = isProgramRecordId(controlId);
  const query = useQuery({
    queryKey: controlRegisterKeys.peek(access, controlId),
    enabled: validId,
    queryFn: ({ signal }) => listControlRevisions(access, controlId, null, withRequestTimeout(signal)),
    retry: false,
  });

  const reportedScopeError = useRef<unknown>(null);
  useLayoutEffect(() => {
    if (!(query.error instanceof ControlScopeError)) {
      reportedScopeError.current = null;
      return;
    }
    if (!onAccessChange || reportedScopeError.current === query.error) return;
    reportedScopeError.current = query.error;
    onAccessChange();
  }, [onAccessChange, query.error]);

  const unavailable = query.isError && (
    query.error instanceof ControlScopeError
    || isNotFoundError(query.error)
    || isAuthError(query.error)
    || (query.error instanceof ApiError && query.error.status === 400)
  );
  const latest = !unavailable ? query.data?.revisions[0] : undefined;
  const loadedControl = latest && latest.id === controlId ? latest : undefined;

  let peekState: Exclude<PeekedControlState, { kind: "closed" }>;
  if (!validId) {
    peekState = { kind: "unavailable" };
  } else if (query.isPending && !loadedControl) {
    peekState = { kind: "loading" };
  } else if (unavailable) {
    peekState = { kind: "unavailable" };
  } else if (loadedControl) {
    peekState = {
      kind: "ready",
      control: loadedControl,
      refreshFailure: query.isError
        ? {
          loadedAt: query.dataUpdatedAt > 0 ? query.dataUpdatedAt : undefined,
          onRetry: () => void query.refetch(),
          isRetrying: query.isRefetching,
        }
        : undefined,
    };
  } else if (query.isError) {
    peekState = { kind: "error", onRetry: () => void query.refetch() };
  } else {
    peekState = { kind: "unavailable" };
  }

  return (
    <ControlPeek
      access={access}
      peek={peekState}
      tab={tab}
      revision={revision}
      originLabel={originLabel}
      focusKey={focusKey}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      onClose={onClose}
    />
  );
}
