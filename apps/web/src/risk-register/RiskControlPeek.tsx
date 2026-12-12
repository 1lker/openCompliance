import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import ControlPeek from "../controls/ControlPeek";
import { ControlScopeError, listControlRevisions } from "../controls/transport";
import { controlRegisterKeys, type PeekedControlState } from "../controls/useControlRegister";
import { isProgramRecordId } from "../program-scope/transport";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";

/**
 * Shared Control peek rendered over a risk record page when an operator clicks a linked control
 * in Treatment controls or Treatment plan items (DESIGN.md 1.2).
 */
export default function RiskControlPeek({
  access,
  controlId,
  revision,
  originLabel,
  onAccessError,
  onClose,
}: {
  access: WorkspaceAccess;
  controlId: string;
  revision?: number;
  originLabel?: string;
  onAccessError: (failure: unknown) => void;
  onClose: () => void;
}) {
  const validId = isProgramRecordId(controlId);
  const query = useQuery({
    queryKey: controlRegisterKeys.peek(access, controlId),
    enabled: validId,
    queryFn: ({ signal }) => listControlRevisions(access, controlId, null, withRequestTimeout(signal)),
    retry: false,
  });

  useEffect(() => {
    if (query.error instanceof ControlScopeError || isAuthError(query.error)) {
      onAccessError(query.error);
    }
  }, [onAccessError, query.error]);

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
      revision={revision}
      originLabel={originLabel}
      focusKey={controlId}
      onClose={onClose}
    />
  );
}
