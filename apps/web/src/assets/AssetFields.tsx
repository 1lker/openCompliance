import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { useCallback, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listScopeEntries, scopeKinds } from "../program-scope/transport";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { MAX_TAGS, normalizeTags, tagProblem, type AssetDetail } from "./transport";

/** Tags offered before anyone types one: the kinds of data and systems a program usually separates. */
const SUGGESTED_TAGS = ["confidential", "customer data", "internal", "personal data", "production", "public"] as const;
const NO_SCOPE = "none";

/**
 * The classification tags: picked from the usual ones and those the asset has, or typed as a new one. Kept as the
 * server stores them, trimmed, lowercase and in order.
 */
export function ClassificationField({ value, onChange, isDisabled }: {
  value: readonly string[];
  onChange: (tags: string[]) => void;
  isDisabled?: boolean;
}) {
  const options = useMemo(
    () => normalizeTags([...SUGGESTED_TAGS, ...value]).map((tag) => ({ value: tag, label: tag })),
    [value],
  );
  const problem = tagProblem(value);
  return (
    <MultiSelector
      label="Classification"
      isOptional
      description={`Up to ${MAX_TAGS} tags. Type a new one to add it.`}
      hasSearch
      hasCreate
      hasClear
      value={[...value]}
      options={options}
      isDisabled={isDisabled}
      onChange={(tags) => onChange(normalizeTags(tags))}
      status={problem ? { type: "error", message: problem } : undefined}
    />
  );
}

/** The program scope entry an asset sits in, from the entries in scope today; "Not in scope" leaves it out. */
export function ScopeEntryField({ access, value, onChange, isDisabled, onAccessChange }: {
  access: WorkspaceAccess;
  value: string | null;
  onChange: (scopeEntryId: string | null) => void;
  isDisabled?: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const onAccessError = useCallback(
    (failure: unknown) => onAccessChange(failure instanceof ApiError ? failure : undefined),
    [onAccessChange],
  );
  const read = useCallback(
    (before: string | null, signal: AbortSignal) => listScopeEntries(access, before, signal),
    [access],
  );
  const entries = useScopeRecords(read, onAccessError);
  const items = entries.page?.items ?? [];
  return (
    <Selector
      label="Program scope entry"
      value={value ?? NO_SCOPE}
      isDisabled={isDisabled || entries.status === "loading"}
      options={[
        { value: NO_SCOPE, label: "Not in scope" },
        ...items.map((entry) => ({ value: entry.id, label: entry.name, description: scopeKinds[entry.kind] })),
      ]}
      onChange={(next) => onChange(next && next !== NO_SCOPE ? next : null)}
      status={entries.status === "error" ? { type: "error", message: "Scope entries could not be loaded." } : undefined}
    />
  );
}

/** What a write does, for the words its failure shows. */
export type AssetWriteKind = "record" | "update" | "retire";

/** The words a failed asset write shows in its form. */
export function assetWriteMessage(error: unknown, kind: AssetWriteKind = "update", asset?: AssetDetail["asset"]): string {
  if (error instanceof ApiError) {
    if (error.status === 404 && kind === "retire") return "This asset no longer exists.";
    if (error.status === 404 && asset?.owner && !asset.owner.active) {
      return "The owner left the workspace. Choose a new owner first.";
    }
    if (error.status === 404) return "The owner or the scope entry is no longer available. Choose again.";
    if (error.status === 409 && error.code === "request_id_reused") return "This request conflicts with an earlier one. Try again.";
    if (error.status === 409) return "This asset is retired, so it can no longer change.";
    if (error.status === 400) return "Check the fields and try again.";
  }
  return "Could not save. Try again.";
}

/**
 * One write of a form: it runs once at a time, keeps one request ID across retries until the input changes, sends a
 * session or scope refusal to the session's own path, and keeps any other failure for the form to show.
 */
export function useAssetWrite(
  onAccessChange: (error?: ApiError) => void,
  { kind = "update", asset, onStale }: { kind?: AssetWriteKind; asset?: AssetDetail["asset"]; onStale?: () => void } = {},
) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestId = useRef(createRequestId());
  const controller = useRef<AbortController | null>(null);

  const run = useCallback(async (
    write: (requestId: string, signal: AbortSignal) => Promise<AssetDetail>,
    onDone: (detail: AssetDetail) => void,
  ) => {
    if (controller.current) return;
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setError("");
    try {
      const detail = await write(requestId.current, withRequestTimeout(current.signal));
      requestId.current = createRequestId();
      onDone(detail);
    } catch (failure) {
      if (current.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof ApiError && failure.status === 409) {
        requestId.current = createRequestId();
        // The asset was retired elsewhere: read it again, so the page stops offering changes.
        if (failure.code !== "request_id_reused") onStale?.();
      }
      setError(assetWriteMessage(failure, kind, asset));
    } finally {
      controller.current = null;
      setBusy(false);
    }
  }, [onAccessChange, kind, asset, onStale]);

  const reset = useCallback(() => {
    controller.current?.abort();
    controller.current = null;
    requestId.current = createRequestId();
    setBusy(false);
    setError("");
  }, []);

  return { busy, error, run, reset, clearError: () => setError("") };
}
