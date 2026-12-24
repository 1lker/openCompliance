import { formatCount, translate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { useCallback, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listScopeEntries } from "../program-scope/transport";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { RecordChangedError } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { MAX_TAGS, normalizeTags, tagProblem, type Asset, type AssetDetail } from "./transport";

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
  const { t } = useTranslation("incidents-actions-registers");
  const options = useMemo(
    () => normalizeTags([...SUGGESTED_TAGS, ...value]).map((tag) => ({ value: tag, label: t(`tag_${tag}`, { defaultValue: tag }) })),
    [value, t],
  );
  const problem = tagProblem(value);
  return (
    <MultiSelector
      triggerDisplay="labels"
      label={t("classification")}
      isOptional
      labelTooltip={t("upToTagsTypeANewOne", { limit: formatCount(MAX_TAGS) })}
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

/** The program scope entry an asset sits in, from the entries in scope today; "Not in scope" leaves it out. A required one names no entry until one is chosen. */
export function ScopeEntryField({ access, value, onChange, isDisabled, isRequired = false, problem, onAccessChange }: {
  access: WorkspaceAccess;
  value: string | null;
  onChange: (scopeEntryId: string | null) => void;
  isDisabled?: boolean;
  isRequired?: boolean;
  /** Why the field stops the form. */
  problem?: { type: "error"; message: string };
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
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
      label={t("programScopeEntry")}
      isRequired={isRequired}
      placeholder={isRequired ? t("scopeEntryPlaceholder") : undefined}
      value={value ?? (isRequired ? undefined : NO_SCOPE)}
      isDisabled={isDisabled || entries.status === "loading"}
      options={[
        ...(isRequired ? [] : [{ value: NO_SCOPE, label: t("notInScope") }]),
        ...items.map((entry) => ({ value: entry.id, label: entry.name, description: t(`scope_${entry.kind}`) })),
      ]}
      onChange={(next) => onChange(next && next !== NO_SCOPE ? next : null)}
      status={entries.status === "error" ? { type: "error", message: t("scopeEntriesCouldNotBeLoaded") } : problem}
    />
  );
}

/** What a write does, for the words its failure shows. */
export type AssetWriteKind = "record" | "update" | "retire" | "tests";

/** The words a failed asset write shows in its form. */
export function assetWriteMessage(error: unknown, kind: AssetWriteKind = "update"): string {
  if (error instanceof ApiError) {
    if (error.status === 404 && (kind === "retire" || kind === "tests")) return translate("thisAssetNoLongerExists");
    if (error.status === 404) return translate("theOwnerOrTheScopeEntryIs");
    if (error.status === 409 && error.code === "request_id_reused") return translate("thisRequestConflictsWithAnEarlierOne");
    if (error.status === 409 && error.code === "connector_scope_set_by_repository_selection") {
      return translate("itsScopeChangedOnTheGitHubScreen");
    }
    if (error.status === 409 && error.code === "asset_always_tested") return translate("assetTests.alwaysTested");
    if (error.status === 409) return translate("thisAssetIsRetiredSoItCan");
    if (error.status === 400) return translate("checkTheFieldsAndTryAgain");
  }
  return translate("couldNotSaveTryAgain");
}

/**
 * One write of a form: it runs once at a time, keeps one request ID across retries until the input changes, sends a
 * session or scope refusal to the session's own path, and keeps any other failure for the form to show.
 */
export function useAssetWrite(
  onAccessChange: (error?: ApiError) => void,
  { kind = "update", onStale, onRecordChanged }: {
    kind?: AssetWriteKind;
    onStale?: () => void;
    /** Takes the asset as it is saved now when a colleague changed the same decision meanwhile. */
    onRecordChanged?: (saved: Asset) => void;
  } = {},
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
      if (failure instanceof RecordChangedError) {
        onRecordChanged?.(failure.saved as Asset);
        return;
      }
      if (failure instanceof ApiError && failure.status === 409) {
        requestId.current = createRequestId();
        // The asset changed elsewhere (retired, or its GitHub decision moved): read it again.
        if (failure.code !== "request_id_reused") onStale?.();
      }
      setError(assetWriteMessage(failure, kind));
    } finally {
      controller.current = null;
      setBusy(false);
    }
  }, [onAccessChange, kind, onStale, onRecordChanged]);

  const reset = useCallback(() => {
    controller.current?.abort();
    controller.current = null;
    requestId.current = createRequestId();
    setBusy(false);
    setError("");
  }, []);

  return { busy, error, run, reset, clearError: () => setError("") };
}
