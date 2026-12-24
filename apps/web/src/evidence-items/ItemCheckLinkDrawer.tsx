import { evidenceText } from "../evidence/messages";
import { useTranslation } from "react-i18next";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { CheckLinkDrawer } from "../controls/CheckLinkDrawer";
import {
  listEvidenceChoices,
  previewEvidence,
  type CheckCursor,
  type CheckSummary,
  type EvidencePreview,
} from "../controls/evidenceTransport";
import { withRequestTimeout } from "../shared/timeouts";
import type { EvidenceItem, ItemCheckChoice } from "./transport";

type Choices = { checks: CheckSummary[]; nextCursor: CheckCursor | null };

const LINKABLE_CHECK_RESULTS: readonly CheckSummary["status"][] = [
  "passed",
  "failed",
  "insufficient_evidence",
];

/** Lets an operator choose a retained check revision and link it to one evidence item. */
export function ItemCheckLinkDrawer({
  isOpen,
  access,
  item,
  busy,
  error,
  onLink,
  onClearError,
  onClose,
  onAccessError,
}: {
  isOpen: boolean;
  access: WorkspaceAccess;
  item: EvidenceItem;
  busy: boolean;
  error: string;
  onLink: (choice: ItemCheckChoice) => void;
  onClearError?: () => void;
  onClose: () => void;
  onAccessError: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [stage, setStage] = useState<"choose" | "confirm">("choose");
  const [choices, setChoices] = useState<Choices>();
  const [search, setSearch] = useState("");
  const [preview, setPreview] = useState<EvidencePreview>();
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const interaction = useRef<AbortController | null>(null);

  const loadChoices = useCallback(async (cursor: CheckCursor | null, text: string, keepsListed = false) => {
    interaction.current?.abort();
    const controller = new AbortController();
    interaction.current = controller;
    const { signal } = controller;
    setLoading(true);
    setLoadError("");
    if (!cursor && !keepsListed) setChoices(undefined);
    try {
      const next = await listEvidenceChoices(
        access,
        cursor,
        text,
        withRequestTimeout(signal),
        LINKABLE_CHECK_RESULTS,
      );
      if (signal.aborted) return;
      setChoices((previous) => (cursor && previous ? {
        checks: [...previous.checks, ...next.checks.filter((check) => !previous.checks.some((old) => old.id === check.id))],
        nextCursor: next.nextCursor,
      } : next));
    } catch (failure) {
      // The checks listed for an earlier search are not the answer to this one.
      if (!cursor && !signal.aborted) setChoices(undefined);
      if (!signal.aborted && !onAccessError(failure)) setLoadError(t("evidence.couldNotLoadChecks"));
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }, [access, onAccessError]);

  useEffect(() => {
    if (!isOpen) return;
    setStage("choose");
    setPreview(undefined);
    setSearch("");
    void loadChoices(null, "");
    return () => interaction.current?.abort();
  }, [isOpen, loadChoices]);

  async function inspect(checkId: string) {
    interaction.current?.abort();
    const controller = new AbortController();
    interaction.current = controller;
    const { signal } = controller;
    setLoading(true);
    setLoadError("");
    onClearError?.();
    try {
      const selected = await previewEvidence(access, checkId, withRequestTimeout(signal));
      if (signal.aborted) return;
      if (selected.status === "not_applicable") {
        setLoadError(evidenceText("evidence.aNotApplicableCheckCannotCoverAn"));
        return;
      }
      setPreview(selected);
      setStage("confirm");
    } catch (failure) {
      if (!signal.aborted && !onAccessError(failure)) {
        setLoadError(evidenceText("evidence.couldNotLoadThatCheckSelectIt"));
      }
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }

  const filteredChoices = useMemo(
    () => (choices ? { ...choices, checks: choices.checks.filter((check) => check.status !== "not_applicable") } : undefined),
    [choices],
  );
  const linkedCheckIds = useMemo(() => {
    const ids = item.linkedCheckIds?.length
      ? item.linkedCheckIds
      : (item.latestCheck ? [item.latestCheck.checkId] : []);
    return ids.length > 0 ? new Set(ids) : undefined;
  }, [item.linkedCheckIds, item.latestCheck]);

  return (
    <CheckLinkDrawer
      isOpen={isOpen}
      subtitle={item.name}
      stage={stage}
      choices={filteredChoices}
      preview={preview}
      linkedCheckIds={linkedCheckIds}
      busy={busy}
      loading={loading}
      error={error || loadError || undefined}
      onSelectCheck={(checkId) => void inspect(checkId)}
      search={search}
      onSearch={(text) => {
        setSearch(text);
        void loadChoices(null, text, true);
      }}
      onLoadOlder={(cursor) => void loadChoices(cursor, search)}
      onRetryChoices={() => void loadChoices(null, search)}
      onBack={() => {
        setStage("choose");
        setPreview(undefined);
        setLoadError("");
        onClearError?.();
      }}
      onConfirm={() => {
        if (preview) onLink({ checkId: preview.id, evidenceRevisionDigest: preview.digest });
      }}
      onClose={onClose}
    />
  );
}
