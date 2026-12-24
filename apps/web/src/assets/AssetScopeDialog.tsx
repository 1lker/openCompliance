import { useRef, useState, type RefObject } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { ControlScopeError } from "../controls/transport";
import type { OwnerBatchOutcome } from "../controls/ownerBatchTransport";
import { notConfirmedMessage, useLostAnswers } from "../data/useLostAnswers";
import { formatCount } from "../i18n/incidents-actions-registers";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { FormDialog } from "../ui/overlay/Dialogs";
import { ScopeEntryField } from "./AssetFields";
import { assignAssetScope, type AssetSkipReason } from "./transport";

/** Puts the selected assets in one scope entry, all of them or none; a retry gets the first answer again. */
export function AssetScopeDialog({ access, selectedIds, onClose, onSuccess, onUnconfirmed, onAccessChange, returnFocusFallbackRef }: {
  access: WorkspaceAccess;
  selectedIds: readonly string[];
  onClose: () => void;
  onSuccess: (outcome: OwnerBatchOutcome<AssetSkipReason>) => void;
  /** The dialog closes although the change may have been saved: the list is read again. */
  onUnconfirmed: () => void;
  onAccessChange: (error?: ApiError) => void;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const [scopeEntryId, setScopeEntryId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef(false);
  const { getRequestId, rotateRequestId } = useStableRequestId(JSON.stringify([selectedIds, scopeEntryId]));
  const { noteFailure, hasLost } = useLostAnswers();
  const { showMissing, missingStatus } = useMissingInput(scopeEntryId ? null : ["scope", t("chooseAScopeEntry")]);

  async function submit() {
    if (pending.current || !scopeEntryId) return;
    pending.current = true;
    setBusy(true);
    setError("");
    const requestId = getRequestId("asset-scope");
    try {
      const outcome = await assignAssetScope(
        access, selectedIds, scopeEntryId, requestId, withRequestTimeout(new AbortController().signal),
      );
      rotateRequestId();
      onSuccess(outcome);
    } catch (failure) {
      if (isAuthError(failure)) onAccessChange(failure);
      else if (failure instanceof ControlScopeError) onAccessChange();
      else if (failure instanceof ApiError && failure.status === 404) setError(t("assetsOrScopeUnavailable"));
      else setError(noteFailure(failure, requestId) ? notConfirmedMessage() : t("couldNotSetScope"));
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  return (
    <FormDialog
      title={t("setScope")}
      onClose={() => {
        if (hasLost()) onUnconfirmed();
        onClose();
      }}
      onSubmit={() => void submit()}
      submitLabel={t("setScopeOf", { count: selectedIds.length, number: formatCount(selectedIds.length) })}
      isSubmitting={busy}
      onMissing={showMissing}
      error={error || undefined}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      <ScopeEntryField
        access={access}
        isRequired
        value={scopeEntryId}
        onChange={(value) => {
          setScopeEntryId(value);
          setError("");
        }}
        isDisabled={busy}
        problem={missingStatus("scope")}
        onAccessChange={onAccessChange}
      />
    </FormDialog>
  );
}
