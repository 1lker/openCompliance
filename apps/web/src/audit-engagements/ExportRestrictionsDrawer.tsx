import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { restrictedExportClassLabel } from "./helpers";
import { updateAuditEngagementExportRestrictions } from "./transport";
import { EngagementApiError, type AuditEngagement, type RestrictedExportClass } from "./types";

const MAX_REASON_CHARS = TEXT_MAX;
const EXPORT_CLASSES: readonly RestrictedExportClass[] = ["document_versions", "check_receipts"];

function sameClasses(a: readonly RestrictedExportClass[], b: readonly RestrictedExportClass[]): boolean {
  if (a.length !== b.length) return false;
  const sortedA = [...a].sort();
  const sortedB = [...b].sort();
  return sortedA.every((value, index) => value === sortedB[index]);
}

export function ExportRestrictionsDrawer({
  isOpen,
  access,
  engagement,
  onClose,
  onSaved,
  onAuthFailure,
}: {
  isOpen: boolean;
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  onClose: () => void;
  onSaved: (restrictedExportClasses: RestrictedExportClass[]) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const initialClasses = engagement.restrictedExportClasses ?? [];
  const [classes, setClasses] = useState<RestrictedExportClass[]>(initialClasses);
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setClasses(engagement.restrictedExportClasses ?? []);
    setReason("");
    setSubmitted(false);
    setError("");
  }, [isOpen, engagement.id, engagement.restrictedExportClasses]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  const trimmedReason = reason.trim();
  const reasonError = !trimmedReason
    ? "Enter a reason for updating export restrictions."
    : codePointLength(trimmedReason) > MAX_REASON_CHARS
      ? `Use up to ${MAX_REASON_CHARS.toLocaleString("en")} characters.`
      : "";

  const isDirty = !sameClasses(classes, initialClasses) || trimmedReason !== "";

  async function submit() {
    setSubmitted(true);
    if (busy || reasonError) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    try {
      const response = await updateAuditEngagementExportRestrictions(
        engagement.id,
        { workspaceId: access.workspaceId, memberId: access.memberId },
        classes,
        trimmedReason,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      onSaved(response.restrictedExportClasses);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (failure instanceof EngagementApiError && failure.code === "engagement_closed") {
        setError("Export restrictions cannot be changed after an engagement is completed or revoked.");
      } else {
        setError("Export restrictions could not be saved. Try again.");
      }
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Edit export restrictions"
      subtitle={engagement.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Save export restrictions"
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={submitted && reasonError ? reasonError : undefined}
      error={error || undefined}
    >
      <CheckboxList
        label="Restrict to redacted derivatives"
        description="Selected record types are served and exported as redacted derivatives only. Unredacted originals are refused for reviewers."
        value={classes}
        onChange={(values) => setClasses(values as RestrictedExportClass[])}
        isDisabled={busy}
      >
        {EXPORT_CLASSES.map((item) => (
          <CheckboxListItem key={item} value={item} label={restrictedExportClassLabel(item)} />
        ))}
      </CheckboxList>

      <TextArea
        label="Reason"
        description="Recorded in Activity with your name and timestamp."
        value={reason}
        onChange={setReason}
        rows={3}
        maxLength={MAX_REASON_CHARS}
        status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
        isDisabled={busy}
      />
    </FormDrawer>
  );
}
