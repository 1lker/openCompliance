import { formatNumber } from "../i18n";
import { evidenceText } from "./messages";
import { useTranslation } from "react-i18next";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { activityKeys } from "../activity/useWorkspaceActivity";
import { auditEngagementKeys } from "../audit-engagements/queries";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import type { RedactionRecord } from "../evidence-retention/redactionCodec";
import { RetentionScopeError } from "../evidence-retention/transport";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  CHECK_REDACTION_PRESET_FIELDS,
  checkRedactionKeys,
  createCheckRevisionRedaction,
} from "./redactionTransport";
import { FoldedRows } from "../ui/layout";

const MAX_REASON_CHARS = TEXT_MAX;

const FAILURE_MESSAGES: Record<string, string> = {
  get redaction_unchanged() { return evidenceText("evidence.noneOfTheSelectedFieldsChangedThe"); },
  get evidence_tombstoned() { return evidenceText("evidence.thisCheckRecordWasDeletedUnderRetention"); },
  get role_not_allowed() { return evidenceText("evidence.yourRoleCannotCreateRedactedCopies"); },
  get request_id_reused() { return evidenceText("evidence.thisRequestConflictsWithAnEarlierRequest"); },
  get conflict() { return evidenceText("evidence.thisRequestConflictsWithAnEarlierRequest"); },
};

function mergeFields(presets: readonly string[], customRaw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const field of presets) {
    const trimmed = field.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  for (const part of customRaw.split(/[\n,]/)) {
    const trimmed = part.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

export function CreateCheckRedactionDrawer({
  isOpen,
  access,
  checkId,
  checkTitle,
  revisionDigest,
  onClose,
  onCreated,
  onAccessChange,
}: {
  isOpen: boolean;
  access: WorkspaceAccess;
  checkId: string;
  checkTitle: string;
  revisionDigest: string;
  onClose: () => void;
  onCreated: (redaction: RedactionRecord) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [selectedPresets, setSelectedPresets] = useState<string[]>(["observations.detail"]);
  const [customFields, setCustomFields] = useState("");
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setSelectedPresets(["observations.detail"]);
    setCustomFields("");
    setReason("");
    setSubmitted(false);
    setError(null);
  }, [isOpen, checkId, revisionDigest]);

  useEffect(() => () => controller.current?.abort(), []);

  const redactedFields = mergeFields(selectedPresets, customFields);
  const trimmedReason = reason.trim();

  const fieldsProblem = redactedFields.length === 0
    ? t("evidence.selectOrEnterAtLeastOneField")
    : null;

  const reasonProblem = !trimmedReason
    ? t("evidence.enterAReasonForCreatingThisRedacted")
    : codePointLength(trimmedReason) > MAX_REASON_CHARS
      ? t("evidence.useUpToCharacters", { value: formatNumber(MAX_REASON_CHARS) })
      : null;

  const missing = fieldsProblem ?? reasonProblem;
  const isDirty = customFields.trim() !== "" || trimmedReason !== ""
    || selectedPresets.length !== 1 || selectedPresets[0] !== "observations.detail";

  const { getRequestId, rotateRequestId } = useStableRequestId(JSON.stringify([
    checkId,
    revisionDigest,
    redactedFields,
    trimmedReason,
  ]));

  async function submit() {
    setSubmitted(true);
    if (missing || busy) return;
    setBusy(true);
    setError(null);
    controller.current?.abort();
    const currentController = new AbortController();
    controller.current = currentController;
    const requestId = getRequestId("chk-redact");
    try {
      const response = await createCheckRevisionRedaction(
        access,
        checkId,
        revisionDigest,
        { redactedFields, reason: trimmedReason },
        requestId,
        currentController.signal,
      );
      if (currentController.signal.aborted) return;
      rotateRequestId();
      await Promise.all([
        queryClient.invalidateQueries({
          queryKey: checkRedactionKeys.revision(access, checkId, revisionDigest),
        }),
        queryClient.invalidateQueries({
          queryKey: auditEngagementKeys.all(access),
        }),
        queryClient.invalidateQueries({
          queryKey: activityKeys.all(access),
        }),
      ]);
      toast.done(evidenceText("evidence.redactedCopyCreated"));
      onCreated(response.redaction);
    } catch (failure) {
      if (currentController.signal.aborted) return;
      if (failure instanceof RetentionScopeError) {
        onAccessChange?.();
        return;
      }
      if (isAuthError(failure)) {
        onAccessChange?.(failure);
        return;
      }
      const code = apiErrorCode(failure);
      if (code === "request_id_reused" || code === "conflict") rotateRequestId();
      setError((code && FAILURE_MESSAGES[code]) ?? evidenceText("evidence.theRedactedCopyCouldNotBeCreated"));
    } finally {
      if (!currentController.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={t("evidence.createRedactedCopy")}
      subtitle={checkTitle}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("evidence.createRedactedCopy")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error ?? undefined}
    >
      <CheckboxList
        label={t("evidence.fieldsToHide")}
        description={t("evidence.replacedWithREDACTEDInTheCopyThe")}
        value={selectedPresets}
        onChange={setSelectedPresets}
        status={submitted && fieldsProblem ? { type: "error", message: fieldsProblem } : undefined}
        isDisabled={busy}
      >
        {CHECK_REDACTION_PRESET_FIELDS.map((field) => (
          <CheckboxListItem key={field.value} value={field.value} label={field.label} />
        ))}
      </CheckboxList>

      <FoldedRows label={t("evidence.otherFieldsToHide")}>
        <TextInput
          label={t("evidence.otherFieldsToHide")}
          isLabelHidden
          isOptional
          labelTooltip={t("evidence.fieldNamesFromTheDownloadedEvidenceSeparated")}
          value={customFields}
          onChange={setCustomFields}
          isDisabled={busy}
        />
      </FoldedRows>

      <TextArea
        label={t("evidence.reason")}
        labelTooltip={t("evidence.recordedInActivityLogAlongsideTheCopy")}
        value={reason}
        onChange={setReason}
        rows={3}
        maxLength={MAX_REASON_CHARS}
        status={submitted && reasonProblem ? { type: "error", message: reasonProblem } : undefined}
        isDisabled={busy}
      />
    </FormDrawer>
  );
}
