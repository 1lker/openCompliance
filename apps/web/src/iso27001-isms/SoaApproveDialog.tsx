import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { Facts } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import {
  annexACodesFromError,
  approveIso27001SoaVersion,
  IndependentApproverRequiredError,
  type Iso27001SoaDetail,
  type Iso27001SoaHeader,
} from "./transport";
import { Notice } from "../ui/states";

const NO_DECISION_REASON =
  "Record an exclusion or an implementation status for at least one Annex A control before approving.";

export default function SoaApproveDialog({
  access,
  version,
  onApproved,
  onReload,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  version: Iso27001SoaHeader;
  onApproved: (detail: Iso27001SoaDetail) => void;
  onReload: () => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const isLastEditor = version.updatedByMemberId === access.memberId;
  const [approvalNote, setApprovalNote] = useState("");
  const [singleOperator, setSingleOperator] = useState(false);
  const [needsSingleOperator, setNeedsSingleOperator] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [revisionConflict, setRevisionConflict] = useState(false);
  const requestIdRef = useRef(createRequestId("soa-approve"));
  const controllerRef = useRef<AbortController | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;

  useEffect(() => {
    setBusy(false);
    return () => {
      controllerRef.current?.abort();
      controllerRef.current = null;
    };
  }, [scopeKey]);

  const trimmedApprovalNote = trimProgramText(approvalNote);
  const noteTooLong = codePointLength(trimmedApprovalNote) > TEXT_MAX;
  const statusRecordedCount = version.implementedCount + version.inProgressCount + version.notImplementedCount;
  const hasDecision = version.excludedCount + statusRecordedCount > 0;

  function resetRequestId() {
    requestIdRef.current = createRequestId("soa-approve");
  }

  async function handleSubmit() {
    if (busy || noteTooLong || !hasDecision) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    setRevisionConflict(false);
    try {
      const approved = await approveIso27001SoaVersion(
        access,
        version.id,
        {
          expectedRevision: version.revision,
          approvalNote: trimmedApprovalNote || null,
          singleOperator,
        },
        requestIdRef.current,
        controller.signal,
      );
      if (controller.signal.aborted) return;
      onApproved(approved);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof IndependentApproverRequiredError) {
        setNeedsSingleOperator(true);
        resetRequestId();
        setError(
          "You made the latest edit to this draft. Ask another approver to approve it, or confirm a single-operator approval below.",
        );
        return;
      }
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      const code = apiErrorCode(failure);
      if (code === "iso27001_soa_justification_required") {
        resetRequestId();
        const codes = annexACodesFromError(failure);
        const list = codes.length > 0 ? ` (${codes.join(", ")})` : "";
        setError(`Every excluded Annex A control requires a justification before approval${list}.`);
        return;
      }
      if (code === "iso27001_soa_no_decisions") {
        resetRequestId();
        setError(NO_DECISION_REASON);
        return;
      }
      if (code === "revision_changed") {
        resetRequestId();
        setRevisionConflict(true);
        setError("This draft changed since you opened it. Reload the draft before approving.");
        return;
      }
      if (code === "iso27001_soa_not_draft") {
        setError("This Statement of Applicability version is already approved.");
        return;
      }
      if (code === "request_id_reused") {
        resetRequestId();
        setError("This approval request conflicted with a previous attempt. Review the details and try again.");
        return;
      }
      setError("Could not approve this Statement of Applicability draft. Try again.");
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      title={`Approve Statement of Applicability v${version.versionNumber}`}
      subtitle={`Freezes revision ${version.revision} and all 93 Annex A entries as an immutable version.`}
      isOpen
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel="Approve version"
      isSubmitting={busy}
      error={revisionConflict ? undefined : error || undefined}
      disabledReason={
        noteTooLong
          ? `Keep the approval note within ${TEXT_MAX} characters.`
          : !hasDecision
            ? NO_DECISION_REASON
            : undefined
      }
    >
      {revisionConflict && (
        <Notice
          status="error"
          title="Draft changed since you opened it"
          description={error}
          action={(
            <Button
              label="Reload draft"
              variant="secondary"
              onClick={() => {
                onReload();
                onClose();
              }}
            />
          )}
        />
      )}

      {version.missingJustificationCount > 0 && (
        <Banner
          status="warning"
          title={`${version.missingJustificationCount} excluded ${version.missingJustificationCount === 1 ? "control lacks" : "controls lack"} a justification`}
          description="Approval will be refused until every excluded Annex A control has a non-empty justification."
        />
      )}

      <Facts placement="stack">
        <MetadataListItem label="Title">{version.title}</MetadataListItem>
        <MetadataListItem label="Controls">
          <Text hasTabularNumbers>
            {version.applicableCount} applicable · {version.excludedCount} excluded
          </Text>
        </MetadataListItem>
        <MetadataListItem label="Implementation status recorded">
          <Text hasTabularNumbers>
            {statusRecordedCount} of {version.applicableCount} applicable
          </Text>
        </MetadataListItem>
        <MetadataListItem label="Missing justifications">
          <Text hasTabularNumbers>{version.missingJustificationCount}</Text>
        </MetadataListItem>
      </Facts>

      <TextArea
        label="Approval note"
        value={approvalNote}
        onChange={(value) => {
          setApprovalNote(value);
          resetRequestId();
          setError("");
        }}
        rows={2}
        maxLength={TEXT_MAX}
        isOptional
        isDisabled={busy}
        status={noteTooLong ? { type: "error", message: `Keep the note within ${TEXT_MAX} characters.` } : undefined}
      />

      {(isLastEditor || needsSingleOperator) && (
        <CheckboxInput
          label="Approve without an independent approver"
          description="Record a single-operator approval because you made the latest edit to this draft."
          value={singleOperator}
          onChange={(checked) => {
            setSingleOperator(checked);
            resetRequestId();
            setError("");
          }}
          isDisabled={busy}
        />
      )}
    </FormDialog>
  );
}
