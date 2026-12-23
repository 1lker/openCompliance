import { formatCount } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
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


export default function SoaApproveDialog({
  access,
  version: current,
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
  const { t } = useTranslation("incidents-actions-registers");
  // The page reads the draft again while the dialog is open; the approval stays on the version it was opened with.
  const [version] = useState(current);
  // The server also counts everyone who edited in between and refuses them, which shows the same choice.
  const isAuthor = [version.createdByMemberId, version.updatedByMemberId].includes(access.memberId);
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
          t("youWroteOrEditedThisDraft"),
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
        setError(t("everyExcludedAnnexAControlRequiresA", { list }));
        return;
      }
      if (code === "iso27001_soa_no_decisions") {
        resetRequestId();
        setError(t("recordAnExclusionOrAnImplementationStatus"));
        return;
      }
      if (code === "revision_changed") {
        resetRequestId();
        setRevisionConflict(true);
        setError(t("thisDraftChangedSinceYouOpenedIt"));
        return;
      }
      if (code === "iso27001_soa_not_draft") {
        setError(t("thisStatementOfApplicabilityVersionIsAlready"));
        return;
      }
      if (code === "request_id_reused") {
        resetRequestId();
        setError(t("thisApprovalRequestConflictedWithAPrevious"));
        return;
      }
      setError(t("couldNotApproveThisStatementOfApplicability"));
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      title={t("approveStatementOfApplicabilityV", { versionNumber: formatCount(version.versionNumber) })}
      subtitle={t("freezesRevisionAndAll93AnnexA", { revision: formatCount(version.revision) })}
      isOpen
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel={t("approveVersion")}
      isSubmitting={busy}
      error={revisionConflict ? undefined : error || undefined}
      disabledReason={
        noteTooLong
          ? t("keepTheApprovalNoteWithinCharacters", { limit: formatCount(TEXT_MAX) })
          : !hasDecision
            ? t("recordAnExclusionOrAnImplementationStatus")
            : undefined
      }
    >
      {revisionConflict && (
        <Notice
          status="error"
          title={t("draftChangedSinceYouOpenedIt")}
          description={error}
          action={(
            <Button
              label={t("reloadDraft")}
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
          title={t("excludedControlLacksAJustification", { count: version.missingJustificationCount, missingJustificationCount: formatCount(version.missingJustificationCount) })}
          description={t("approvalWillBeRefusedUntilEveryExcluded")}
        />
      )}

      <Facts placement="stack">
        <MetadataListItem label={t("title")}>{version.title}</MetadataListItem>
        <MetadataListItem label={t("controls")}>
          <Text hasTabularNumbers>
            {t("applicabilityTotals", { included: formatCount(version.applicableCount), excluded: formatCount(version.excludedCount) })}</Text>
        </MetadataListItem>
        <MetadataListItem label={t("implementationStatusRecorded")}>
          <Text hasTabularNumbers>
            {t("recordedTotal", { recorded: formatCount(statusRecordedCount), included: formatCount(version.applicableCount) })}</Text>
        </MetadataListItem>
        <MetadataListItem label={t("missingJustifications")}>
          <Text hasTabularNumbers>{formatCount(version.missingJustificationCount)}</Text>
        </MetadataListItem>
      </Facts>

      <TextArea
        label={t("approvalNote")}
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
        status={noteTooLong ? { type: "error", message: t("keepTheNoteWithinCharacters", { limit: formatCount(TEXT_MAX) }) } : undefined}
      />

      {(isAuthor || needsSingleOperator) && (
        <CheckboxInput
          label={t("approveWithoutAnIndependentApprover")}
          description={t("singleOperatorDraft")}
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
