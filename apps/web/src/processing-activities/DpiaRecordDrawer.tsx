import { Banner } from "@astryxdesign/core/Banner";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useMemo, useRef, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { RetryButton } from "../privacy/PrivacyFeedback";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import {
  hasSavedChanges, mergeSavedChanges, RecordChangedError, saveOverRead, type SavedChange, type SavedField,
} from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { PageFailure } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { lacksViewCapability } from "../workspace-session/capabilities";
import {
  DpiaApproverPicker,
  DpiaRisksPicker,
  useDpiaApprovers,
  type LinkedRecordOption,
} from "./ProcessingActivityLinksPicker";
import { useCreateDpiaRecordMutation, useProcessingActivityDetailQuery } from "./queries";
import { getProcessingActivity } from "./transport";
import {
  DPIA_DECISIONS,
  DpiaApproverRefusal,
  MAX_ENGAGEMENT_SELECTIONS,
  POLICY_CONTENT_MAX,
  dpiaDecisionKeys,
  editableDpia,
  errorStatus,
  processingActivityErrorKey,
  processingActivityErrorKeys,
  type CreateDpiaRecordInput,
  type DpiaDecision,
  type DpiaRecord,
  type ProcessingActivity,
} from "./types";
import { TextLink } from "../ui/layout/TextLink";
import { PeekNotFound } from "../ui/states";

type DpiaRecordField =
  | "description"
  | "necessityAndProportionality"
  | "riskIds"
  | "residualRisk"
  | "measures"
  | "dpoAdvice"
  | "decision"
  | "approverMemberId";

type DpiaRecordErrors = Partial<Record<DpiaRecordField, string>>;

interface DpiaRecordDraft {
  description: string;
  necessityAndProportionality: string;
  riskIds: string[];
  residualRisk: string;
  measures: string;
  dpoAdvice: string;
  decision: DpiaDecision | "";
  approverMemberId: string;
  singleOperator: boolean;
}

const RECORD_FIELDS = [
  "description", "necessityAndProportionality", "riskIds", "residualRisk", "measures", "dpoAdvice", "decision",
  "approverMemberId",
] as const satisfies readonly DpiaRecordField[];

const DECISION_DESCRIPTION_KEYS: Record<DpiaDecision, string> = {
  approved: "processing.decisionHint.approved",
  approved_with_measures: "processing.decisionHint.approved_with_measures",
  consult_authority: "processing.decisionHint.consult_authority",
  rejected: "processing.decisionHint.rejected",
};

function charLen(value: string): number {
  return [...value].length;
}

function initialDraft(
  latestDpia: DpiaRecord | null | undefined,
  selfMemberId: string,
  soloOperator: boolean,
): DpiaRecordDraft {
  const existingApprover = soloOperator ? "" : (latestDpia?.approverMemberId ?? "");
  return {
    description: latestDpia?.description ?? "",
    necessityAndProportionality: latestDpia?.necessityAndProportionality ?? "",
    riskIds: latestDpia?.risks.map((risk) => risk.id) ?? [],
    residualRisk: latestDpia?.residualRisk ?? "",
    measures: latestDpia?.measures ?? "",
    dpoAdvice: latestDpia?.dpoAdvice ?? "",
    decision: latestDpia?.decision ?? "",
    approverMemberId: existingApprover && existingApprover !== selfMemberId ? existingApprover : "",
    singleOperator: false,
  };
}

function sameIdList(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((id, index) => id === right[index]);
}

function isDraftDirty(draft: DpiaRecordDraft, opened: DpiaRecordDraft): boolean {
  return (
    draft.description !== opened.description
    || draft.necessityAndProportionality !== opened.necessityAndProportionality
    || !sameIdList(draft.riskIds, opened.riskIds)
    || draft.residualRisk !== opened.residualRisk
    || draft.measures !== opened.measures
    || draft.dpoAdvice !== opened.dpoAdvice
    || draft.decision !== opened.decision
    || draft.approverMemberId !== opened.approverMemberId
    || draft.singleOperator !== opened.singleOperator
  );
}

function validateRecord(
  draft: DpiaRecordDraft,
  selfMemberId: string,
  soloOperator: boolean,
): DpiaRecordErrors {
  const errors: DpiaRecordErrors = {};
  const description = draft.description.trim();
  if (!description || description.includes("\0") || charLen(description) > POLICY_CONTENT_MAX) {
    errors.description = "processing.limits.description";
  }
  const necessity = draft.necessityAndProportionality.trim();
  if (!necessity || necessity.includes("\0") || charLen(necessity) > POLICY_CONTENT_MAX) {
    errors.necessityAndProportionality = "processing.limits.necessity";
  }
  if (draft.riskIds.length > MAX_ENGAGEMENT_SELECTIONS) {
    errors.riskIds = "processing.limits.risks";
  }
  const measures = draft.measures.trim();
  if (!measures || measures.includes("\0") || charLen(measures) > POLICY_CONTENT_MAX) {
    errors.measures = "processing.limits.measures";
  }
  const remaining = draft.residualRisk.trim();
  if (!remaining || remaining.includes("\0") || charLen(remaining) > POLICY_CONTENT_MAX) {
    errors.residualRisk = "processing.limits.risk";
  }
  const dpoAdvice = draft.dpoAdvice.trim();
  if (dpoAdvice && (dpoAdvice.includes("\0") || charLen(dpoAdvice) > POLICY_CONTENT_MAX)) {
    errors.dpoAdvice = "processing.limits.advice";
  }
  if (!draft.decision) {
    errors.decision = "processing.chooseDecision";
  }
  if (soloOperator) {
    if (!draft.singleOperator) {
      errors.approverMemberId = "processing.seekApproval";
    }
  } else {
    const approverId = draft.approverMemberId.trim();
    if (!approverId) {
      errors.approverMemberId = "processing.chooseApprover";
    } else if (approverId === selfMemberId) {
      errors.approverMemberId = processingActivityErrorKeys.independent_approver_required;
    }
  }
  return errors;
}

/**
 * Form drawer for recording a GDPR Art. 35 Data Protection Impact Assessment record
 * once screening marks a DPIA as required.
 */
function DpiaRecordDrawer({
  access,
  isOpen = true,
  activity,
  latestDpia,
  onClose,
  onSaved,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  isOpen?: boolean;
  activity: ProcessingActivity;
  latestDpia?: DpiaRecord | null;
  onClose: () => void;
  onSaved?: (saved: ProcessingActivity) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const toast = useActionToast();
  const recordMutation = useCreateDpiaRecordMutation(access);
  const needsDetail = latestDpia === undefined;
  const detailQuery = useProcessingActivityDetailQuery(
    access,
    isOpen && needsDetail ? activity.id : null,
  );

  const detailReady = !needsDetail || detailQuery.detail !== undefined;
  const resolvedActivity = detailQuery.detail?.activity ?? activity;
  // What a refused save read: newer than what the page around the form shows until that is read again.
  const [reread, setReread] = useState<DpiaRecord | null>();
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const resolvedDpia = useMemo<DpiaRecord | null>(
    () => (
      reread !== undefined
        ? reread
        : latestDpia !== undefined
          ? latestDpia
          : detailQuery.detail
            ? editableDpia(detailQuery.detail)
            : null
    ),
    [detailQuery.detail, latestDpia, reread],
  );
  const resolvedVersion = resolvedDpia?.version ?? 0;

  const resetKey = (record: DpiaRecord | null) =>
    `${resolvedActivity.id}:${record?.id ?? "new"}:${record?.version ?? 0}:${access.memberId}`;
  const formResetKey = isOpen && detailReady ? resetKey(resolvedDpia) : null;

  const approvers = useDpiaApprovers(access, isOpen && detailReady, onAccessChange);
  const soloOperator = detailReady && approvers.ready && !approvers.hasOtherOperators;

  const [draftState, setDraftState] = useState<{
    key: string | null;
    /** The version `opened` was read at: a save must not replace a newer one unseen. */
    version: number;
    opened: DpiaRecordDraft;
    draft: DpiaRecordDraft;
  }>(() => {
    const init = initialDraft(resolvedDpia, access.memberId, soloOperator);
    return { key: formResetKey, version: resolvedVersion, opened: init, draft: init };
  });
  const [errors, setErrors] = useState<DpiaRecordErrors>({});
  const [serverError, setServerError] = useState("");
  const [focusInvalidCount, setFocusInvalidCount] = useState(0);

  const formRef = useRef<HTMLFormElement>(null);
  const requestTracker = useRef<{ key: string; id: string } | null>(null);
  const submitController = useRef<AbortController | null>(null);

  const shouldSyncDraft =
    formResetKey !== null
    && draftState.key !== formResetKey
    && (draftState.key === null || !isDraftDirty(draftState.draft, draftState.opened));

  const opened = shouldSyncDraft
    ? initialDraft(resolvedDpia, access.memberId, soloOperator)
    : draftState.opened;
  const draft = shouldSyncDraft ? opened : draftState.draft;
  const openedVersion = shouldSyncDraft ? resolvedVersion : draftState.version;

  function setDraft(updater: (current: DpiaRecordDraft) => DpiaRecordDraft) {
    setDraftState((current) => {
      const syncing =
        formResetKey !== null
        && current.key !== formResetKey
        && (current.key === null || !isDraftDirty(current.draft, current.opened));
      const baseOpened = syncing
        ? initialDraft(resolvedDpia, access.memberId, soloOperator)
        : current.opened;
      const baseDraft = syncing ? baseOpened : current.draft;
      return {
        key: formResetKey ?? current.key,
        version: syncing ? resolvedVersion : current.version,
        opened: baseOpened,
        draft: updater(baseDraft),
      };
    });
  }

  useEffect(() => {
    if (!isOpen) {
      submitController.current?.abort();
      setDraftState((current) => (current.key === null ? current : { ...current, key: null }));
      setErrors({});
      setServerError("");
      setReread(undefined);
      setSavedChanges([]);
      requestTracker.current = null;
      return;
    }
    if (shouldSyncDraft) {
      const next = initialDraft(resolvedDpia, access.memberId, soloOperator);
      setDraftState({ key: formResetKey, version: resolvedVersion, opened: next, draft: next });
      setErrors({});
      setServerError("");
      requestTracker.current = null;
    }
  }, [access.memberId, formResetKey, isOpen, resolvedDpia, resolvedVersion, shouldSyncDraft, soloOperator]);

  useEffect(() => {
    if (!soloOperator) return;
    setDraftState((current) => {
      if (!current.draft.approverMemberId && !current.opened.approverMemberId) return current;
      return {
        ...current,
        opened: { ...current.opened, approverMemberId: "" },
        draft: { ...current.draft, approverMemberId: "" },
      };
    });
  }, [soloOperator]);

  useEffect(() => () => {
    submitController.current?.abort();
  }, []);

  useEffect(() => {
    if (!focusInvalidCount) return;
    const form = formRef.current;
    if (!form) return;
    const target = form.querySelector<HTMLElement>('[aria-invalid="true"]')
      ?? form.querySelector<HTMLElement>('[role="radiogroup"] input');
    target?.focus();
  }, [focusInvalidCount]);

  const knownRisks = useMemo<LinkedRecordOption[] | undefined>(
    () => resolvedDpia?.risks.map((risk) => ({ id: risk.id, label: risk.title })),
    [resolvedDpia],
  );

  const isUpdatingExisting = resolvedDpia !== null || (!detailReady && activity.dpiaStatus === "completed");
  const canOpenMembers = !lacksViewCapability(access, "members");
  // A refused save reads the record again: the form stays busy, so nothing typed meanwhile is lost.
  const [saving, setSaving] = useState(false);
  const busy = recordMutation.isPending || saving;
  const dirty = detailReady && isDraftDirty(draft, opened);

  function clearError(field: DpiaRecordField) {
    setErrors((current) => {
      if (!current[field]) return current;
      const next = { ...current };
      delete next[field];
      return next;
    });
  }

  function validateFieldOnBlur(field: DpiaRecordField, valuePresent: boolean) {
    if (!valuePresent) return;
    const found = validateRecord(draft, access.memberId, soloOperator);
    if (found[field]) {
      setErrors((current) => ({ ...current, [field]: found[field] }));
    }
  }

  /** Brings the form up to date after a refused save: what the person entered stays, and the changes are named. */
  function showSavedChanges(saved: DpiaRecord | null) {
    const text = (value: string) => value || t("processing.notSet");
    const risks = new Map([...(resolvedDpia?.risks ?? []), ...(saved?.risks ?? [])].map((risk) => [risk.id, risk.title]));
    const approver = saved?.approver;
    const shown: SavedField<DpiaRecordDraft>[] = [
      { key: "description", label: t("processing.processingDescription"), show: (values) => text(values.description) },
      { key: "necessityAndProportionality", label: t("processing.necessity"), show: (values) => text(values.necessityAndProportionality) },
      { key: "riskIds", label: t("processing.linkedRisks"), show: (values) => (values.riskIds.every((id) => risks.has(id)) ? text(values.riskIds.map((id) => risks.get(id)).join(", ")) : null) },
      { key: "measures", label: t("processing.mitigation"), show: (values) => text(values.measures) },
      { key: "residualRisk", label: t("processing.residualRisk"), show: (values) => text(values.residualRisk) },
      { key: "dpoAdvice", label: t("processing.dpoAdvice"), show: (values) => text(values.dpoAdvice) },
      { key: "decision", label: t("processing.decision"), show: (values) => (values.decision ? t(dpiaDecisionKeys[values.decision]) : text("")) },
      { key: "approverMemberId", label: t("processing.approver"), show: (values) => (!values.approverMemberId ? text("") : approver?.id === values.approverMemberId ? <Person person={approver} inline /> : null) },
    ];
    const next = initialDraft(saved, access.memberId, soloOperator);
    const merged = mergeSavedChanges(opened, next, draft, shown);
    setReread(saved);
    setDraftState({ key: resetKey(saved), version: saved?.version ?? 0, opened: next, draft: merged.draft });
    setSavedChanges(merged.changes);
  }

  async function submit() {
    if (busy || !detailReady) return;
    const found = validateRecord(draft, access.memberId, soloOperator);
    if (Object.keys(found).length > 0 || !draft.decision) {
      setErrors(found);
      setFocusInvalidCount((count) => count + 1);
      return;
    }

    setErrors({});
    setServerError("");
    setSavedChanges([]);

    const input: CreateDpiaRecordInput = {
      description: draft.description.trim(),
      necessityAndProportionality: draft.necessityAndProportionality.trim(),
      riskIds: draft.riskIds,
      residualRisk: draft.residualRisk.trim(),
      measures: draft.measures.trim(),
      dpoAdvice: draft.dpoAdvice.trim() || null,
      decision: draft.decision,
      approverMemberId: soloOperator ? access.memberId : draft.approverMemberId.trim(),
      ...(soloOperator ? { singleOperator: true } : {}),
    };

    const payloadKey = JSON.stringify({ activityId: resolvedActivity.id, input });
    if (requestTracker.current?.key !== payloadKey) {
      requestTracker.current = { key: payloadKey, id: createRequestId("dpia-record") };
    }

    const controller = new AbortController();
    submitController.current = controller;

    setSaving(true);
    try {
      const requestId = requestTracker.current.id;
      const result = await saveOverRead({
        opened: { version: openedVersion, record: resolvedDpia },
        save: (read) => recordMutation.mutateAsync({
          activityId: resolvedActivity.id,
          expectedVersion: read.version,
          input,
          requestId,
          signal: controller.signal,
        }),
        reload: async () => {
          const latest = await getProcessingActivity(access, resolvedActivity.id, withRequestTimeout(controller.signal));
          const record = editableDpia(latest);
          return { version: record?.version ?? 0, record };
        },
        changesForm: (saved) => hasSavedChanges(
          opened, initialDraft(saved.record, access.memberId, soloOperator), RECORD_FIELDS,
        ),
      });
      if (controller.signal.aborted) return;
      requestTracker.current = null;
      toast.done(t(result.record.awaitingApproval ? "approval.sent" : "processing.dpiaSaved"));
      onSaved?.(result.activity);
      onClose();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof RecordChangedError) {
        requestTracker.current = null;
        showSavedChanges((failure.saved as { record: DpiaRecord | null }).record);
        return;
      }
      if (failure instanceof ApiError && failure.code === "request_id_reused") {
        requestTracker.current = null;
      }
      if (
        failure instanceof DpiaApproverRefusal
        || (failure instanceof ApiError && failure.code === "independent_approver_required")
      ) {
        if (soloOperator) {
          approvers.refetch();
          setDraft((prev) => ({ ...prev, singleOperator: false }));
        }
        setErrors({ approverMemberId: processingActivityErrorKeys.independent_approver_required });
        setFocusInvalidCount((count) => count + 1);
        return;
      }
      setServerError(
        processingActivityErrorKey(failure, "processing.dpiaFailed"),
      );
    } finally {
      setSaving(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={isUpdatingExisting ? t("processing.updateDpiaRecord") : t("processing.recordDpia")}
      subtitle={
        resolvedDpia
          ? t("processing.saveDpiaHint", { name: resolvedActivity.name, number: formatInlineCount(resolvedDpia.version + 1) })
          : resolvedActivity.name
      }
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      cancelLabel={t("actions.cancel")}
      submitLabel={t(soloOperator ? "processing.saveDpiaRecord" : "approval.send")}
      isSubmitting={busy}
      isSubmitDisabled={!detailReady}
      isDirty={dirty}
      error={detailReady && serverError ? t(serverError) : undefined}
      onFormChange={() => {
        if (serverError) setServerError("");
      }}
      formRef={formRef}
    >
      {!detailReady ? (
        detailQuery.notFound ? (
          <PeekNotFound title={t("processing.notFound")} description={t("processing.notFoundHint")} />
        ) : detailQuery.isError ? (
          <PageFailure
            kind="load"
            title={t("processing.loadDpiaFailed")}
            description={t("processing.loadDpiaFailedHint")}
            action={<RetryButton isLoading={detailQuery.isFetching} onClick={detailQuery.refetch} />}
          />
        ) : (
          <RegionSkeleton label={t("processing.loadingDpia")} rows={4} />
        )
      ) : (
        <>
          {needsDetail && detailQuery.isError && (
            <PageFailure
              kind="refresh"
              announcement="alert"
              title={t("processing.refreshDpiaFailed")}
              description={t("processing.lastDpia")}
              action={<RetryButton isLoading={detailQuery.isFetching} onClick={detailQuery.refetch} />}
            />
          )}

          {savedChanges.length > 0 && (
            <SavedChangesNotice
              changes={savedChanges}
              lastChange={resolvedDpia ? { by: resolvedDpia.recordedBy, at: resolvedDpia.recordedAt } : undefined}
            />
          )}

          {soloOperator && (
            <Banner
              status="warning"
              collapsible={false}
              title={t("processing.noOtherOperator")}
              description={canOpenMembers ? (
                <Text as="span" type="supporting" color="inherit">
                  <Trans
                    ns="privacy"
                    i18nKey="processing.addApprover"
                    components={{ members: <TextLink href={workspaceHref("members")} type="supporting" color="inherit">{null}</TextLink> }}
                  />
                </Text>
              ) : (
                t("processing.askAdmin")
              )}
            />
          )}

          <FormSection title={t("hipaa.assessment")}>
          <TextArea
            label={t("processing.processingDescription")}
            value={draft.description}
            rows={4}
            isDisabled={busy}
            labelTooltip={t("processing.processingDescriptionHint")}
            onChange={(value) => {
              setDraft((prev) => ({ ...prev, description: value }));
              clearError("description");
            }}
            onBlur={() => validateFieldOnBlur("description", draft.description.trim().length > 0)}
            status={errorStatus(errors.description)}
          />

          <TextArea
            label={t("processing.necessity")}
            value={draft.necessityAndProportionality}
            rows={4}
            isDisabled={busy}
            labelTooltip={t("processing.necessityHint")}
            onChange={(value) => {
              setDraft((prev) => ({ ...prev, necessityAndProportionality: value }));
              clearError("necessityAndProportionality");
            }}
            onBlur={() => validateFieldOnBlur("necessityAndProportionality", draft.necessityAndProportionality.trim().length > 0)}
            status={errorStatus(errors.necessityAndProportionality)}
          />

          </FormSection>

          <FormSection title={t("processing.sectionRisksMeasures")}>
          <DpiaRisksPicker
            access={access}
            value={draft.riskIds}
            onChange={(ids) => {
              setDraft((prev) => ({ ...prev, riskIds: ids }));
              clearError("riskIds");
            }}
            knownRecords={knownRisks}
            onAuthFailure={onAccessChange}
            enabled={isOpen && detailReady}
            isOptional
            isDisabled={busy}
            status={errorStatus(errors.riskIds)}
          />

          <TextArea
            label={t("processing.mitigation")}
            value={draft.measures}
            rows={4}
            isDisabled={busy}
            labelTooltip={t("processing.mitigationHint")}
            onChange={(value) => {
              setDraft((prev) => ({ ...prev, measures: value }));
              clearError("measures");
            }}
            onBlur={() => validateFieldOnBlur("measures", draft.measures.trim().length > 0)}
            status={errorStatus(errors.measures)}
          />

          <TextArea
            label={t("processing.residualRisk")}
            labelTooltip={t("processing.residualRiskHint")}
            value={draft.residualRisk}
            rows={3}
            isDisabled={busy}
            onChange={(value) => {
              setDraft((prev) => ({ ...prev, residualRisk: value }));
              clearError("residualRisk");
            }}
            onBlur={() => validateFieldOnBlur("residualRisk", draft.residualRisk.trim().length > 0)}
            status={errorStatus(errors.residualRisk)}
          />

          </FormSection>

          <FormSection title={t("processing.decision")}>
          <TextArea
            label={t("processing.dpoAdvice")}
            isOptional
            value={draft.dpoAdvice}
            rows={3}
            isDisabled={busy}
            labelTooltip={t("processing.dpoAdviceHint")}
            onChange={(value) => {
              setDraft((prev) => ({ ...prev, dpoAdvice: value }));
              clearError("dpoAdvice");
            }}
            onBlur={() => validateFieldOnBlur("dpoAdvice", draft.dpoAdvice.trim().length > 0)}
            status={errorStatus(errors.dpoAdvice)}
          />

          <RadioList
            label={t(soloOperator ? "processing.decision" : "assessment.opening.proposedDecision")}
            value={draft.decision}
            isDisabled={busy}
            status={errorStatus(errors.decision)}
            onChange={(value) => {
              setDraft((prev) => ({ ...prev, decision: value as DpiaDecision }));
              clearError("decision");
            }}
          >
            {DPIA_DECISIONS.map((decision) => (
              <RadioListItem
                key={decision}
                value={decision}
                label={t(dpiaDecisionKeys[decision])}
                description={t(DECISION_DESCRIPTION_KEYS[decision])}
                align="first-line"
              />
            ))}
          </RadioList>

          {soloOperator ? (
            <CheckboxInput
              label={t("processing.approveAlone")}
              description={t("processing.approveAloneHint")}
              value={draft.singleOperator}
              isDisabled={busy}
              status={errorStatus(errors.approverMemberId)}
              onChange={(checked) => {
                setDraft((prev) => ({ ...prev, singleOperator: checked }));
                clearError("approverMemberId");
              }}
            />
          ) : (
            <DpiaApproverPicker
              approvers={approvers}
              label={t("processing.approver")}
              description={t("approval.approverHint")}
              value={draft.approverMemberId}
              onChange={(memberId) => {
                setDraft((prev) => ({ ...prev, approverMemberId: memberId }));
                clearError("approverMemberId");
              }}
              knownPeople={resolvedDpia && resolvedDpia.approver.id !== access.memberId ? [resolvedDpia.approver] : undefined}
              isRequired
              isDisabled={busy}
              status={errorStatus(errors.approverMemberId)}
            />
          )}
          </FormSection>
        </>
      )}
    </FormDrawer>
  );
}

export default DpiaRecordDrawer;
