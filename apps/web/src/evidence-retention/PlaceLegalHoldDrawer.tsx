import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount } from "../i18n/workspaceAdmin";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { DsrErasureTargetField } from "../data-subject-requests/DsrErasureTargetField";
import { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { RETENTION_RECORD_ID_MAX } from "../shared/limits";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, TightStack } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { EVIDENCE_RETENTION_CLASSES } from "./classScope";
import { focusFirstInvalidNextFrame } from "../shared/formFocus";
import { usePlaceLegalHoldMutation } from "./queries";
import {
  isRetentionScopeFailure,
  retentionErrorKey,
  RetentionScopeError,
} from "./transport";
import {
  RETENTION_REASON_MAX,
  RETENTION_TITLE_MAX,
  type EvidenceRetentionClass,
} from "./types";

type HoldScope = "class" | "record";

export function PlaceLegalHoldDrawer({
  open,
  onClose,
  access,
  defaultEvidenceClass,
  defaultRecordId,
  documentTitle,
  recordOptions,
  onPlaced,
  onAccessChange,
}: {
  open: boolean;
  onClose: () => void;
  access: WorkspaceAccess;
  defaultEvidenceClass?: EvidenceRetentionClass;
  defaultRecordId?: string;
  /** Title of the document `defaultRecordId` is a version of. */
  documentTitle?: string;
  recordOptions?: ReadonlyArray<{ value: string; label: string }>;
  onPlaced?: (holdId?: string) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const toast = useActionToast();
  const mutation = usePlaceLegalHoldMutation(access);
  const formRef = useRef<HTMLFormElement | null>(null);

  const initialClass: EvidenceRetentionClass = defaultEvidenceClass ?? "uploaded_documents";
  const initialScope: HoldScope = defaultRecordId ? "record" : "class";
  const initialRecordId = defaultRecordId ?? "";

  const [evidenceClass, setEvidenceClass] = useState<EvidenceRetentionClass>(initialClass);
  const [scope, setScope] = useState<HoldScope>(initialScope);
  const [recordId, setRecordId] = useState(initialRecordId);
  const [browsingPreset, setBrowsingPreset] = useState(false);
  const [targetWaiting, setTargetWaiting] = useState(false);
  const [title, setTitle] = useState("");
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [touched, setTouched] = useState({ recordId: false, title: false, reason: false });
  const [error, setError] = useState("");

  const trimmedRecordId = recordId.trim();
  const trimmedTitle = title.trim();
  const trimmedReason = reason.trim();

  const { getRequestId, rotateRequestId } = useStableRequestId(
    JSON.stringify([
      evidenceClass,
      scope,
      scope === "record" ? trimmedRecordId : "",
      trimmedTitle,
      trimmedReason,
    ]),
  );

  useEffect(() => {
    if (!open) return;
    setEvidenceClass(defaultEvidenceClass ?? "uploaded_documents");
    setScope(defaultRecordId ? "record" : "class");
    setRecordId(defaultRecordId ?? "");
    setBrowsingPreset(false);
    setTargetWaiting(false);
    setTitle("");
    setReason("");
    setSubmitted(false);
    setTouched({ recordId: false, title: false, reason: false });
    setError("");
    rotateRequestId();
  }, [open, defaultEvidenceClass, defaultRecordId, rotateRequestId]);

  const handleTargetAccessChange = useCallback(
    (failure?: ApiError) => {
      onAccessChange?.(failure);
    },
    [onAccessChange],
  );

  const hasPresetOptions = Boolean(recordOptions && recordOptions.length > 1 && evidenceClass === initialClass);
  const hasPresetRecord = Boolean(defaultRecordId && evidenceClass === initialClass && !browsingPreset);

  const recordIdError = scope === "record"
    ? (!trimmedRecordId
      ? (evidenceClass === "people_records"
        ? t("retention.place.chooseMember")
        : t("retention.place.chooseRecord"))
      : codePointLength(trimmedRecordId) > RETENTION_RECORD_ID_MAX
        ? t("retention.error.limit", { limit: formatInlineCount(RETENTION_RECORD_ID_MAX) })
        : null)
    : null;
  const titleError = !trimmedTitle
    ? t("retention.place.titleRequired")
    : codePointLength(trimmedTitle) > RETENTION_TITLE_MAX
      ? t("retention.error.limit", { limit: formatInlineCount(RETENTION_TITLE_MAX) })
      : null;
  const reasonError = !trimmedReason
    ? t("retention.place.reasonRequired")
    : codePointLength(trimmedReason) > RETENTION_REASON_MAX
      ? t("retention.error.limit", { limit: formatNumber(RETENTION_REASON_MAX) })
      : null;

  const isDirty = (
    evidenceClass !== initialClass
    || scope !== initialScope
    || trimmedRecordId !== initialRecordId
    || trimmedTitle.length > 0
    || trimmedReason.length > 0
  );

  function handleSubmit() {
    if (targetWaiting) return;
    setSubmitted(true);
    setError("");
    if (recordIdError || titleError || reasonError) {
      focusFirstInvalidNextFrame(formRef.current);
      return;
    }
    mutation.mutate(
      {
        requestId: getRequestId("hold"),
        evidenceClass,
        recordId: scope === "record" ? trimmedRecordId : null,
        title: trimmedTitle,
        reason: trimmedReason,
      },
      {
        onSuccess: (response) => {
          rotateRequestId();
          toast.done(t("retention.place.placed", { title: response.hold.title }));
          onPlaced?.(response.hold.id);
          onClose();
        },
        onError: (failure) => {
          if (isRetentionScopeFailure(failure)) {
            if (failure instanceof RetentionScopeError) {
              onAccessChange?.();
            } else if (failure instanceof ApiError) {
              onAccessChange?.(failure);
            }
            setError(retentionErrorKey(failure, "retention.place.failed"));
            return;
          }
          if (
            failure instanceof ApiError
            && (failure.code === "request_id_reused" || failure.code === "conflict")
          ) {
            rotateRequestId();
          }
          setError(retentionErrorKey(failure, "retention.place.failed"));
        },
      },
    );
  }

  return (
    <FormDrawer
      inlineFooterActions="share"
      cancelLabel={t("cancel")}
      title={t("retention.placeHold")}
      isOpen={open}
      onClose={onClose}
      onSubmit={handleSubmit}
      submitLabel={t("retention.placeHold")}
      isSubmitting={mutation.isPending}
      isSubmitDisabled={targetWaiting}
      disabledReason={targetWaiting ? t("retention.place.loading") : undefined}
      isDirty={isDirty}
      error={error ? t(error) : undefined}
      onFormChange={() => { if (error) setError(""); }}
      formRef={formRef}
    >
      <FormSection title={t("retention.place.scopeSection")} description={t("retention.place.subtitle")}>
      <Selector
        label={t("retention.evidenceClass")}
        value={evidenceClass}
        options={EVIDENCE_RETENTION_CLASSES.map((value) => ({
          value, label: t(`retention.classes.${value}`),
        }))}
        onChange={(value) => {
          if (value) {
            const nextClass = value as EvidenceRetentionClass;
            if (nextClass !== evidenceClass) {
              setEvidenceClass(nextClass);
              setRecordId(nextClass === initialClass && !browsingPreset ? initialRecordId : "");
              setTargetWaiting(false);
              setTouched((current) => ({ ...current, recordId: false }));
            }
            if (error) setError("");
          }
        }}
        isDisabled={mutation.isPending}
      />

      <RadioList
        label={t("retention.place.scope")}
        value={scope}
        onChange={(value) => {
          const nextScope = value as HoldScope;
          setScope(nextScope);
          if (nextScope !== "record") {
            setTargetWaiting(false);
            if (!hasPresetOptions && !hasPresetRecord) {
              setRecordId("");
              setTouched((current) => ({ ...current, recordId: false }));
            }
          }
          if (error) setError("");
        }}
        isDisabled={mutation.isPending}
      >
        <RadioListItem value="class" label={t("retention.entireClass")} />
        <RadioListItem value="record" label={t("retention.place.specific")} />
      </RadioList>

      {scope === "record" && (
        hasPresetOptions && recordOptions ? (
          <Selector
            label={t("retention.recordId")}
            value={recordId}
            options={[...recordOptions]}
            onChange={(value) => {
              if (value) {
                setRecordId(value);
                if (error) setError("");
              }
            }}
            isDisabled={mutation.isPending}
          />
        ) : hasPresetRecord ? (
          <ContentStack>
            <Facts placement="stack">
              <MetadataListItem label={t("retention.record")}>
                <TightStack>
                  {documentTitle && <Text>{documentTitle}</Text>}
                  <Identifier value={recordId} label={t("retention.place.recordLabel")} />
                </TightStack>
              </MetadataListItem>
            </Facts>
            <Actions>
              <Button
                label={t("retention.place.chooseOther")}
                variant="secondary"
                isDisabled={mutation.isPending}
                onClick={() => {
                  setBrowsingPreset(true);
                  setRecordId("");
                  setTouched((current) => ({ ...current, recordId: false }));
                  if (error) setError("");
                }}
              />
            </Actions>
          </ContentStack>
        ) : (
          <DsrErasureTargetField
            key={evidenceClass}
            access={access}
            open={open}
            evidenceClass={evidenceClass}
            value={recordId}
            onChange={(value) => {
              setRecordId(value);
              if (error) setError("");
            }}
            onWaitingChange={setTargetWaiting}
            status={(submitted || touched.recordId) && recordIdError ? { type: "error", message: recordIdError } : undefined}
            isDisabled={mutation.isPending}
            onAccessChange={handleTargetAccessChange}
          />
        )
      )}

      </FormSection>
      <FormSection title={t("retention.deletions.details")}>
      <TextInput
        label={t("retention.place.title")}
        labelTooltip={t("retention.place.titleHint")}
        value={title}
        onChange={(value) => {
          setTitle(value);
          if (error) setError("");
        }}
        onBlur={() => setTouched((current) => ({ ...current, title: true }))}
        status={(submitted || touched.title) && titleError ? { type: "error", message: titleError } : undefined}
        isDisabled={mutation.isPending}
      />

      <TextArea
        label={t("retention.reason")}
        labelTooltip={t("retention.place.reasonHint")}
        value={reason}
        onChange={(value) => {
          setReason(value);
          if (error) setError("");
        }}
        onBlur={() => setTouched((current) => ({ ...current, reason: true }))}
        rows={4}
        maxLength={RETENTION_REASON_MAX}
        status={(submitted || touched.reason) && reasonError ? { type: "error", message: reasonError } : undefined}
        isDisabled={mutation.isPending}
      />
      </FormSection>
    </FormDrawer>
  );
}
