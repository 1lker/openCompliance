import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { translate } from "../i18n/workspaceAdmin";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import {
  nowUtcDraft,
  parseUtcDateTime,
  sameDateTimeDraft,
  DateTimeField,
  type UtcDateTimeDraft,
} from "../ui/DateTimeField";
import { ApiError, isAuthError } from "../shared/apiError";
import { TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import {
  DATABASE_STATE_KEYS,
  ENCRYPTION_SECRET_KEYS,
  PRIVATE_EVIDENCE_KEYS,
  TRANSIENT_SIGN_IN_KEYS,
} from "./format";
import {
  isRecoveryScopeFailure,
  type RecordRestoreDrillInput,
  type RecoveryDatabaseState,
  type RecoveryEncryptionSecret,
  type RecoveryPrivateEvidence,
  type RecoveryTransientSignIn,
  type RestoreDrill,
} from "./transport";
import { useRecordRestoreDrillMutation } from "./useRestoreDrills";

type DrillDraft = {
  performedAt: UtcDateTimeDraft;
  sourceBackupDigest: string;
  durationSeconds: string;
  database: RecoveryDatabaseState | null;
  transientSignIn: RecoveryTransientSignIn | null;
  privateEvidence: RecoveryPrivateEvidence | null;
  encryptionSecret: RecoveryEncryptionSecret | null;
  notes: string;
};

type DrillFieldErrors = {
  performedAt?: { part: "date" | "time"; messageKey: string };
  sourceBackupDigest?: string;
  durationSeconds?: string;
  database?: string;
  transientSignIn?: string;
  privateEvidence?: string;
  encryptionSecret?: string;
  notes?: string;
};

const MAX_DURATION_SECONDS = 2_147_483_647;
const SHA256_DIGEST_PATTERN = /^(?:sha256:)?[0-9a-f]{64}$/i;

function verificationOptions(keys: Record<string, string>) {
  return Object.entries(keys).map(([value, key]) => ({ value, label: translate(key) }));
}

/** The checks start empty: a result nobody chose must never be recorded as evidence. */
function initialDraft(): DrillDraft {
  return {
    performedAt: nowUtcDraft(),
    sourceBackupDigest: "",
    durationSeconds: "",
    database: null,
    transientSignIn: null,
    privateEvidence: null,
    encryptionSecret: null,
    notes: "",
  };
}

function fieldStatus(key: string | undefined) {
  return key ? { type: "error" as const, message: translate(key, { limit: formatNumber(TEXT_MAX) }) } : undefined;
}

function validateDraft(draft: DrillDraft):
  | { input: RecordRestoreDrillInput; errors?: undefined }
  | { input?: undefined; errors: DrillFieldErrors } {
  const errors: DrillFieldErrors = {};
  const performed = parseUtcDateTime(draft.performedAt, translate("recovery.performed"), true);
  if (performed.kind === "invalid") {
    const messageKey = performed.part === "time"
      ? "recovery.form.timeInvalid"
      : draft.performedAt.date.trim() || draft.performedAt.time.trim()
        ? "recovery.form.dateInvalid"
        : "recovery.form.dateMissing";
    errors.performedAt = { part: performed.part, messageKey };
  }

  const digest = draft.sourceBackupDigest.trim();
  if (!digest) {
    errors.sourceBackupDigest = "recovery.form.digestMissing";
  } else if (!SHA256_DIGEST_PATTERN.test(digest)) {
    errors.sourceBackupDigest = "recovery.form.digestInvalid";
  }

  const durationText = draft.durationSeconds.trim();
  let durationSeconds = 0;
  if (!durationText || !/^\d+$/.test(durationText)) {
    errors.durationSeconds = "recovery.form.durationMissing";
  } else {
    durationSeconds = Number(durationText);
    if (!Number.isSafeInteger(durationSeconds) || durationSeconds < 0 || durationSeconds > MAX_DURATION_SECONDS) {
      errors.durationSeconds = "recovery.form.durationInvalid";
    }
  }

  const { database, transientSignIn, privateEvidence, encryptionSecret } = draft;
  if (!database) errors.database = "recovery.form.checkMissing";
  if (!transientSignIn) errors.transientSignIn = "recovery.form.checkMissing";
  if (!privateEvidence) errors.privateEvidence = "recovery.form.checkMissing";
  if (!encryptionSecret) errors.encryptionSecret = "recovery.form.checkMissing";

  const trimmedNotes = draft.notes.trim();
  if ([...trimmedNotes].length > TEXT_MAX) {
    errors.notes = "recovery.form.notesLimit";
  }

  if (
    Object.keys(errors).length > 0
    || performed.kind !== "valid"
    || !database
    || !transientSignIn
    || !privateEvidence
    || !encryptionSecret
  ) {
    return { errors };
  }

  return {
    input: {
      performedAt: performed.iso,
      sourceBackupDigest: digest.toLowerCase(),
      durationSeconds,
      verifyRecoveryResult: {
        database,
        transientSignIn,
        privateEvidence,
        encryptionSecret,
      },
      ...(trimmedNotes ? { notes: trimmedNotes } : {}),
    },
  };
}

function sameDraft(left: DrillDraft, right: DrillDraft): boolean {
  return sameDateTimeDraft(left.performedAt, right.performedAt)
    && left.sourceBackupDigest === right.sourceBackupDigest
    && left.durationSeconds === right.durationSeconds
    && left.database === right.database
    && left.transientSignIn === right.transientSignIn
    && left.privateEvidence === right.privateEvidence
    && left.encryptionSecret === right.encryptionSecret
    && left.notes === right.notes;
}

export function RecordRestoreDrillDrawer({
  access,
  isOpen,
  onClose,
  onRecorded,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  isOpen: boolean;
  onClose: () => void;
  onRecorded: (drill: RestoreDrill) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const [baseline, setBaseline] = useState<DrillDraft>(initialDraft);
  const [draft, setDraft] = useState<DrillDraft>(baseline);
  const [errors, setErrors] = useState<DrillFieldErrors>({});
  const [submitError, setSubmitError] = useState("");
  const [focusInvalid, setFocusInvalid] = useState(0);
  const formRef = useRef<HTMLFormElement | null>(null);
  const requestKeyRef = useRef<{ signature: string; id: string } | null>(null);
  const mutation = useRecordRestoreDrillMutation(access);

  useEffect(() => {
    if (!isOpen) return;
    const fresh = initialDraft();
    setBaseline(fresh);
    setDraft(fresh);
    setErrors({});
    setSubmitError("");
    requestKeyRef.current = null;
  }, [isOpen]);

  useEffect(() => {
    if (focusInvalid) {
      formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
    }
  }, [focusInvalid]);

  const busy = mutation.isPending;
  const isDirty = !sameDraft(draft, baseline);

  async function handleSubmit() {
    if (busy) return;
    const validated = validateDraft(draft);
    if (validated.errors) {
      setErrors(validated.errors);
      setSubmitError("");
      setFocusInvalid((count) => count + 1);
      return;
    }

    setErrors({});
    setSubmitError("");
    const signature = JSON.stringify(validated.input);
    if (requestKeyRef.current?.signature !== signature) {
      requestKeyRef.current = { signature, id: createRequestId("drill") };
    }
    const requestId = requestKeyRef.current.id;

    try {
      const drill = await mutation.mutateAsync({ input: validated.input, requestId });
      requestKeyRef.current = null;
      onRecorded(drill);
    } catch (err) {
      if (isAuthError(err)) {
        refuseUnlessDeferred(onAccessChange, err, onClose);
        return;
      }
      if (isRecoveryScopeFailure(err)) {
        requestKeyRef.current = null;
        onAccessChange();
        setSubmitError("recovery.form.stale");
        return;
      }
      if (err instanceof ApiError && err.code === "request_id_reused") {
        requestKeyRef.current = null;
        setSubmitError("recovery.form.conflict");
        return;
      }
      setSubmitError(err instanceof ApiError && err.status === 400
        ? "recovery.form.invalid"
        : "recovery.form.failed");
    }
  }

  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      isOpen={isOpen}
      title={t("recovery.record")}
      size="wide"
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel={t("recovery.record")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={submitError ? t(submitError) : undefined}
      onFormChange={() => { if (submitError) setSubmitError(""); }}
      formRef={formRef}
    >
      <FormSection title={t("recovery.form.restoreSection")} description={t("recovery.form.subtitle")}>
      <DateTimeField
        label={t("recovery.performed")}
        dateLabel={t("recovery.form.performedDate")}
        timeLabel={t("recovery.form.performedTime")}
        value={draft.performedAt}
        onChange={(next) => {
          setDraft((current) => ({ ...current, performedAt: next }));
          setErrors((current) => ({ ...current, performedAt: undefined }));
        }}
        isDisabled={busy}
        error={errors.performedAt ? {
          part: errors.performedAt.part,
          message: t(errors.performedAt.messageKey),
        } : null}
      />
      <FieldPair>
        <TextInput
          label={t("recovery.form.sourceDigest")}
          placeholder={t("recovery.form.digestExample")}
          value={draft.sourceBackupDigest}
          onChange={(value) => {
            setDraft((current) => ({ ...current, sourceBackupDigest: value }));
            setErrors((current) => ({ ...current, sourceBackupDigest: undefined }));
          }}
          hasAutoFocus
          isDisabled={busy}
          autoComplete="off"
          hasSpellCheck={false}
          status={fieldStatus(errors.sourceBackupDigest)}
        />
        <TextInput
          label={t("recovery.form.seconds")}
          placeholder={t("recovery.form.secondsExample")}
          inputMode="numeric"
          value={draft.durationSeconds}
          onChange={(value) => {
            setDraft((current) => ({ ...current, durationSeconds: value }));
            setErrors((current) => ({ ...current, durationSeconds: undefined }));
          }}
          isDisabled={busy}
          autoComplete="off"
          status={fieldStatus(errors.durationSeconds)}
        />
      </FieldPair>
      </FormSection>
      <FormSection title={t("recovery.form.checksSection")}>
      <FieldPair>
        <Selector
          label={t("recovery.form.database")}
          options={verificationOptions(DATABASE_STATE_KEYS)}
          value={draft.database ?? ""}
          onChange={(value) => {
            if (!value) return;
            setDraft((current) => ({ ...current, database: value as RecoveryDatabaseState }));
            setErrors((current) => ({ ...current, database: undefined }));
          }}
          isDisabled={busy}
          status={fieldStatus(errors.database)}
        />
        <Selector
          label={t("recovery.form.transient")}
          options={verificationOptions(TRANSIENT_SIGN_IN_KEYS)}
          value={draft.transientSignIn ?? ""}
          onChange={(value) => {
            if (!value) return;
            setDraft((current) => ({ ...current, transientSignIn: value as RecoveryTransientSignIn }));
            setErrors((current) => ({ ...current, transientSignIn: undefined }));
          }}
          isDisabled={busy}
          status={fieldStatus(errors.transientSignIn)}
        />
      </FieldPair>
      <FieldPair>
        <Selector
          label={t("recovery.form.privateEvidence")}
          options={verificationOptions(PRIVATE_EVIDENCE_KEYS)}
          value={draft.privateEvidence ?? ""}
          onChange={(value) => {
            if (!value) return;
            setDraft((current) => ({ ...current, privateEvidence: value as RecoveryPrivateEvidence }));
            setErrors((current) => ({ ...current, privateEvidence: undefined }));
          }}
          isDisabled={busy}
          status={fieldStatus(errors.privateEvidence)}
        />
        <Selector
          label={t("recovery.form.encryption")}
          options={verificationOptions(ENCRYPTION_SECRET_KEYS)}
          value={draft.encryptionSecret ?? ""}
          onChange={(value) => {
            if (!value) return;
            setDraft((current) => ({ ...current, encryptionSecret: value as RecoveryEncryptionSecret }));
            setErrors((current) => ({ ...current, encryptionSecret: undefined }));
          }}
          isDisabled={busy}
          status={fieldStatus(errors.encryptionSecret)}
        />
      </FieldPair>
      <TextArea
        label={t("recovery.notes")}
        value={draft.notes}
        onChange={(value) => {
          setDraft((current) => ({ ...current, notes: value }));
          setErrors((current) => ({ ...current, notes: undefined }));
        }}
        isOptional
        isDisabled={busy}
        status={fieldStatus(errors.notes)}
      />
      </FormSection>
    </FormDrawer>
  );
}
