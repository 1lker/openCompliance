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
  DATABASE_STATE_LABELS,
  ENCRYPTION_SECRET_LABELS,
  PRIVATE_EVIDENCE_LABELS,
  TRANSIENT_SIGN_IN_LABELS,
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
  database: RecoveryDatabaseState;
  transientSignIn: RecoveryTransientSignIn;
  privateEvidence: RecoveryPrivateEvidence;
  encryptionSecret: RecoveryEncryptionSecret;
  notes: string;
};

type DrillFieldErrors = {
  performedAt?: { part: "date" | "time"; message: string };
  sourceBackupDigest?: string;
  durationSeconds?: string;
  notes?: string;
};

const MAX_DURATION_SECONDS = 2_147_483_647;
const SHA256_DIGEST_PATTERN = /^(?:sha256:)?[0-9a-f]{64}$/i;

const DATABASE_OPTIONS = (Object.entries(DATABASE_STATE_LABELS) as [RecoveryDatabaseState, string][]).map(
  ([value, label]) => ({ value, label }),
);
const TRANSIENT_SIGN_IN_OPTIONS = (
  Object.entries(TRANSIENT_SIGN_IN_LABELS) as [RecoveryTransientSignIn, string][]
).map(([value, label]) => ({ value, label }));
const PRIVATE_EVIDENCE_OPTIONS = (
  Object.entries(PRIVATE_EVIDENCE_LABELS) as [RecoveryPrivateEvidence, string][]
).map(([value, label]) => ({ value, label }));
const ENCRYPTION_SECRET_OPTIONS = (
  Object.entries(ENCRYPTION_SECRET_LABELS) as [RecoveryEncryptionSecret, string][]
).map(([value, label]) => ({ value, label }));

function initialDraft(): DrillDraft {
  return {
    performedAt: nowUtcDraft(),
    sourceBackupDigest: "",
    durationSeconds: "",
    database: "current",
    transientSignIn: "absent",
    privateEvidence: "verified",
    encryptionSecret: "verified",
    notes: "",
  };
}

function fieldStatus(message: string | undefined) {
  return message ? { type: "error" as const, message } : undefined;
}

function validateDraft(draft: DrillDraft):
  | { input: RecordRestoreDrillInput; errors?: undefined }
  | { input?: undefined; errors: DrillFieldErrors } {
  const errors: DrillFieldErrors = {};
  const performed = parseUtcDateTime(draft.performedAt, "Performed", true);
  if (performed.kind === "invalid") {
    errors.performedAt = { part: performed.part, message: performed.message };
  }

  const digest = draft.sourceBackupDigest.trim();
  if (!digest) {
    errors.sourceBackupDigest = "Enter the SHA-256 backup digest.";
  } else if (!SHA256_DIGEST_PATTERN.test(digest)) {
    errors.sourceBackupDigest = "Enter a 64-character SHA-256 hex digest (with or without sha256:).";
  }

  const durationText = draft.durationSeconds.trim();
  let durationSeconds = 0;
  if (!durationText || !/^\d+$/.test(durationText)) {
    errors.durationSeconds = "Enter the time taken in whole seconds.";
  } else {
    durationSeconds = Number(durationText);
    if (!Number.isSafeInteger(durationSeconds) || durationSeconds < 0 || durationSeconds > MAX_DURATION_SECONDS) {
      errors.durationSeconds = "Enter a whole number of seconds.";
    }
  }

  const trimmedNotes = draft.notes.trim();
  if ([...trimmedNotes].length > TEXT_MAX) {
    errors.notes = `Enter up to ${TEXT_MAX.toLocaleString("en-GB")} characters.`;
  }

  if (Object.keys(errors).length > 0 || performed.kind !== "valid") {
    return { errors };
  }

  return {
    input: {
      performedAt: performed.iso,
      sourceBackupDigest: digest.toLowerCase(),
      durationSeconds,
      verifyRecoveryResult: {
        database: draft.database,
        transientSignIn: draft.transientSignIn,
        privateEvidence: draft.privateEvidence,
        encryptionSecret: draft.encryptionSecret,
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
        setSubmitError("Your workspace session changed. Refresh and try again.");
        return;
      }
      if (err instanceof ApiError && err.code === "request_id_reused") {
        requestKeyRef.current = null;
        setSubmitError("This submission conflicted with an earlier attempt. Try recording again.");
        return;
      }
      setSubmitError(err instanceof ApiError && err.status === 400
        ? "Check the backup digest, timestamp, and duration, then try again."
        : "Could not record the restore drill. Try again.");
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Record restore drill"
      size="wide"
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel="Record restore drill"
      isSubmitting={busy}
      isDirty={isDirty}
      error={submitError || undefined}
      onFormChange={() => { if (submitError) setSubmitError(""); }}
      formRef={formRef}
    >
      <FormSection title="Restore" description="Log a verified backup restore so it can be attached to controls as evidence.">
      <DateTimeField
        label="Performed"
        value={draft.performedAt}
        onChange={(next) => {
          setDraft((current) => ({ ...current, performedAt: next }));
          setErrors((current) => ({ ...current, performedAt: undefined }));
        }}
        isDisabled={busy}
        error={errors.performedAt ?? null}
      />
      <FieldPair>
        <TextInput
          label="Source backup digest"
          placeholder="sha256:..."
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
          label="Time taken (seconds)"
          placeholder="e.g. 240"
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
      <FormSection title="Checks and notes">
      <FieldPair>
        <Selector
          label="Database check"
          options={DATABASE_OPTIONS}
          value={draft.database}
          onChange={(value) => {
            if (value) setDraft((current) => ({ ...current, database: value as RecoveryDatabaseState }));
          }}
          isDisabled={busy}
        />
        <Selector
          label="Transient sign-in data"
          options={TRANSIENT_SIGN_IN_OPTIONS}
          value={draft.transientSignIn}
          onChange={(value) => {
            if (value) setDraft((current) => ({ ...current, transientSignIn: value as RecoveryTransientSignIn }));
          }}
          isDisabled={busy}
        />
      </FieldPair>
      <FieldPair>
        <Selector
          label="Private evidence check"
          options={PRIVATE_EVIDENCE_OPTIONS}
          value={draft.privateEvidence}
          onChange={(value) => {
            if (value) setDraft((current) => ({ ...current, privateEvidence: value as RecoveryPrivateEvidence }));
          }}
          isDisabled={busy}
        />
        <Selector
          label="Encryption secret check"
          options={ENCRYPTION_SECRET_OPTIONS}
          value={draft.encryptionSecret}
          onChange={(value) => {
            if (value) setDraft((current) => ({ ...current, encryptionSecret: value as RecoveryEncryptionSecret }));
          }}
          isDisabled={busy}
        />
      </FieldPair>
      <TextArea
        label="Notes"
        value={draft.notes}
        onChange={(value) => {
          setDraft((current) => ({ ...current, notes: value }));
          setErrors((current) => ({ ...current, notes: undefined }));
        }}
        isOptional
        isDisabled={busy}
        description="Observations, environment details, or follow-up actions."
        status={fieldStatus(errors.notes)}
      />
      </FormSection>
    </FormDrawer>
  );
}
