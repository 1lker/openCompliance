import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { ControlScopeError } from "../controls/transport";
import { listMembers, memberRoles, type MemberRow } from "../members/transport";
import { memberLabel } from "../people/personRecord";
import { sessionScopeKey } from "../shared/access";
import { ApiError, isAuthError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { RETENTION_RECORD_ID_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker, type PickerPerson } from "../ui/pickers/PersonPicker";
import { meets, viewRequirements } from "../workspace-session/capabilities";
import { focusFirstInvalid } from "./formFocus";
import { usePlaceLegalHoldMutation } from "./queries";
import {
  isRetentionScopeFailure,
  retentionErrorMessage,
  RetentionScopeError,
} from "./transport";
import {
  EVIDENCE_CLASS_LABELS,
  EVIDENCE_RETENTION_CLASSES,
  RETENTION_REASON_MAX,
  RETENTION_TITLE_MAX,
  type EvidenceRetentionClass,
} from "./types";

type HoldScope = "class" | "record";
type PeopleRecordMode = "member" | "other";

const MEMBER_RECORD_PREFIX = "member:";

const CLASS_OPTIONS = EVIDENCE_RETENTION_CLASSES.map((value) => ({
  value,
  label: EVIDENCE_CLASS_LABELS[value],
}));

const PEOPLE_RECORD_PREFIXES_DESCRIPTION =
  "Format: member:<memberId>, google_admin:<userId>, hr_roster:<provider>, azure_devops_identity:<key>, azure_devops_pr_author:<repo>:<pr>, bitbucket_identity:<uuid>, gitlab_identity:<project>:<user>, gitlab_mr_author:<project>:<mr>, or gitlab_retrospective_approval:<project>:<mr>.";

function recordIdDescription(evidenceClass: EvidenceRetentionClass): string {
  switch (evidenceClass) {
    case "uploaded_documents":
      return "Format: <documentId>:v<version>, for example 12:v1.";
    case "connector_receipts":
      return "Check identifier, for example github-branch-protection.";
    case "people_records":
      return PEOPLE_RECORD_PREFIXES_DESCRIPTION;
    case "activity_log":
      return "Numeric activity event identifier.";
  }
}

async function listAllWorkspaceMembers(access: WorkspaceAccess, signal: AbortSignal): Promise<MemberRow[]> {
  const members: MemberRow[] = [];
  let after: string | null = null;
  do {
    const page = await listMembers(access, after, withRequestTimeout(signal));
    members.push(...page.members);
    after = page.nextAfter;
  } while (after !== null && !signal.aborted);
  return members;
}

/**
 * Shared target selector for `people_records`: offers `<PersonPicker>` for workspace members
 * (encoding `member:<memberId>`) with a fallback text input for directory, HR, and code-host
 * identity record IDs.
 */
export function PeopleRecordField({
  access,
  open,
  value,
  onChange,
  onBlur,
  status,
  isDisabled = false,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  open: boolean;
  value: string;
  onChange: (nextRecordId: string) => void;
  onBlur?: () => void;
  status?: { type: "error"; message: string };
  isDisabled?: boolean;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const membersRequires = viewRequirements.members?.requires;
  const canReadMembers = membersRequires !== undefined && meets(access, membersRequires);
  const canReadAssignmentMembers = meets(access, "contribution:own_controls");
  const canPickMember = canReadMembers || canReadAssignmentMembers;

  const trimmed = value.trim();
  const initialMode: PeopleRecordMode = !canPickMember
    ? "other"
    : trimmed !== "" && !trimmed.startsWith(MEMBER_RECORD_PREFIX)
      ? "other"
      : "member";

  const [mode, setMode] = useState<PeopleRecordMode>(initialMode);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (open && !wasOpenRef.current) {
      const currentTrimmed = value.trim();
      setMode(
        !canPickMember
          ? "other"
          : currentTrimmed !== "" && !currentTrimmed.startsWith(MEMBER_RECORD_PREFIX)
            ? "other"
            : "member",
      );
    }
    wasOpenRef.current = open;
  }, [canPickMember, open, value]);

  const membersQuery = useQuery({
    queryKey: ["members", ...sessionScopeKey(access), "people-record-picker"] as const,
    queryFn: ({ signal }) => listAllWorkspaceMembers(access, signal),
    enabled: open && mode === "member" && canReadMembers,
    staleTime: 60_000,
  });

  useEffect(() => {
    if (membersQuery.error instanceof ControlScopeError) {
      onAccessChange?.();
    } else if (isAuthError(membersQuery.error)) {
      onAccessChange?.(membersQuery.error);
    }
  }, [membersQuery.error, onAccessChange]);

  const memberOptions: PickerPerson[] = useMemo(() => {
    return (membersQuery.data ?? [])
      .map((member): PickerPerson => {
        const roleText = member.role ? memberRoles[member.role] : "Deactivated";
        const detail = [roleText, member.contactEmail].filter(Boolean).join(" · ");
        return {
          memberId: member.memberId,
          displayName: memberLabel(member),
          detail: detail || undefined,
          disabledReason: member.tombstonedAt ? "Already tombstoned" : undefined,
        };
      })
      .sort((a, b) => a.displayName.localeCompare(b.displayName));
  }, [membersQuery.data]);

  const selectedMemberId = trimmed.startsWith(MEMBER_RECORD_PREFIX)
    ? trimmed.slice(MEMBER_RECORD_PREFIX.length)
    : "";

  return (
    <>
      {canPickMember && (
        <RadioList
          label="People record target"
          value={mode}
          onChange={(next) => {
            const nextMode: PeopleRecordMode = next === "other" ? "other" : "member";
            setMode(nextMode);
            if (nextMode === "member" && trimmed !== "" && !trimmed.startsWith(MEMBER_RECORD_PREFIX)) {
              onChange("");
            }
          }}
          isDisabled={isDisabled}
        >
          <RadioListItem value="member" label="Workspace member" />
          <RadioListItem value="other" label="Directory, HR, or code-host identity ID" />
        </RadioList>
      )}

      {mode === "member" && canPickMember ? (
        canReadMembers ? (
          membersQuery.isPending ? (
            <Spinner label="Loading workspace members" />
          ) : membersQuery.isError ? (
            canReadAssignmentMembers ? (
              <PersonPicker
                access={access}
                role="operator"
                onAuthFailure={(failure) => onAccessChange?.(failure)}
                label="Workspace member"
                description="Encoded as member:<memberId>. Switch to Directory, HR, or code-host identity ID for deactivated members or external accounts."
                value={selectedMemberId}
                onChange={(memberId) => onChange(memberId ? `${MEMBER_RECORD_PREFIX}${memberId}` : "")}
                status={status}
                isDisabled={isDisabled}
              />
            ) : (
              <Banner
                status="error"
                role="alert"
                title="Workspace members could not be loaded"
                description="Try loading members again, or switch to Directory, HR, or code-host identity ID to enter member:<memberId> manually."
                endContent={(
                  <Button
                    label="Retry"
                    variant="secondary"
                    isDisabled={isDisabled}
                    onClick={() => void membersQuery.refetch()}
                  />
                )}
              />
            )
          ) : (
            <PersonPicker
              label="Workspace member"
              description="Encoded as member:<memberId>."
              people={memberOptions}
              value={selectedMemberId}
              onChange={(memberId) => onChange(memberId ? `${MEMBER_RECORD_PREFIX}${memberId}` : "")}
              status={status}
              isDisabled={isDisabled}
            />
          )
        ) : (
          <PersonPicker
            access={access}
            role="operator"
            onAuthFailure={(failure) => onAccessChange?.(failure)}
            label="Workspace member"
            description="Encoded as member:<memberId>. Switch to Directory, HR, or code-host identity ID for deactivated members or external accounts."
            value={selectedMemberId}
            onChange={(memberId) => onChange(memberId ? `${MEMBER_RECORD_PREFIX}${memberId}` : "")}
            status={status}
            isDisabled={isDisabled}
          />
        )
      ) : (
        <TextInput
          label="Record ID"
          description={PEOPLE_RECORD_PREFIXES_DESCRIPTION}
          placeholder="google_admin:user-1"
          value={value}
          onChange={onChange}
          onBlur={onBlur}
          status={status}
          isDisabled={isDisabled}
        />
      )}
    </>
  );
}

export function PlaceLegalHoldDrawer({
  open,
  onClose,
  access,
  defaultEvidenceClass,
  defaultRecordId,
  recordOptions,
  onPlaced,
  onAccessChange,
}: {
  open: boolean;
  onClose: () => void;
  access: WorkspaceAccess;
  defaultEvidenceClass?: EvidenceRetentionClass;
  defaultRecordId?: string;
  recordOptions?: ReadonlyArray<{ value: string; label: string }>;
  onPlaced?: (holdId?: string) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const mutation = usePlaceLegalHoldMutation(access);
  const formRef = useRef<HTMLFormElement | null>(null);

  const initialClass: EvidenceRetentionClass = defaultEvidenceClass ?? "uploaded_documents";
  const initialScope: HoldScope = defaultRecordId ? "record" : "class";
  const initialRecordId = defaultRecordId ?? "";

  const [evidenceClass, setEvidenceClass] = useState<EvidenceRetentionClass>(initialClass);
  const [scope, setScope] = useState<HoldScope>(initialScope);
  const [recordId, setRecordId] = useState(initialRecordId);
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
    setTitle("");
    setReason("");
    setSubmitted(false);
    setTouched({ recordId: false, title: false, reason: false });
    setError("");
    rotateRequestId();
  }, [open, defaultEvidenceClass, defaultRecordId, rotateRequestId]);

  const recordIdError = scope === "record"
    ? (!trimmedRecordId
      ? (evidenceClass === "people_records"
        ? "Choose a workspace member or enter the people record identifier."
        : "Enter the record identifier to hold.")
      : codePointLength(trimmedRecordId) > RETENTION_RECORD_ID_MAX
        ? `Enter at most ${RETENTION_RECORD_ID_MAX} characters.`
        : null)
    : null;
  const titleError = !trimmedTitle
    ? "Enter a title or matter reference for this legal hold."
    : codePointLength(trimmedTitle) > RETENTION_TITLE_MAX
      ? `Enter at most ${RETENTION_TITLE_MAX} characters.`
      : null;
  const reasonError = !trimmedReason
    ? "Enter the reason for placing this legal hold."
    : codePointLength(trimmedReason) > RETENTION_REASON_MAX
      ? `Enter at most ${RETENTION_REASON_MAX.toLocaleString()} characters.`
      : null;

  const isDirty = (
    evidenceClass !== initialClass
    || scope !== initialScope
    || trimmedRecordId !== initialRecordId
    || trimmedTitle.length > 0
    || trimmedReason.length > 0
  );

  function handleSubmit() {
    setSubmitted(true);
    setError("");
    if (recordIdError || titleError || reasonError) {
      focusFirstInvalid(formRef.current);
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
          toast.done(`Legal hold "${response.hold.title}" placed.`);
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
            setError(retentionErrorMessage(failure, "Legal hold could not be placed. Try again."));
            return;
          }
          if (
            failure instanceof ApiError
            && (failure.code === "request_id_reused" || failure.code === "conflict")
          ) {
            rotateRequestId();
          }
          setError(retentionErrorMessage(failure, "Legal hold could not be placed. Try again."));
        },
      },
    );
  }

  return (
    <FormDrawer
      title="Place legal hold"
      subtitle="Overrides retention deletion and DSR erasure until explicitly released."
      size="wide"
      isOpen={open}
      onClose={onClose}
      onSubmit={handleSubmit}
      submitLabel="Place legal hold"
      isSubmitting={mutation.isPending}
      isDirty={isDirty}
      error={error || undefined}
      onFormChange={() => { if (error) setError(""); }}
      formRef={formRef}
    >
      <Text color="secondary">
        Records covered by an active legal hold are skipped during scheduled and manual retention runs and show this
        hold as an active blocker until released with a recorded reason.
      </Text>

      <Selector
        label="Evidence class"
        value={evidenceClass}
        options={CLASS_OPTIONS}
        onChange={(value) => {
          if (value) {
            const nextClass = value as EvidenceRetentionClass;
            if (nextClass !== evidenceClass) {
              setEvidenceClass(nextClass);
              setRecordId(nextClass === initialClass ? initialRecordId : "");
              setTouched((current) => ({ ...current, recordId: false }));
            }
            if (error) setError("");
          }
        }}
        isDisabled={mutation.isPending}
      />

      <RadioList
        label="Hold scope"
        value={scope}
        onChange={(value) => {
          setScope(value as HoldScope);
          if (error) setError("");
        }}
        isDisabled={mutation.isPending}
      >
        <RadioListItem value="class" label="Entire evidence class" />
        <RadioListItem value="record" label="Specific record" />
      </RadioList>

      {scope === "record" && (
        recordOptions && recordOptions.length > 1 && evidenceClass === initialClass ? (
          <Selector
            label="Record ID"
            description={recordIdDescription(evidenceClass)}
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
        ) : evidenceClass === "people_records" ? (
          <PeopleRecordField
            access={access}
            open={open}
            value={recordId}
            onChange={(value) => {
              setRecordId(value);
              if (error) setError("");
            }}
            onBlur={() => setTouched((current) => ({ ...current, recordId: true }))}
            status={(submitted || touched.recordId) && recordIdError ? { type: "error", message: recordIdError } : undefined}
            isDisabled={mutation.isPending}
            onAccessChange={onAccessChange}
          />
        ) : (
          <TextInput
            label="Record ID"
            description={recordIdDescription(evidenceClass)}
            value={recordId}
            onChange={(value) => {
              setRecordId(value);
              if (error) setError("");
            }}
            onBlur={() => setTouched((current) => ({ ...current, recordId: true }))}
            status={(submitted || touched.recordId) && recordIdError ? { type: "error", message: recordIdError } : undefined}
            isDisabled={mutation.isPending}
          />
        )
      )}

      <TextInput
        label="Title"
        description="Matter name or hold reference shown in previews and record status."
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
        label="Reason"
        description="Recorded in Activity and displayed wherever this hold blocks deletion."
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
    </FormDrawer>
  );
}
