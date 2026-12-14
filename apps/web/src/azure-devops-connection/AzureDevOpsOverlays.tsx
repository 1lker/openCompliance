import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { DEFAULT_INTERVAL_HOURS, isInterval, MAX_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { MAX_WHOLE_NUMBER, type ParameterValue, type TestSetting } from "../test-catalog/settings";
import { DateText } from "../ui/DateText";
import { useLeftFields } from "../ui/feedback";
import { Facts, MachineText } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  AUTH_KIND_LABELS,
  isManagedIdentity,
  isValidApproverId,
  isValidGuid,
  isValidOrganization,
  isValidTenantId,
  repoFullName,
  requiresTenantAndClient,
  shortBranch,
  type RetroApprovalError,
} from "./model";
import type {
  AzureDevopsAuthKind,
  AzureDevopsConnectionDetails,
  AzureDevopsConnectRequest,
  AzureDevopsRepository,
  AzureDevopsRepositoryDecision,
  AzureDevopsRepositoryDecisionRequest,
  AzureDevopsRetrospectiveApprovalRequest,
} from "./transport";

const INTERVAL_RULE = `Enter a whole number from 1 to ${MAX_INTERVAL_HOURS}.`;
const DAYS_RULE = `A whole number of days from 0 to ${MAX_WHOLE_NUMBER}.`;

function parseWholeNumber(text: string, max: number): number | null {
  const trimmed = text.trim();
  if (!/^[0-9]+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return Number.isSafeInteger(value) && value <= max ? value : null;
}

/** Connects or re-verifies an Azure DevOps Services organisation using server-configured credentials only. */
export function ConnectDrawer({
  isOpen,
  authKind,
  current,
  busy,
  error,
  onSubmit,
  onClose,
}: {
  isOpen: boolean;
  authKind: AzureDevopsAuthKind | null;
  current: AzureDevopsConnectionDetails | null;
  busy: boolean;
  error: string;
  onSubmit: (request: AzureDevopsConnectRequest) => void;
  onClose: () => void;
}) {
  const effectiveAuthKind = authKind ?? current?.authKind ?? null;
  const needsEntraIds = requiresTenantAndClient(effectiveAuthKind);
  const managedIdentity = isManagedIdentity(effectiveAuthKind);

  const initialOrg = current?.organization ?? "";
  const initialTenant = current?.tenantId ?? "";
  const initialClient = current?.clientId ?? "";
  const initialScheduleOn = current?.schedule?.enabled ?? false;
  const initialInterval = String(current?.schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS);
  const initialAuditingOff = current?.auditingPolicyConfirmed === "off";

  const [organization, setOrganization] = useState(initialOrg);
  const [tenantId, setTenantId] = useState(initialTenant);
  const [clientId, setClientId] = useState(initialClient);
  const [scheduleEnabled, setScheduleEnabled] = useState(initialScheduleOn);
  const [intervalText, setIntervalText] = useState(initialInterval);
  const [auditingOff, setAuditingOff] = useState(initialAuditingOff);
  const [submitted, setSubmitted] = useState(false);
  const { left, leave } = useLeftFields<"organization" | "tenant" | "client" | "interval">();
  const shows = (field: "organization" | "tenant" | "client" | "interval") => submitted || left.has(field);

  const trimmedOrg = organization.trim();
  const trimmedTenant = tenantId.trim();
  const trimmedClient = clientId.trim();
  const parsedInterval = parseWholeNumber(intervalText, MAX_INTERVAL_HOURS);
  const intervalValid = parsedInterval !== null && isInterval(parsedInterval);

  const orgValid = isValidOrganization(trimmedOrg);
  const tenantValid = !needsEntraIds || isValidTenantId(trimmedTenant);
  const clientValid = !needsEntraIds || isValidGuid(trimmedClient);

  const valid = orgValid && tenantValid && clientValid && (!scheduleEnabled || intervalValid);

  const isDirty =
    trimmedOrg !== initialOrg
    || (needsEntraIds && (trimmedTenant !== initialTenant || trimmedClient !== initialClient))
    || scheduleEnabled !== initialScheduleOn
    || (scheduleEnabled && intervalText.trim() !== initialInterval)
    || auditingOff !== initialAuditingOff;

  const isReconnect = current !== null;
  const title = current?.disconnected
    ? "Reconnect Azure DevOps"
    : isReconnect
      ? "Verify or change connection"
      : "Connect Azure DevOps";
  const submitLabel = current?.disconnected
    ? "Reconnect"
    : isReconnect
      ? "Verify and save"
      : "Connect and verify";

  const authSummary = effectiveAuthKind
    ? `Credentials are read on the server via ${AUTH_KIND_LABELS[effectiveAuthKind]}; no secrets are entered in the browser.`
    : "Credentials are read from the server configuration; no secrets are entered in the browser.";

  function handleSubmit() {
    setSubmitted(true);
    if (busy || !valid) return;
    const payload: AzureDevopsConnectRequest = {
      organization: trimmedOrg,
      scheduleEnabled,
      ...(scheduleEnabled && parsedInterval !== null ? { intervalHours: parsedInterval } : {}),
      ...(needsEntraIds ? { tenantId: trimmedTenant, clientId: trimmedClient } : {}),
      ...(auditingOff ? { auditingPolicyConfirmed: "off" } : {}),
    };
    onSubmit(payload);
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={title}
      subtitle={authSummary}
      size="wide"
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <TextInput
        label="Organisation"
        description="The Azure DevOps Services organisation name from dev.azure.com/{organisation}."
        value={organization}
        onChange={setOrganization}
        onBlur={() => leave("organization")}
        isDisabled={busy}
        status={shows("organization") && !orgValid
          ? {
            type: "error",
            message: trimmedOrg
              ? "Use 1 to 49 ASCII letters, numbers or hyphens, starting and ending with a letter or number."
              : "Enter the Azure DevOps organisation name.",
          }
          : undefined}
      />

      {needsEntraIds && (
        <>
          <TextInput
            label="Microsoft Entra tenant ID"
            description="Tenant GUID or verified domain name (for example contoso.onmicrosoft.com)."
            value={tenantId}
            onChange={setTenantId}
            onBlur={() => leave("tenant")}
            isDisabled={busy}
            status={shows("tenant") && !tenantValid
              ? { type: "error", message: trimmedTenant ? "Enter a valid tenant GUID or verified domain." : "Enter the tenant GUID or verified domain." }
              : undefined}
          />
          <TextInput
            label="Microsoft Entra application (client) ID"
            description="Application (client) ID GUID of the service principal registered in Microsoft Entra ID."
            value={clientId}
            onChange={setClientId}
            onBlur={() => leave("client")}
            isDisabled={busy}
            status={shows("client") && !clientValid
              ? { type: "error", message: trimmedClient ? "Enter a valid application (client) ID GUID." : "Enter the application (client) ID." }
              : undefined}
          />
        </>
      )}

      {managedIdentity && (
        <Text color="secondary">
          Managed identity authentication is configured on the server; no tenant or client ID is submitted from the browser.
        </Text>
      )}

      <CheckboxInput
        label="Enable scheduled collection"
        description="Run checks automatically at a fixed UTC interval after connecting."
        value={scheduleEnabled}
        isDisabled={busy}
        onChange={setScheduleEnabled}
      />

      {scheduleEnabled && (
        <TextInput
          label="Interval (hours)"
          type="text"
          inputMode="numeric"
          description={INTERVAL_RULE}
          value={intervalText}
          onChange={setIntervalText}
          onBlur={() => leave("interval")}
          isDisabled={busy}
          status={shows("interval") && !intervalValid ? { type: "error", message: INTERVAL_RULE } : undefined}
        />
      )}

      <CheckboxInput
        label="Confirm organisation auditing is turned off"
        description="Check only when Azure DevOps organisation auditing is intentionally disabled; leave unchecked otherwise."
        value={auditingOff}
        isDisabled={busy}
        onChange={setAuditingOff}
      />
    </FormDrawer>
  );
}

function initialRepositoryDecision(repository: AzureDevopsRepository): AzureDevopsRepositoryDecision | "" {
  if (!repository.accessible) return "out_of_scope";
  if (repository.decision === "selected" || repository.decision === "out_of_scope") return repository.decision;
  return "";
}

/** Selects a repository with its production branch, or marks it out of scope with a recorded reason. */
export function RepositoryDecisionDrawer({
  repository,
  busy,
  error,
  onSubmit,
  onClose,
}: {
  repository: AzureDevopsRepository;
  busy: boolean;
  error: string;
  onSubmit: (request: AzureDevopsRepositoryDecisionRequest) => void;
  onClose: () => void;
}) {
  const initialDecision = initialRepositoryDecision(repository);
  const initialBranch = shortBranch(repository.productionBranch ?? repository.defaultBranch);
  const initialReason = repository.outOfScopeReason ?? "";

  const [decision, setDecision] = useState<AzureDevopsRepositoryDecision | "">(initialDecision);
  const [branch, setBranch] = useState(initialBranch);
  const [reason, setReason] = useState(initialReason);
  const [submitted, setSubmitted] = useState(false);
  const { left, leave } = useLeftFields<"reason">();

  const trimmedBranch = branch.trim();
  const trimmedReason = reason.trim();
  const reasonLength = codePointLength(trimmedReason);

  const decisionProblem = decision === "" ? "Choose a decision." : "";
  const reasonProblem = decision === "out_of_scope"
    ? reasonLength === 0
      ? "Enter a reason for marking this repository out of scope."
      : reasonLength > TEXT_MAX
        ? `Use up to ${TEXT_MAX.toLocaleString("en-US")} characters.`
        : ""
    : "";

  const isDirty =
    decision !== initialDecision
    || (decision === "selected" && trimmedBranch !== initialBranch)
    || (decision === "out_of_scope" && trimmedReason !== initialReason.trim());

  const submitLabel =
    decision === "selected"
      ? "Select repository"
      : decision === "out_of_scope"
        ? "Mark out of scope"
        : "Save decision";

  function handleSubmit() {
    setSubmitted(true);
    if (busy || decisionProblem || reasonProblem || decision === "") return;
    if (decision === "selected") {
      onSubmit({
        decision: "selected",
        ...(trimmedBranch ? { productionBranch: trimmedBranch } : {}),
      });
      return;
    }
    onSubmit({
      decision: "out_of_scope",
      reason: trimmedReason,
    });
  }

  return (
    <FormDrawer
      isOpen
      title="Decide repository"
      subtitle={`Saves your scope decision for ${repoFullName(repository)}. It is recorded in Activity log.`}
      size="wide"
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <Facts placement="stack">
        <MetadataListItem label="Project">{repository.projectName}</MetadataListItem>
        <MetadataListItem label="Repository">
          <MachineText>{repository.name}</MachineText>
        </MetadataListItem>
        <MetadataListItem label="Default branch">
          {repository.defaultBranch ? <MachineText>{shortBranch(repository.defaultBranch)}</MachineText> : "Not reported"}
        </MetadataListItem>
        <MetadataListItem label="Last seen">
          <DateText value={repository.lastSeenAt} withTime />
        </MetadataListItem>
      </Facts>

      <RadioList
        label="Decision"
        value={decision}
        isDisabled={busy}
        onChange={(value) => setDecision(value as AzureDevopsRepositoryDecision)}
        status={submitted && decisionProblem ? { type: "error", message: decisionProblem } : undefined}
      >
        <RadioListItem
          value="selected"
          label="Select this repository"
          isDisabled={!repository.accessible}
          description={
            repository.accessible
              ? "Include this repository in pull request, branch policy and Advanced Security checks."
              : "Azure DevOps no longer lists this repository, so it can only be marked out of scope."
          }
        />
        <RadioListItem
          value="out_of_scope"
          label="Mark out of scope"
          description="Exclude this repository from collection and record why."
        />
      </RadioList>

      {decision === "selected" && (
        <TextInput
          label="Production branch"
          isOptional
          description="Branch name or full ref (for example main or refs/heads/main). Required before pull request and branch policy checks can pass."
          value={branch}
          onChange={setBranch}
          isDisabled={busy}
        />
      )}

      {decision === "out_of_scope" && (
        <TextArea
          label="Reason"
          description={`Up to ${TEXT_MAX.toLocaleString("en-US")} characters.`}
          value={reason}
          onChange={setReason}
          onBlur={() => leave("reason")}
          rows={3}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={(submitted || left.has("reason")) && reasonProblem ? { type: "error", message: reasonProblem } : undefined}
        />
      )}
    </FormDrawer>
  );
}

export type RetroApprovalInitialTarget = {
  repositoryId?: string;
  pullRequestId?: number;
};

/** Records a server-timestamped retrospective approval for an emergency pull request. */
export function RetrospectiveApprovalDrawer({
  isOpen,
  repositories,
  initial,
  busy,
  error,
  onSubmit,
  onClose,
}: {
  isOpen: boolean;
  repositories: readonly AzureDevopsRepository[];
  initial: RetroApprovalInitialTarget | null;
  busy: boolean;
  error: RetroApprovalError | null;
  onSubmit: (request: AzureDevopsRetrospectiveApprovalRequest) => void;
  onClose: () => void;
}) {
  const defaultRepoId = initial?.repositoryId ?? repositories[0]?.repositoryId ?? "";
  const defaultPrId = initial?.pullRequestId ? String(initial.pullRequestId) : "";

  const [repositoryId, setRepositoryId] = useState(defaultRepoId);
  const [pullRequestIdText, setPullRequestIdText] = useState(defaultPrId);
  const [approverAdoId, setApproverAdoId] = useState("");
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const { left, leave } = useLeftFields<"pullRequest" | "approver" | "reason">();
  const shows = (field: "pullRequest" | "approver" | "reason") => submitted || left.has(field);

  const trimmedPr = pullRequestIdText.trim();
  const parsedPr = /^[1-9][0-9]*$/.test(trimmedPr) ? Number(trimmedPr) : null;
  const prValid = parsedPr !== null && Number.isSafeInteger(parsedPr) && parsedPr > 0;
  const trimmedApprover = approverAdoId.trim();
  const approverValid = isValidApproverId(trimmedApprover);
  const trimmedReason = reason.trim();
  const reasonLength = codePointLength(trimmedReason);

  const reasonValid = reasonLength > 0 && reasonLength <= TEXT_MAX;
  const valid = Boolean(repositoryId) && prValid && approverValid && reasonValid;

  const isDirty =
    repositoryId !== defaultRepoId
    || trimmedPr !== defaultPrId
    || trimmedApprover.length > 0
    || trimmedReason.length > 0;

  const bannerError = error && !error.field ? error.message : undefined;
  const approverStatus = error?.field === "approverAdoId"
    ? { type: "error" as const, message: error.message }
    : shows("approver") && !approverValid
      ? {
        type: "error" as const,
        message: trimmedApprover
          ? "Enter a valid Azure DevOps identity GUID or email address."
          : "Enter the approver's Azure DevOps ID or email.",
      }
      : undefined;
  const prStatus = error?.field === "pullRequestId"
    ? { type: "error" as const, message: error.message }
    : shows("pullRequest") && !prValid
      ? { type: "error" as const, message: "Enter a positive pull request number." }
      : undefined;
  const reasonStatus = error?.field === "reason"
    ? { type: "error" as const, message: error.message }
    : shows("reason") && !reasonValid
      ? { type: "error" as const, message: `Enter a reason up to ${TEXT_MAX.toLocaleString("en-US")} characters.` }
      : undefined;
  const repositoryStatus = submitted && !repositoryId ? { type: "error" as const, message: "Choose a repository." } : undefined;

  function handleSubmit() {
    setSubmitted(true);
    if (busy || !valid || parsedPr === null) return;
    onSubmit({
      repositoryId,
      pullRequestId: parsedPr,
      approverAdoId: trimmedApprover,
      reason: trimmedReason,
    });
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Record retrospective approval"
      subtitle="Stamps an independent retrospective approval server-side in UTC and records it in Activity log."
      size="wide"
      submitLabel="Record approval"
      isSubmitting={busy}
      isDirty={isDirty}
      error={bannerError}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <Selector
        label="Repository"
        description="Discovered repository containing the emergency pull request."
        value={repositoryId || undefined}
        isRequired
        isDisabled={busy}
        status={repositoryStatus}
        options={repositories.map((repo) => ({
          value: repo.repositoryId,
          label: repoFullName(repo),
          description: repo.projectName,
        }))}
        onChange={setRepositoryId}
      />

      <TextInput
        label="Pull request number"
        type="text"
        inputMode="numeric"
        description="The Azure DevOps pull request ID (positive integer)."
        value={pullRequestIdText}
        onChange={setPullRequestIdText}
        onBlur={() => leave("pullRequest")}
        isDisabled={busy}
        status={prStatus}
      />

      <TextInput
        label="Azure DevOps identity (GUID or email)"
        description="GUID or email/UPN of an identity read from this organisation, distinct from the pull request author."
        value={approverAdoId}
        onChange={setApproverAdoId}
        onBlur={() => leave("approver")}
        isDisabled={busy}
        status={approverStatus}
      />

      <TextArea
        label="Reason"
        description={`Why this emergency change was approved retrospectively (up to ${TEXT_MAX.toLocaleString("en-US")} characters).`}
        value={reason}
        onChange={setReason}
        onBlur={() => leave("reason")}
        rows={3}
        maxLength={TEXT_MAX}
        isDisabled={busy}
        status={reasonStatus}
      />
    </FormDrawer>
  );
}

/** Single-fact dialog for changing `emergency_label` or `retrospective_approval_days` (DESIGN-GATE check 3). */
export function EmergencySettingDialog({
  setting,
  busy,
  error,
  onSave,
  onClose,
}: {
  setting: TestSetting;
  busy: boolean;
  error: string;
  onSave: (value: ParameterValue) => void;
  onClose: () => void;
}) {
  const currentValue = setting.current.state === "operator" || setting.current.state === "default"
    ? setting.current.value
    : null;
  const [label, setLabel] = useState(currentValue?.kind === "label" ? currentValue.label : "");
  const [daysText, setDaysText] = useState(currentValue?.kind === "days" ? String(currentValue.days) : "");

  const parsedValue: ParameterValue | null = setting.kind === "label"
    ? label.trim().length > 0 ? { kind: "label", label: label.trim() } : null
    : setting.kind === "days"
      ? (() => {
        const parsed = parseWholeNumber(daysText, MAX_WHOLE_NUMBER);
        return parsed === null ? null : { kind: "days", days: parsed };
      })()
      : null;

  const [submitted, setSubmitted] = useState(false);
  const { left, leave } = useLeftFields<"value">();
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);

  const problem = (submitted || left.has("value")) && parsedValue === null
    ? { type: "error" as const, message: setting.kind === "label" ? "Enter a pull request label." : DAYS_RULE }
    : undefined;

  return (
    <FormDialog
      isOpen
      title={`Change ${setting.label.toLowerCase()}`}
      subtitle={setting.description}
      submitLabel="Save setting"
      isSubmitting={busy}
      error={error || undefined}
      formRef={form}
      onSubmit={() => {
        if (busy) return;
        setSubmitted(true);
        if (parsedValue === null) {
          setFocusInvalid((count) => count + 1);
          return;
        }
        onSave(parsedValue);
      }}
      onClose={onClose}
    >
      {setting.kind === "label" && (
        <TextInput
          label="Label"
          description={setting.nameHint || "Pull request label name in Azure DevOps."}
          value={label}
          onChange={setLabel}
          onBlur={() => leave("value")}
          isDisabled={busy}
          status={problem}
        />
      )}
      {setting.kind === "days" && (
        <TextInput
          label="Days"
          type="text"
          inputMode="numeric"
          description={DAYS_RULE}
          value={daysText}
          onChange={setDaysText}
          onBlur={() => leave("value")}
          isDisabled={busy}
          status={problem}
        />
      )}
      <Text color="secondary">
        The next run judges with the new value; earlier results keep theirs.
      </Text>
    </FormDialog>
  );
}

/** Single-fact dialog for updating operator confirmation of organisation auditing (`auditingPolicyConfirmed`). */
export function AuditingPolicyDialog({
  confirmedOff,
  busy,
  error,
  onSave,
  onClose,
}: {
  confirmedOff: boolean;
  busy: boolean;
  error: string;
  onSave: (confirmedOff: boolean) => void;
  onClose: () => void;
}) {
  const [off, setOff] = useState(confirmedOff);

  return (
    <FormDialog
      isOpen
      title="Organisation auditing confirmation"
      subtitle="Azure DevOps cannot distinguish disabled auditing from an empty audit log. Confirm only when organisation auditing is turned off."
      submitLabel="Save confirmation"
      isSubmitting={busy}
      error={error || undefined}
      onSubmit={() => {
        if (!busy) onSave(off);
      }}
      onClose={onClose}
    >
      <CheckboxInput
        label="Confirm organisation auditing is turned off"
        description="When checked, the organisation auditing check fails explicitly instead of reporting insufficient evidence on an empty audit log."
        value={off}
        isDisabled={busy}
        onChange={setOff}
      />
    </FormDialog>
  );
}
